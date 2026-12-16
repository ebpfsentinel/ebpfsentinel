#!/usr/bin/env bats
# 17-firewall-saturation.bats - how many packets a second each firewall drops
# when the node gives it every core, the agent against iptables and nftables
# holding the same rules.
#
# perf/14 offers each side the same paced rates over the 2VM lane's vmxnet3
# link and reads the CPU each spends; that link carries about 90 kpps of
# 64-byte frames, well under what any side here drops, so it cannot say where
# a side stops keeping up. This suite floods a veth pair with four queues
# instead (fixtures/saturation/veth-lane.sh): pktgen sends from the pair's far
# end, one thread per queue, as fast as the node takes it, and the rate the
# node receives at with a side loaded is that side's rate. pktgen and the
# side share the node's CPUs, so every rate is lower than on a node whose
# traffic arrives over a NIC; the sides are compared with each other, never
# with a line rate.
#
# Topology: local lane on the agent VM (root). Kernel >= 6.18.
#
# Sides, one at a time and nothing else loaded; each taken off whole before
# the next, the agent through its own uninstall, since a stopped agent's
# pinned links keep enforcing on purpose:
#   agent     xdp_firewall, firewall-only, mode block, audit trail off
#   nft-set   an nftables chain, one rule naming a set of ports
#   nft-list  an nftables chain, one rule per port
#   iptables  iptables (nft backend), filter INPUT, one rule per port
#   none      nothing loaded: the node delivering every packet to the UDP
#             layer, which answers them as sent to no listener
#
# Rules: SAT_COUNTS exact rules (fixtures/baselines/_shape.sh), each denying
# UDP to one destination port; the flood goes to the last rule's port, so a
# side that walks its list walks all of it. Sources: "many" draws each
# packet's source from 10.1.0.0/16 with a random source port, as a flood from
# many hosts does; "one" sends from one address, which keeps every packet on
# the queue its thread picked. 60-byte frames, the smallest pktgen sends.
#
# Verdicts: every window reads Udp NoPorts, which counts the datagrams that
# reached the UDP layer. A side that drops lets through at most one in a
# hundred of what it received; none lets through at least nine in ten.
#
# Per cell (side, rule count, sources): three windows of SAT_WINDOW_S
# seconds, the median packets a second received, and the softirq and busy
# shares of the node's CPU time. Results: one JSON object per line in
# RESULT_FILE.
#
# Tunables:
#   SAT_SIDES     default: "agent nft-set nft-list iptables none"
#   SAT_COUNTS    default: "1000 10000"
#   SAT_SOURCES   default: "many one"
#   SAT_WINDOW_S  default: 5
#   SAT_THREADS   default: 4 (one per queue of the pair)
#   SAT_SETTLE_S  default: 25, seconds the agent is left after its rules
#                 loaded, so its start-up work is not counted against it

FIXTURE_DIR="${BATS_TEST_DIRNAME}/fixtures"
load '../integration/lib/helpers'
load '../integration/lib/ebpf_helpers'

RESULT_FILE="${RESULT_FILE:-/tmp/ebpfsentinel-firewall-saturation.json}"
SIDES="${SAT_SIDES:-agent nft-set nft-list iptables none}"
COUNTS="${SAT_COUNTS:-1000 10000}"
SOURCES="${SAT_SOURCES:-many one}"
WINDOW="${SAT_WINDOW_S:-5}"
THREADS="${SAT_THREADS:-4}"
SETTLE="${SAT_SETTLE_S:-25}"
FIRST_PORT=20000
IFACE=vh0

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool nft
    require_tool iptables
    modprobe pktgen 2>/dev/null || soft_skip "the pktgen module is not available"

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env
    export EBPF_VETH_HOST="$IFACE"
    export DATA_DIR="/tmp/ebpfsentinel-test-data-saturation-$$"
    mkdir -p "$DATA_DIR"
    : > "$RESULT_FILE"

    bash "${FIXTURE_DIR}/saturation/veth-lane.sh" up
    _clear_all
}

teardown_file() {
    _clear_all 2>/dev/null || true
    bash "${FIXTURE_DIR}/saturation/veth-lane.sh" down 2>/dev/null || true
    rm -rf "${DATA_DIR:-}"
}

# _clear_all - no agent, no pinned hook, no ruleset.
_clear_all() {
    stop_ebpf_agent >/dev/null 2>&1 || true
    env -u EBPFSENTINEL_WARDEN_SOCK /tmp/ebpfsentinel-agent-staged uninstall >/dev/null 2>&1 || true
    ip link set dev "$IFACE" xdp off 2>/dev/null || true
    nft delete table inet baseline 2>/dev/null || true
    iptables -D INPUT -i "$IFACE" -j BASELINE 2>/dev/null || true
    iptables -F BASELINE 2>/dev/null || true
    iptables -X BASELINE 2>/dev/null || true
}

# _agent_config <count> - the agent's configuration holding the rules.
_agent_config() {
    local count="$1" out i
    out="${DATA_DIR}/fw-${count}.yaml"
    {
        sed -n '1,/^  default_policy:/p' "${FIXTURE_DIR}/config-perf-firewall-only.yaml"
        echo '  mode: block'
        echo '  rules:'
        for ((i = 0; i < count; i++)); do
            printf '    - id: fw-%d\n      priority: %d\n      action: deny\n      protocol: udp\n      dst_port: %d\n      scope: global\n      enabled: true\n' \
                "$i" "$(( i + 1 ))" "$(( FIRST_PORT + i ))"
        done
        echo
        sed -n '/^ids:/,$p' "${FIXTURE_DIR}/config-perf-firewall-only.yaml" \
            | awk '/^audit:/ { a = 1 } a && /^  enabled:/ { $0 = "  enabled: false"; a = 0 } { print }'
    } > "$out"
    prepare_ebpf_config "$out" "${out%.yaml}.prepared.yaml"
}

# _load <side> <count> - load the side's rules.
_load() {
    local side="$1" count="$2" gen=""
    case "$side" in
        agent)
            start_ebpf_agent "$(_agent_config "$count")" >/dev/null || return 1
            wait_for_ebpf_loaded 90 >/dev/null || return 1
            sleep "$SETTLE"
            ;;
        nft-set) gen=firewall-nft-set.sh ;;
        nft-list) gen=firewall-nft-list.sh ;;
        iptables) gen=firewall-iptables.sh ;;
        none) ;;
    esac
    case "$side" in
        nft-*) bash "${FIXTURE_DIR}/baselines/${gen}" exact "$count" "$FIRST_PORT" "$IFACE" | nft -f - ;;
        iptables) bash "${FIXTURE_DIR}/baselines/${gen}" exact "$count" "$FIRST_PORT" "$IFACE" | iptables-restore --noflush ;;
    esac
}

_src_range() {
    if [ "$1" = "many" ]; then echo "10.1.0.1 10.1.255.254"; else echo "192.168.200.1 192.168.200.1"; fi
}

@test "each side holding the same rules is flooded until it stops keeping up, its verdict read at the UDP layer" {
    local side count sources hit w run rates soft busy passed received cell
    for count in $COUNTS; do
        hit=$(( FIRST_PORT + count - 1 ))
        for side in $SIDES; do
            _clear_all
            _load "$side" "$count" || {
                echo "${side} with ${count} rules did not load" >&2
                return 1
            }
            for sources in $SOURCES; do
                rates=() soft=() busy=() passed=0 received=0
                for w in 1 2 3; do
                    # shellcheck disable=SC2046
                    run=$(bash "${FIXTURE_DIR}/saturation/flood.sh" "$THREADS" "$WINDOW" 64 "$hit" $(_src_range "$sources") 2>/dev/null)
                    rates+=("$(jq '.rx_pps' <<<"$run")")
                    soft+=("$(jq '.softirq_share' <<<"$run")")
                    busy+=("$(jq '.busy' <<<"$run")")
                    passed=$(( passed + $(jq '.passed' <<<"$run") ))
                    received=$(( received + $(jq '.received' <<<"$run") ))
                done
                cell="$(jq -cn --arg side "$side" --argjson count "$count" --arg sources "$sources" \
                    --argjson rates "$(printf '%s\n' "${rates[@]}" | jq -sc .)" \
                    --argjson soft "$(printf '%s\n' "${soft[@]}" | jq -sc .)" \
                    --argjson busy "$(printf '%s\n' "${busy[@]}" | jq -sc .)" \
                    --argjson passed "$passed" --argjson received "$received" \
                    '{kind: "cell", side: $side, rules: $count, sources: $sources,
                      rx_pps: ($rates | sort | .[1]), windows_pps: $rates,
                      softirq_share: ($soft | sort | .[1]), busy: ($busy | sort | .[1]),
                      received: $received, passed: $passed}')"
                printf '%s\n' "$cell" >> "$RESULT_FILE"
                echo "# ${cell}" >&3
                [ "$received" -gt 0 ]
                if [ "$side" = "none" ]; then
                    [ $(( passed * 10 )) -ge $(( received * 9 )) ] || {
                        echo "none let ${passed} of ${received} through" >&2
                        return 1
                    }
                else
                    [ $(( passed * 100 )) -le "$received" ] || {
                        echo "${side} with ${count} rules let ${passed} of ${received} through" >&2
                        return 1
                    }
                fi
            done
        done
    done
    _clear_all
}

@test "the agent drops faster than every other side at every rule count and source mix" {
    [ -s "$RESULT_FILE" ] || skip "no cell was recorded"
    local count sources agent best
    for count in $COUNTS; do
        for sources in $SOURCES; do
            agent="$(jq -s --argjson c "$count" --arg s "$sources" \
                '[.[] | select(.side == "agent" and .rules == $c and .sources == $s) | .rx_pps] | first // 0' "$RESULT_FILE")"
            best="$(jq -s --argjson c "$count" --arg s "$sources" \
                '[.[] | select(.side != "agent" and .side != "none" and .rules == $c and .sources == $s) | .rx_pps] | max // 0' "$RESULT_FILE")"
            echo "# ${count} rules, ${sources} sources: agent ${agent} pps, best other ${best} pps" >&3
            [ "$agent" -gt "$best" ]
        done
    done
}
