#!/usr/bin/env bats
# 18-ratelimit-saturation.bats - how many packets a second each per-source
# rate limit handles when a flood from a few hundred sources, each far above
# its rate, is given every core: the agent against an nftables dynamic set
# and iptables hashlimit, each holding every source to the same rate.
#
# perf/15 measures each limit's accuracy and its CPU at the 2VM lane's paced
# rates, where every side keeps up; this suite asks the question a flood
# asks, on the saturation lane of perf/17 (fixtures/saturation/veth-lane.sh):
# pktgen sends from the far end of a four-queue veth pair as fast as the node
# takes it, and the rate the node receives at with a side loaded is that
# side's rate. pktgen and the side share the node's CPUs; the sides are
# compared with each other, never with a line rate.
#
# Topology: local lane on the agent VM (root). Kernel >= 6.18.
#
# Sides, one at a time, each taken off whole before the next:
#   agent       xdp_ratelimit, every source held to RL_RATE, audit trail off
#   nft-dynset  an nftables dynamic set with a per-source limit, input hook
#   iptables    iptables (nft backend) hashlimit, mode srcip, filter INPUT
#   none        nothing loaded: what the node delivers to the UDP layer
#
# Flood: UDP from RL_SOURCES addresses (10.1.0.1 upward), random source
# ports, 60-byte frames, to one port nothing listens on. A side holding every
# source to RL_RATE lets through about RL_SOURCES * RL_RATE a second, read
# from Udp NoPorts; the verdict is that it let through no more than twice
# that and no less than half, and that none let through nine in ten.
#
# Per side: three windows of SAT_WINDOW_S seconds, the median packets a
# second received, softirq and busy shares. One JSON object per line in
# RESULT_FILE.
#
# Tunables:
#   SAT_RL_SIDES  default: "agent nft-dynset iptables none"
#   RL_SOURCES    default: 250
#   RL_RATE       default: 1000 (packets a second per source; burst equal)
#   SAT_WINDOW_S  default: 5
#   SAT_THREADS   default: 4
#   SAT_SETTLE_S  default: 25

FIXTURE_DIR="${BATS_TEST_DIRNAME}/fixtures"
load '../integration/lib/helpers'
load '../integration/lib/ebpf_helpers'
load 'fixtures/saturation/saturation'

RESULT_FILE="${RESULT_FILE:-/tmp/ebpfsentinel-ratelimit-saturation.json}"
SIDES="${SAT_RL_SIDES:-agent nft-dynset iptables none}"
SOURCES="${RL_SOURCES:-250}"
RL_RATE="${RL_RATE:-1000}"
WINDOW="${SAT_WINDOW_S:-5}"
THREADS="${SAT_THREADS:-4}"
SETTLE="${SAT_SETTLE_S:-25}"
DPORT=29999
IFACE="$SAT_IFACE"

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
    export DATA_DIR="/tmp/ebpfsentinel-test-data-rl-saturation-$$"
    mkdir -p "$DATA_DIR"
    : > "$RESULT_FILE"

    bash "${FIXTURE_DIR}/saturation/veth-lane.sh" up
    sat_clear
}

teardown_file() {
    sat_clear 2>/dev/null || true
    bash "${FIXTURE_DIR}/saturation/veth-lane.sh" down 2>/dev/null || true
    rm -rf "${DATA_DIR:-}"
}

# _agent_config - the ratelimit-only fixture holding every source to RL_RATE,
# audit trail off.
_agent_config() {
    local out="${DATA_DIR}/agent-rl.yaml"
    sed -e "s|^  default_rate: .*|  default_rate: ${RL_RATE}|" \
        -e "s|^  default_burst: .*|  default_burst: ${RL_RATE}|" \
        "${FIXTURE_DIR}/config-perf-ratelimit-only.yaml" \
        | awk '/^audit:/ { a = 1 } a && /^  enabled:/ { $0 = "  enabled: false"; a = 0 } { print }' > "$out"
    prepare_ebpf_config "$out" "${out%.yaml}.prepared.yaml"
}

_load() {
    case "$1" in
        agent)
            start_ebpf_agent "$(_agent_config)" >/dev/null || return 1
            wait_for_ebpf_loaded 90 >/dev/null || return 1
            sleep "$SETTLE"
            ;;
        nft-dynset) bash "${FIXTURE_DIR}/baselines/ratelimit-nft.sh" "$RL_RATE" "$RL_RATE" "$IFACE" | nft -f - ;;
        iptables) bash "${FIXTURE_DIR}/baselines/ratelimit-iptables.sh" "$RL_RATE" "$RL_RATE" "$IFACE" | iptables-restore --noflush ;;
        none) ;;
    esac
}

@test "each per-source limit is flooded until it stops keeping up, holding every source near its rate" {
    local side run passed received expected cell last
    last="10.1.$(( SOURCES / 256 )).$(( SOURCES % 256 ))"
    for side in $SIDES; do
        sat_clear
        _load "$side" || {
            echo "${side} did not load" >&2
            return 1
        }
        run="$(sat_cell "$THREADS" "$WINDOW" "$DPORT" 10.1.0.1 "$last")"
        passed="$(jq '.passed' <<<"$run")" received="$(jq '.received' <<<"$run")"
        expected=$(( SOURCES * RL_RATE * WINDOW * 3 ))
        cell="$(jq -c --arg side "$side" --argjson s "$SOURCES" --argjson r "$RL_RATE" --argjson e "$expected" \
            '{kind: "cell", side: $side, sources: $s, rate_pps: $r, expected_through: $e} + .' <<<"$run")"
        printf '%s\n' "$cell" >> "$RESULT_FILE"
        echo "# ${cell}" >&3
        [ "$received" -gt 0 ]
        if [ "$side" = "none" ]; then
            [ $(( passed * 10 )) -ge $(( received * 9 )) ] || {
                echo "none let ${passed} of ${received} through" >&2
                return 1
            }
        else
            [ $(( passed * 2 )) -ge "$expected" ] && [ "$passed" -le $(( expected * 2 )) ] || {
                echo "${side} let ${passed} through where its rate allows ${expected}" >&2
                return 1
            }
        fi
    done
    sat_clear
}

@test "the agent handles a faster flood than every other limit" {
    [ -s "$RESULT_FILE" ] || skip "no cell was recorded"
    local agent best
    agent="$(jq -s '[.[] | select(.side == "agent") | .rx_pps] | first // 0' "$RESULT_FILE")"
    best="$(jq -s '[.[] | select(.side != "agent" and .side != "none") | .rx_pps] | max // 0' "$RESULT_FILE")"
    echo "# agent ${agent} pps, best other ${best} pps" >&3
    [ "$agent" -gt "$best" ]
}
