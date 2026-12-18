#!/usr/bin/env bats
# 14-baseline-firewall.bats - the agent's firewall against iptables and
# nftables on the same node, the same rules and the same traffic.
#
# Topology: 2vm (bats on the attacker VM, every side loaded in turn on the
# agent VM). Profile: nightly. Kernel >= 6.18.
#
# Sides, one at a time and nothing else loaded:
#   agent            xdp_firewall, firewall-only, mode block, audit trail off
#   agent-audited    the same with the audit trail on: every drop is written
#                    there and raised as an alert, which none of the others
#                    keeps, so its cost is a side of its own rather than hidden
#   iptables-nft     iptables with the nft backend, filter INPUT
#   iptables-legacy  iptables-legacy, filter INPUT
#   nft-list         an nftables chain, one rule per port
#   nft-set          an nftables chain, one rule naming a set of ports
#   nft-set-notrack  the same with conntrack off for the flood (raw notrack)
#
# Two rule shapes (fixtures/baselines/_shape.sh): exact, each rule denying
# UDP to one destination port, and ranged, each rule denying UDP from a source
# network to a port range, which the agent scans in an array of at most 4 096
# rules: 10 000 ranged rules are past it, and that cell is recorded as the
# agent's limit instead of timed. Traffic either matches the last rule
# (dropped, after the whole list on a side that walks it) or none (passed). Before any timing, every side proves it drops the last port and
# passes the unmatched one (udp_verdict, read at the node's UDP layer).
#
# Per side and rule count: the node's CPU above idle at each grid rate, in
# 1518-byte and 64-byte frames, the median of three windows; the time to load
# the whole ruleset and to add one rule; the memory the side holds. Results:
# one JSON object per line in RESULT_FILE, harvested into tests/perf/results/.
#
# Tunables (the full grid runs for hours on the lane):
#   BASELINE_FW_SIDES   default: every side above
#   BASELINE_FW_SHAPES  default: "exact ranged"
#   BASELINE_FW_COUNTS  default: "10 100 1000 10000"
#   BASELINE_FW_RATES   default: "10 50 100 sat" (percent of 1 Gbps, sat = flat out)
#   BASELINE_FW_FRAMES  default: "1518 64"
#   BASELINE_WINDOW_S   default: 5 (one window; three per cell)
#
# Each competitor ruleset comes from a generator in fixtures/baselines/, whose
# header cites the upstream page it follows.

FIXTURE_DIR="${BATS_TEST_DIRNAME}/fixtures"
load '../integration/lib/ebpf_helpers'
load '../integration/lib/pktgen_helpers'
load '../integration/lib/perf_helpers'

# One pktgen thread: on the lane's vmxnet3 it sends about 90 kpps of 64-byte
# frames where four threads contend down to about 45 kpps.
export PKTGEN_PACED_THREADS="${PKTGEN_PACED_THREADS:-1}"

RESULT_FILE="${RESULT_FILE:-/tmp/ebpfsentinel-baseline-firewall.json}"
SIDES="${BASELINE_FW_SIDES:-agent agent-audited iptables-nft iptables-legacy nft-list nft-set nft-set-notrack}"
SHAPES="${BASELINE_FW_SHAPES:-exact ranged}"
COUNTS="${BASELINE_FW_COUNTS:-10 100 1000 10000}"
RATES="${BASELINE_FW_RATES:-10 50 100 sat}"
FRAMES="${BASELINE_FW_FRAMES:-1518 64}"
WINDOW="${BASELINE_WINDOW_S:-5}"
FIRST_PORT=20000
UNMATCHED_PORT=9

setup_file() {
    if [ "${EBPF_2VM_MODE:-false}" != "true" ]; then
        skip "perf/14 runs on the 2VM lane (EBPF_2VM_MODE=true)"
    fi
    require_kernel 6 18
    require_tool jq
    require_pktgen
    local tool
    for tool in iptables iptables-legacy nft bpftool; do
        _node_exec "command -v ${tool}" >/dev/null \
            || soft_skip "${tool} missing on the agent VM (provision/setup-agent.sh installs it)"
    done

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env
    export DATA_DIR="/tmp/ebpfsentinel-test-data-baseline-fw-$$"
    mkdir -p "$DATA_DIR"
    : > "$RESULT_FILE"

    stop_ebpf_agent 2>/dev/null || true
    _clear_all
}

teardown_file() {
    pktgen_stop_all 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    _clear_all 2>/dev/null || true
    rm -rf "${DATA_DIR:-}"
}

teardown() {
    pktgen_stop_all 2>/dev/null || true
}

# ── Sides ─────────────────────────────────────────────────────────────

# shellcheck source=fixtures/baselines/_shape.sh
. "${FIXTURE_DIR}/baselines/_shape.sh"

# _hit_port <shape> <count> - the destination port only the last rule matches.
_hit_port() {
    if [ "$1" = "exact" ]; then echo $(( FIRST_PORT + $2 - 1 )); else echo $(( LAST_LO + 5 )); fi
}

# _clear_all - leave the node with no ruleset and no agent.
_clear_all() {
    _node_exec "nft delete table inet baseline 2>/dev/null; nft delete table ip baseline_raw 2>/dev/null; true"
    _node_exec "iptables -F BASELINE 2>/dev/null; iptables -D INPUT -i ${EBPF_AGENT_INTERFACE} -j BASELINE 2>/dev/null; iptables -X BASELINE 2>/dev/null; true"
    _node_exec "iptables-legacy -F BASELINE 2>/dev/null; iptables-legacy -D INPUT -i ${EBPF_AGENT_INTERFACE} -j BASELINE 2>/dev/null; iptables-legacy -X BASELINE 2>/dev/null; true"
    stop_ebpf_agent 2>/dev/null || true
}

# _ruleset_file <side> <shape> <count> - write the side's ruleset on the node,
# from the generator in fixtures/baselines/ that cites the page it follows,
# and echo its remote path.
_ruleset_file() {
    local side="$1" shape="$2" count="$3" local_file remote gen extra=""
    local_file="$(mktemp)"
    remote="/tmp/baseline-${side}-${shape}-${count}.rules"
    case "$side" in
        iptables-*) gen=firewall-iptables.sh ;;
        nft-list) gen=firewall-nft-list.sh ;;
        nft-set) gen=firewall-nft-set.sh ;;
        nft-set-notrack) gen=firewall-nft-set.sh; extra=notrack ;;
    esac
    bash "${FIXTURE_DIR}/baselines/${gen}" "$shape" "$count" "$FIRST_PORT" "$EBPF_AGENT_INTERFACE" $extra > "$local_file"
    _agent_scp "$local_file" "$remote" >/dev/null
    rm -f "$local_file"
    echo "$remote"
}

# _agent_config <shape> <count> <side> - the agent's configuration holding the
# same rules, firewall alone, mode block, the audit trail on for agent-audited
# only.
_agent_config() {
    local shape="$1" count="$2" side="$3" out i net lo hi audit=false
    [ "$side" = "agent-audited" ] && audit=true
    out="${DATA_DIR}/${side}-fw-${shape}-${count}.yaml"
    {
        sed -n '1,/^  default_policy:/p' "${FIXTURE_DIR}/config-perf-firewall-only.yaml"
        echo '  mode: block'
        echo '  rules:'
        for ((i = 0; i < count; i++)); do
            read -r net lo hi <<<"$(shape_rule "$shape" "$i" "$count" "$FIRST_PORT")"
            printf '    - id: fw-baseline-%d\n      priority: %d\n      action: deny\n      protocol: udp\n' "$i" "$(( i + 1 ))"
            [ "$net" != "-" ] && printf '      src_ip: "%s"\n' "$net"
            if [ "$lo" = "$hi" ]; then
                printf '      dst_port: %d\n' "$lo"
            else
                printf '      dst_port: "%d-%d"\n' "$lo" "$hi"
            fi
            printf '      scope: global\n      enabled: true\n'
        done
        echo
        sed -n '/^ids:/,$p' "${FIXTURE_DIR}/config-perf-firewall-only.yaml" \
            | awk -v audit="$audit" '/^audit:/ { a = 1 } a && /^  enabled:/ { $0 = "  enabled: " audit; a = 0 } { print }'
    } > "$out"
    prepare_ebpf_config "$out" "${out%.yaml}.prepared.yaml"
}

# _load <side> <shape> <count> - load the side and echo the seconds the load
# took, up to the side's own tool or the agent's eBPF status saying done.
_load() {
    local side="$1" shape="$2" count="$3" file t0 t1 bin
    case "$side" in
        agent | agent-audited)
            local cfg
            cfg="$(_agent_config "$shape" "$count" "$side")"
            t0="$(date +%s.%N)"
            start_ebpf_agent "$cfg" >/dev/null || return 1
            wait_for_ebpf_loaded 60 || return 1
            t1="$(date +%s.%N)"
            ;;
        iptables-nft|iptables-legacy)
            bin=iptables
            [ "$side" = "iptables-legacy" ] && bin=iptables-legacy
            file="$(_ruleset_file "$side" "$shape" "$count")"
            t0="$(date +%s.%N)"
            _node_exec "${bin}-restore --noflush ${file}" || return 1
            t1="$(date +%s.%N)"
            ;;
        nft-*)
            file="$(_ruleset_file "$side" "$shape" "$count")"
            t0="$(date +%s.%N)"
            _node_exec "nft -f ${file}" || return 1
            t1="$(date +%s.%N)"
            ;;
    esac
    awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f\n", b - a}'
}

# _add_one <side> <shape> - add one more deny rule of the shape, through the
# side's own tool or API, and echo the seconds until it answered done.
_add_one() {
    local side="$1" shape="$2" t0 t1 match ipt body
    if [ "$shape" = "exact" ]; then
        match="udp dport 40000"
        ipt="-p udp --dport 40000"
        body='"dst_port":40000'
    else
        match="ip saddr 192.0.2.0/24 udp dport 40000-40009"
        ipt="-s 192.0.2.0/24 -p udp --dport 40000:40009"
        # The rules API takes one destination port; a source network with a
        # port is scanned in the same array as a range is.
        body='"src_ip":"192.0.2.0/24","dst_port":40000'
    fi
    t0="$(date +%s.%N)"
    case "$side" in
        agent | agent-audited)
            curl -sf -X POST "http://${AGENT_VM_IP}:${AGENT_HTTP_PORT}/api/v1/firewall/rules" \
                -H 'Content-Type: application/json' \
                -d "{\"id\":\"fw-baseline-add\",\"priority\":65000,\"action\":\"deny\",\"protocol\":\"udp\",${body}}" \
                >/dev/null || return 1
            ;;
        iptables-nft) _node_exec "iptables -A BASELINE ${ipt} -j DROP" || return 1 ;;
        iptables-legacy) _node_exec "iptables-legacy -A BASELINE ${ipt} -j DROP" || return 1 ;;
        nft-list) _node_exec "nft add rule inet baseline input iifname ${EBPF_AGENT_INTERFACE} ${match} drop" || return 1 ;;
        nft-set*)
            if [ "$shape" = "exact" ]; then
                _node_exec "nft add element inet baseline rules { 40000 }" || return 1
            else
                _node_exec "nft add element inet baseline rules { 192.0.2.0/24 . 40000-40009 }" || return 1
            fi
            ;;
    esac
    t1="$(date +%s.%N)"
    awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f\n", b - a}'
}

# _memory <side> - what the node holds now, as measure_node_memory reads it,
# with the agent's resident memory for the agent side.
_memory() {
    local side="$1" rss=0 pid
    # _load ran in a command substitution, so its AGENT_PID never reached
    # this shell; the pid file start_ebpf_agent writes did.
    pid="${AGENT_PID:-$(cat "$AGENT_PID_FILE" 2>/dev/null)}"
    if [[ "$side" == agent* ]] && [ -n "$pid" ]; then
        rss="$(_node_exec "awk '/^VmRSS/ {print \$2 * 1024}' /proc/${pid}/status" 2>/dev/null)"
    fi
    measure_node_memory | jq -c --argjson rss "${rss:-0}" '. + {process_rss_bytes: $rss}'
}

# _cell <rate> <frame> <dport> - the node's CPU over three windows while the
# cell's load is offered; echo JSON with the medians and the rate sent.
_cell() {
    local rate="$1" frame="$2" dport="$3" pps size i cpu sent
    local cores=() sents=()
    size=$(( frame - 4 ))
    if [ "$rate" = "sat" ]; then pps=0; else pps="$(grid_pps "$rate" "$frame")"; fi
    for i in 1 2 3; do
        node_cpu_begin
        sent="$(pktgen_run_paced "$WINDOW" "$size" "$dport" "$pps")"
        cpu="$(node_cpu_end)"
        cores+=("$(node_cpu_minus "$cpu" "$IDLE_CPU" | jq '.cores_busy')")
        sents+=("${sent:-0}")
    done
    jq -cn --arg rate "$rate" --argjson frame "$frame" --argjson offered "$pps" \
        --argjson sent "$(median3 "${sents[@]}")" --argjson cores "$(median3 "${cores[@]}")" \
        --argjson windows "$(printf '%s\n' "${cores[@]}" | jq -sc .)" \
        '{rate: $rate, frame: $frame, offered_pps: $offered, sent_pps: $sent, cores_busy: $cores, windows: $windows}'
}

_record() {
    printf '%s\n' "$1" >> "$RESULT_FILE"
}

# ── Tests ─────────────────────────────────────────────────────────────

@test "the lane's ceiling and idle CPU are recorded before any side is loaded" {
    _clear_all
    local frame ceiling
    for frame in 64 1518; do
        ceiling="$(measure_lane_ceiling $(( frame - 4 )) "$WINDOW")"
        _record "$(jq -c '{kind: "ceiling"} + .' <<<"$ceiling")"
        [ "$(jq '.sent_pps' <<<"$ceiling")" -gt 0 ]
    done
    IDLE_CPU="$(measure_node_cpu "$WINDOW")"
    _record "$(jq -c '{kind: "idle"} + .' <<<"$IDLE_CPU")"
    echo "$IDLE_CPU" > "${DATA_DIR}/idle-cpu.json"
}

@test "every side drops the last rule's traffic and passes the unmatched, then is timed" {
    IDLE_CPU="$(cat "${DATA_DIR}/idle-cpu.json")"
    local shape side count hit load add mem_before mem_after verdicts rate frame cell traffic dport
    for shape in $SHAPES; do
        for count in $COUNTS; do
            hit="$(_hit_port "$shape" "$count")"
            for side in $SIDES; do
                _clear_all
                if [[ "$side" == agent* ]] && [ "$shape" = "ranged" ] && [ "$count" -gt 4096 ]; then
                    _record "$(jq -cn --arg side "$side" --arg shape "$shape" --argjson count "$count" \
                        '{kind: "limit", side: $side, shape: $shape, rules: $count,
                          reason: "ranged rules are scanned in an array of at most 4096"}')"
                    continue
                fi
                mem_before="$(_memory none)"
                load="$(_load "$side" "$shape" "$count")" || {
                    echo "${side} with ${count} ${shape} rules did not load" >&2
                    return 1
                }
                verdicts="$(udp_verdict "$hit"; udp_verdict "$UNMATCHED_PORT")"
                assert_same_verdicts "${side}/${shape}/${count}" "$verdicts" \
                    "$(printf '%s:drop\n%s:pass' "$hit" "$UNMATCHED_PORT")"
                mem_after="$(_memory "$side")"
                for traffic in last none; do
                    dport="$hit"
                    [ "$traffic" = "none" ] && dport="$UNMATCHED_PORT"
                    for frame in $FRAMES; do
                        for rate in $RATES; do
                            cell="$(_cell "$rate" "$frame" "$dport")"
                            _record "$(jq -c --arg side "$side" --arg shape "$shape" --argjson count "$count" \
                                --arg traffic "$traffic" \
                                '{kind: "cell", side: $side, shape: $shape, rules: $count, traffic: $traffic} + .' <<<"$cell")"
                        done
                    done
                done
                add="$(_add_one "$side" "$shape")" || add=null
                _record "$(jq -cn --arg side "$side" --arg shape "$shape" --argjson count "$count" \
                    --argjson load "$load" --argjson add "${add:-null}" \
                    --argjson before "$mem_before" --argjson after "$mem_after" \
                    '{kind: "side", side: $side, shape: $shape, rules: $count, load_s: $load, add_one_s: $add,
                      memory_before: $before, memory_after: $after,
                      memory_delta_bytes: ($after.total_bytes - $before.total_bytes + $after.process_rss_bytes)}')"
            done
        done
    done
    _clear_all
}
