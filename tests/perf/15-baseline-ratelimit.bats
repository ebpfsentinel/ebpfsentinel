#!/usr/bin/env bats
# 15-baseline-ratelimit.bats - the agent's per-source rate limit against
# iptables hashlimit and an nftables dynamic set, on the same node, the same
# limit and the same traffic.
#
# Topology: 2vm (bats on the attacker VM, every side loaded in turn on the
# agent VM). Profile: nightly. Kernel >= 6.18.
#
# Sides, one at a time and nothing else loaded:
#   agent            xdp_ratelimit, ratelimit-only, token bucket per source
#   iptables-nft     hashlimit --hashlimit-mode srcip, nft backend
#   iptables-legacy  the same rule through iptables-legacy
#   nft-dynset       update @set { ip saddr limit rate over } drop
#   nft-dynset-notrack  the same with UDP out of connection tracking
#
# Every side holds each source to RL_RATE packets a second with a bucket of
# RL_BURST. The flood comes from addresses that are not the attacker's own,
# so the ssh the harness drives the node with is never limited by the run.
#
# Accuracy: one source offered four times its rate, as one flow (one receive
# queue) and as many flows (spread over the queues); what reached the node's
# UDP layer over a window against rate x window + burst. Before any timing,
# every side must hold the single flow within a quarter of that. The agent
# keeps one bucket per source per CPU, so the many-flow row may let up to one
# bucket per queue through: it is recorded as measured, never asserted.
#
# Cost: the node's CPU above idle at each grid rate, in 1518-byte and 64-byte
# frames, from 1 and from RL_MANY_SOURCES sources, the median of three
# windows, with the share each side let through. Memory held and load time
# per side. Results: one JSON object per line in RESULT_FILE.
#
# Each competitor ruleset comes from a generator in fixtures/baselines/, whose
# header cites the upstream page it follows.
#
# Tunables:
#   BASELINE_RL_SIDES   default: every side above
#   BASELINE_RL_RATES   default: "10 50 100 sat"
#   BASELINE_RL_FRAMES  default: "1518 64"
#   RL_RATE, RL_BURST   default: 1000, 1000
#   RL_MANY_SOURCES     default: 1000
#   BASELINE_RL_SOURCES default: "1 RL_MANY_SOURCES"
#   BASELINE_WINDOW_S   default: 5

FIXTURE_DIR="${BATS_TEST_DIRNAME}/fixtures"
load '../integration/lib/ebpf_helpers'
load '../integration/lib/pktgen_helpers'
load '../integration/lib/perf_helpers'

# One pktgen thread: on the lane's vmxnet3 it sends about 90 kpps of 64-byte
# frames where four threads contend down to about 45 kpps.
export PKTGEN_PACED_THREADS="${PKTGEN_PACED_THREADS:-1}"

RESULT_FILE="${RESULT_FILE:-/tmp/ebpfsentinel-baseline-ratelimit.json}"
SIDES="${BASELINE_RL_SIDES:-agent iptables-nft iptables-legacy nft-dynset nft-dynset-notrack}"
RATES="${BASELINE_RL_RATES:-10 50 100 sat}"
FRAMES="${BASELINE_RL_FRAMES:-1518 64}"
RL_RATE="${RL_RATE:-1000}"
RL_BURST="${RL_BURST:-1000}"
RL_MANY_SOURCES="${RL_MANY_SOURCES:-1000}"
SOURCES="${BASELINE_RL_SOURCES:-1 ${RL_MANY_SOURCES}}"
WINDOW="${BASELINE_WINDOW_S:-5}"
DPORT=30005
# One source: an address of the lane's network no machine holds. Many: a
# block from 10.200.0.0/16, which loose reverse-path filtering lets in
# through the default route.
ONE_SOURCE="192.168.56.150"
MANY_FIRST="10.200.0.1"

setup_file() {
    if [ "${EBPF_2VM_MODE:-false}" != "true" ]; then
        skip "perf/15 runs on the 2VM lane (EBPF_2VM_MODE=true)"
    fi
    require_kernel 6 18
    require_tool jq
    require_pktgen
    local tool
    for tool in iptables iptables-legacy nft; do
        _node_exec "command -v ${tool}" >/dev/null \
            || soft_skip "${tool} missing on the agent VM (provision/setup-agent.sh installs it)"
    done

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env
    export DATA_DIR="/tmp/ebpfsentinel-test-data-baseline-rl-$$"
    mkdir -p "$DATA_DIR"
    : > "$RESULT_FILE"
    _clear_all
}

teardown_file() {
    pktgen_stop_all 2>/dev/null || true
    _clear_all 2>/dev/null || true
    rm -rf "${DATA_DIR:-}"
}

teardown() {
    pktgen_stop_all 2>/dev/null || true
    unset PKTGEN_SRC_MIN PKTGEN_SRC_MAX PKTGEN_SPORT
}

# ── Sides ─────────────────────────────────────────────────────────────

_clear_all() {
    _node_exec "nft delete table inet baseline 2>/dev/null; nft delete table ip baseline_raw 2>/dev/null; true"
    _node_exec "iptables -F BASELINE 2>/dev/null; iptables -D INPUT -i ${EBPF_AGENT_INTERFACE} -j BASELINE 2>/dev/null; iptables -X BASELINE 2>/dev/null; true"
    _node_exec "iptables-legacy -F BASELINE 2>/dev/null; iptables-legacy -D INPUT -i ${EBPF_AGENT_INTERFACE} -j BASELINE 2>/dev/null; iptables-legacy -X BASELINE 2>/dev/null; true"
    stop_ebpf_agent 2>/dev/null || true
}

# _agent_config - the ratelimit-only fixture with the run's rate and burst.
_agent_config() {
    local out="${DATA_DIR}/agent-rl.yaml"
    sed -e "s|^  default_rate: .*|  default_rate: ${RL_RATE}|" \
        -e "s|^  default_burst: .*|  default_burst: ${RL_BURST}|" \
        "${FIXTURE_DIR}/config-perf-ratelimit-only.yaml" > "$out"
    prepare_ebpf_config "$out" "${out%.yaml}.prepared.yaml"
}

# _load <side> - load the side and echo the seconds it took.
_load() {
    local side="$1" file local_file t0 t1 bin
    case "$side" in
        agent)
            local cfg
            cfg="$(_agent_config)"
            t0="$(date +%s.%N)"
            start_ebpf_agent "$cfg" >/dev/null || return 1
            wait_for_ebpf_loaded 60 || return 1
            t1="$(date +%s.%N)"
            ;;
        *)
            local_file="$(mktemp)"
            file="/tmp/baseline-${side}.rules"
            case "$side" in
                iptables-*) bash "${FIXTURE_DIR}/baselines/ratelimit-iptables.sh" "$RL_RATE" "$RL_BURST" "$EBPF_AGENT_INTERFACE" > "$local_file" ;;
                nft-dynset) bash "${FIXTURE_DIR}/baselines/ratelimit-nft.sh" "$RL_RATE" "$RL_BURST" "$EBPF_AGENT_INTERFACE" > "$local_file" ;;
                nft-dynset-notrack) bash "${FIXTURE_DIR}/baselines/ratelimit-nft.sh" "$RL_RATE" "$RL_BURST" "$EBPF_AGENT_INTERFACE" notrack > "$local_file" ;;
            esac
            _agent_scp "$local_file" "$file" >/dev/null
            rm -f "$local_file"
            bin=iptables
            [ "$side" = "iptables-legacy" ] && bin=iptables-legacy
            t0="$(date +%s.%N)"
            case "$side" in
                iptables-*) _node_exec "${bin}-restore --noflush ${file}" || return 1 ;;
                *) _node_exec "nft -f ${file}" || return 1 ;;
            esac
            t1="$(date +%s.%N)"
            ;;
    esac
    awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f\n", b - a}'
}

_memory() {
    local side="$1" rss=0
    # _load ran in a command substitution, so its AGENT_PID never reached
    # this shell; the pid file start_ebpf_agent writes did.
    local pid="${AGENT_PID:-$(cat "$AGENT_PID_FILE" 2>/dev/null)}"
    if [ "$side" = "agent" ] && [ -n "$pid" ]; then
        rss="$(_node_exec "awk '/^VmRSS/ {print \$2 * 1024}' /proc/${pid}/status" 2>/dev/null)"
    fi
    measure_node_memory | jq -c --argjson rss "${rss:-0}" '. + {process_rss_bytes: $rss}'
}

# _sources <n> - point pktgen at <n> source addresses.
_sources() {
    if [ "$1" -le 1 ]; then
        export PKTGEN_SRC_MIN="$ONE_SOURCE"
        unset PKTGEN_SRC_MAX
    else
        export PKTGEN_SRC_MIN="$MANY_FIRST"
        export PKTGEN_SRC_MAX="10.200.$(( ($1 - 1) / 256 )).$(( ($1 - 1) % 256 + 1 ))"
    fi
}

# _accuracy <flows: one|many> - one source offered four times its rate over a
# window; echo JSON with what got through against rate x window + burst.
_accuracy() {
    local flows="$1" before after got sent expected i
    local ratios=()
    _sources 1
    if [ "$flows" = "one" ]; then export PKTGEN_SPORT=40000; else unset PKTGEN_SPORT; fi
    expected=$(( RL_RATE * WINDOW + RL_BURST ))
    for i in 1 2 3; do
        sleep $(( RL_BURST / RL_RATE + 1 ))
        before="$(node_udp_delivered)"
        sent="$(pktgen_run_paced "$WINDOW" 60 "$DPORT" $(( RL_RATE * 4 )))"
        sleep 0.5
        after="$(node_udp_delivered)"
        got=$(( after - before ))
        ratios+=("$(awk -v g="$got" -v e="$expected" 'BEGIN {printf "%.3f", g / e}')")
    done
    unset PKTGEN_SPORT
    jq -cn --arg flows "$flows" --argjson expected "$expected" --argjson sent "${sent:-0}" \
        --argjson ratio "$(median3 "${ratios[@]}")" --argjson windows "$(printf '%s\n' "${ratios[@]}" | jq -sc .)" \
        '{flows: $flows, offered_pps: $sent, expected_packets: $expected, through_ratio: $ratio, windows: $windows}'
}

# _cell <rate> <frame> <sources> - CPU over three windows and the share of
# the offered packets that reached the UDP layer.
_cell() {
    local rate="$1" frame="$2" sources="$3" pps i cpu sent before after
    local cores=() softirq=() user=() system=() sents=() through=() minus
    _sources "$sources"
    if [ "$rate" = "sat" ]; then pps=0; else pps="$(grid_pps "$rate" "$frame")"; fi
    for i in 1 2 3; do
        before="$(node_udp_delivered)"
        node_cpu_begin
        sent="$(pktgen_run_paced "$WINDOW" $(( frame - 4 )) "$DPORT" "$pps")"
        cpu="$(node_cpu_end)"
        after="$(node_udp_delivered)"
        minus="$(node_cpu_minus "$cpu" "$IDLE_CPU")"
        cores+=("$(jq '.cores_busy' <<<"$minus")")
        softirq+=("$(jq '.softirq' <<<"$minus")")
        user+=("$(jq '.user' <<<"$minus")")
        system+=("$(jq '.system' <<<"$minus")")
        sents+=("${sent:-0}")
        through+=("$(awk -v g=$(( after - before )) -v s="${sent:-0}" -v w="$WINDOW" 'BEGIN {printf "%.4f", (s > 0) ? g / (s * w) : 0}')")
    done
    jq -cn --arg rate "$rate" --argjson frame "$frame" --argjson sources "$sources" --argjson offered "$pps" \
        --argjson sent "$(median3 "${sents[@]}")" --argjson cores "$(median3 "${cores[@]}")" \
        --argjson through "$(median3 "${through[@]}")" --argjson softirq "$(median3 "${softirq[@]}")" \
        --argjson user "$(median3 "${user[@]}")" --argjson system "$(median3 "${system[@]}")" \
        '{rate: $rate, frame: $frame, sources: $sources, offered_pps: $offered, sent_pps: $sent,
          cores_busy: $cores, softirq: $softirq, user: $user, system: $system, through_share: $through}'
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

@test "every side holds one flow to its rate, then is timed" {
    IDLE_CPU="$(cat "${DATA_DIR}/idle-cpu.json")"
    local side load mem_before mem_after one many ratio rate frame sources cell
    for side in $SIDES; do
        _clear_all
        mem_before="$(_memory none)"
        load="$(_load "$side")" || {
            echo "${side} did not load" >&2
            return 1
        }
        one="$(_accuracy one)"
        ratio="$(jq '.through_ratio' <<<"$one")"
        echo "${side}: one flow let ${ratio} of rate x window + burst through" >&2
        awk -v r="$ratio" 'BEGIN {exit !(r >= 0.75 && r <= 1.25)}' || {
            echo "${side} does not hold one flow to its rate: ${one}" >&2
            return 1
        }
        many="$(_accuracy many)"
        mem_after="$(_memory "$side")"
        for sources in $SOURCES; do
            for frame in $FRAMES; do
                for rate in $RATES; do
                    cell="$(_cell "$rate" "$frame" "$sources")"
                    _record "$(jq -c --arg side "$side" '{kind: "cell", side: $side} + .' <<<"$cell")"
                done
            done
        done
        _record "$(jq -cn --arg side "$side" --argjson load "$load" --argjson one "$one" --argjson many "$many" \
            --argjson before "$mem_before" --argjson after "$mem_after" --argjson rate "$RL_RATE" --argjson burst "$RL_BURST" \
            '{kind: "side", side: $side, rate_pps: $rate, burst: $burst, load_s: $load,
              accuracy_one_flow: $one, accuracy_many_flows: $many,
              memory_before: $before, memory_after: $after,
              memory_delta_bytes: ($after.total_bytes - $before.total_bytes + $after.process_rss_bytes)}')"
    done
    _clear_all
}
