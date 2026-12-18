#!/usr/bin/env bats
# 16-baseline-loadbalancer.bats - the agent's L4 load balancer against IPVS,
# nftables DNAT and HAProxy, on the same node, the same services and the
# same traffic.
#
# Topology: 3vm transit (client on the attacker VM, balancer on the agent
# VM, backends on the backend VM). Run through
# `scripts/run-in-3vm.sh --suite perf/16`. Profile: nightly. Kernel >= 6.18.
#
# Sides, one at a time and nothing else loaded on the agent VM:
#   agent      xdp_loadbalancer, mode dnat, round_robin
#   ipvs       ipvsadm -s rr, masquerading (-m)
#   nft-dnat   dnat to numgen inc mod N, kube-proxy's nftables shape
#   haproxy    mode tcp, balance roundrobin (a full proxy: two connections,
#              the backend sees HAProxy's address; stated beside its rows)
#
# Services, on the VIP: LB_HTTP_PORT across three nginx ports on the backend
# VM, and LB_IPERF_VIP_PORT to the backend's one iperf3 server (iperf3 opens a
# control and a data connection, which must reach the same server).
#
# Equivalence first: every side completes thirty connections in a row and
# spreads them over the three backends. Then, per side: new connections a
# second (wrk, Connection: close) with its p99 latency, requests a second on
# kept connections, TCP throughput through one backend (iperf3), each with
# the balancer node's CPU above idle, the median of three windows; load time
# and memory held. Results: one JSON object per line in RESULT_FILE.
#
# Each competitor configuration comes from a generator in
# fixtures/baselines/, whose header cites the upstream page it follows.
#
# Tunables:
#   BASELINE_LB_SIDES   default: "agent ipvs nft-dnat haproxy ipvs-no-offload"
#
# ipvs-no-offload is a control, not a competitor: IPVS with receive
# aggregation (GRO, LRO) off on eth1 and segmentation (TSO, GSO) off on eth2,
# so the stack forwards one frame at a time as an XDP program does. Where the
# agent's throughput sits with it and below the kernel sides, the difference
# is the segment offloads the stack's forwarding keeps, not the balancer.
#   LB_WRK_THREADS, LB_WRK_CONNS   default: 4, 64
#   LB_IPERF_STREAMS    default: 8, the parallel TCP streams of the
#                       throughput-parallel cell. One stream rides one receive
#                       queue and so one CPU on every side; a balancer carries
#                       many flows, which the NIC spreads over its queues.
#   BASELINE_WINDOW_S   default: 10

load '../integration/lib/helpers'
load '../integration/lib/ebpf_helpers'
load '../integration/lib/lb_helpers'
load '../integration/lib/perf_helpers'

RESULT_FILE="${RESULT_FILE:-/tmp/ebpfsentinel-baseline-loadbalancer.json}"
SIDES="${BASELINE_LB_SIDES:-agent ipvs nft-dnat haproxy ipvs-no-offload}"
WINDOW="${BASELINE_WINDOW_S:-10}"
LB_WRK_THREADS="${LB_WRK_THREADS:-4}"
LB_WRK_CONNS="${LB_WRK_CONNS:-64}"
LB_IPERF_STREAMS="${LB_IPERF_STREAMS:-8}"
LB_BACKEND_ADDR="${BACKEND_VM_IP:-192.168.57.30}"
LB_HTTP_PORT=8080
LB_IPERF_PORT=5201
# The VIP port in front of it: the balancer node runs an iperf3 server of
# its own on 5201, which a full proxy could not bind beside.
LB_IPERF_VIP_PORT=15201
LB_BACKEND_PORTS=(8001 8002 8003)
PERF_FIXTURES="${BATS_TEST_DIRNAME}/fixtures"

setup_file() {
    skip_if_not_3vm
    require_kernel 6 18
    require_tool curl
    require_tool wrk
    require_tool iperf3
    require_tool jq
    local tool
    for tool in ipvsadm nft haproxy; do
        _node_exec "command -v ${tool}" >/dev/null \
            || soft_skip "${tool} missing on the agent VM (provision/setup-agent.sh installs it)"
    done

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env
    export DATA_DIR="/tmp/ebpfsentinel-test-data-baseline-lb-$$"
    mkdir -p "$DATA_DIR"
    : > "$RESULT_FILE"

    route_via_agent client >/dev/null 2>&1 || true
    route_via_agent backend >/dev/null 2>&1 || true

    # Three nginx ports answering their own number, small and fast enough
    # that the balancer, not the backend, is what a run measures.
    local conf port
    conf="$(mktemp)"
    for port in "${LB_BACKEND_PORTS[@]}"; do
        printf 'server { listen %s reuseport backlog=4096; access_log off; location / { return 200 "%s\\n"; } }\n' "$port" "$port"
    done > "$conf"
    _backend_ssh_sudo tee /etc/nginx/conf.d/baseline-lb.conf < "$conf" >/dev/null || return 1
    rm -f "$conf"
    _backend_ssh_sudo sh -c "'nginx -t && systemctl reload nginx'" >/dev/null 2>&1 || return 1
    _backend_ssh_sudo systemctl start iperf3-backend >/dev/null 2>&1 || true
    for port in "${LB_BACKEND_PORTS[@]}" "$LB_IPERF_PORT"; do
        _backend_ssh "timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/${port}'" || {
            echo "backend port ${port} does not answer" >&2
            return 1
        }
    done
    _tx_rings max
    _clear_all
}

# _tx_rings max|restore - every side runs with the node's transmit rings at
# the driver's maximum. A forwarding XDP program hands the NIC one frame per
# ring slot where the stack's forwarding sends 64 KiB segments, so at the
# default ring (512 on vmxnet3) the redirect overflows it ("ring full" in
# ethtool -S) and TCP pays a retransmission timeout per loss. The setting is
# the same for all four sides; the original sizes come back at the end.
_tx_rings() {
    local ifc max cur
    for ifc in eth1 eth2; do
        if [ "$1" = max ]; then
            read -r max cur < <(_node_exec "ethtool -g ${ifc}" | awk '/^TX:/ { v[n++] = $2 } END { print v[0], v[1] }')
            [ -n "$cur" ] || continue
            echo "${ifc} ${cur}" >> "${DATA_DIR}/tx-rings"
            _node_exec "ethtool -G ${ifc} tx ${max}" >/dev/null 2>&1 || true
        fi
    done
    if [ "$1" = restore ] && [ -f "${DATA_DIR}/tx-rings" ]; then
        while read -r ifc cur; do
            # ssh would read the rest of the list as its input.
            _node_exec "ethtool -G ${ifc} tx ${cur}" </dev/null >/dev/null 2>&1 || true
        done < "${DATA_DIR}/tx-rings"
    fi
}

teardown_file() {
    _clear_all 2>/dev/null || true
    _tx_rings restore 2>/dev/null || true
    _backend_ssh_sudo sh -c "'rm -f /etc/nginx/conf.d/baseline-lb.conf && systemctl reload nginx'" >/dev/null 2>&1 || true
    rm -rf "${DATA_DIR:-}"
}

# ── Sides ─────────────────────────────────────────────────────────────

# _services - the generators' service arguments.
_services() {
    local IFS=','
    echo "${LB_HTTP_PORT}:${LB_BACKEND_PORTS[*]} ${LB_IPERF_VIP_PORT}:${LB_IPERF_PORT}"
}

# _clear_all - no balancer of any kind on the agent VM, the VIP held by
# nobody, the client's neighbour entry for it forgotten.
_clear_all() {
    stop_ebpf_agent 2>/dev/null || true
    _node_exec "ipvsadm -C 2>/dev/null; nft delete table ip baseline_lb 2>/dev/null; \
        if [ -f /run/baseline-haproxy.pid ]; then kill \$(cat /run/baseline-haproxy.pid) 2>/dev/null; rm -f /run/baseline-haproxy.pid; fi; \
        ip addr del ${LB_VIP_ADDR}/32 dev eth1 2>/dev/null; \
        ethtool -K eth1 gro on >/dev/null 2>&1; ethtool -K eth2 tso on gso on >/dev/null 2>&1; true"
    sudo ip neigh flush "$LB_VIP_ADDR" 2>/dev/null || true
}

# _vip_on_node - the VIP as an address of the balancer, for the sides that
# answer for it through the kernel; the agent announces it from XDP.
_vip_on_node() {
    _node_exec "ip addr add ${LB_VIP_ADDR}/32 dev eth1 2>/dev/null; true"
}

# _remote_file <generator> <remote> - render a generator here, copy it there.
_remote_file() {
    local gen="$1" remote="$2" local_file
    local_file="$(mktemp)"
    # shellcheck disable=SC2046
    bash "${PERF_FIXTURES}/baselines/${gen}" "$LB_VIP_ADDR" "$LB_BACKEND_ADDR" $(_services) > "$local_file"
    _agent_scp "$local_file" "$remote" >/dev/null
    rm -f "$local_file"
}

# _load <side> - bring the side up and echo the seconds until it answered.
_load() {
    local side="$1" t0 t1
    case "$side" in
        agent)
            local cfg
            cfg="$(prepare_ebpf_config "${BATS_TEST_DIRNAME}/fixtures/config-perf-loadbalancer-only.yaml")"
            t0="$(date +%s.%N)"
            start_ebpf_agent "$cfg" >/dev/null || return 1
            wait_for_ebpf_loaded 60 || return 1
            local IFS=' ' be=() port rc
            for port in "${LB_BACKEND_PORTS[@]}"; do be+=("b${port}:${LB_BACKEND_ADDR}:${port}:1"); done
            # Port 8080 is also the agent's API: bound to the VIP, the
            # service leaves the node's own address to the control plane.
            local LB_LISTEN_ADDR="$LB_VIP_ADDR"
            rc="$(register_backends bl-http "$LB_HTTP_PORT" round_robin dnat "${be[@]}")"
            [[ "$rc" =~ ^(200|201)$ ]] || return 1
            rc="$(register_backends bl-iperf "$LB_IPERF_VIP_PORT" round_robin dnat "b${LB_IPERF_PORT}:${LB_BACKEND_ADDR}:${LB_IPERF_PORT}:1")"
            [[ "$rc" =~ ^(200|201)$ ]] || return 1
            t1="$(date +%s.%N)"
            ;;
        ipvs | ipvs-no-offload)
            _remote_file lb-ipvs.sh /tmp/baseline-ipvs.sh
            _vip_on_node
            [ "$side" = ipvs ] || _node_exec "ethtool -K eth1 gro off; ethtool -K eth1 lro off 2>/dev/null; ethtool -K eth2 tso off gso off" >/dev/null 2>&1
            t0="$(date +%s.%N)"
            _node_exec "sh -e /tmp/baseline-ipvs.sh" || return 1
            t1="$(date +%s.%N)"
            ;;
        nft-dnat)
            _remote_file lb-nft-dnat.sh /tmp/baseline-lb.nft
            _vip_on_node
            t0="$(date +%s.%N)"
            _node_exec "nft -f /tmp/baseline-lb.nft" || return 1
            t1="$(date +%s.%N)"
            ;;
        haproxy)
            _remote_file lb-haproxy.sh /tmp/baseline-haproxy.cfg
            _vip_on_node
            t0="$(date +%s.%N)"
            _node_exec "haproxy -c -q -f /tmp/baseline-haproxy.cfg && haproxy -D -f /tmp/baseline-haproxy.cfg -p /run/baseline-haproxy.pid" || return 1
            t1="$(date +%s.%N)"
            ;;
    esac
    sleep 2
    awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f\n", b - a}'
}

_memory() {
    local side="$1" rss=0 pid=""
    case "$side" in
        # _load ran in a command substitution, so its AGENT_PID never
        # reached this shell; the pid file start_ebpf_agent writes did.
        agent) pid="${AGENT_PID:-$(cat "$AGENT_PID_FILE" 2>/dev/null)}" ;;
        haproxy) pid="$(_node_exec "cat /run/baseline-haproxy.pid 2>/dev/null")" ;;
    esac
    if [ -n "$pid" ]; then
        rss="$(_node_exec "awk '/^VmRSS/ {print \$2 * 1024}' /proc/${pid}/status" 2>/dev/null)"
    fi
    measure_node_memory | jq -c --argjson rss "${rss:-0}" '. + {process_rss_bytes: $rss}'
}

# _wrk <close|keep> - one wrk window against the HTTP service; echo
# "<requests_per_s> <p99_ms> <errors>".
_wrk() {
    local mode="$1" out header=()
    [ "$mode" = "close" ] && header=(-H "Connection: close")
    out="$(wrk -t"$LB_WRK_THREADS" -c"$LB_WRK_CONNS" -d"${WINDOW}s" --latency "${header[@]}" \
        "http://${LB_VIP_ADDR}:${LB_HTTP_PORT}/" 2>&1)"
    awk '
        /Requests\/sec:/ { rps = $2 }
        /^ +99%/ { v = $2; u = v; sub(/[0-9.]+/, "", u); sub(/[a-z]+$/, "", v);
                   ms = (u == "us") ? v / 1000 : (u == "s") ? v * 1000 : v }
        /Socket errors:/ { gsub(/,/, ""); err = $4 + $6 + $8 + $10 }
        /Non-2xx/ { err += $NF }
        END { printf "%s %s %d\n", rps + 0, ms + 0, err + 0 }' <<<"$out"
}

# _iperf [streams] - one iperf3 window through the VIP; echo bits per second
# received over every stream.
_iperf() {
    iperf3 -c "$LB_VIP_ADDR" -p "$LB_IPERF_VIP_PORT" -t "$WINDOW" -P "${1:-1}" -J 2>/dev/null \
        | jq '.end.sum_received.bits_per_second // 0'
}

# _program_cost - one single-stream iperf3 window with the kernel's BPF run
# statistics on; echo JSON with, for every program that ran, its runs and the
# nanoseconds one run took, beside the node's CPU over the same window. Run
# after the timed windows: the statistics add their own cost to every run.
_program_cost() {
    local list='bpftool prog show -j | jq -c "[.[] | select(.run_cnt != null) | {id, name, run_cnt, run_time_ns}]"'
    local before after cpu
    _node_exec "sysctl -qw kernel.bpf_stats_enabled=1" || return 1
    before="$(_node_exec "$list")"
    node_cpu_begin
    _iperf >/dev/null
    cpu="$(node_cpu_end)"
    after="$(_node_exec "$list")"
    _node_exec "sysctl -qw kernel.bpf_stats_enabled=0"
    jq -cn --argjson b "${before:-[]}" --argjson a "${after:-[]}" --argjson cpu "$cpu" '{
        node_cpu: $cpu,
        programs: [$a[] as $p | ($b | map(select(.id == $p.id)) | first // {run_cnt: 0, run_time_ns: 0}) as $q
            | {id: $p.id, name: $p.name, runs: ($p.run_cnt - $q.run_cnt), ns: ($p.run_time_ns - $q.run_time_ns)}
            | select(.runs > 0) | . + {ns_per_run: (.ns / .runs | round)}]
    }'
}

# _measure <load: close|keep|iperf|iperf-parallel> - three windows with the node's CPU; echo
# JSON with the medians.
_measure() {
    local load="$1" i cpu r p e
    local rates=() p99s=() errs=() cores=()
    for i in 1 2 3; do
        node_cpu_begin
        case "$load" in
            close|keep) read -r r p e <<<"$(_wrk "$load")" ;;
            iperf) r="$(_iperf)"; p=0; e=0 ;;
            iperf-parallel) r="$(_iperf "$LB_IPERF_STREAMS")"; p=0; e=0 ;;
        esac
        cpu="$(node_cpu_end)"
        rates+=("${r:-0}")
        p99s+=("${p:-0}")
        errs+=("${e:-0}")
        cores+=("$(node_cpu_minus "$cpu" "$IDLE_CPU" | jq '.cores_busy')")
        sleep 2
    done
    jq -cn --arg load "$load" --argjson rate "$(median3 "${rates[@]}")" --argjson p99 "$(median3 "${p99s[@]}")" \
        --argjson errors "$(median3 "${errs[@]}")" --argjson cores "$(median3 "${cores[@]}")" \
        '{load: $load, rate: $rate, p99_ms: $p99, errors: $errors, cores_busy: $cores}'
}

_record() {
    printf '%s\n' "$1" >> "$RESULT_FILE"
}

# ── Tests ─────────────────────────────────────────────────────────────

@test "the backends' direct rate and the idle CPU are recorded before any side is loaded" {
    _clear_all
    IDLE_CPU="$(measure_node_cpu "$WINDOW")"
    _record "$(jq -c '{kind: "idle"} + .' <<<"$IDLE_CPU")"
    echo "$IDLE_CPU" > "${DATA_DIR}/idle-cpu.json"
    # The ceiling of this lane is the backend: wrk straight at one nginx port
    # and iperf3 straight at the backend, through the agent VM's forwarding.
    local out rps bps bps_parallel
    out="$(wrk -t"$LB_WRK_THREADS" -c"$LB_WRK_CONNS" -d"${WINDOW}s" -H "Connection: close" \
        "http://${LB_BACKEND_ADDR}:${LB_BACKEND_PORTS[0]}/" 2>&1)"
    rps="$(awk '/Requests\/sec:/ {print $2 + 0}' <<<"$out")"
    bps="$(iperf3 -c "$LB_BACKEND_ADDR" -p "$LB_IPERF_PORT" -t "$WINDOW" -J 2>/dev/null | jq '.end.sum_received.bits_per_second // 0')"
    bps_parallel="$(iperf3 -c "$LB_BACKEND_ADDR" -p "$LB_IPERF_PORT" -t "$WINDOW" -P "$LB_IPERF_STREAMS" -J 2>/dev/null \
        | jq '.end.sum_received.bits_per_second // 0')"
    _record "$(jq -cn --argjson rps "${rps:-0}" --argjson bps "${bps:-0}" --argjson bpsp "${bps_parallel:-0}" \
        '{kind: "ceiling", direct_close_rps: $rps, direct_bits_per_second: $bps,
          direct_parallel_bits_per_second: $bpsp}')"
    [ "${rps%.*}" -gt 0 ]
}

@test "every side completes and spreads thirty connections, then is timed" {
    IDLE_CPU="$(cat "${DATA_DIR}/idle-cpu.json")"
    local side load mem_before mem_after i body port n close keep iperf parallel cost
    for side in $SIDES; do
        _clear_all
        mem_before="$(_memory none)"
        load="$(_load "$side")" || {
            echo "${side} did not come up" >&2
            return 1
        }
        : > "${DATA_DIR}/${side}.answers"
        for i in $(seq 1 30); do
            body="$(curl -s --max-time 3 "http://${LB_VIP_ADDR}:${LB_HTTP_PORT}/" 2>/dev/null)" || body=""
            echo "${body:-fail}" >> "${DATA_DIR}/${side}.answers"
        done
        n="$(grep -cx fail "${DATA_DIR}/${side}.answers" || true)"
        [ "$n" -eq 0 ] || {
            echo "${side}: ${n} of 30 connections did not complete" >&2
            sort "${DATA_DIR}/${side}.answers" | uniq -c >&2
            return 1
        }
        for port in "${LB_BACKEND_PORTS[@]}"; do
            n="$(grep -cx "$port" "${DATA_DIR}/${side}.answers" || true)"
            [ "$n" -ge 5 ] || {
                echo "${side}: backend ${port} took ${n} of 30 connections" >&2
                sort "${DATA_DIR}/${side}.answers" | uniq -c >&2
                return 1
            }
        done
        mem_after="$(_memory "$side")"
        close="$(_measure close)"
        keep="$(_measure keep)"
        iperf="$(_measure iperf)"
        parallel="$(_measure iperf-parallel)"
        cost=null
        [ "$side" != agent ] || cost="$(_program_cost)" || cost=null
        _record "$(jq -cn --arg side "$side" --argjson load "$load" \
            --argjson close "$close" --argjson keep "$keep" --argjson iperf "$iperf" \
            --argjson parallel "$parallel" --argjson cost "${cost:-null}" \
            --argjson before "$mem_before" --argjson after "$mem_after" \
            '{kind: "side", side: $side, load_s: $load,
              new_connections: $close, kept_connections: $keep, throughput: $iperf,
              throughput_parallel: $parallel, program_cost: $cost,
              memory_before: $before, memory_after: $after,
              memory_delta_bytes: ($after.total_bytes - $before.total_bytes + $after.process_rss_bytes)}')"
    done
    _clear_all
}
