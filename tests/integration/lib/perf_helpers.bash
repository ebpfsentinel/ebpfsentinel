#!/usr/bin/env bash
# perf_helpers.bash - Measurement functions for Docker performance tests
#
# Provides:
#   - TCP/UDP throughput measurement (iperf3)
#   - ICMP and TCP latency measurement (ping, hping3)
#   - PPS measurement (hping3 flood)
#   - CPU/memory overhead measurement (/proc sampling)
#   - eBPF map memory measurement (bpftool)
#   - HTTP benchmark helpers (hey)
#   - Human-readable formatting utilities

PERF_HELPERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source ebpf_helpers (which sources helpers.bash + constants.bash)
if [ -z "${EBPF_HOST_IP:-}" ]; then
    source "${PERF_HELPERS_DIR}/ebpf_helpers.bash"
fi

# ── Execution wrapper ──────────────────────────────────────────────
# _perf_exec <command...>
# In single-VM mode: runs command inside the test network namespace.
# In 2-VM mode: runs command locally (attacker VM sends directly).
_perf_exec() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        "$@"
    else
        ip netns exec "$EBPF_TEST_NS" "$@"
    fi
}

# ── Throughput measurement ──────────────────────────────────────────

# measure_tcp_throughput <dst_ip> <duration_secs> [streams]
# Runs iperf3 TCP with JSON output. Returns JSON with bps + retransmits.
measure_tcp_throughput() {
    local dst="${1:?usage: measure_tcp_throughput <dst_ip> <duration> [streams]}"
    local duration="${2:-10}"
    local streams="${3:-4}"

    local result
    result="$(iperf3_from_ns "$dst" "$duration" "" -P "$streams" 2>/dev/null)" || {
        echo '{"bps": 0, "retransmits": 0, "error": "iperf3 failed"}'
        return 1
    }

    local bps retransmits
    bps="$(echo "$result" | jq '.end.sum_received.bits_per_second // 0' 2>/dev/null)" || bps=0
    retransmits="$(echo "$result" | jq '.end.sum_sent.retransmits // 0' 2>/dev/null)" || retransmits=0

    echo "{\"bps\": ${bps}, \"retransmits\": ${retransmits}}"
}

# measure_udp_throughput <dst_ip> <duration_secs>
# Runs iperf3 UDP with unlimited bandwidth. Returns JSON with bps + jitter + loss%.
measure_udp_throughput() {
    local dst="${1:?usage: measure_udp_throughput <dst_ip> <duration>}"
    local duration="${2:-10}"

    local result
    result="$(iperf3_from_ns "$dst" "$duration" "-u" -b 0 2>/dev/null)" || {
        echo '{"bps": 0, "jitter_ms": 0, "loss_pct": 100, "error": "iperf3 failed"}'
        return 1
    }

    local bps jitter loss
    bps="$(echo "$result" | jq '.end.sum.bits_per_second // 0' 2>/dev/null)" || bps=0
    jitter="$(echo "$result" | jq '.end.sum.jitter_ms // 0' 2>/dev/null)" || jitter=0
    loss="$(echo "$result" | jq '.end.sum.lost_percent // 0' 2>/dev/null)" || loss=0

    echo "{\"bps\": ${bps}, \"jitter_ms\": ${jitter}, \"loss_pct\": ${loss}}"
}

# ── Latency measurement ────────────────────────────────────────────

# measure_icmp_latency <dst_ip> <count>
# Pings from netns. Returns JSON with min/avg/max RTT in microseconds.
measure_icmp_latency() {
    local dst="${1:?usage: measure_icmp_latency <dst_ip> <count>}"
    local count="${2:-100}"

    local result
    result="$(_perf_exec ping -c "$count" -W 1 -i 0.01 "$dst" 2>/dev/null)" || {
        echo '{"min_us": 0, "avg_us": 0, "max_us": 0, "error": "ping failed"}'
        return 1
    }

    # Parse "rtt min/avg/max/mdev = 0.035/0.042/0.060/0.005 ms"
    local rtt_line
    rtt_line="$(echo "$result" | grep 'rtt min/avg/max' || true)"
    if [ -z "$rtt_line" ]; then
        echo '{"min_us": 0, "avg_us": 0, "max_us": 0, "error": "no rtt line"}'
        return 1
    fi

    local values
    values="$(echo "$rtt_line" | sed 's|.* = ||; s|/| |g; s| ms||')"
    local min_ms avg_ms max_ms
    min_ms="$(echo "$values" | awk '{print $1}')"
    avg_ms="$(echo "$values" | awk '{print $2}')"
    max_ms="$(echo "$values" | awk '{print $3}')"

    # Convert ms to us
    local min_us avg_us max_us
    min_us="$(echo "$min_ms * 1000" | bc -l 2>/dev/null | cut -d. -f1)" || min_us=0
    avg_us="$(echo "$avg_ms * 1000" | bc -l 2>/dev/null | cut -d. -f1)" || avg_us=0
    max_us="$(echo "$max_ms * 1000" | bc -l 2>/dev/null | cut -d. -f1)" || max_us=0

    echo "{\"min_us\": ${min_us:-0}, \"avg_us\": ${avg_us:-0}, \"max_us\": ${max_us:-0}}"
}

# measure_tcp_latency <dst_ip> <dst_port> <count>
# Uses hping3 SYN from netns. Returns JSON with avg RTT in microseconds.
measure_tcp_latency() {
    local dst="${1:?usage: measure_tcp_latency <dst_ip> <dst_port> <count>}"
    local port="${2:?usage: measure_tcp_latency <dst_ip> <dst_port> <count>}"
    local count="${3:-100}"

    local result
    result="$(_perf_exec hping3 -S -p "$port" -c "$count" -i u10000 "$dst" 2>&1)" || true

    # Parse "round-trip min/avg/max = 0.1/0.2/0.3 ms"
    local rtt_line
    rtt_line="$(echo "$result" | grep 'round-trip' || true)"
    if [ -z "$rtt_line" ]; then
        echo '{"avg_us": 0, "error": "no rtt line from hping3"}'
        return 1
    fi

    # Extract "0.1/0.2/0.3" after "= ", then pick avg (second field)
    local avg_ms
    avg_ms="$(echo "$rtt_line" | sed 's|.*= ||; s| ms.*||' | awk -F'/' '{print $2}')" || avg_ms=0

    local avg_us
    avg_us="$(echo "${avg_ms:-0} * 1000" | bc -l 2>/dev/null | cut -d. -f1)" || avg_us=0

    echo "{\"avg_us\": ${avg_us:-0}}"
}

# ── PPS measurement ────────────────────────────────────────────────

# measure_pps <dst_ip> <dst_port> <duration_secs>
# Uses hping3 flood (64B SYN packets) from netns. Returns packets/sec.
measure_pps() {
    local dst="${1:?usage: measure_pps <dst_ip> <dst_port> <duration>}"
    local port="${2:?usage: measure_pps <dst_ip> <dst_port> <duration>}"
    local duration="${3:-5}"

    local tmpfile
    tmpfile="$(mktemp /tmp/ebpfsentinel-pps-XXXXXX)"

    # hping3 --flood sends as fast as possible; run in background, kill after duration
    _perf_exec hping3 -S -p "$port" --flood -q "$dst" >"$tmpfile" 2>&1 &
    local hping_pid=$!

    sleep "$duration"
    kill "$hping_pid" 2>/dev/null
    wait "$hping_pid" 2>/dev/null || true

    local result
    result="$(cat "$tmpfile" 2>/dev/null)"
    rm -f "$tmpfile"

    # Parse "N packets transmitted, 0 packets received"
    local packets_sent
    packets_sent="$(echo "$result" | grep 'packets transmitted' | awk '{print $1}')" || packets_sent=0

    local pps
    if [ -n "$packets_sent" ] && [ "$packets_sent" -gt 0 ] 2>/dev/null; then
        pps="$(echo "$packets_sent / $duration" | bc 2>/dev/null)" || pps=0
    else
        pps=0
    fi

    echo "{\"pps\": ${pps}, \"total_packets\": ${packets_sent:-0}, \"duration_secs\": ${duration}}"
}

# ── Resource measurement ───────────────────────────────────────────

# measure_cpu_overhead <pid> <sample_secs>
# Samples /proc/<pid>/stat at start and end. Returns CPU %.
measure_cpu_overhead() {
    local pid="${1:?usage: measure_cpu_overhead <pid> <sample_secs>}"
    local sample="${2:-5}"

    if [ ! -f "/proc/${pid}/stat" ]; then
        echo '{"cpu_pct": 0, "error": "process not found"}'
        return 1
    fi

    # Read initial CPU ticks (utime + stime, fields 14+15 in /proc/pid/stat)
    local stat1 utime1 stime1 total1 clock1
    stat1="$(cat "/proc/${pid}/stat" 2>/dev/null)"
    utime1="$(echo "$stat1" | awk '{print $14}')"
    stime1="$(echo "$stat1" | awk '{print $15}')"
    total1=$((utime1 + stime1))
    clock1="$(cat /proc/uptime | awk '{print $1}')"

    sleep "$sample"

    # Read final CPU ticks
    local stat2 utime2 stime2 total2 clock2
    stat2="$(cat "/proc/${pid}/stat" 2>/dev/null)" || {
        echo '{"cpu_pct": 0, "error": "process exited during sampling"}'
        return 1
    }
    utime2="$(echo "$stat2" | awk '{print $14}')"
    stime2="$(echo "$stat2" | awk '{print $15}')"
    total2=$((utime2 + stime2))
    clock2="$(cat /proc/uptime | awk '{print $1}')"

    # CPU % = (delta_ticks / CLK_TCK) / delta_wall * 100
    local clk_tck
    clk_tck="$(getconf CLK_TCK)"
    local delta_ticks=$((total2 - total1))
    local cpu_pct
    cpu_pct="$(echo "scale=2; ($delta_ticks / $clk_tck) / ($clock2 - $clock1) * 100" | bc -l 2>/dev/null)" || cpu_pct=0

    echo "{\"cpu_pct\": ${cpu_pct:-0}}"
}

# measure_memory <pid>
# Returns RSS in KB from /proc/<pid>/status.
measure_memory() {
    local pid="${1:?usage: measure_memory <pid>}"

    if [ ! -f "/proc/${pid}/status" ]; then
        echo '{"rss_kb": 0, "error": "process not found"}'
        return 1
    fi

    local rss_kb
    rss_kb="$(grep VmRSS "/proc/${pid}/status" 2>/dev/null | awk '{print $2}')" || rss_kb=0

    echo "{\"rss_kb\": ${rss_kb:-0}}"
}

# measure_ebpf_map_memory
# Uses bpftool to sum eBPF map memory. Returns total bytes.
measure_ebpf_map_memory() {
    if ! command -v bpftool &>/dev/null; then
        echo '{"total_bytes": 0, "map_count": 0, "error": "bpftool not found"}'
        return 1
    fi

    local maps_json
    maps_json="$(bpftool map list -j 2>/dev/null)" || {
        echo '{"total_bytes": 0, "map_count": 0, "error": "bpftool failed"}'
        return 1
    }

    local total_bytes map_count
    total_bytes="$(echo "$maps_json" | jq '[.[] | .bytes_memlock // 0] | add // 0' 2>/dev/null)" || total_bytes=0
    map_count="$(echo "$maps_json" | jq 'length' 2>/dev/null)" || map_count=0

    echo "{\"total_bytes\": ${total_bytes}, \"map_count\": ${map_count}}"
}

# ── HTTP benchmark helpers ─────────────────────────────────────────

# install_hey_if_missing
# Installs hey HTTP benchmark tool if not in PATH.
install_hey_if_missing() {
    if command -v hey &>/dev/null; then
        return 0
    fi

    echo "Installing hey HTTP benchmark tool..." >&2
    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64) arch="amd64" ;;
        aarch64) arch="arm64" ;;
    esac

    curl -sSL "https://hey-release.s3.us-east-2.amazonaws.com/hey_linux_${arch}" \
        -o /usr/local/bin/hey 2>/dev/null && \
    chmod +x /usr/local/bin/hey

    if ! command -v hey &>/dev/null; then
        echo "Failed to install hey" >&2
        return 1
    fi
}

# run_http_bench <url> [requests] [concurrency]
# Runs hey and returns JSON with req/s + p99 latency.
run_http_bench() {
    local url="${1:?usage: run_http_bench <url> [requests] [concurrency]}"
    local requests="${2:-1000}"
    local concurrency="${3:-10}"

    if ! command -v hey &>/dev/null; then
        echo '{"rps": 0, "p99_ms": 0, "error": "hey not installed"}'
        return 1
    fi

    local result
    result="$(hey -n "$requests" -c "$concurrency" -q 0 "$url" 2>/dev/null)" || {
        echo '{"rps": 0, "p99_ms": 0, "error": "hey failed"}'
        return 1
    }

    # Parse "Requests/sec: 12345.67"
    local rps
    rps="$(echo "$result" | grep 'Requests/sec:' | awk '{print $2}')" || rps=0

    # Parse "99% in X.XXXX secs"
    local p99_secs p99_ms
    p99_secs="$(echo "$result" | grep '99%' | awk '{print $3}')" || p99_secs=0
    p99_ms="$(echo "${p99_secs:-0} * 1000" | bc -l 2>/dev/null | xargs printf '%.2f' 2>/dev/null)" || p99_ms=0

    echo "{\"rps\": ${rps:-0}, \"p99_ms\": ${p99_ms:-0}}"
}

# ── Formatting utilities ───────────────────────────────────────────

# format_bps <bits_per_second>
# Returns human-readable string (e.g., "9.41 Gbps").
format_bps() {
    local bps="${1:-0}"

    if [ "$(echo "$bps >= 1000000000" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bps / 1000000000" | bc -l) Gbps"
    elif [ "$(echo "$bps >= 1000000" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bps / 1000000" | bc -l) Mbps"
    elif [ "$(echo "$bps >= 1000" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bps / 1000" | bc -l) Kbps"
    else
        echo "${bps} bps"
    fi
}

# format_duration <microseconds>
# Returns human-readable string (e.g., "42 us", "1.5 ms").
format_duration() {
    local us="${1:-0}"

    if [ "$(echo "$us >= 1000000" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $us / 1000000" | bc -l) s"
    elif [ "$(echo "$us >= 1000" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $us / 1000" | bc -l) ms"
    else
        echo "${us} us"
    fi
}

# format_bytes <bytes>
# Returns human-readable string (e.g., "1.5 MB").
format_bytes() {
    local bytes="${1:-0}"

    if [ "$(echo "$bytes >= 1073741824" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bytes / 1073741824" | bc -l) GB"
    elif [ "$(echo "$bytes >= 1048576" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bytes / 1048576" | bc -l) MB"
    elif [ "$(echo "$bytes >= 1024" | bc -l 2>/dev/null)" = "1" ]; then
        echo "$(echo "scale=2; $bytes / 1024" | bc -l) KB"
    else
        echo "${bytes} B"
    fi
}

# ── Overhead calculation ───────────────────────────────────────────

# calc_overhead_pct <baseline> <with_agent>
# Returns overhead percentage (positive = slower).
calc_overhead_pct() {
    local baseline="${1:?usage: calc_overhead_pct <baseline> <with_agent>}"
    local with_agent="${2:?usage: calc_overhead_pct <baseline> <with_agent>}"

    if [ "$baseline" = "0" ] || [ -z "$baseline" ]; then
        echo "0"
        return
    fi

    echo "scale=2; (1 - ($with_agent / $baseline)) * 100" | bc -l 2>/dev/null || echo "0"
}

# calc_latency_increase_us <baseline_us> <with_agent_us>
# Returns absolute latency increase in microseconds.
calc_latency_increase_us() {
    local baseline="${1:?usage: calc_latency_increase_us <baseline> <with_agent>}"
    local with_agent="${2:?usage: calc_latency_increase_us <baseline> <with_agent>}"

    echo "$((with_agent - baseline))"
}

# ── Against what buyers already run ────────────────────────────────
#
# A comparison reads one metric on both sides, outside the thing measured:
# XDP and netfilter both run in softirq, which no process's utime or stime
# sees, so CPU is the node's own, from /proc/stat. In two-machine mode the
# node measured is the agent VM, read over ssh; on one machine it is this one.

# _node_exec <command>
# Run a shell command on the measured node.
_node_exec() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        # ssh joins its arguments into one remote line, so the whole command
        # goes quoted to one root shell: a list or a pipe runs as root
        # throughout, not just its first word.
        _agent_ssh_sudo sh -c "$(printf '%q' "$1")"
    else
        sudo sh -c "$1"
    fi
}

# _node_cpu_ticks
# Echo "user nice system idle iowait irq softirq steal" summed over every CPU.
# The reading crosses ssh in two-machine mode, and a lab vNIC can drop its
# carrier for seconds under a flood: a reading that does not come back whole is
# tried again, and after five tries the window fails rather than subtracting
# an empty reading as zeros.
_node_cpu_ticks() {
    local ticks try
    for try in 1 2 3 4 5; do
        ticks="$(_node_exec "awk '\$1 == \"cpu\" {print \$2, \$3, \$4, \$5, \$6, \$7, \$8, \$9; exit}' /proc/stat" 2>/dev/null)" || true
        if [[ "$ticks" =~ ^[0-9]+( [0-9]+){7}$ ]]; then
            echo "$ticks"
            return 0
        fi
        sleep 1
    done
    echo "no whole /proc/stat reading from the measured node after five tries" >&2
    return 1
}

# node_cpu_begin
# Start a CPU window on the measured node; node_cpu_end closes it.
node_cpu_begin() {
    NODE_CPU_T0="$(_node_cpu_ticks)" || return 1
    NODE_CPU_W0="$(date +%s.%N)"
}

# node_cpu_end
# Close the window node_cpu_begin opened and echo JSON: the cores kept busy
# over it in total, user, system and softirq (one core fully busy = 1.0).
node_cpu_end() {
    local t1 w1 hz ncpu
    [ -n "${NODE_CPU_T0:-}" ] || {
        echo "node_cpu_end without a whole opening reading" >&2
        return 1
    }
    t1="$(_node_cpu_ticks)" || return 1
    w1="$(date +%s.%N)"
    hz="$(_node_exec 'getconf CLK_TCK')"
    ncpu="$(_node_exec 'nproc')"
    awk -v a="$NODE_CPU_T0" -v b="$t1" -v w0="$NODE_CPU_W0" -v w1="$w1" -v hz="$hz" -v n="$ncpu" 'BEGIN {
        split(a, x, " "); split(b, y, " ")
        for (i = 1; i <= 8; i++) d[i] = y[i] - x[i]
        wall = (w1 - w0) * hz
        if (wall <= 0) wall = 1
        user = (d[1] + d[2]) / wall; sys = d[3] / wall; soft = d[7] / wall; irq = d[6] / wall
        printf "{\"cores_busy\": %.4f, \"user\": %.4f, \"system\": %.4f, \"softirq\": %.4f, \"irq\": %.4f, \"cpus\": %d, \"window_s\": %.2f}\n",
            user + sys + soft + irq, user, sys, soft, irq, n, w1 - w0
    }'
}

# measure_node_cpu <window_s>
# The node's CPU over a window of <window_s> seconds, as node_cpu_end prints it.
measure_node_cpu() {
    local window="${1:?usage: measure_node_cpu <window_s>}"
    node_cpu_begin
    sleep "$window"
    node_cpu_end
}

# node_cpu_minus <loaded_json> <idle_json>
# The cores a load kept busy above the same window with nothing loaded.
node_cpu_minus() {
    jq -cn --argjson l "$1" --argjson i "$2" '{
        cores_busy: (($l.cores_busy - $i.cores_busy) * 10000 | round / 10000),
        softirq: (($l.softirq - $i.softirq) * 10000 | round / 10000),
        system: (($l.system - $i.system) * 10000 | round / 10000),
        user: (($l.user - $i.user) * 10000 | round / 10000)
    }'
}

# measure_node_memory [cgroup]
# Echo JSON with what one side holds on the measured node: the daemon's cgroup
# memory.current when <cgroup> names one (a path under /sys/fs/cgroup, or a
# systemd unit name), the slab of nf_conntrack, nf_tables and ip_vs_conn, and
# the bytes_memlock of every BPF map loaded. Read before and after a side is
# loaded; the difference is what that side costs.
measure_node_memory() {
    local cgroup="${1:-}"
    local cg_bytes=0 path
    if [ -n "$cgroup" ]; then
        case "$cgroup" in
            /*) path="$cgroup" ;;
            *) path="$(_node_exec "systemctl show -p ControlGroup --value '${cgroup}' 2>/dev/null")"
               [ -n "$path" ] && path="/sys/fs/cgroup${path}" ;;
        esac
        [ -n "${path:-}" ] && cg_bytes="$(_node_exec "cat '${path}/memory.current' 2>/dev/null || echo 0")"
    fi
    local slab
    slab="$(_node_exec "awk '\$1 ~ /^(nf_conntrack|nf_tables|nft_|ip_vs_conn)/ {b += \$3 * \$4} END {print b + 0}' /proc/slabinfo 2>/dev/null || echo 0")"
    local maps
    maps="$(_node_exec "bpftool map list -j 2>/dev/null" | jq '[.[] | .bytes_memlock // 0] | add // 0' 2>/dev/null)"
    jq -cn --argjson cg "${cg_bytes:-0}" --argjson slab "${slab:-0}" --argjson maps "${maps:-0}" \
        '{cgroup_bytes: $cg, netfilter_slab_bytes: $slab, bpf_map_bytes: $maps, total_bytes: ($cg + $slab + $maps)}'
}

# probe_verdicts <dst_ip> <port>...
# From the sending side, ask each TCP port once and echo one "<port>:pass" or
# "<port>:drop" per line: an answer (SYN-ACK or RST) is a pass, silence for a
# second is a drop. The node answers a closed port with a reset, so a probe
# needs nothing listening.
probe_verdicts() {
    local dst="${1:?usage: probe_verdicts <dst_ip> <port>...}"
    shift
    local port rc
    for port in "$@"; do
        timeout 1 bash -c "exec 3<>/dev/tcp/${dst}/${port}" 2>/dev/null
        rc=$?
        if [ "$rc" -eq 124 ]; then
            echo "${port}:drop"
        else
            echo "${port}:pass"
        fi
    done
}

# assert_same_verdicts <label> <agent_verdicts> <baseline_verdicts>
# Fail unless both sides decided every probe the same, the proof a timing
# needs before it means anything. The verdicts are probe_verdicts's output.
assert_same_verdicts() {
    local label="${1:?usage: assert_same_verdicts <label> <agent> <baseline>}"
    local agent="$2" baseline="$3"
    if [ -z "$agent" ] || [ -z "$baseline" ]; then
        echo "${label}: no verdicts to compare" >&2
        return 1
    fi
    if [ "$(printf '%s\n' "$agent" | sort)" != "$(printf '%s\n' "$baseline" | sort)" ]; then
        echo "${label}: the agent and the baseline decided differently" >&2
        diff <(printf '%s\n' "$agent" | sort) <(printf '%s\n' "$baseline" | sort) >&2 || true
        return 1
    fi
}

# node_rx_packets [iface]
# Packets the measured node's interface has received (default eth1).
node_rx_packets() {
    local iface="${1:-eth1}"
    _node_exec "cat /sys/class/net/${iface}/statistics/rx_packets"
}

# measure_lane_ceiling <pkt_size> <duration_s> [threads]
# With nothing loaded on the node, send flat out and echo JSON: the packets
# per second pktgen sent and the node's interface received. Every grid cell
# above it is driven to the most the machine sends and recorded beside it.
measure_lane_ceiling() {
    local size="${1:?usage: measure_lane_ceiling <pkt_size> <duration_s> [threads]}"
    local duration="${2:?duration required}"
    local threads="${3:-}"
    local rx0 rx1 sent
    rx0="$(node_rx_packets)"
    sent="$(pktgen_run_paced "$duration" "$size" "${PKTGEN_DPORT_DEFAULT}" 0 "$threads")"
    rx1="$(node_rx_packets)"
    jq -cn --argjson size "$size" --argjson sent "${sent:-0}" \
        --argjson rx "$(( (rx1 - rx0) / duration ))" \
        '{pkt_size: $size, sent_pps: $sent, received_pps: $rx}'
}

# grid_pps <share_pct> <frame_bytes>
# The packets per second <share_pct> percent of 1 Gbps carries in frames of
# <frame_bytes> (1518 or 64), counting the 20 bytes of preamble and gap.
grid_pps() {
    local share="${1:?usage: grid_pps <share_pct> <frame_bytes>}"
    local frame="${2:?frame bytes required}"
    echo $(( 1000000000 * share / 100 / ((frame + 20) * 8) ))
}

# median3 <a> <b> <c>
# The median of three numbers.
median3() {
    printf '%s\n' "$@" | sort -g | sed -n 2p
}

# node_udp_delivered
# UDP datagrams the node's stack has taken in, to a socket or to a closed
# port: what neither XDP nor netfilter dropped before the UDP layer.
node_udp_delivered() {
    _node_exec "awk '\$1 == \"Udp:\" && \$2 ~ /^[0-9]+\$/ {print \$2 + \$3 + \$4; exit}' /proc/net/snmp"
}

# udp_verdict <dport> [pps] [seconds]
# Send <pps> UDP packets a second (default 1000) to <dport> for <seconds>
# (default 2) and echo "<dport>:pass" when nine in ten reached the node's UDP
# layer, "<dport>:drop" when one in ten or fewer did, "<dport>:partial"
# otherwise. Side-neutral: a packet XDP drops and one netfilter drops both
# never reach it.
udp_verdict() {
    local dport="${1:?usage: udp_verdict <dport> [pps] [seconds]}"
    local pps="${2:-1000}" secs="${3:-2}"
    local before after sent got
    before="$(node_udp_delivered)"
    sent="$(pktgen_run_paced "$secs" 60 "$dport" "$pps" 1)"
    sleep 0.5
    after="$(node_udp_delivered)"
    got=$(( after - before ))
    sent=$(( ${sent:-0} * secs ))
    if [ "$sent" -le 0 ]; then
        echo "${dport}:unsent"
    elif [ $(( got * 10 )) -ge $(( sent * 9 )) ]; then
        echo "${dport}:pass"
    elif [ $(( got * 10 )) -le "$sent" ]; then
        echo "${dport}:drop"
    else
        echo "${dport}:partial"
    fi
}
