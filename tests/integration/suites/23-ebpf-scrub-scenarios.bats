#!/usr/bin/env bats
# 23-ebpf-scrub-scenarios.bats - Packet normalization (tc-scrub) eBPF tests
# Requires: root, kernel >= 6.18, bpftool, ping, ncat
#
# Tests tc-scrub program with:
#   - Program attachment and health checks
#   - ICMP traffic passthrough with scrub active
#   - Metrics increment on processed packets
#   - Configuration accessible via REST API
#   - Fragmented packet handling
#   - TCP timestamp strip and IPv6 hop-limit floor counted on real traffic
#   - TCP timestamp strip kept to the handshake on a real transfer

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool
    require_tool ping

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-scrub-$$"
    mkdir -p "$DATA_DIR"

    # Create netns + veth pair
    create_test_netns

    # Prepare config
    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-scrub.yaml")"
    export PREPARED_CONFIG

    # Start agent with eBPF programs
    start_ebpf_agent "$PREPARED_CONFIG"

    # Wait for eBPF programs to load
    wait_for_ebpf_loaded 30 || {
        echo "eBPF programs failed to load (degraded mode). Log tail:" >&2
        tail -5 "$AGENT_LOG_FILE" >&2
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-scrub-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Program attachment ───────────────────────────────────────────

@test "scrub program attaches successfully" {
    require_root

    local body
    body="$(api_get /healthz)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local readyz_body
    readyz_body="$(api_get /readyz)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local loaded
    loaded="$(echo "$readyz_body" | jq -r '.ebpf_loaded' 2>/dev/null)" || true
    [ "$loaded" = "true" ]
}

# ── ICMP passthrough ─────────────────────────────────────────────

@test "ICMP traffic passes through scrub" {
    require_root

    # Send 3 ICMP pings from namespace/attacker to host through scrub
    run send_icmp_from_ns "$EBPF_HOST_IP" 3 5

    [ "$status" -eq 0 ]
}

# ── Metrics ──────────────────────────────────────────────────────

@test "scrub metrics increment on packets" {
    require_root

    # Generate traffic to ensure counters tick
    send_icmp_from_ns "$EBPF_HOST_IP" 5 10

    sleep 2

    # Scrub counters surface through the generic kernel-metrics pipeline as
    # ebpfsentinel_packets_total{interface="SCRUB_METRICS",action="..."}. The
    # poller ticks on a 10s loop, so allow up to 20 attempts.
    local value
    value="$(wait_for_metric "ebpfsentinel_packets_total" 1 20 '{interface="SCRUB_METRICS",action="total_seen"}')" || true

    [ -n "$value" ]
}

# ── Configuration API ────────────────────────────────────────────

@test "scrub configuration accessible via API" {
    require_root

    local body
    body="$(api_get /api/v1/config)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # Verify scrub or firewall section exists in response
    local scrub
    scrub="$(echo "$body" | jq '.scrub // .firewall.scrub // .firewall // empty' 2>/dev/null)" || true
    [ -n "$scrub" ]
}

# ── Fragmented packets ───────────────────────────────────────────

@test "scrub handles fragmented packets" {
    require_root

    # Send large ICMP packets that will be fragmented (2000 bytes payload)
    send_icmp_from_ns "$EBPF_HOST_IP" 3 10

    # Also send oversized ping to trigger fragmentation
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        ping -c 3 -W 2 -i 0.2 -s 2000 "$EBPF_HOST_IP" 2>/dev/null || true
    else
        ip netns exec "$EBPF_TEST_NS" \
            ping -c 3 -W 2 -i 0.2 -s 2000 "$EBPF_HOST_IP" 2>/dev/null || true
    fi

    sleep 2

    # Verify the scrub kernel-metrics counter is exposed after fragmented traffic
    local value
    value="$(wait_for_metric "ebpfsentinel_packets_total" 1 20 '{interface="SCRUB_METRICS",action="total_seen"}')" || true

    [ -n "$value" ]
}

# ── Rewrites the configuration asks for ──────────────────────────
#
# The bytes each rewrite leaves are asserted by BPF_PROG_TEST_RUN in
# crates/adapters/tests/ebpf_prog_test_run.rs. Here the question is whether
# the configuration key reaches the program on a real hook: the program's own
# per-rewrite counter moves only when it rewrote a packet that came in.

@test "Scrub strips the timestamp option of a TCP SYN from the namespace" {
    require_root
    require_tool ncat
    [ "${EBPF_2VM_MODE:-false}" = "true" ] \
        && env_skip "local lane: the namespace's TCP stack is the one set to send timestamps"

    wait_for_ebpf_counters SCRUB_METRICS
    local before after
    before="$(ebpf_counter SCRUB_METRICS tcp_ts_stripped)"
    before="${before:-0}"

    # Linux puts a timestamp option on every SYN while tcp_timestamps is on;
    # the port is closed, the SYN is what is counted.
    ip netns exec "$EBPF_TEST_NS" sysctl -qw net.ipv4.tcp_timestamps=1
    local i
    for i in 1 2 3; do
        ip netns exec "$EBPF_TEST_NS" ncat -z -w 2 "$EBPF_HOST_IP" 9923 2>/dev/null || true
    done

    after="$(ebpf_counter_above SCRUB_METRICS tcp_ts_stripped "$before")"
    [ "$after" -gt "$before" ] || {
        echo "tcp_ts_stripped stayed at ${before} after three SYNs with timestamps" >&2
        return 1
    }
}

# The program sits on ingress, so a connection the host opens has its SYN
# leave with a timestamp and the namespace's SYN+ACK stripped on the way in.
# The namespace end saw a timestamp on the SYN and puts one on every data
# segment it sends; those are past the handshake and are left alone, so the
# counter moves by the SYN+ACK and not by the megabyte behind it.
@test "Scrub strips the timestamp of the handshake only, never of the data after it" {
    require_root
    require_tool ncat
    [ "${EBPF_2VM_MODE:-false}" = "true" ] \
        && env_skip "local lane: the namespace's TCP stack is the one set to send timestamps"

    wait_for_ebpf_counters SCRUB_METRICS
    local before after
    before="$(ebpf_counter SCRUB_METRICS tcp_ts_stripped)"
    before="${before:-0}"

    ip netns exec "$EBPF_TEST_NS" sysctl -qw net.ipv4.tcp_timestamps=1
    sysctl -qw net.ipv4.tcp_timestamps=1

    local received="/tmp/scrub-ts-received-$$"
    ip netns exec "$EBPF_TEST_NS" sh -c \
        "head -c 1048576 /dev/zero | timeout 15 ncat -l --send-only $EBPF_NS_IP 9924" &
    local listener=$!
    sleep 1
    timeout 15 ncat --recv-only "$EBPF_NS_IP" 9924 >"$received" 2>/dev/null || true
    wait "$listener" 2>/dev/null || true

    local bytes
    bytes="$(stat -c %s "$received" 2>/dev/null || echo 0)"
    rm -f "$received"
    [ "$bytes" -eq 1048576 ] || {
        echo "the host received ${bytes} of 1048576 bytes from the namespace" >&2
        return 1
    }

    # The SYN+ACK is counted; wait for it, then give the data segments the
    # same time to show up if they were stripped as well.
    after="$(ebpf_counter_above SCRUB_METRICS tcp_ts_stripped "$before")"
    [ "$after" -gt "$before" ] || {
        echo "tcp_ts_stripped stayed at ${before}: the SYN+ACK kept its timestamp" >&2
        return 1
    }
    sleep 3
    after="$(ebpf_counter SCRUB_METRICS tcp_ts_stripped)"
    [ "$((after - before))" -le 2 ] || {
        echo "tcp_ts_stripped moved by $((after - before)) for one handshake: data segments were stripped" >&2
        return 1
    }
}

@test "Scrub raises the hop limit of IPv6 traffic below min_hop_limit" {
    require_root
    [ "${EBPF_2VM_MODE:-false}" = "true" ] \
        && env_skip "local lane: the namespace end carries the IPv6 address"

    local host6="fd00:23::1" ns6="fd00:23::2"
    ip -6 addr replace "${host6}/64" dev "$EBPF_VETH_HOST" nodad
    ip netns exec "$EBPF_TEST_NS" ip -6 addr replace "${ns6}/64" dev "$EBPF_VETH_NS" nodad

    wait_for_ebpf_counters SCRUB_METRICS
    local before after
    before="$(ebpf_counter SCRUB_METRICS hop_fixed)"
    before="${before:-0}"

    # Hop limit 2 is below the fixture's floor of 64; the echo reaches the
    # host directly, so the rewrite is the only thing that can move the counter.
    ip netns exec "$EBPF_TEST_NS" ping -6 -c 3 -W 2 -t 2 "$host6" >/dev/null 2>&1 || true

    after="$(ebpf_counter_above SCRUB_METRICS hop_fixed "$before")"
    ip -6 addr del "${host6}/64" dev "$EBPF_VETH_HOST" 2>/dev/null || true
    [ "$after" -gt "$before" ] || {
        echo "hop_fixed stayed at ${before} after three echoes at hop limit 2" >&2
        return 1
    }
}
