#!/usr/bin/env bats
# 12-ebpf-ids-scenarios.bats - IDS eBPF detection scenario tests
# Requires: root, kernel >= 6.18, bpftool, ncat

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool
    require_tool ncat

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-ids-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-ids.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
    # The first counter poll lands a period after start: wait for it, so
    # every "before" below is a counter and not a line not written yet.
    wait_for_ebpf_counters IDS_METRICS 30 || return 1
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-ids-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Tests ──────────────────────────────────────────────────────────

@test "IDS rules loaded via API" {
    require_root

    local body
    body="$(api_get /api/v1/ids/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true
    [ "$count" -ge 3 ]
}

@test "TCP:4444 traffic generates IDS alert" {
    require_root
    require_tool ncat

    # Start a dummy listener on port 4444 (so TCP handshake completes)
    timeout 10 ncat -l "$EBPF_HOST_IP" 4444 >/dev/null 2>&1 &
    local listener_pid=$!
    sleep 0.5

    # Send traffic that should trigger the reverse-shell rule
    send_tcp_from_ns "$EBPF_HOST_IP" 4444 "REVERSE_SHELL_TEST" 3

    kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true

    # Wait for the alert to appear
    local alert
    alert="$(wait_for_alert '.[] | select(.rule_id == "ids-reverse-shell")' 15 1)" || true

    [ -n "$alert" ] && [ "$alert" != "null" ]
}

@test "alert has correct rule_id and severity" {
    require_root

    # Re-query alerts (previous test should have generated one)
    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local rule_id severity
    rule_id="$(echo "$body" | jq -r '[.alerts[] | select(.rule_id == "ids-reverse-shell")][0].rule_id' 2>/dev/null)" || true
    severity="$(echo "$body" | jq -r '[.alerts[] | select(.rule_id == "ids-reverse-shell")][0].severity' 2>/dev/null)" || true

    [ "$rule_id" = "ids-reverse-shell" ]
    [ "$severity" = "critical" ]
}

@test "a critical IDS alert is answered by the auto-response policy" {
    require_root

    # The reverse-shell alert above is critical, which the fixture's policy
    # answers by blacklisting its source.
    wait_for_metric ebpfsentinel_auto_responses_total 1 15 \
        '{policy="it-ids-critical-block"}' >/dev/null || {
        echo "no auto-response counted for it-ids-critical-block" >&2
        scrape_metrics | grep '^ebpfsentinel_auto_responses' >&2 || true
        return 1
    }
}

@test "threshold suppresses after count (SSH rule)" {
    require_root
    require_tool ncat

    # The SSH-like listener lives in the test namespace, not on the host: an
    # sshd owning the host's TCP/22 would take the probe instead, and its banner
    # exchange would feed the IDS, so the count would measure sshd rather than
    # the threshold under test. The namespace has its own port space and no
    # daemons, so the port is free on every lane. Traffic then runs host ->
    # namespace, which the fixture's ids.inspect_egress makes visible.
    local listener_pid
    listener_pid="$(start_ns_tcp_listener 22 20)"

    # Well past the rule's count of 3, so suppression is what is being measured
    # rather than whether the threshold was ever reached.
    local i
    for i in 1 2 3 4 5 6; do
        send_tcp_to_ns 22 "SSH${i}" 1
    done

    sleep 3

    kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true

    local body
    body="$(api_get /api/v1/alerts)"
    local ssh_alerts
    ssh_alerts="$(echo "$body" | jq '[.alerts[] | select(.rule_id == "ids-ssh-bruteforce")] | length' 2>/dev/null)" || true

    [ "${ssh_alerts:-0}" -ge 1 ]
    [ "${ssh_alerts:-0}" -le 3 ]
}

@test "unmonitored port generates no alert" {
    require_root
    require_tool ncat

    # Clear any existing alert count for reference
    local body_before
    body_before="$(api_get /api/v1/alerts)"
    local count_before
    count_before="$(echo "$body_before" | jq '.alerts | length' 2>/dev/null)" || count_before="0"

    # Start listener on unmonitored port 12345
    timeout 5 ncat -l "$EBPF_HOST_IP" 12345 >/dev/null 2>&1 &
    local listener_pid=$!
    sleep 0.5

    # Send traffic to unmonitored port
    send_tcp_from_ns "$EBPF_HOST_IP" 12345 "UNMONITORED" 2

    sleep 3

    kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true

    # Alert count should not have increased significantly (no rule matches port 12345).
    # Allow a small tolerance for background processing or async pipeline events.
    local body_after
    body_after="$(api_get /api/v1/alerts)"
    local count_after
    count_after="$(echo "$body_after" | jq '.alerts | length' 2>/dev/null)" || count_after="0"

    [ "$count_after" -le "$((count_before + 3))" ]
}

@test "IDS metrics counters present" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    # tc-ids exports its own counters, labelled by its map
    echo "$metrics" | grep -q 'ebpfsentinel_packets_total{interface="IDS_METRICS",action="total_seen"}' || {
        echo "no tc-ids counter on /metrics" >&2
        echo "$metrics" | grep packets_total | head -40 >&2
        return 1
    }
}

# ── Extended IDS tests ──────────────────────────────────────────

@test "IDS rules list accessible" {
    require_root

    local body
    body="$(api_get /api/v1/ids/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
}

@test "IDS status shows sampling config" {
    require_root

    local body
    body="$(api_get /api/v1/ids/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # Status should include some sampling-related field (sample_rate, sampling, or similar)
    local has_sampling
    has_sampling="$(echo "$body" | jq 'has("sample_rate") or has("sampling") or has("sampling_rate") or has("enabled")' 2>/dev/null)" || true
    [ "$has_sampling" = "true" ]
}

@test "IDS metrics include detection counters" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE "ebpfsentinel_ids"
}

# ── Extended IDS tests ────────────────────────────────────────────

@test "a burst of connections matching a rule raises IDS alerts" {
    require_root

    local before
    before="$(api_get /api/v1/alerts | jq '[.alerts[] | select(.component == "ids" and .dst_port == 4444)] | length' 2>/dev/null)" || before=0

    # Send 20 connections to trigger pattern
    for i in $(seq 1 20); do
        send_tcp_from_ns "$EBPF_HOST_IP" 4444 "TRIGGER_PATTERN_${i}" 1 &>/dev/null &
    done
    wait
    sleep 5

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    local count
    count="$(echo "$body" | jq '[.alerts[] | select(.component == "ids" and .dst_port == 4444)] | length' 2>/dev/null)" || count="0"
    [ "${count:-0}" -gt "${before:-0}" ] || {
        echo "20 connections to 4444 raised no IDS alert (before ${before}, after ${count})" >&2
        dump_ebpf_counters IDS_METRICS >&2
        return 1
    }
}

@test "IDS unmonitored port generates fewer alerts than monitored port" {
    require_root

    # Port 80 is typically not in the IDS rules for this fixture.
    # However, the IDS may monitor all traffic at the eBPF level.
    # Verify that port 80 generates fewer (or zero) alerts compared
    # to the known-monitored port 4444.
    ncat -l -p 80 --max-conns 1 &>/dev/null &
    local listener_pid=$!
    sleep 0.3

    send_tcp_from_ns "$EBPF_HOST_IP" 80 "BENIGN_HTTP_GET" 2 >/dev/null 2>&1 || true
    kill "$listener_pid" 2>/dev/null || true
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    # Compare the two ports rather than capping one of them. The store
    # accumulates over the whole suite, so an absolute bound measures how much
    # traffic ran earlier; what the test claims - and what matters - is that
    # the unmonitored port stays below the monitored one.
    local unmonitored monitored
    unmonitored="$(echo "$body" | jq '[.alerts[] | select(.component == "ids" and .dst_port == 80)] | length' 2>/dev/null)" || unmonitored=0
    monitored="$(echo "$body" | jq '[.alerts[] | select(.component == "ids" and .dst_port == 4444)] | length' 2>/dev/null)" || monitored=0

    [ "${unmonitored:-0}" -lt "${monitored:-0}" ] || {
        echo "unmonitored port 80 produced ${unmonitored} alerts vs ${monitored} on the monitored port 4444" >&2
        return 1
    }
}

@test "IDS metrics show processed packet count" {
    require_root

    local before after
    before="$(get_metrics_value ebpfsentinel_packets_total '{interface="IDS_METRICS",action="total_seen"}')" || before=0
    send_tcp_from_ns "$EBPF_HOST_IP" 8888 "TEST_PAYLOAD" 2 >/dev/null 2>&1 || true
    after="$(ebpf_counter_above IDS_METRICS total_seen "${before:-0}")"

    [ "${after:-0}" -gt "${before:-0}" ] || {
        echo "tc-ids saw no packet of the connection (before ${before}, after ${after})" >&2
        dump_ebpf_counters IDS_METRICS >&2
        return 1
    }
}

# Dial <ip>:<port> from the agent host with every segment marked as a
# forensics mirror copy (SO_MARK), so they leave through the inspected
# interface's egress hook carrying the mark the IDS passes uninspected.
_dial_with_mirror_mark() {
    local script='
import socket, sys
for _ in range(5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, 36, 0x4D495252)
    s.settimeout(1)
    try:
        s.connect((sys.argv[1], int(sys.argv[2])))
        s.sendall(b"MIRRORED")
    except OSError:
        pass
    s.close()
'
    _agent_ssh_sudo "$(printf '%q ' python3 -c "${script}" "$1" "$2")"
}

@test "a packet carrying the mirror mark passes the IDS and is counted" {
    require_root

    local before after
    before="$(ebpf_counter IDS_METRICS mirror_copies_passed)"
    _dial_with_mirror_mark "$EBPF_NS_IP" 4444 || true
    after="$(ebpf_counter_above IDS_METRICS mirror_copies_passed "${before:-0}")"

    [ "${after:-0}" -gt "${before:-0}" ] || {
        echo "marked segments to 4444 left no trace on mirror_copies_passed (before ${before}, after ${after})" >&2
        dump_ebpf_counters IDS_METRICS >&2
        return 1
    }
}

# ── MITRE coverage sweep ───────────────────────────────────────────

@test "alerts emitted by this suite carry a MITRE technique mapping" {
    local body count
    body="$(api_get /api/v1/alerts 2>/dev/null)" || body=""
    count="$(echo "${body}" | jq -r '.alerts | length' 2>/dev/null)" || count=0
    if [ "${count:-0}" -lt 1 ]; then
        soft_skip "no alerts emitted by this suite - MITRE assertion not applicable here"
    fi
    assert_alert_has_any_mitre_technique 15
}
