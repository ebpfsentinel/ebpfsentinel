#!/usr/bin/env bats
# 185-firewall-one-way-flow.bats - a flow is established once the other side
# answered, not once the kernel tracked its first packet.
#
# The fixture denies by default and allows one UDP port per test. Each test
# opens a flow from a fixed source port while the rule stands, so the kernel
# tracks it, then removes the rule and sends on the same flow again:
#   - a flow the host answered is established, and keeps passing past the
#     default policy;
#   - a flow seen one way only, a spoofed stream or a scan retrying its
#     probe, is new, and the default policy refuses it.
#
# Requires: root, kernel >= 6.18, python3, jq.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool python3
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-oneway-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-firewall-one-way-flow.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-oneway-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _listen <port> <echo|silent> - count on the host the datagrams reaching
# <port> into ${DATA_DIR}/count-<port>, answering each one with `echo`.
# Runs for 30 seconds, longer than a test.
_listen() {
    local port="$1" mode="$2"
    python3 - "$EBPF_HOST_IP" "$port" "$mode" "${DATA_DIR}/count-${port}" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys, time
host, port, mode, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, port))
s.settimeout(0.5)
seen = 0
with open(out, "w") as f:
    f.write("0")
deadline = time.time() + 30
while time.time() < deadline:
    try:
        data, peer = s.recvfrom(2048)
    except socket.timeout:
        continue
    seen += 1
    with open(out, "w") as f:
        f.write(str(seen))
    if mode == "echo":
        s.sendto(data, peer)
PY
    sleep 0.5
}

# _send <port> <source port> - three datagrams from the namespace, all from
# one source port so they belong to one tracked flow.
_send() {
    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_HOST_IP" "$1" "$EBPF_NS_IP" "$2" <<'PY'
import socket, sys, time
dst, dport, src, sport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((src, sport))
for i in range(3):
    s.sendto(b"ONE-WAY-%d" % i, (dst, dport))
    time.sleep(0.2)
PY
    sleep 1
}

_count() {
    cat "${DATA_DIR}/count-${1}" 2>/dev/null || echo 0
}

# _tracked <port> - the kernel tracks a UDP flow toward <port>, as the agent
# lists it.
_tracked() {
    local conns
    conns="$(api_get '/api/v1/conntrack/connections?limit=65536')" || return 1
    echo "${conns}" | jq -e --argjson port "$1" '
        [ (if type == "array" then . else (.connections // []) end)[]
          | select(.dst_port == $port and .protocol == 17) ] | length > 0
    ' >/dev/null
}

# _open_then_drop_rule <port> <source port> <rule id> - open the flow under
# its rule, check the kernel tracks it, then remove the rule.
_open_then_drop_rule() {
    _send "$1" "$2"
    [ "$(_count "$1")" -ge 3 ] || {
        echo "the allow rule did not let the first datagrams to $1 through ($(_count "$1"))" >&2
        return 1
    }
    _tracked "$1" || soft_skip "the host's netfilter tracks no UDP flow toward $1"
    api_delete "/api/v1/firewall/rules/$3" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]
    sleep 2
}

@test "a flow the host answered keeps passing once its rule is gone" {
    _listen 7392 echo
    _open_then_drop_rule 7392 47392 fw-allow-answered

    _send 7392 47392
    [ "$(_count 7392)" -ge 6 ] || {
        echo "an answered flow was cut by the default policy ($(_count 7392) datagrams of 6)" >&2
        dump_ebpf_counters FIREWALL_METRICS >&2
        return 1
    }
}

@test "a flow seen one way is refused by the default policy once its rule is gone" {
    _listen 7391 silent
    _open_then_drop_rule 7391 47391 fw-allow-one-way

    _send 7391 47391
    [ "$(_count 7391)" -eq 3 ] || {
        echo "a flow nobody answered passed as established ($(_count 7391) datagrams of 3)" >&2
        dump_ebpf_counters FIREWALL_METRICS >&2
        return 1
    }
}
