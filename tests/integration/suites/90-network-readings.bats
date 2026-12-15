#!/usr/bin/env bats
# 90-network-readings.bats - what the node reads off its own network: flow
# records, the service graph, the kernel's drops by reason and the listeners
# it exposes.
#
# The suite asserts:
#
#   * A TCP connection the host opens is written as a flow record to the
#     JSON lines file, with its addresses, its ports, its transport and its
#     bytes, and the export status counts it as sent by that sink.
#   * HTTP requests from the test namespace to a server on the host land on
#     one service graph edge, observed and answered, and a window outside the
#     graph's range is refused rather than clamped.
#   * Datagrams sent to a port nothing listens on are counted by the kernel
#     drop counter as NO_SOCKET on the interface they arrived on.
#   * Packets a tc filter drops are counted as TC_EGRESS on any interface,
#     in a slot of their own rather than one hash entry per device.
#   * Fragments of a datagram that never completes, freed out of the
#     reassembly tree when it expires, are counted on the interface they
#     arrived on, by name or by index, never under a label read off the tree
#     node that shares its word with the packet's device.
#   * The same requests are counted per service, side and outcome, with
#     their durations, on the metrics endpoint.
#   * Plain HTTP spoken to 8443, a port that promises TLS, raises one
#     l7-port-mismatch alert for the connection and is counted as a mismatch.
#   * A listener bound after the agent started is reported with the
#     executable that bound it; one the firewall lets through is reachable by
#     the default policy, and one a deny rule names is closed by that rule.
#   * A reachable listener nobody connected to reads exposed_unused, and
#     exposed_used once a connection was accepted on it.
#   * A reload that turns the catch-all to drop closes the listeners no
#     rule names, in the reading and in the kernel, and an agent started with
#     drop reads them closed by the default policy from the start.
#
# Requires: root, kernel >= 6.18, jq, python3, curl, nft.

load '../lib/helpers'
load '../lib/ebpf_helpers'

GRAPH_PORT=8880
FLOW_PORT=8881
OPEN_PORT=8882
CLOSED_PORT=8883
PROMISE_PORT=8443
DEAD_PORT=8889
TC_DROP_PORT=8890

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool curl
    require_tool nft

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-readings-$$"
    mkdir -p "$DATA_DIR/www"
    echo ok > "$DATA_DIR/www/index.html"

    create_test_netns

    # The host's conntrack table only follows a connection once something
    # hooks it; a stateful rule that accepts everything is that something.
    nft add table inet ebpfsentinel_readings
    nft add chain inet ebpfsentinel_readings out '{ type filter hook output priority 0; policy accept; }'
    nft add rule inet ebpfsentinel_readings out ct state new counter accept

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-network-readings.yaml")"
    export PREPARED_CONFIG
    # 8443 is inspected too, so what is spoken on it is judged.
    sed -i "s/^  ports: \[${GRAPH_PORT}\]$/  ports: [${GRAPH_PORT}, ${PROMISE_PORT}]/" "$PREPARED_CONFIG"
    grep -q "^  ports: \[${GRAPH_PORT}, ${PROMISE_PORT}\]$" "$PREPARED_CONFIG"

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    # A listener is named from the exec the process table saw, so the table
    # has to be attached before any server starts.
    wait_for_ebpf_program tracepoint-process 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    # The listener table is filled by the bind hook of the attribution
    # program, which attaches on its own schedule: a server bound before it
    # is attached is never listed, whatever the process table knows.
    wait_for_ebpf_program cgroup-attribution 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    # Every server starts after the agent, so the bind hook sees each one.
    _serve host "$EBPF_HOST_IP" "$GRAPH_PORT" graph
    _serve ns "0.0.0.0" "$FLOW_PORT" flow
    _serve host "$EBPF_HOST_IP" "$OPEN_PORT" open
    _serve host "0.0.0.0" "$CLOSED_PORT" closed
    _serve host "$EBPF_HOST_IP" "$PROMISE_PORT" promise
    sleep 1
}

teardown_file() {
    local f
    for f in graph flow open closed promise late; do
        [ -f "${DATA_DIR}/${f}.pid" ] && kill "$(cat "${DATA_DIR}/${f}.pid")" 2>/dev/null
    done
    nft delete table inet ebpfsentinel_readings 2>/dev/null || true
    ip netns exec "$EBPF_TEST_NS" tc qdisc del dev "$EBPF_VETH_NS" clsact 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

# _serve <host|ns> <address> <port> <name> - a Python HTTP server, detached.
_serve() {
    local where="$1" address="$2" port="$3" name="$4"
    local run=()
    [ "$where" = "ns" ] && run=(ip netns exec "$EBPF_TEST_NS")
    setsid "${run[@]}" python3 -m http.server "$port" --bind "$address" \
        --directory "${DATA_DIR}/www" >"${DATA_DIR}/${name}.log" 2>&1 </dev/null &
    echo $! > "${DATA_DIR}/${name}.pid"
    # Python takes a while to bind on a loaded host: a test curling the port
    # before it listens reads a refusal, not the verdict it came for.
    local i
    for i in $(seq 1 50); do
        "${run[@]}" ss -Htln "sport = :${port}" | grep -q . && return 0
        sleep 0.2
    done
    echo "# ${name} server never listened on ${port}" >&3
    cat "${DATA_DIR}/${name}.log" >&3 2>/dev/null
    return 1
}

@test "a connection the host opens is written as a flow record and counted as sent" {
    curl -s -o /dev/null --max-time 5 "http://${EBPF_NS_IP}:${FLOW_PORT}/"

    local i line=""
    for i in $(seq 1 30); do
        line="$(jq -c --arg d "$EBPF_NS_IP" --argjson p "$FLOW_PORT" \
            'select(."destination.address" == $d and ."destination.port" == $p)' \
            "${DATA_DIR}/flows.jsonl" 2>/dev/null | head -1)"
        [ -n "$line" ] && break
        sleep 0.5
    done
    [ -n "$line" ] || {
        echo "# no record for ${EBPF_NS_IP}:${FLOW_PORT}" >&3
        cat "${DATA_DIR}/flows.jsonl" >&3 2>/dev/null
        false
    }
    [ "$(echo "$line" | jq -r '."source.address"')" = "$EBPF_HOST_IP" ]
    [ "$(echo "$line" | jq -r '."network.transport"')" = "tcp" ]
    [ "$(echo "$line" | jq -r '."ebpfsentinel.flow.bytes"')" -gt 0 ]
    [ "$(stat -c %a "${DATA_DIR}/flows.jsonl")" = "600" ]

    local body
    body="$(api_get /api/v1/flows/export)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    [ "$(echo "$body" | jq -r '.enabled')" = "true" ]
    [ "$(echo "$body" | jq -r '.exported')" -ge 1 ]
    [ "$(echo "$body" | jq -r '[.sinks[] | select(.name | startswith("json-lines"))][0].records_sent')" -ge 1 ]
    [ "$(echo "$body" | jq -r '[.sinks[] | select(.name | startswith("json-lines"))][0].healthy')" = "true" ]
}

@test "HTTP requests to the host land on one service graph edge" {
    local n
    for n in 1 2 3; do
        ip netns exec "$EBPF_TEST_NS" curl -s -o /dev/null --max-time 5 \
            "http://${EBPF_HOST_IP}:${GRAPH_PORT}/"
    done

    local i body edge=""
    for i in $(seq 1 20); do
        body="$(api_get '/api/v1/services/graph?minutes=5')"
        edge="$(echo "$body" | jq -c --arg s "$EBPF_HOST_IP" --argjson p "$GRAPH_PORT" \
            '[.edges[] | select(.server.address == $s and .server_port == $p and .requests >= 3)] | first // empty')"
        [ -n "$edge" ] && break
        sleep 0.5
    done
    [ -n "$edge" ] || {
        echo "no edge on ${GRAPH_PORT} with three requests: ${body}" >&2
        false
    }
    [ "$(echo "$edge" | jq -r '.protocol')" = "http" ]
    [ "$(echo "$edge" | jq -r '.client.address')" = "$EBPF_NS_IP" ]
    [ "$(echo "$edge" | jq -r '.answered')" -ge 1 ]

    api_get '/api/v1/services/graph?minutes=0' >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "400" ]
}

@test "the service's requests are counted with their outcome and duration on the metrics endpoint" {
    ip netns exec "$EBPF_TEST_NS" curl -s -o /dev/null --max-time 5 \
        "http://${EBPF_HOST_IP}:${GRAPH_PORT}/"
    local i body requests="" buckets=""
    for i in $(seq 1 20); do
        body="$(scrape_metrics)"
        requests="$(echo "$body" | grep '^ebpfsentinel_l7_requests_total{' | grep 'protocol="http"' | head -1)"
        buckets="$(echo "$body" | grep '^ebpfsentinel_l7_request_duration_seconds_count{' | head -1)"
        [ -n "$requests" ] && [ -n "$buckets" ] && break
        sleep 0.5
    done
    [ -n "$requests" ] && [ -n "$buckets" ] || {
        echo "# no RED series: $(echo "$body" | grep '^ebpfsentinel_l7_req')" >&3
        false
    }
    assert_contains "$requests" 'service="'
    assert_contains "$requests" 'role="'
    assert_contains "$requests" 'outcome="'
    [ "$(echo "$requests" | awk '{print $2}' | cut -d. -f1)" -ge 1 ]
    [ "$(echo "$buckets" | awk '{print $2}' | cut -d. -f1)" -ge 1 ]
}

@test "plain HTTP on a port that promises TLS raises one mismatch for the connection" {
    ip netns exec "$EBPF_TEST_NS" curl -s -o /dev/null --max-time 5 \
        "http://${EBPF_HOST_IP}:${PROMISE_PORT}/"
    run wait_for_alert '[.[] | select(.rule_id == "l7-port-mismatch")] | first' 20 1
    [ "$status" -eq 0 ] || {
        echo "# no l7-port-mismatch alert" >&3
        false
    }
    assert_contains "$(echo "$output" | jq -r '.message')" "on port ${PROMISE_PORT}, which promises tls"
    [ "$(api_get /api/v1/alerts | jq '[(.alerts // .)[] | select(.rule_id == "l7-port-mismatch")] | length')" = "1" ]
    local value
    value="$(wait_for_metric ebpfsentinel_l7_port_promise_total 1 20 \
        "{port=\"${PROMISE_PORT}\",verdict=\"mismatch\"}")" || {
        echo "# $(scrape_metrics | grep l7_port_promise)" >&3
        false
    }
    [ "${value%%.*}" -eq 1 ]
    # The judgement table had room for this connection, so none went unjudged.
    [ "$(get_metrics_value ebpfsentinel_l7_port_promise_uncounted_total)" = "0" ]
}

@test "datagrams to a port nothing listens on are counted as NO_SOCKET on their interface" {
    local body
    body="$(api_get /api/v1/ebpf/drop-reasons)"
    [ "$(echo "$body" | jq -r '.counting')" = "true" ] || {
        echo "# the drop counter is not counting: ${body}" >&3
        false
    }
    local before
    before="$(echo "$body" | jq --arg i "$EBPF_VETH_HOST" \
        '[.drops[] | select(.reason == "NO_SOCKET" and .interface == $i) | .packets] | add // 0')"

    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_HOST_IP" "$DEAD_PORT" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(50):
    s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
PY

    local i now=0
    for i in $(seq 1 20); do
        body="$(api_get /api/v1/ebpf/drop-reasons)"
        now="$(echo "$body" | jq --arg i "$EBPF_VETH_HOST" \
            '[.drops[] | select(.reason == "NO_SOCKET" and .interface == $i) | .packets] | add // 0')"
        [ "$now" -ge $((before + 45)) ] && break
        sleep 0.5
    done
    # Fifty sent; the first may wait on neighbour resolution and leave by
    # another path, so a few short of fifty still says the reason is counted.
    [ "$now" -ge $((before + 45)) ] || {
        echo "# NO_SOCKET on ${EBPF_VETH_HOST} went from ${before} to ${now}: ${body}" >&3
        false
    }
    [ "$(echo "$body" | jq -r '[.drops[] | select(.reason == "NO_SOCKET")][0].description')" != "null" ]
    [ "$(echo "$body" | jq -r '.total')" -ge "$now" ]

    # The scrape carries the same reading by reason and interface, and the
    # table had room for every pair, so nothing was folded into uncounted.
    wait_for_metric ebpfsentinel_kernel_drops_total 45 20 \
        "{reason=\"NO_SOCKET\",interface=\"${EBPF_VETH_HOST}\"}" >/dev/null || {
        echo "# $(scrape_metrics | grep '^ebpfsentinel_kernel_drops')" >&3
        false
    }
    [ "$(get_metrics_value ebpfsentinel_kernel_drops_uncounted_total)" = "0" ]
}

@test "packets a tc filter drops are counted as TC_EGRESS on any interface" {
    require_tool tc
    local egress='[.drops[] | select(.reason == "TC_EGRESS" and .interface == "any") | .packets] | add // 0'
    local before
    before="$(api_get /api/v1/ebpf/drop-reasons | jq "$egress")"

    # A classic filter in the namespace drops one port on the way out; the
    # kernel frees what it shoots under TC_EGRESS, as it does for the
    # agent's own tc programs.
    ip netns exec "$EBPF_TEST_NS" tc qdisc add dev "$EBPF_VETH_NS" clsact
    ip netns exec "$EBPF_TEST_NS" tc filter add dev "$EBPF_VETH_NS" egress \
        protocol ip flower ip_proto udp dst_port "$TC_DROP_PORT" action drop
    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_HOST_IP" "$TC_DROP_PORT" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(50):
    s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
PY

    local i now=0 body=""
    for i in $(seq 1 20); do
        body="$(api_get /api/v1/ebpf/drop-reasons)"
        now="$(echo "$body" | jq "$egress")"
        [ "$now" -ge $((before + 50)) ] && break
        sleep 0.5
    done
    ip netns exec "$EBPF_TEST_NS" tc qdisc del dev "$EBPF_VETH_NS" clsact
    [ "$now" -ge $((before + 50)) ] || {
        echo "# TC_EGRESS on any went from ${before} to ${now}: ${body}" >&3
        false
    }
    # No tc drop reaches the per-interface table.
    [ "$(echo "$body" | jq '[.drops[] | select(.reason == "TC_EGRESS" and .interface != "any")] | length')" = "0" ]
    wait_for_metric ebpfsentinel_kernel_drops_total 50 20 \
        '{reason="TC_EGRESS",interface="any"}' >/dev/null || {
        echo "# $(scrape_metrics | grep '^ebpfsentinel_kernel_drops')" >&3
        false
    }
}

@test "fragments freed out of an expired reassembly are counted on the interface they arrived on" {
    local ns_index
    ns_index="$(ip netns exec "$EBPF_TEST_NS" cat "/sys/class/net/${EBPF_VETH_NS}/ifindex")"
    [ -n "$ns_index" ]
    # The namespace gives an incomplete datagram one second instead of
    # thirty before it frees what it holds.
    ip netns exec "$EBPF_TEST_NS" sysctl -qw net.ipv4.ipfrag_time=1

    local timeouts='[.drops[] | select(.reason == "FRAG_REASM_TIMEOUT") | .packets] | add // 0'
    local before
    before="$(api_get /api/v1/ebpf/drop-reasons | jq "$timeouts")"

    # Three fragments of one datagram with its middle missing: the queue
    # holds them in its tree until it expires. IP_NODEFRAG keeps the host's
    # own conntrack from gathering them on the way out.
    python3 - "$EBPF_HOST_IP" "$EBPF_NS_IP" <<'PY'
import socket, struct, sys
src, dst = (socket.inet_aton(a) for a in sys.argv[1:3])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, 22, 1)  # IP_NODEFRAG
for ident in range(0x5a00, 0x5a10):
    for offset_units, more in ((0, 1), (6, 1), (12, 0)):
        payload = b"f" * 48
        flags = (0x2000 if more else 0) | offset_units
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                             flags, 64, socket.IPPROTO_UDP, 0, src, dst)
        if offset_units != 6:
            s.sendto(header + payload, (sys.argv[2], 0))
PY

    local i now=0 body=""
    for i in $(seq 1 30); do
        body="$(api_get /api/v1/ebpf/drop-reasons)"
        now="$(echo "$body" | jq "$timeouts")"
        [ "$now" -ge $((before + 16)) ] && break
        sleep 0.5
    done
    ip netns exec "$EBPF_TEST_NS" sysctl -qw net.ipv4.ipfrag_time=30
    [ "$now" -ge $((before + 16)) ] || {
        echo "# FRAG_REASM_TIMEOUT went from ${before} to ${now}: ${body}" >&3
        false
    }
    # Every expired fragment is labelled with the receiving device: its name
    # where the kernel handed the packet its device back, the index it
    # arrived on where the word still held a tree pointer.
    local stray
    stray="$(echo "$body" | jq -r --arg name "$EBPF_VETH_NS" --arg index "if${ns_index}" \
        '[.drops[] | select(.reason == "FRAG_REASM_TIMEOUT")
          | select(.interface != $name and .interface != $index) | .interface] | join(",")')"
    [ -z "$stray" ] || {
        echo "# fragments counted under labels no device carries: ${stray}: ${body}" >&3
        false
    }
}

@test "a listener is reported with its binary, reachable or closed by the rule that names it" {
    local i body open="" closed=""
    for i in $(seq 1 20); do
        body="$(api_get /api/v1/exposure/listeners)"
        open="$(echo "$body" | jq -c --argjson p "$OPEN_PORT" \
            '[.listeners[] | select(.port == $p and .protocol == "tcp")] | first // empty')"
        closed="$(echo "$body" | jq -c --argjson p "$CLOSED_PORT" \
            '[.listeners[] | select(.port == $p and .protocol == "tcp")] | first // empty')"
        [ -n "$open" ] && [ -n "$closed" ] && break
        sleep 0.5
    done
    [ "$(echo "$body" | jq -r '.reading')" = "true" ]
    [ -n "$open" ] && [ -n "$closed" ] || {
        echo "# listeners on ${OPEN_PORT} and ${CLOSED_PORT} not both reported: ${body}" >&3
        false
    }

    [ "$(echo "$open" | jq -r '.address')" = "$EBPF_HOST_IP" ]
    [ "$(echo "$open" | jq -r '.scope')" = "address" ]
    assert_contains "$(echo "$open" | jq -r '.executable')" "python3"
    [ "$(echo "$open" | jq -r '.pid')" = "$(cat "${DATA_DIR}/open.pid")" ]
    [ "$(echo "$open" | jq -r '.reachable')" = "true" ]
    [ "$(echo "$open" | jq -r '.decided_by')" = "default_policy" ]

    [ "$(echo "$closed" | jq -r '.scope')" = "all_addresses" ]
    [ "$(echo "$closed" | jq -r '.reachable')" = "false" ]
    [ "$(echo "$closed" | jq -r '.decided_by')" = "rule" ]
    assert_contains "$(echo "$closed" | jq -r '.rule')" "fw-readings-deny-${CLOSED_PORT}"
    [ "$(echo "$closed" | jq -r '.class')" = "closed_by_policy" ]
}

@test "a reachable listener reads exposed_unused until a connection is accepted on it" {
    _open_class() {
        api_get /api/v1/exposure/listeners | jq -c --argjson p "$OPEN_PORT" \
            '[.listeners[] | select(.port == $p and .protocol == "tcp")] | first // empty'
    }
    local open
    open="$(_open_class)"
    [ "$(echo "$open" | jq -r '.class')" = "exposed_unused" ] || {
        echo "# before any connection: ${open}" >&3
        false
    }
    [ "$(echo "$open" | jq -r '.accepted')" = "0" ]

    ip netns exec "$EBPF_TEST_NS" curl -s -o /dev/null --max-time 5 \
        "http://${EBPF_HOST_IP}:${OPEN_PORT}/"
    local i
    for i in $(seq 1 20); do
        open="$(_open_class)"
        [ "$(echo "$open" | jq -r '.class')" = "exposed_used" ] && break
        sleep 0.5
    done
    [ "$(echo "$open" | jq -r '.class')" = "exposed_used" ] || {
        echo "# after one connection: ${open}" >&3
        false
    }
    [ "$(echo "$open" | jq -r '.accepted')" -ge 1 ]
    [ "$(echo "$open" | jq -r '.last_accepted_boot_ns')" != "null" ]
}

# _set_default_policy <pass|drop> - rewrite the catch-all in the agent's file
# in place: the file belongs to the agent's user in a sticky /tmp, where
# fs.protected_regular refuses root an O_CREAT open of it.
_set_default_policy() {
    python3 - "$PREPARED_CONFIG" "$1" <<'PY'
import os, re, sys
path, policy = sys.argv[1], sys.argv[2]
with open(path) as f:
    text = f.read()
text, n = re.subn(r"(?m)^  default_policy: \w+$", f"  default_policy: {policy}", text)
assert n == 1, "the fixture names one firewall default_policy"
with os.fdopen(os.open(path, os.O_WRONLY | os.O_TRUNC), "w") as f:
    f.write(text)
PY
}

# _listener_on <port> - the TCP listener the agent reports on that port.
_listener_on() {
    api_get /api/v1/exposure/listeners | jq -c --argjson p "$1" \
        '[.listeners[] | select(.port == $p and .protocol == "tcp")] | first // empty'
}

@test "a reload to a dropping catch-all closes the listeners no rule names" {
    _set_default_policy drop
    local body
    body="$(api_post /api/v1/config/reload '{}' --max-time 30)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || {
        echo "# reload to drop refused: ${body}" >&3
        false
    }

    local i open=""
    for i in $(seq 1 20); do
        open="$(_listener_on "$OPEN_PORT")"
        [ "$(echo "$open" | jq -r '.reachable')" = "false" ] && break
        sleep 0.5
    done
    [ "$(echo "$open" | jq -r '.reachable')" = "false" ] || {
        echo "# after the reload to drop: ${open}" >&3
        false
    }
    [ "$(echo "$open" | jq -r '.decided_by')" = "default_policy" ]
    [ "$(echo "$open" | jq -r '.class')" = "closed_by_policy" ]

    # The kernel drops it too: the reading is what the datapath does.
    run ip netns exec "$EBPF_TEST_NS" curl -s -o /dev/null --max-time 3 \
        "http://${EBPF_HOST_IP}:${OPEN_PORT}/"
    [ "$status" -ne 0 ]
}

@test "an agent started with a dropping catch-all reads its listeners as closed by it" {
    # The previous test left the file at drop; this start reads it.
    stop_ebpf_agent
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
    wait_for_ebpf_program cgroup-attribution 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    # A listener is listed from the bind the hook saw, so this one binds
    # after the start.
    local late_port=8884
    _serve host "$EBPF_HOST_IP" "$late_port" late
    local i late=""
    for i in $(seq 1 20); do
        late="$(_listener_on "$late_port")"
        [ -n "$late" ] && break
        sleep 0.5
    done
    kill "$(cat "${DATA_DIR}/late.pid")" 2>/dev/null || true
    _set_default_policy pass
    [ -n "$late" ] || {
        echo "# no listener on ${late_port}" >&3
        false
    }
    [ "$(echo "$late" | jq -r '.reachable')" = "false" ]
    [ "$(echo "$late" | jq -r '.decided_by')" = "default_policy" ]
}
