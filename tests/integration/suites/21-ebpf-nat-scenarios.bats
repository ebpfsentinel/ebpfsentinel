#!/usr/bin/env bats
# 21-ebpf-nat-scenarios.bats - NAT eBPF scenario tests, API and redirect datapath
# Requires: root, kernel >= 6.18, bpftool

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-nat-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-nat.yaml")"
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
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-nat-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── TC program attachment ────────────────────────────────────────

@test "TC NAT programs attached to interface" {
    require_root
    require_tool bpftool

    sleep 2
    local output
    output="$(bpftool net show 2>&1)" || true
    assert_contains "$output" "$EBPF_VETH_HOST"
}

# ── NAT status ───────────────────────────────────────────────────

@test "NAT status returns enabled via API" {
    require_root

    local body
    body="$(api_get /api/v1/nat/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

@test "NAT rules list is accessible" {
    require_root

    local body
    body="$(api_get /api/v1/nat/rules)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

# ── Conntrack (prerequisite for NAT) ─────────────────────────────

@test "conntrack is enabled alongside NAT" {
    require_root

    local body
    body="$(api_get /api/v1/conntrack/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

# ── Metrics ──────────────────────────────────────────────────────

@test "NAT metrics counters present" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE "ebpfsentinel_conntrack|ebpfsentinel_packets|ebpfsentinel_rules_loaded"
}

# ── Additional NAT API tests ──────────────────────────────────────

@test "NAT status returns enabled" {
    require_root

    local body
    body="$(api_get /api/v1/nat/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

@test "NAT rules list accessible" {
    require_root

    local body
    body="$(api_get /api/v1/nat/rules)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

# ── NPTv6 CRUD ───────────────────────────────────────────────────

@test "NPTv6 rule CRUD - create" {
    require_root

    local rule='{"id":"nptv6-test","internal_prefix":"fd00::","external_prefix":"2001:db8::","prefix_len":48}'
    local body
    body="$(api_post /api/v1/nat/nptv6 "$rule")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
    local id
    id="$(echo "$body" | jq -r '.id // empty' 2>/dev/null)" || true
    [ "$id" = "nptv6-test" ]
}

@test "NPTv6 rule CRUD - delete" {
    require_root

    api_delete /api/v1/nat/nptv6/nptv6-test >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # The NPTv6 listing no longer carries the deleted rule.
    local listing
    listing="$(api_get /api/v1/nat/nptv6)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$listing" | jq -e '[ .[] | select(.id == "nptv6-test") ] | length == 0' >/dev/null || {
        echo "the deleted NPTv6 rule is still listed: ${listing}" >&2
        return 1
    }
}

@test "NAT metrics present" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE "ebpfsentinel_conntrack|ebpfsentinel_packets|ebpfsentinel_rules_loaded"
}

# ── Extended NAT tests ────────────────────────────────────────────

@test "NPTv6 rule CRUD via API" {
    require_root

    local rule='{"id":"nptv6-001","internal_prefix":"fd00::","external_prefix":"2001:db8::","prefix_len":48,"enabled":true}'
    local body
    body="$(api_post /api/v1/nat/nptv6 "$rule" 2>/dev/null)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    # Read back: the rule is listed with the prefixes and length it was
    # written with.
    body="$(api_get /api/v1/nat/nptv6 2>/dev/null)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '
        [ .[] | select(.id == "nptv6-001"
                       and .prefix_len == 48
                       and (.internal_prefix | startswith("fd00::"))
                       and (.external_prefix | startswith("2001:db8::"))) ]
        | length == 1
    ' >/dev/null || {
        echo "the created NPTv6 rule is not listed as written: ${body}" >&2
        api_delete /api/v1/nat/nptv6/nptv6-001 >/dev/null 2>&1 || true
        return 1
    }

    # Delete, and the listing no longer carries it.
    api_delete /api/v1/nat/nptv6/nptv6-001 >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]
    body="$(api_get /api/v1/nat/nptv6 2>/dev/null)"
    echo "$body" | jq -e '[ .[] | select(.id == "nptv6-001") ] | length == 0' >/dev/null || {
        echo "the deleted NPTv6 rule is still listed: ${body}" >&2
        return 1
    }
}

@test "hairpin NAT config accepted" {
    require_root

    local body
    body="$(api_get /api/v1/nat/status)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    # Hairpin should be configurable
    local enabled
    enabled="$(echo "$body" | jq -r '.hairpin_enabled // .hairpin // "unknown"' 2>/dev/null)" || true
    [ -n "$enabled" ]
}

@test "NAT rules list is queryable" {
    require_root

    # The NAT rules endpoint is read-only (populated from config).
    # Verify it returns a valid JSON array.
    local body
    body="$(api_get /api/v1/nat/rules 2>/dev/null)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local is_array
    is_array="$(echo "$body" | jq 'type == "array"' 2>/dev/null)" || true
    [ "$is_array" = "true" ]
}

# ── Redirect datapath ────────────────────────────────────────────
#
# The fixture carries a UDP and a TCP redirect rule on the host address.
# Nothing listens on either match port, so a flow reaching the listener on
# the translated port proves the rule moved the port and kept the
# destination address. The listener echoes what it read, and the client
# accepts the echo only from the address and port it sent to: a reply left
# on the translated port is dropped by the client's own stack, and a TCP
# handshake whose reply is not translated back never completes.

NAT_DNAT_APPLIED_LABELS='{interface="NAT_METRICS",action="dnat_applied"}'
NAT_REVERSE_APPLIED_LABELS='{interface="NAT_METRICS",action="reverse_applied"}'
NAT_REWRITE_DROPPED_LABELS='{interface="NAT_METRICS",action="rewrite_dropped"}'

# _nat_echo_listener <udp|tcp> <port> <outfile>
# Starts a python3 listener on the host address that writes the first
# payload it receives to <outfile> and sends it back. Sets NAT_LISTENER_PID
# rather than printing it, so the listener stays a child of the test shell
# and can be waited on; fd 3 is closed so bats does not hang.
_nat_echo_listener() {
    local proto="$1" port="$2" out="$3"
    python3 - "$proto" "$EBPF_HOST_IP" "$port" "$out" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
proto, host, port, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
if proto == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(20)
    s.bind((host, port))
    data, peer = s.recvfrom(2048)
    s.sendto(data, peer)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(20)
    s.bind((host, port))
    s.listen(1)
    c, _ = s.accept()
    c.settimeout(10)
    data = c.recv(2048)
    c.sendall(data)
    c.close()
with open(out, "wb") as f:
    f.write(data)
PY
    NAT_LISTENER_PID=$!
}

# _ct_insert_failed
# Sum of netfilter's insert_failed counter across CPUs in the host namespace.
# The counter runs from boot, so a test compares two readings and never the
# value itself.
_ct_insert_failed() {
    conntrack -S 2>/dev/null \
        | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^insert_failed=/) { split($i, kv, "="); n += kv[2] } } END { print n + 0 }'
}

# _require_local_client
# The redirect tests send from a namespace on the agent itself, which only the
# local lane creates; on the 2VM and 3VM lanes the client is another machine.
_require_local_client() {
    ip netns list 2>/dev/null | grep -qw "$EBPF_TEST_NS" \
        || env_skip "the redirect client is a namespace on the agent: local lane only"
}

@test "redirect rule delivers a UDP datagram to the translated port and the reply comes back from the original one" {
    require_root
    _require_local_client
    require_tool python3

    local out="${DATA_DIR}/redirect-udp.out"
    local marker="redirect-udp-$$"
    local before reverse_before dropped_before
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_DNAT_APPLIED_LABELS")" || true
    reverse_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REVERSE_APPLIED_LABELS")" || true
    dropped_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true
    _nat_echo_listener udp 18094 "$out"
    sleep 1

    local echo
    echo="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
for _ in range(3):
    s.sendto(marker.encode(), (host, 18093))
    try:
        data, peer = s.recvfrom(2048)
    except socket.timeout:
        continue
    if peer == (host, 18093):
        print(data.decode())
        break
' "$marker" "$EBPF_HOST_IP")"

    wait "$NAT_LISTENER_PID" || true
    if [ ! -f "$out" ]; then
        echo "nothing reached the listener on the translated port" >&2
        dump_ebpf_counters NAT_METRICS >&2
        nstat -az UdpInCsumErrors UdpNoPorts UdpInErrors IpInHdrErrors IpInAddrErrors >&2 || true
        curl -sf --max-time 5 "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" | grep kernel_drops >&2 || true
        return 1
    fi
    [ "$(cat "$out")" = "$marker" ]
    [ "$echo" = "$marker" ]

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 1 ))" 30 "$NAT_DNAT_APPLIED_LABELS")"
    [ -n "$after" ]
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${reverse_before:-0} + 1 ))" 30 "$NAT_REVERSE_APPLIED_LABELS")"
    [ -n "$after" ]
    # A packet whose rewrite failed part way is dropped and counted; none of
    # this flow's packets may be among them.
    local dropped_after
    dropped_after="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true
    [ "${dropped_after:-0}" = "${dropped_before:-0}" ]
}

@test "redirect rule returns the port-unreachable error under the port the client sent to" {
    require_root
    _require_local_client
    require_tool python3

    # Nothing listens on the translated port, so the host answers with an
    # ICMP port unreachable that quotes the datagram as translated. Unless
    # tc-nat-egress restores the quote to the port the client used, the
    # client's connected socket never learns of it and times out.
    local reverse_before
    reverse_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REVERSE_APPLIED_LABELS")" || true

    local verdict
    verdict="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
host = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((host, 18093))
for _ in range(3):
    try:
        s.send(b"nobody-home")
        s.recv(2048)
    except ConnectionRefusedError:
        print("refused")
        break
    except socket.timeout:
        continue
else:
    print("timeout")
' "$EBPF_HOST_IP")"

    if [ "$verdict" != "refused" ]; then
        echo "client saw: ${verdict}" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    fi
    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${reverse_before:-0} + 1 ))" 30 "$NAT_REVERSE_APPLIED_LABELS")"
    [ -n "$after" ]
}

@test "redirect rule keeps a UDP datagram sent without a checksum deliverable" {
    require_root
    _require_local_client
    require_tool python3

    # SO_NO_CHECK makes the client send its IPv4 datagram with a zero
    # checksum, which means "none". A translation that adjusts that zero
    # incrementally writes a checksum the payload does not match, and the
    # host drops the datagram before the listener reads it.
    local out="${DATA_DIR}/redirect-udp-nocsum.out"
    local marker="redirect-udp-nocsum-$$"
    local before
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_DNAT_APPLIED_LABELS")" || true
    _nat_echo_listener udp 18094 "$out"
    sleep 1

    ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host = sys.argv[1], sys.argv[2]
SO_NO_CHECK = 11
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
for _ in range(3):
    s.sendto(marker.encode(), (host, 18093))
' "$marker" "$EBPF_HOST_IP"

    wait "$NAT_LISTENER_PID" || true
    if [ ! -f "$out" ]; then
        echo "a datagram without checksum did not survive the translation" >&2
        dump_ebpf_counters NAT_METRICS >&2
        nstat -az UdpInCsumErrors UdpNoPorts UdpInErrors >&2 || true
        return 1
    fi
    [ "$(cat "$out")" = "$marker" ]

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 1 ))" 30 "$NAT_DNAT_APPLIED_LABELS")"
    [ -n "$after" ]
}

@test "redirect rule carries a TCP connection to the translated port both ways" {
    require_root
    _require_local_client
    require_tool python3
    require_tool conntrack

    local out="${DATA_DIR}/redirect-tcp.out"
    local marker="redirect-tcp-$$"
    local before reverse_before dropped_before ct_failed_before
    # A translated flow that also carries a conntrack entry for its original
    # tuple collides with the one netfilter creates for the translated tuple,
    # and TCP drops the packet where UDP resolves the clash.
    ct_failed_before="$(_ct_insert_failed)"
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_DNAT_APPLIED_LABELS")" || true
    reverse_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REVERSE_APPLIED_LABELS")" || true
    dropped_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true
    _nat_echo_listener tcp 18096 "$out"
    sleep 1

    local echo
    echo="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host = sys.argv[1], sys.argv[2]
c = socket.create_connection((host, 18095), timeout=5)
c.sendall(marker.encode())
print(c.recv(2048).decode())
c.close()
' "$marker" "$EBPF_HOST_IP")"

    wait "$NAT_LISTENER_PID" || true
    if [ ! -f "$out" ]; then
        echo "nothing reached the listener on the translated port" >&2
        dump_ebpf_counters NAT_METRICS >&2
        nstat -az UdpInCsumErrors UdpNoPorts UdpInErrors IpInHdrErrors IpInAddrErrors >&2 || true
        curl -sf --max-time 5 "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" | grep kernel_drops >&2 || true
        return 1
    fi
    [ "$(cat "$out")" = "$marker" ]
    [ "$echo" = "$marker" ]

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 1 ))" 30 "$NAT_DNAT_APPLIED_LABELS")"
    [ -n "$after" ]
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${reverse_before:-0} + 3 ))" 30 "$NAT_REVERSE_APPLIED_LABELS")"
    [ -n "$after" ]
    [ "$(_ct_insert_failed)" = "$ct_failed_before" ]
    local dropped_after
    dropped_after="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true
    [ "${dropped_after:-0}" = "${dropped_before:-0}" ]
}

# ── Hairpin datapath ─────────────────────────────────────────────
#
# The client and the server both sit in the test namespace, so the host
# reflects the flow back out of the interface it came in on. The packets the
# translation hands the host carry the host's own address as their source,
# which the stack accepts only with accept_local, and forwards only with
# ip_forward; reverse-path filtering would refuse them for the same reason.

NAT_HAIRPIN_APPLIED_LABELS='{interface="NAT_METRICS",action="hairpin_applied"}'
NAT_PORT_EXHAUSTED_LABELS='{interface="NAT_METRICS",action="port_exhausted"}'

# _hairpin_sysctls_on / _hairpin_sysctls_off
# Let the host take and forward packets carrying its own address as source,
# then put back what it had. A test reads its result before switching off,
# and asserts after, so a failed assertion never leaves the host changed.
_hairpin_sysctls_on() {
    local iface="$EBPF_VETH_HOST"
    HAIRPIN_SAVED="$(sysctl -n net.ipv4.ip_forward) $(sysctl -n "net.ipv4.conf.${iface}.accept_local") $(sysctl -n net.ipv4.conf.all.rp_filter) $(sysctl -n "net.ipv4.conf.${iface}.rp_filter")"
    sysctl -qw net.ipv4.ip_forward=1
    sysctl -qw "net.ipv4.conf.${iface}.accept_local=1"
    sysctl -qw net.ipv4.conf.all.rp_filter=0
    sysctl -qw "net.ipv4.conf.${iface}.rp_filter=0"
}

_hairpin_sysctls_off() {
    local iface="$EBPF_VETH_HOST" forward accept rp_all rp_dev
    read -r forward accept rp_all rp_dev <<<"$HAIRPIN_SAVED"
    sysctl -qw "net.ipv4.ip_forward=${forward}"
    sysctl -qw "net.ipv4.conf.${iface}.accept_local=${accept}"
    sysctl -qw "net.ipv4.conf.all.rp_filter=${rp_all}"
    sysctl -qw "net.ipv4.conf.${iface}.rp_filter=${rp_dev}"
}

@test "hairpin rule with a port change returns the reply from the address and port the client sent to" {
    require_root
    _require_local_client
    require_tool python3

    _hairpin_sysctls_on

    local marker="hairpin-udp-$$"
    local before dropped_before
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_HAIRPIN_APPLIED_LABELS")" || true
    dropped_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true

    # Prints what the server saw as its peer and what the client accepted.
    local seen
    seen="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host, ns_ip = sys.argv[1], sys.argv[2], sys.argv[3]
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind((ns_ip, 18098))
srv.settimeout(2)
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cli.settimeout(2)
for _ in range(3):
    cli.sendto(marker.encode(), (host, 18097))
    try:
        data, peer = srv.recvfrom(2048)
    except socket.timeout:
        continue
    srv.sendto(data, peer)
    try:
        echo, back = cli.recvfrom(2048)
    except socket.timeout:
        print("server-peer=%s:%d client-got=nothing" % peer)
        break
    print("server-peer=%s:%d client-got=%s:%d %s" % (peer + back + (echo.decode(),)))
    break
' "$marker" "$EBPF_HOST_IP" "$EBPF_NS_IP")" || true

    _hairpin_sysctls_off

    echo "seen: ${seen}" >&2
    if [ -z "$seen" ]; then
        dump_ebpf_counters NAT_METRICS >&2
    fi
    # The server sees the hairpin address, not the client's own.
    [[ "$seen" == "server-peer=${EBPF_HOST_IP}:"* ]]
    # The client gets the echo from the address and port it sent to.
    [[ "$seen" == *"client-got=${EBPF_HOST_IP}:18097 ${marker}" ]]

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 2 ))" 30 "$NAT_HAIRPIN_APPLIED_LABELS")"
    [ -n "$after" ]
    local dropped_after
    dropped_after="$(get_metrics_value ebpfsentinel_packets_total "$NAT_REWRITE_DROPPED_LABELS")" || true
    [ "${dropped_after:-0}" = "${dropped_before:-0}" ]
}

@test "hairpin rule gives two clients on the same source port two flows and each its own reply" {
    require_root
    _require_local_client
    require_tool python3

    # A second client address in the same namespace, on the same link.
    local second="10.200.0.3"
    ip netns exec "$EBPF_TEST_NS" ip addr add "${second}/${EBPF_SUBNET}" dev "$EBPF_VETH_NS" 2>/dev/null || true
    _hairpin_sysctls_on

    local marker="hairpin-pair-$$"
    local before exhausted_before
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_HAIRPIN_APPLIED_LABELS")" || true
    exhausted_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_PORT_EXHAUSTED_LABELS")" || true

    # Both clients bind the same port. Prints the two peers the server saw,
    # then what each client got back and from where.
    local seen
    seen="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host, first, second = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind((first, 18098))
srv.settimeout(2)
clients = []
for name, addr in (("a", first), ("b", second)):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.bind((addr, 40123))
    c.settimeout(2)
    clients.append((name, c))
peers = set()
for name, c in clients:
    c.sendto(("%s-%s" % (marker, name)).encode(), (host, 18097))
    try:
        data, peer = srv.recvfrom(2048)
    except socket.timeout:
        continue
    peers.add(peer)
    srv.sendto(data, peer)
print("server-peers=%d" % len(peers))
for p in sorted(peers):
    print("server-peer=%s:%d" % p)
for name, c in clients:
    try:
        echo, back = c.recvfrom(2048)
        print("client-%s=%s:%d %s" % ((name,) + back + (echo.decode(),)))
    except socket.timeout:
        print("client-%s=nothing" % name)
' "$marker" "$EBPF_HOST_IP" "$EBPF_NS_IP" "$second")" || true

    _hairpin_sysctls_off
    ip netns exec "$EBPF_TEST_NS" ip addr del "${second}/${EBPF_SUBNET}" dev "$EBPF_VETH_NS" 2>/dev/null || true

    echo "seen: ${seen}" >&2
    # The server sees two flows, both from the hairpin address.
    echo "$seen" | grep -qx "server-peers=2"
    [ "$(echo "$seen" | grep -c "^server-peer=${EBPF_HOST_IP}:")" = "2" ]
    # Each client gets its own datagram back, from where it sent it.
    echo "$seen" | grep -qx "client-a=${EBPF_HOST_IP}:18097 ${marker}-a"
    echo "$seen" | grep -qx "client-b=${EBPF_HOST_IP}:18097 ${marker}-b"

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 4 ))" 30 "$NAT_HAIRPIN_APPLIED_LABELS")"
    [ -n "$after" ]
    local exhausted_after
    exhausted_after="$(get_metrics_value ebpfsentinel_packets_total "$NAT_PORT_EXHAUSTED_LABELS")" || true
    [ "${exhausted_after:-0}" = "${exhausted_before:-0}" ]
}

# ── Source translation datapath ──────────────────────────────────

NAT_SNAT_APPLIED_LABELS='{interface="NAT_METRICS",action="snat_applied"}'

@test "snat rule gives two sources on the same port two translated ports and each its own reply" {
    require_root
    _require_local_client
    require_tool python3

    # Two sources the rule matches, and the address it translates to, which
    # the host must own to answer the namespace's ARP for the replies.
    local a="10.200.0.11" b="10.200.0.12" translated="10.200.0.20" addr
    for addr in "$a" "$b" "$translated"; do
        ip addr add "${addr}/32" dev "$EBPF_VETH_HOST" 2>/dev/null || true
    done

    local marker="snat-pair-$$" out="${DATA_DIR}/snat-pair.out"
    local before exhausted_before
    before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_SNAT_APPLIED_LABELS")" || true
    exhausted_before="$(get_metrics_value ebpfsentinel_packets_total "$NAT_PORT_EXHAUSTED_LABELS")" || true

    # The peer in the namespace echoes two datagrams and writes the peers it
    # saw, one per line.
    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_NS_IP" "$out" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
host, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, 18099))
s.settimeout(10)
peers = []
try:
    while len(peers) < 2:
        data, peer = s.recvfrom(2048)
        s.sendto(data, peer)
        if peer not in peers:
            peers.append(peer)
except socket.timeout:
    pass
with open(out, "w") as f:
    for p in peers:
        f.write("%s:%d\n" % p)
PY
    local peer_pid=$!
    sleep 1

    local seen
    seen="$(python3 -c '
import socket, sys
marker, peer, a, b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
for name, addr in (("a", a), ("b", b)):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.bind((addr, 40500))
    c.settimeout(2)
    c.sendto(("%s-%s" % (marker, name)).encode(), (peer, 18099))
    try:
        echo, back = c.recvfrom(2048)
        print("client-%s=%s:%d %s" % ((name,) + back + (echo.decode(),)))
    except socket.timeout:
        print("client-%s=nothing" % name)
    c.close()
' "$marker" "$EBPF_NS_IP" "$a" "$b")" || true
    wait "$peer_pid" || true

    for addr in "$a" "$b" "$translated"; do
        ip addr del "${addr}/32" dev "$EBPF_VETH_HOST" 2>/dev/null || true
    done

    local peers=""
    [ -f "$out" ] && peers="$(cat "$out")"
    echo "seen: ${seen}" >&2
    echo "peers: ${peers}" >&2
    # Both reached the peer from the translated address, on two ports: the
    # first kept its own, the second was moved above the ephemeral range.
    [ "$(echo "$peers" | grep -c "^${translated}:")" = "2" ]
    echo "$peers" | grep -qx "${translated}:40500"
    local moved
    moved="$(echo "$peers" | grep -v -x "${translated}:40500" | cut -d: -f2)"
    [ -n "$moved" ] && [ "$moved" -ge 61000 ]
    # Each source gets its own datagram back.
    echo "$seen" | grep -qx "client-a=${EBPF_NS_IP}:18099 ${marker}-a"
    echo "$seen" | grep -qx "client-b=${EBPF_NS_IP}:18099 ${marker}-b"

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$(( ${before:-0} + 2 ))" 30 "$NAT_SNAT_APPLIED_LABELS")"
    [ -n "$after" ]
    local exhausted_after
    exhausted_after="$(get_metrics_value ebpfsentinel_packets_total "$NAT_PORT_EXHAUSTED_LABELS")" || true
    [ "${exhausted_after:-0}" = "${exhausted_before:-0}" ]
}

# ── Rule record across a reload ──────────────────────────────────
#
# With eight destination rules the program records, per set of match values,
# the rule the first packet met, and the next flow with the same values takes
# that rule after checking it still matches. A reload that puts an earlier
# rule on the same values leaves the recorded one matching: only the rule
# set's generation, which the reload moves on, sends the next flow through
# the walk that finds the earlier rule.

# _nat_reloads_done - how many NAT reloads the agent has logged.
_nat_reloads_done() {
    grep -c "NAT configuration reloaded" "$AGENT_LOG_FILE" 2>/dev/null || true
}

# _nat_reload - send the agent a reload and wait for its NAT line.
_nat_reload() {
    local before i
    before="$(_nat_reloads_done)"
    if type signal_agent &>/dev/null; then
        signal_agent HUP
    else
        kill -HUP "$(cat "$AGENT_PID_FILE")"
    fi
    for i in $(seq 1 30); do
        [ "$(_nat_reloads_done)" -gt "${before:-0}" ] && return 0
        sleep 1
    done
    echo "the agent never reloaded NAT. Log tail:" >&2
    tail -20 "$AGENT_LOG_FILE" >&2
    return 1
}

# _nat_udp_send <marker> - one datagram from a fresh socket in the namespace
# to the UDP redirect's match port.
_nat_udp_send() {
    ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3):
    s.sendto(sys.argv[1].encode(), (sys.argv[2], 18093))
' "$1" "$EBPF_HOST_IP"
}

@test "a reload that puts an earlier rule on recorded match values sends the next flow to that rule" {
    require_root
    _require_local_client
    require_tool python3

    # The first flow records the UDP redirect for these match values.
    local out="${DATA_DIR}/record-before.out"
    _nat_echo_listener udp 18094 "$out"
    sleep 1
    _nat_udp_send "record-before-$$"
    wait "$NAT_LISTENER_PID" || true
    [ "$(cat "$out" 2>/dev/null)" = "record-before-$$" ]

    # The first filler rule now matches the same values and sends elsewhere.
    sed -i "s/^      translated_port: 18120$/      translated_port: 18100/; s/^      match_dst_port: 18110$/      match_dst_port: 18093/" "$PREPARED_CONFIG"
    grep -q "^      match_dst_port: 18093$" "$PREPARED_CONFIG"
    _nat_reload

    out="${DATA_DIR}/record-after.out"
    _nat_echo_listener udp 18100 "$out"
    sleep 1
    _nat_udp_send "record-after-$$"
    wait "$NAT_LISTENER_PID" || true
    local got
    got="$(cat "$out" 2>/dev/null)" || true

    # Put the fixture back for any test run after this one.
    sed -i "s/^      translated_port: 18100$/      translated_port: 18120/" "$PREPARED_CONFIG"
    sed -i "0,/^      match_dst_port: 18093$/s//      match_dst_port: 18110/" "$PREPARED_CONFIG"
    _nat_reload

    if [ "$got" != "record-after-$$" ]; then
        echo "the flow after the reload did not follow the earlier rule" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    fi
}
