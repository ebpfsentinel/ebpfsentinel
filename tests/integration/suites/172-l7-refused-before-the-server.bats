#!/usr/bin/env bats
# 172-l7-refused-before-the-server.bats - an L7 deny the first segment shows is
# refused in the kernel, before the request reaches the server.
#
# The server is a responder that appends every request line it reads to a log
# and answers at the end of the headers, so what reached it is read from the
# log rather than inferred from the client's side:
#
#   * a denied HTTP/1.1 path and a denied TLS server name are answered with a
#     reset, never reach the log, are counted refused by the classifier, and
#     raise their rule's alert marked refused_before_server;
#   * a denied request split over two segments is left to the agent: the
#     classifier counts it unread (segmented), the server logs it, and the
#     agent's refusal, made once the reassembler holds the whole request, is
#     marked refused_after_request;
#   * a denied request carried in the SYN itself (TCP Fast Open) is left to
#     the agent: the server reads it and the agent's refusal is marked
#     refused_after_request;
#   * a cleartext HTTP/2 preface is counted unread (not_http1_tls) and reaches
#     the server;
#   * an allowed request is answered;
#   * a new connection reusing the addresses and ports of a refused one is
#     still refused, its SYN shot;
#   * a connection streaming past its capture budget has its later segments
#     counted l7_over_budget instead of captured, and a refusal on another
#     connection still lands;
#   * the API and `l7 list` say which rules are enforced before the server.
#
# The responder runs beside the agent and writes its log there, so the suite
# runs on the one-machine lane.

load '../lib/helpers'
load '../lib/ebpf_helpers'
load '../lib/wire_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool curl
    require_tool jq
    require_tool ncat
    require_tool python3
    require_tool openssl
    require_tool nstat

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-l7-edge-$$"
    mkdir -p "${DATA_DIR}"
    export EBPFSENTINEL_REQUEST_LOG="${DATA_DIR}/requests.log"
    : >"${EBPFSENTINEL_REQUEST_LOG}"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-l7-before-server.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }

    # TCP Fast Open without a cookie: the attacking namespace puts data in its
    # SYN, the agent's side takes it on every listener. The kernel grants a
    # listener its Fast Open queue when it starts listening, so this comes
    # before the listeners; teardown_file gives the host its value back, the
    # attacking namespace goes with it.
    # A SYN answered with a cookie is never a Fast Open one, and a suite run
    # before with SYN protection on leaves the host in always-on cookie mode
    # (2): this file runs in mode 1, the kernel's default.
    EBPFSENTINEL_HOST_TFO="$(sysctl -n net.ipv4.tcp_fastopen)"
    EBPFSENTINEL_HOST_SYNCOOKIES="$(sysctl -n net.ipv4.tcp_syncookies)"
    export EBPFSENTINEL_HOST_TFO EBPFSENTINEL_HOST_SYNCOOKIES
    sysctl -qw net.ipv4.tcp_syncookies=1
    # 1538 = 0x602: server on, no cookie required, every listener.
    # 5 = 0x5: client on, no cookie required.
    sysctl -qw net.ipv4.tcp_fastopen=1538
    ip netns exec "${EBPF_TEST_NS}" sysctl -qw net.ipv4.tcp_fastopen=5

    # Both listeners belong to the file: one started inside a test records its
    # process in that test's shell, which teardown_file never sees, and the
    # orphan holds the run open.
    wire_start_listener 8888 "${FIXTURE_DIR}/l7-logging-http-responder.sh"
    wire_start_listener 8443
}

teardown_file() {
    wire_stop_listeners 2>/dev/null || true
    [ -z "${EBPFSENTINEL_HOST_TFO:-}" ] ||
        sysctl -qw net.ipv4.tcp_fastopen="${EBPFSENTINEL_HOST_TFO}" 2>/dev/null || true
    [ -z "${EBPFSENTINEL_HOST_SYNCOOKIES:-}" ] ||
        sysctl -qw net.ipv4.tcp_syncookies="${EBPFSENTINEL_HOST_SYNCOOKIES}" 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-l7-edge-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _exchange <port> <first> [rest] - one connection from the attacking side,
# writing <first>, then <rest> as a second segment a moment later. Prints
# "answered", "closed" (an orderly end with no answer), "reset" or "silent".
_exchange() {
    wire_client timeout 12 python3 -c '
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
first, rest = sys.argv[3].encode(), sys.argv[4].encode()
s = socket.create_connection((host, port), timeout=4)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
try:
    s.sendall(first)
    if rest:
        time.sleep(0.5)
        s.sendall(rest)
    print("answered" if s.recv(4096) else "closed")
except ConnectionResetError:
    print("reset")
except socket.timeout:
    print("silent")
' "${EBPF_HOST_IP}" "$1" "$2" "${3:-}" 2>/dev/null || echo "error"
}

# _edge_verdict <verdict> / _edge_unread <reason> - the classifier's counters.
_edge_verdict() {
    local value
    value="$(get_metrics_value ebpfsentinel_l7_edge_verdicts_total "{verdict=\"$1\"}")" || true
    echo "${value:-0}"
}

_edge_unread() {
    local value
    value="$(get_metrics_value ebpfsentinel_l7_edge_unread_total "{reason=\"$1\"}")" || true
    echo "${value:-0}"
}

# _wait_above <reader> <label> <before> - poll a counter until it passes
# <before>, for up to fifteen seconds; prints the last value read.
_wait_above() {
    local reader="$1" label="$2" before="$3" value i
    for i in $(seq 1 15); do
        value="$("${reader}" "${label}")"
        [ "${value%.*}" -gt "${before%.*}" ] && break
        sleep 1
    done
    echo "${value}"
}

_logged() {
    grep -qF "$1" "${EBPFSENTINEL_REQUEST_LOG}"
}

@test "the API and l7 list say the denies are enforced before the server and the allow after the request" {
    local body
    body="$(api_get /api/v1/firewall/l7-rules)"
    local rules
    rules="$(echo "${body}" | jq 'if type == "array" then . else .rules end')"
    for id in l7-edge-deny-admin l7-edge-deny-private l7-edge-deny-malware-sni; do
        [ "$(echo "${rules}" | jq -r --arg id "${id}" '.[] | select(.id == $id) | .enforced_at')" = "before_server" ] || {
            echo "${id} is not enforced before the server: ${rules}" >&2
            return 1
        }
    done
    [ "$(echo "${rules}" | jq -r '.[] | select(.id == "l7-edge-allow-api") | .enforced_at')" = "after_request" ]

    local listed
    listed="$(EBPFSENTINEL_HOST=127.0.0.1 EBPFSENTINEL_PORT="${AGENT_HTTP_PORT}" \
        "${EBPFSENTINEL_AGENT_BIN}" l7 list -o json)"
    [ "$(echo "${listed}" | jq -r '.[] | select(.id == "l7-edge-deny-admin") | .enforced_at')" = "before_server" ]
    [ "$(echo "${listed}" | jq -r '.[] | select(.id == "l7-edge-allow-api") | .enforced_at')" = "after_request" ]
}

@test "an allowed request reaches the server and is answered" {
    local outcome
    outcome="$(_exchange 8888 $'GET /api/health HTTP/1.1\r\nHost: testhost\r\n\r\n')"
    [ "${outcome}" = "answered" ] || {
        echo "GET /api/health was not answered: ${outcome}" >&2
        return 1
    }
    _logged "GET /api/health"
}

@test "a denied path is reset before the server reads it and its alert says so" {
    local before
    before="$(_edge_verdict refused)"

    local outcome
    outcome="$(_exchange 8888 $'GET /admin HTTP/1.1\r\nHost: testhost\r\n\r\n')"
    [ "${outcome}" = "reset" ] || {
        echo "GET /admin was not reset: ${outcome}" >&2
        return 1
    }

    local after
    after="$(_wait_above _edge_verdict refused "${before}")"
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "the classifier counted no refusal: ${before} -> ${after}" >&2
        scrape_metrics | grep l7_edge >&2 || true
        return 1
    }

    wait_for_alert \
        '.[] | select(.rule_id == "l7-edge-deny-admin" and .mitigation_status == "refused_before_server")' \
        15 1 >/dev/null || {
        echo "no l7-edge-deny-admin alert marked refused_before_server" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }

    # The alert is raised from the copy of the segment the kernel shot: by
    # then the server would have logged it, had it reached it.
    if _logged "GET /admin"; then
        echo "the server read the refused request:" >&2
        cat "${EBPFSENTINEL_REQUEST_LOG}" >&2
        return 1
    fi
}

@test "a denied server name is reset before the server reads the hello" {
    local before
    before="$(_edge_verdict refused)"

    local out
    out="$(wire_client timeout 5 openssl s_client \
        -connect "${EBPF_HOST_IP}:8443" -servername bad.malware.com -groups X25519 \
        </dev/null 2>&1)" || true

    local after
    after="$(_wait_above _edge_verdict refused "${before}")"
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "the classifier counted no refusal for the hello: ${before} -> ${after}" >&2
        echo "${out}" >&2
        return 1
    }

    wait_for_alert \
        '.[] | select(.rule_id == "l7-edge-deny-malware-sni" and .mitigation_status == "refused_before_server")' \
        15 1 >/dev/null || {
        echo "no l7-edge-deny-malware-sni alert marked refused_before_server" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }
}

@test "a denied request split over two segments reaches the server and is refused after it" {
    local before
    before="$(_edge_unread segmented)"

    _exchange 8888 $'GET /pri' $'vate HTTP/1.1\r\nHost: testhost\r\n\r\n' >/dev/null

    local after
    after="$(_wait_above _edge_unread segmented "${before}")"
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "the first segment was not counted unread (segmented): ${before} -> ${after}" >&2
        scrape_metrics | grep l7_edge >&2 || true
        return 1
    }

    wait_for_alert \
        '.[] | select(.rule_id == "l7-edge-deny-private" and .mitigation_status == "refused_after_request")' \
        15 1 >/dev/null || {
        echo "no l7-edge-deny-private alert marked refused_after_request" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }
    _logged "GET /private"
}

# _tfo_passive - the server side's count of connections opened by a SYN
# carrying data, in the agent host's namespace where the responder listens.
_tfo_passive() {
    local value
    value="$(nstat -az TcpExtTCPFastOpenPassive 2>/dev/null | awk '/TcpExtTCPFastOpenPassive/ {print $2}')"
    echo "${value:-0}"
}

@test "a denied request carried in the SYN reaches the server and is refused after it" {
    local opened refused
    opened="$(_tfo_passive)"
    refused="$(_edge_verdict refused)"
    local outcome
    outcome="$(wire_client timeout 12 python3 -c '
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(4)
try:
    s.sendto(sys.argv[3].encode(), socket.MSG_FASTOPEN, (host, port))
    print("answered" if s.recv(4096) else "closed")
except ConnectionResetError:
    print("reset")
except socket.timeout:
    print("silent")
' "${EBPF_HOST_IP}" 8888 $'GET /admin/fast-open HTTP/1.1\r\nHost: testhost\r\n\r\n' 2>/dev/null || echo "error")"

    [ "$(_tfo_passive)" -gt "${opened}" ] || {
        echo "the server opened no connection from a SYN carrying data (${outcome})" >&2
        return 1
    }
    _logged "GET /admin/fast-open" || {
        echo "the request carried in the SYN did not reach the server: ${outcome}" >&2
        cat "${EBPFSENTINEL_REQUEST_LOG}" >&2
        return 1
    }
    wait_for_alert \
        '.[] | select(.rule_id == "l7-edge-deny-admin" and .mitigation_status == "refused_after_request")' \
        15 1 >/dev/null || {
        echo "no l7-edge-deny-admin alert marked refused_after_request" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }
    [ "$(_edge_verdict refused)" = "${refused}" ] || {
        echo "the classifier counted a refusal for a request it never read" >&2
        return 1
    }
}

@test "a cleartext HTTP/2 preface is counted unread and reaches the server" {
    local before
    before="$(_edge_unread not_http1_tls)"

    _exchange 8888 $'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' >/dev/null

    local after
    after="$(_wait_above _edge_unread not_http1_tls "${before}")"
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "the preface was not counted unread (not_http1_tls): ${before} -> ${after}" >&2
        return 1
    }
    _logged "PRI * HTTP/2.0"
}

# _exchange_from <source-port> <request> - one connection from a fixed
# source port, so a second one can reuse the exact addresses and ports of a
# refused one. Prints what _exchange prints.
_exchange_from() {
    wire_client timeout 12 python3 -c '
import socket, sys
host, port, sport = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(4)
try:
    s.bind(("", sport))
    s.connect((host, port))
    s.sendall(sys.argv[4].encode())
    print("answered" if s.recv(4096) else "closed")
except ConnectionResetError:
    print("reset")
except socket.timeout:
    print("silent")
' "${EBPF_HOST_IP}" "$1" "$2" "$3" 2>/dev/null || echo "error"
}

@test "a new connection on the addresses and ports of a refused one stays refused" {
    local sport=47123

    local outcome
    outcome="$(_exchange_from 8888 "${sport}" $'GET /admin HTTP/1.1\r\nHost: testhost\r\n\r\n')"
    [ "${outcome}" = "reset" ] || {
        echo "GET /admin from port ${sport} was not reset: ${outcome}" >&2
        return 1
    }

    # The refused connection may still be open at the server, so its SYN is
    # shot too: an allowed request on the same tuple never reaches the server.
    outcome="$(_exchange_from 8888 "${sport}" $'GET /api/reused-tuple HTTP/1.1\r\nHost: testhost\r\n\r\n')"
    [ "${outcome}" != "answered" ] || {
        echo "a connection reusing a refused tuple was answered" >&2
        return 1
    }
    if _logged "GET /api/reused-tuple"; then
        echo "the server read a request sent on a refused tuple:" >&2
        cat "${EBPFSENTINEL_REQUEST_LOG}" >&2
        return 1
    fi

    # Another source port is a connection of its own and is answered.
    outcome="$(_exchange 8888 $'GET /api/other-tuple HTTP/1.1\r\nHost: testhost\r\n\r\n')"
    [ "${outcome}" = "answered" ] || {
        echo "a request from another source port was not answered: ${outcome}" >&2
        return 1
    }
}

@test "a connection streaming past its capture budget stops being captured and a refusal still lands" {
    wait_for_ebpf_counters IDS_METRICS 25
    local before
    before="$(ebpf_counter IDS_METRICS l7_over_budget)"
    before="${before:-0}"

    # One allowed request carrying about 1 MiB of header lines: the server
    # reads every line, so the whole stream crosses the classifier, four times
    # the burst a connection direction may put on the capture ring.
    local outcome
    outcome="$(wire_client timeout 60 python3 -c '
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=30)
pad = b"X-Pad: " + b"a" * 1017 + b"\r\n"
try:
    s.sendall(b"GET /api/bulk HTTP/1.1\r\nHost: testhost\r\n" + pad * 1024 + b"\r\n")
    print("answered" if s.recv(4096) else "closed")
except ConnectionResetError:
    print("reset")
except socket.timeout:
    print("silent")
' "${EBPF_HOST_IP}" 8888 2>/dev/null || echo "error")"
    [ "${outcome}" = "answered" ] || {
        echo "the bulk request was not answered: ${outcome}" >&2
        return 1
    }

    local after
    after="$(ebpf_counter_above IDS_METRICS l7_over_budget "${before%.*}" 25)"
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "no segment of the bulk request was held to its budget: ${before} -> ${after}" >&2
        dump_ebpf_counters IDS_METRICS >&2
        return 1
    }

    # The budget is per connection and a refusal rides the alert ring, so a
    # denied path on a new connection is reset and raises its alert as before.
    local refused_before
    refused_before="$(_edge_verdict refused)"
    outcome="$(_exchange 8888 $'GET /admin HTTP/1.1\r\nHost: after-bulk\r\n\r\n')"
    [ "${outcome}" = "reset" ] || {
        echo "GET /admin after the bulk request was not reset: ${outcome}" >&2
        return 1
    }
    local refused_after
    refused_after="$(_wait_above _edge_verdict refused "${refused_before}")"
    [ "${refused_after%.*}" -gt "${refused_before%.*}" ] || {
        echo "the refusal after the bulk request was not counted: ${refused_before} -> ${refused_after}" >&2
        return 1
    }
}
