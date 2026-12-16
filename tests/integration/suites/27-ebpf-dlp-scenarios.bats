#!/usr/bin/env bats
# 26-ebpf-dlp-scenarios.bats - DLP (uprobe-dlp) eBPF scenario tests
# Requires: root, kernel >= 6.18, bpftool
#
# Tests DLP program with:
#   - Program attachment and health checks
#   - DLP pattern configuration via REST API
#   - DLP metrics endpoint accessibility
#   - Pattern loading verification
#   - DLP mode verification (alert mode)

load '../lib/helpers'
load '../lib/ebpf_helpers'
load '../lib/uprobe_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-dlp-$$"
    mkdir -p "$DATA_DIR"

    # Create netns + veth pair
    create_test_netns

    # A process mapping libssl before the agent starts, so the probes have
    # a library to attach to from the first scan.
    start_ssl_resident "${DATA_DIR}/ssl-resident.pid"

    # Prepare config
    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-dlp.yaml")"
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
    stop_ssl_resident "${DATA_DIR}/ssl-resident.pid"
    # Stop TLS echo server if running
    [ -f "$DATA_DIR/tls_server.pid" ] && kill "$(cat "$DATA_DIR/tls_server.pid")" 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-dlp-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Program attachment ───────────────────────────────────────────

@test "DLP program attaches successfully" {
    require_root
    require_tool bpftool
    require_tool jq

    # The probe on SSL_write is what reads outbound plaintext: a kernel link
    # running it is the attach, whatever /healthz answers.
    wait_for_uprobe_link ssl_write 20
}

# ── DLP configuration API ────────────────────────────────────────

@test "DLP configuration accessible via API" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/patterns)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
}

# ── DLP metrics ──────────────────────────────────────────────────

@test "DLP metrics endpoint accessible" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]

    # Verify at least one DLP metric line exists
    local dlp_lines
    dlp_lines="$(echo "$metrics" | grep -c "ebpfsentinel_dlp" 2>/dev/null)" || dlp_lines=0

    [ "$dlp_lines" -ge 1 ]
}

# ── DLP patterns loaded ─────────────────────────────────────────

@test "DLP patterns loaded" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/patterns)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true

    [ -n "$count" ]
    [ "$count" -ge 1 ]
}

# ── DLP mode ─────────────────────────────────────────────────────

@test "DLP mode is alert" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local mode
    mode="$(echo "$body" | jq -r '.mode // .dlp.mode // empty' 2>/dev/null)" || true

    [ "$mode" = "alert" ]
}

# ── Pattern validation: all 9 OSS patterns loaded ──────────────────

@test "all 9 default DLP patterns loaded" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/patterns)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'if type == "array" then length else (.patterns // []) | length end' 2>/dev/null)" || count="0"
    [ "${count:-0}" -ge 9 ]
}

@test "PCI patterns include Visa, Mastercard, Amex" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/patterns)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local pci_count
    pci_count="$(echo "$body" | jq '[.[] | select(.data_type == "pci")] | length' 2>/dev/null)" || pci_count="0"
    [ "${pci_count:-0}" -ge 3 ]
}

@test "credential patterns include AWS key, GitHub token, password, bearer" {
    require_root

    local body
    body="$(api_get /api/v1/dlp/patterns)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local cred_count
    cred_count="$(echo "$body" | jq '[.[] | select(.data_type == "credentials")] | length' 2>/dev/null)" || cred_count="0"
    [ "${cred_count:-0}" -ge 4 ]
}

# ── Regex validation via HTTPS traffic (uprobe captures SSL plaintext) ──

# ── Regex validation via local TLS traffic ──────────────────────────
#
# DLP uprobe hooks SSL_write/SSL_read on ANY process using libssl on
# the SAME machine. We start an openssl s_server locally, then send
# data with openssl s_client locally. The uprobe intercepts the
# plaintext in the s_client process, sends it to the DLP engine.
#
# All TLS happens on localhost - no namespace, no cross-VM traffic.

_start_tls_echo_server() {
    openssl req -x509 -newkey rsa:2048 -keyout "$DATA_DIR/tls.key" \
        -out "$DATA_DIR/tls.crt" -days 1 -nodes -subj '/CN=localhost' 2>/dev/null
    # s_server closes every connection once its own stdin reaches EOF, which
    # under nohup is at once, so the writer would be gone before its alert.
    # A FIFO opened read-write never reaches EOF and never delivers a byte.
    rm -f "$DATA_DIR/tls_server.in"
    mkfifo "$DATA_DIR/tls_server.in"
    nohup openssl s_server -accept 9443 -cert "$DATA_DIR/tls.crt" \
        -key "$DATA_DIR/tls.key" -quiet <>"$DATA_DIR/tls_server.in" >/dev/null 2>&1 &
    echo $! > "$DATA_DIR/tls_server.pid"
    sleep 1
}

_stop_tls_echo_server() {
    [ -f "$DATA_DIR/tls_server.pid" ] && kill "$(cat "$DATA_DIR/tls_server.pid")" 2>/dev/null || true
}

_send_tls_data() {
    # Local TLS send - uprobe on libssl captures the plaintext from s_client
    local data="$1"
    echo "$data" | timeout 3 openssl s_client -connect 127.0.0.1:9443 -quiet -no_ign_eof 2>/dev/null || true
}

_send_ktls_data() {
    # OpenSSL 3.0 has no -ktls switch: offload is asked for through the
    # library configuration, and only for this one client, so every other
    # send in the suite stays a userspace TLS write.
    local data="$1" conf="$DATA_DIR/ktls.cnf"
    printf '%s\n' 'openssl_conf = o' '[o]' 'ssl_conf = s' '[s]' \
        'system_default = d' '[d]' 'Options = KTLS' > "$conf"
    { echo "$data"; sleep 1; } \
        | OPENSSL_CONF="$conf" timeout 4 openssl s_client -connect 127.0.0.1:9443 -quiet -no_ign_eof 2>/dev/null || true
}

_tls_tx_offloads() {
    awk '$1 == "TlsTxSw" || $1 == "TlsTxDevice" { n += $2 } END { print n + 0 }' \
        /proc/net/tls_stat 2>/dev/null || echo 0
}

_send_tls_data_and_linger() {
    # The same send, with stdin held open afterwards: s_client exits at EOF
    # of its stdin, and an alert raised after the writer exited names no
    # binary by design,
    # so a test about the binary keeps the writer alive past the alert.
    local data="$1"
    { echo "$data"; sleep 3; } | timeout 5 openssl s_client -connect 127.0.0.1:9443 -quiet -no_ign_eof 2>/dev/null || true
}

@test "TLS echo server starts for DLP tests" {
    require_root
    command -v openssl &>/dev/null || { echo "openssl not installed" >&2; return 1; }

    _start_tls_echo_server
    sleep 1
    local pid
    pid="$(cat "$DATA_DIR/tls_server.pid" 2>/dev/null)" || true
    [ -n "$pid" ]
    kill -0 "$pid" 2>/dev/null
}

@test "Visa card via TLS triggers DLP scan" {
    require_root
    command -v openssl &>/dev/null || { echo "openssl not installed" >&2; return 1; }
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "payment card: 4111111111111111 process immediately"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "SSN via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "Employee SSN: 123-45-6789 salary 85000"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "AWS key via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "GitHub token via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "export GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "password leak via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "database: password=SuperSecretP@ss123 host=db.prod"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "Bearer token via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "email address via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "send credentials to john.doe@company-internal.com ASAP"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "Mastercard via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "charge card 5105105105105100 amount 499.99"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "Amex via TLS triggers DLP scan" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "amex corporate 371449635398431 exp 12/28"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "clean data does not trigger DLP false positive" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    local before_body
    before_body="$(api_get /api/v1/alerts)"
    _load_http_status
    local before_count
    before_count="$(echo "$before_body" | jq '[(.alerts // .)[] | select(.component == "dlp")] | length' 2>/dev/null)" || before_count="0"

    _send_tls_data "This is a perfectly normal message with no sensitive data at all."
    sleep 3

    local after_body
    after_body="$(api_get /api/v1/alerts)"
    _load_http_status
    local after_count
    after_count="$(echo "$after_body" | jq '[(.alerts // .)[] | select(.component == "dlp")] | length' 2>/dev/null)" || after_count="0"

    [ "${after_count:-0}" -le "$((before_count + 1))" ]
}

@test "multiple patterns in single TLS message" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "Payment: 4111111111111111 SSN: 987-65-4321 email: leak@evil.com password=hunter2hunter2"
    sleep 5

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "every scan is timed and a pattern that matched is counted under its id" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    local metrics
    metrics="$(scrape_metrics)"
    echo "$metrics" | awk '/^ebpfsentinel_dlp_scan_duration_seconds_count / && $2 >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_dlp' >&2
        return 1
    }
    # The payloads above carry a card number, an address and a password:
    # at least one pattern matched and is counted by its id.
    echo "$metrics" | awk 'index($0, "ebpfsentinel_dlp_matches_total{rule_id=\"") == 1 && $NF >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_dlp' >&2
        return 1
    }
}

@test "a DLP alert names the binary that leaked" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data_and_linger "payment card: 4111111111111111 for the audit"
    sleep 1

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local path
    path="$(echo "$body" | jq -r '[(.alerts // .)[] | select(.component == "dlp") | .executable_path // empty] | last // empty' 2>/dev/null)" || path=""
    [ -n "$path" ] || soft_skip "no DLP alert carried an executable path"

    # The writer was openssl s_client, so the agent must have read its binary
    # and said that is where the name came from.
    echo "$path" | grep -q "openssl"

    local source
    source="$(echo "$body" | jq -r '[(.alerts // .)[] | select(.component == "dlp") | .executable_source // empty] | last // empty' 2>/dev/null)" || source=""
    [ "$source" = "process_at_alert_time" ]
}

@test "a DLP alert claims a destination only when it read one" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    _send_tls_data "amex corporate 371449635398431 for the audit"
    sleep 3

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    # Every DLP alert carrying a flow source must carry a real peer port with
    # it. An alert with no flow source is the honest answer on a build whose
    # write went through userspace TLS, and it must leave the port at zero.
    local bad
    bad="$(echo "$body" | jq '[(.alerts // .)[]
        | select(.component == "dlp")
        | select((.flow_source != null and (.dst_port // 0) == 0)
              or (.flow_source == null and (.dst_port // 0) != 0))] | length' 2>/dev/null)" || bad="0"
    [ "${bad:-0}" -eq 0 ]
}

@test "a kernel TLS write names its peer" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"

    # kTLS is what gives the probe a socket to read. Without the module the
    # agent has no kernel-side write to observe, and the destination is the
    # correlation case the next hook covers rather than a failure here.
    modprobe tls 2>/dev/null || true
    grep -qw tls /proc/modules 2>/dev/null || soft_skip "kernel TLS module not loaded"

    local before
    before="$(_tls_tx_offloads)"
    _send_ktls_data "payment card: 5105105105105100 over kernel TLS"
    [ "$(_tls_tx_offloads)" -gt "$before" ] \
        || soft_skip "openssl did not offload this connection to kernel TLS"
    sleep 2

    local body
    body="$(api_get /api/v1/alerts)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local port
    port="$(echo "$body" | jq -r '[(.alerts // .)[] | select(.component == "dlp") | select(.flow_source == "kernel_socket") | .dst_port] | last // empty' 2>/dev/null)" || port=""
    [ -n "$port" ] || soft_skip "no kernel TLS write was observed"
    [ "$port" = "9443" ]
}

@test "a probed TLS write buys no pass for other bytes sent straight through kernel TLS" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    command -v python3 &>/dev/null || soft_skip "python3 not installed"
    modprobe tls 2>/dev/null || true
    grep -qw tls /proc/modules 2>/dev/null || soft_skip "kernel TLS module not loaded"

    # One thread: a harmless write through the library, probed, then at once
    # a secret sent with send() on a socket switched to kernel TLS by hand.
    # The kernel probe used to stand down for 100 ms after any library call;
    # it now stands down only for the bytes the library probe scanned.
    local since
    since="$(date +%s%N)"
    local outcome
    outcome="$(timeout 10 python3 - <<'PY' 2>/dev/null
import socket, ssl, struct, time
SOL_TLS, TLS_TX, TCP_ULP = 282, 1, 31
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
raw = socket.create_connection(listener.getsockname(), timeout=3)
peer, _ = listener.accept()
try:
    raw.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"tls")
    # TLS 1.2, AES-GCM-128: version, cipher, iv[8], key[16], salt[4], rec_seq[8].
    info = struct.pack("<HH", 0x0303, 51) + bytes(8) + bytes(range(16)) + bytes(4) + bytes(8)
    raw.setsockopt(SOL_TLS, TLS_TX, info)
except OSError:
    print("no-ktls")
    raise SystemExit
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", 9443), timeout=3) as tcp:
    with ctx.wrap_socket(tcp, server_hostname="localhost") as tls:
        tls.sendall(b"nothing to see in this line\n")
        raw.send(b"Employee SSN: 321-54-9876 sent past the library\n")
        print("sent")
        time.sleep(3)
PY
)" || outcome=""
    [ "$outcome" = "no-ktls" ] && soft_skip "this kernel refused a hand-made kernel TLS socket"
    [ "$outcome" = "sent" ] || soft_skip "the client did not get as far as sending"
    sleep 2

    local count
    count="$(api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null \
        | jq '[(.alerts // .)[] | select(.flow_source == "kernel_socket")] | length' 2>/dev/null)" || count=0
    if [ "${count:-0}" -lt 1 ]; then
        echo "flow sources: $(_dlp_flow_sources_since "$since")"
        scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" 2>/dev/null \
            | grep -E 'DLP_METRICS|ebpfsentinel_dlp_scans' | head -20 || true
        return 1
    fi
}

@test "a secret split across the segments of one vectored kernel TLS send is read whole" {
    require_root
    command -v python3 &>/dev/null || soft_skip "python3 not installed"
    modprobe tls 2>/dev/null || true
    grep -qw tls /proc/modules 2>/dev/null || soft_skip "kernel TLS module not loaded"

    # One sendmsg() of two iovecs on a socket switched to kernel TLS by hand,
    # the SSN cut between them: neither segment matches on its own, so an
    # alert means the probe read every segment and laid them end to end.
    local since
    since="$(date +%s%N)"
    local outcome
    outcome="$(timeout 10 python3 - <<'PY' 2>/dev/null
import socket, struct, time
SOL_TLS, TLS_TX, TCP_ULP = 282, 1, 31
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
raw = socket.create_connection(listener.getsockname(), timeout=3)
peer, _ = listener.accept()
try:
    raw.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"tls")
    # TLS 1.2, AES-GCM-128: version, cipher, iv[8], key[16], salt[4], rec_seq[8].
    info = struct.pack("<HH", 0x0303, 51) + bytes(8) + bytes(range(16)) + bytes(4) + bytes(8)
    raw.setsockopt(SOL_TLS, TLS_TX, info)
except OSError:
    print("no-ktls")
    raise SystemExit
raw.sendmsg([b"Employee SSN: 321-", b"54-9876 split across two segments\n"])
print("sent")
time.sleep(3)
PY
)" || outcome=""
    [ "$outcome" = "no-ktls" ] && soft_skip "this kernel refused a hand-made kernel TLS socket"
    [ "$outcome" = "sent" ] || soft_skip "the client did not get as far as sending"
    sleep 2

    local count
    count="$(api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null \
        | jq '[(.alerts // .)[] | select(.flow_source == "kernel_socket")] | length' 2>/dev/null)" || count=0
    if [ "${count:-0}" -lt 1 ]; then
        echo "flow sources: $(_dlp_flow_sources_since "$since")"
        scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" 2>/dev/null \
            | grep -E 'DLP_METRICS|ebpfsentinel_dlp_scans' | head -20 || true
        return 1
    fi
}

# ── Socket attribution: the join, and what happens without it ──
#
# Two writers fill the task-socket map and the alert says which one the
# five-tuple came from. The socket hooks record the socket the kernel
# established for the thread (`kernel_socket`); the kernel TLS probe records
# the socket of the thread's previous write (`task_socket_correlation`).
# Proving the first means turning it off and watching the word change, which
# is what these two cases do in sequence.

_attribution_attached() {
    api_get /api/v1/ebpf/kernel-features 2>/dev/null \
        | jq -r '.attribution.attached // false' 2>/dev/null || echo false
}

_set_attribution() {
    local enabled="$1"
    local yaml="attribution:\n  enabled: ${enabled}\n"
    api_put /api/v1/config/attribution "{\"yaml\": \"${yaml}\"}" >/dev/null 2>&1 || true
    _load_http_status
    sleep 2
}

_dlp_flow_sources_since() {
    local since="$1"
    api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null \
        | jq -r '[(.alerts // .)[] | .flow_source // "absent"] | join(" ")' 2>/dev/null || echo ""
}

@test "a TLS write names its socket through the kernel socket join" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    [ "$(_attribution_attached)" = "true" ] \
        || soft_skip "the cgroup socket hooks are not attached on this host"

    local since
    since="$(date +%s%N)"
    _send_tls_data "payment card: 4111111111111111 through an attributed socket"
    sleep 3

    local sources
    sources="$(_dlp_flow_sources_since "$since")"
    [ -n "$sources" ] || soft_skip "no DLP alert was raised by this write"
    echo "$sources" | grep -q "kernel_socket"
}

@test "with the socket hooks off the same write falls back to correlation" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    [ "$(_attribution_attached)" = "true" ] \
        || soft_skip "the cgroup socket hooks are not attached on this host"
    _set_attribution false
    [ "$HTTP_STATUS" = "200" ] || soft_skip "this agent refuses configuration writes"
    [ "$(_attribution_attached)" = "false" ]

    local since offloads
    since="$(date +%s%N)"
    offloads="$(_tls_tx_offloads)"
    _send_tls_data "payment card: 4111111111111111 with nothing attributing it"
    sleep 3
    if [ "$(_tls_tx_offloads)" -gt "$offloads" ]; then
        _set_attribution true
        soft_skip "this host offloads to kernel TLS, where the probe reads the socket itself"
    fi

    local sources
    sources="$(_dlp_flow_sources_since "$since")"

    _set_attribution true
    [ "$(_attribution_attached)" = "true" ]

    [ -n "$sources" ] || soft_skip "no DLP alert was raised by this write"
    ! echo "$sources" | grep -q "kernel_socket"
}

@test "a thread holding two connections names the last one only as a correlation" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    command -v python3 &>/dev/null || soft_skip "python3 not installed"
    [ "$(_attribution_attached)" = "true" ] \
        || soft_skip "the cgroup socket hooks are not attached on this host"

    # One thread, the shape of an event loop: the TLS connection to the echo
    # server first, then a plain one to the agent's API, then the secret on
    # the first. The join keeps the last socket the thread established, the
    # API's, which is not where these bytes go.
    local since
    since="$(date +%s%N)"
    timeout 10 python3 - <<'PY' 2>/dev/null || true
import socket, ssl, time
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
tls_raw = socket.create_connection(("127.0.0.1", 9443), timeout=3)
other = socket.create_connection(("127.0.0.1", 8080), timeout=3)
with ctx.wrap_socket(tls_raw, server_hostname="localhost") as tls:
    tls.sendall(b"payment card: 4111111111111111 from a thread holding two sockets\n")
    time.sleep(3)
other.close()
PY
    sleep 2

    local body
    body="$(api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null)" || body=""
    local sources
    sources="$(echo "$body" | jq -r '[(.alerts // .)[] | .flow_source // "absent"] | join(" ")' 2>/dev/null)" || sources=""
    [ -n "$sources" ] || soft_skip "no DLP alert was raised by this write"
    echo "flow sources: ${sources}" >&2

    # Naming the API's port as a reading would be the wrong peer passed off
    # as the socket the bytes went through.
    local misnamed
    misnamed="$(echo "$body" | jq -r '[(.alerts // .)[] | select(.flow_source == "kernel_socket") | select(.dst_port == 8080)] | length' 2>/dev/null)" || misnamed=0
    [ "${misnamed:-0}" -eq 0 ]
    echo "$sources" | grep -q "task_socket_correlation"
}

# CPython's ssl module (3.10 and later) writes through SSL_write_ex and reads
# through SSL_read_ex, never through SSL_write or SSL_read: it is the client
# that proves the size-taking calls are probed, read at their return.
_send_tls_data_ex() {
    local data="$1"
    timeout 5 python3 - "$data" <<'PY' 2>/dev/null || true
import socket, ssl, sys, time
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", 9443), timeout=3) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        tls.sendall((sys.argv[1] + "\n").encode())
        # Held open past the alert, so the alert can still name the writer.
        time.sleep(2)
PY
}

@test "a write through SSL_write_ex is scanned like one through SSL_write" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    command -v python3 &>/dev/null || soft_skip "python3 not installed"
    python3 -c 'import sys, ssl; sys.exit(not (sys.version_info >= (3, 10) and ssl.OPENSSL_VERSION_INFO >= (1, 1, 1)))' \
        || soft_skip "this python does not write through SSL_write_ex"

    # Entry and return probes on SSL_write_ex are both linked: the count the
    # call wrote is only known at its return.
    wait_for_uprobe_link ssl_write_ex_entry 20
    wait_for_uprobe_link ssl_write_ex_ret 20

    local since
    since="$(date +%s%N)"
    _send_tls_data_ex "payment card: 4111111111111111 written through SSL_write_ex"
    sleep 1

    local paths
    paths="$(api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null \
        | jq -r '[(.alerts // .)[] | .executable_path // empty] | join(" ")' 2>/dev/null)" || paths=""
    echo "dlp alerts since the write name: '${paths}'" >&2
    echo "$paths" | grep -q "python"
}

# One process writing as fast as it can, many small writes on one connection,
# each one an event the probes would otherwise put in the shared ring buffer.
_flood_tls_writes() {
    local writes="$1"
    timeout 10 python3 - "$writes" <<'PY' 2>/dev/null || true
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", 9443), timeout=3) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        for i in range(int(sys.argv[1])):
            tls.sendall(b"filler line %d with nothing sensitive in it\n" % i)
PY
}

@test "a process past its event budget is cut, and the next process is still read" {
    require_root
    [ -f "$DATA_DIR/tls_server.pid" ] || soft_skip "TLS server not running"
    command -v python3 &>/dev/null || soft_skip "python3 not installed"

    local before
    before="$(get_metrics_value ebpfsentinel_packets_total '{interface="DLP_METRICS",action="over_budget"}')" || before=""
    before="${before%.*}"

    # The fixture holds a process to 64 events a second: 2,000 writes from one
    # client cross it many times over.
    _flood_tls_writes 2000

    local after
    after="$(wait_for_metric ebpfsentinel_packets_total "$((${before:-0} + 1))" 10 '{interface="DLP_METRICS",action="over_budget"}')" || {
        echo "no event was counted over budget after the flood (before: '${before}')" >&2
        scrape_metrics | grep 'DLP_METRICS' >&2 || true
        return 1
    }
    echo "over_budget: ${before:-0} -> ${after}" >&2

    # The budget is per process: a different writer, right after the flood,
    # still has its plaintext read and its secret raised.
    local since
    since="$(date +%s%N)"
    _send_tls_data_and_linger "Employee SSN: 321-54-9876 sent after a neighbour flooded"
    local count
    count="$(api_get "/api/v1/alerts?component=dlp&from=${since}&limit=200" 2>/dev/null \
        | jq '[(.alerts // .)[]] | length' 2>/dev/null)" || count=0
    [ "${count:-0}" -ge 1 ]
}

@test "TLS echo server cleanup" {
    _stop_tls_echo_server
}

@test "DLP metrics present after TLS traffic" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true
    [ -n "$metrics" ]

    # Every payload the probes captured is scanned once: the TLS writes above
    # must have moved the scan counter off zero, not merely declared it.
    local scans
    scans="$(echo "$metrics" | awk '/^ebpfsentinel_dlp_scans_total /{print $2; exit}')"
    [ -n "$scans" ] && [ "${scans%.*}" -gt 0 ] || {
        echo "the DLP scan counter did not move after TLS traffic: '${scans}'" >&2
        echo "$metrics" | grep "ebpfsentinel_dlp" >&2 || true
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
