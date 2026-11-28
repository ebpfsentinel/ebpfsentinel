#!/usr/bin/env bats
# 163-connect-redirect-effect.bats - where a connect from a selected cgroup
# lands, read at the server it dialled.
#
# Two clients, the same program, each in a cgroup created after the agent
# started, connect to the same server address and send a marker naming
# their cgroup. The server writes down every marker it receives.
#
# The suite asserts, where the agent under test arms the redirect:
#
#   * The client in the selected cgroup connects, and its marker never
#     reaches the server: the kernel rewrote its connect to the agent's
#     listener.
#   * The client in the other cgroup reaches the server it dialled.
#
# And on every other lane:
#
#   * Both clients reach the server: the community agent never attaches the
#     redirect, so no connect is rewritten.
#
# The community agent never arms the redirect: what listens at the other
# end is a build's own. A lane running such a build (EBPFSENTINEL_AGENT_BIN)
# claims `connect-redirect` and, through EBPFSENTINEL_CONFIG_OVERLAY, selects
# the cgroup /sys/fs/cgroup/ebpf-redirect-selected and redirects TCP port
# 47163 to its listener.
#
# Requires: root, kernel >= 6.18, python3. Local lane.

load '../lib/helpers'
load '../lib/ebpf_helpers'

SERVER_PORT=47163
SELECTED="ebpf-redirect-selected"
BYSTANDER="ebpf-redirect-bystander"

setup_file() {
    require_root
    require_kernel 6 18
    require_tool python3

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 163 places its clients in cgroups beside the agent (local lane only)"
    fi

    export DATA_DIR="/tmp/ebpfsentinel-test-data-redirect-$$"
    mkdir -p "$DATA_DIR"

    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rmdir "/sys/fs/cgroup/${SELECTED}" "/sys/fs/cgroup/${BYSTANDER}" 2>/dev/null || true
    create_test_netns

    : >"${DATA_DIR}/received"
    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_NS_IP" "$SERVER_PORT" "${DATA_DIR}/received" \
        >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, port)); s.listen(8)
while True:
    c, _ = s.accept()
    c.settimeout(3)
    try:
        data = c.recv(256)
    except OSError:
        data = b""
    c.close()
    with open(out, "ab") as f:
        f.write(data.strip() + b"\n")
PY
    echo $! >"${DATA_DIR}/server.pid"

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-identity-across-hosts.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
    mkdir -p "/sys/fs/cgroup/${SELECTED}" "/sys/fs/cgroup/${BYSTANDER}"
    # A lane arming the redirect selects the cgroup by a selector the agent
    # re-resolves every second; the cgroups exist only from here, so the
    # first connect waits two of those periods rather than racing the next
    # resolution.
    if lane_claims connect-redirect; then
        sleep 3
    fi
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    [ -f "${DATA_DIR:-/nonexistent}/server.pid" ] &&
        kill "$(cat "${DATA_DIR}/server.pid")" 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rmdir "/sys/fs/cgroup/${SELECTED}" "/sys/fs/cgroup/${BYSTANDER}" 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-redirect-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _connect_from <cgroup> - connect from that cgroup to the server address
# and send the cgroup's name. Succeeds when the connect did.
_connect_from() {
    local cg="/sys/fs/cgroup/$1"
    bash -c 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"' _ "$cg" \
        python3 -c '
import socket, sys
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
try:
    c.sendall(sys.argv[3].encode() + b"\n")
except OSError:
    pass
c.close()
' "$EBPF_NS_IP" "$SERVER_PORT" "$1"
}

# _server_received <marker> - true once the server has written it down.
_server_received() {
    local attempt=0
    while [ "$attempt" -lt 10 ]; do
        grep -qx "$1" "${DATA_DIR}/received" && return 0
        sleep 0.5
        attempt=$((attempt + 1))
    done
    return 1
}

# ── Tests ───────────────────────────────────────────────────────────

@test "the client outside the selection reaches the server it dialled" {
    _connect_from "$BYSTANDER"
    _server_received "$BYSTANDER"
}

@test "a lane that does not claim the redirect: the selected cgroup reaches the server too" {
    if lane_claims connect-redirect; then
        env_skip "this lane claims the connect redirect; the selected client lands on the listener"
    fi
    _connect_from "$SELECTED"
    _server_received "$SELECTED"
}

@test "the selected cgroup's connect lands on the agent's listener, never on the server" {
    lane_claims connect-redirect \
        || lane_skip connect-redirect "the agent under test does not arm the connect redirect"
    _connect_from "$SELECTED"
    # The bystander after it: once its marker is written, any marker the
    # selected client could have delivered has been written before it.
    _connect_from "$BYSTANDER"
    _server_received "$BYSTANDER"
    run grep -qx "$SELECTED" "${DATA_DIR}/received"
    [ "$status" -ne 0 ]
}
