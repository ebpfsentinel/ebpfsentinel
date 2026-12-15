#!/usr/bin/env bats
# 161-cgroup-attribution-effect.bats - a flow read back from the API names
# the cgroup and the process that opened it.
#
# The suite asserts:
#
#   * Two clients, the same program, each in a cgroup of its own created
#     after the agent started, open a TCP connection to the same listener.
#     Each connection is listed with the cgroup id of the client's own
#     cgroup (the inode number of its cgroup v2 directory) and the client's
#     pid, so the two rows differ by the cgroup and nothing else told the
#     agent which was which.
#   * A UDP datagram one of them sends is named the same way, read at
#     sendmsg rather than at connect.
#   * A burst of datagrams through one unconnected socket rewrites its
#     identity a handful of times, not once per datagram: the sendmsg
#     counter, which counts writes, rises by far less than the burst.
#
# Suite 107 reads the same naming across two machines; this one reads the
# cgroup, which only a task beside the agent can be placed in.
#
# Requires: root, kernel >= 6.18, jq, python3, ncat, nft. Local lane.

load '../lib/helpers'
load '../lib/ebpf_helpers'

TCP_PORT=47161
UDP_PORT=47162
CGROUP_A="ebpf-attr-a"
CGROUP_B="ebpf-attr-b"

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool ncat
    require_tool nft

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 161 places its clients in cgroups beside the agent (local lane only)"
    fi

    export DATA_DIR="/tmp/ebpfsentinel-test-data-attribution-$$"
    mkdir -p "$DATA_DIR"

    stop_ebpf_agent 2>/dev/null || true
    _stop_clients
    destroy_test_netns 2>/dev/null || true
    rmdir "/sys/fs/cgroup/${CGROUP_A}" "/sys/fs/cgroup/${CGROUP_B}" 2>/dev/null || true
    create_test_netns

    # The kernel's conntrack follows a host's own connection once something
    # hooks it; a stateful rule that accepts everything is that something.
    nft delete table inet ebpfsentinel_suite161 2>/dev/null || true
    nft add table inet ebpfsentinel_suite161
    nft 'add chain inet ebpfsentinel_suite161 out { type filter hook output priority 0; policy accept; }'
    nft add rule inet ebpfsentinel_suite161 out ct state new counter accept

    ip netns exec "$EBPF_TEST_NS" ncat -l "$EBPF_NS_IP" "$TCP_PORT" -k >/dev/null 2>&1 &
    echo $! >"${DATA_DIR}/tcp-listener.pid"
    ip netns exec "$EBPF_TEST_NS" ncat -u -l "$EBPF_NS_IP" "$UDP_PORT" -k >/dev/null 2>&1 &
    echo $! >"${DATA_DIR}/udp-listener.pid"

    _write_client >"${DATA_DIR}/client.py"

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-identity-across-hosts.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
    wait_for_ebpf_program cgroup-attribution 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "the socket hooks never reported themselves attached" >&2; return 1; }
    }

    # The cgroups are created after the hooks attached, so nothing the agent
    # read at startup names them.
    export CGROUP_A_ID CGROUP_B_ID CLIENT_A_PID CLIENT_B_PID
    CLIENT_A_PID="$(_start_client "$CGROUP_A" a)" || return 1
    CLIENT_B_PID="$(_start_client "$CGROUP_B" b)" || return 1
    CGROUP_A_ID="$(stat -c %i "/sys/fs/cgroup/${CGROUP_A}")"
    CGROUP_B_ID="$(stat -c %i "/sys/fs/cgroup/${CGROUP_B}")"
    [ "$CGROUP_A_ID" != "$CGROUP_B_ID" ]
}

teardown_file() {
    _stop_clients
    stop_ebpf_agent 2>/dev/null || true
    local f
    for f in tcp-listener udp-listener; do
        [ -f "${DATA_DIR:-/nonexistent}/${f}.pid" ] &&
            kill "$(cat "${DATA_DIR}/${f}.pid")" 2>/dev/null || true
    done
    nft delete table inet ebpfsentinel_suite161 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rmdir "/sys/fs/cgroup/${CGROUP_A}" "/sys/fs/cgroup/${CGROUP_B}" 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-attribution-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _write_client - one TCP connection held open, and a datagram once a
# second, both to the listeners in the namespace.
_write_client() {
    cat <<'PY'
import os, socket, sys, time
host, tcp_port, udp_port, pidfile = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
tcp = socket.create_connection((host, tcp_port), timeout=10)
tcp.sendall(b"hello from a cgroup\n")
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
with open(pidfile + ".tmp", "w") as f:
    f.write(str(os.getpid()))
os.rename(pidfile + ".tmp", pidfile)
for _ in range(180):
    udp.sendto(b"datagram from a cgroup\n", (host, udp_port))
    time.sleep(1)
PY
}

# _start_client <cgroup> <tag> - the client, moved into a fresh cgroup
# before it execs, so every socket it opens is that cgroup's. Prints its pid.
_start_client() {
    local cg="/sys/fs/cgroup/$1" pidfile="${DATA_DIR}/client-$2.pid" attempt=0
    mkdir -p "$cg"
    setsid bash -c 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"' _ "$cg" \
        python3 "${DATA_DIR}/client.py" "$EBPF_NS_IP" "$TCP_PORT" "$UDP_PORT" "$pidfile" \
        </dev/null >"${DATA_DIR}/client-$2.log" 2>&1 &
    while [ "$attempt" -lt 40 ]; do
        [ -s "$pidfile" ] && { cat "$pidfile"; return 0; }
        sleep 0.25
        attempt=$((attempt + 1))
    done
    cat "${DATA_DIR}/client-$2.log" >&2 || true
    echo "the client in $1 did not start" >&2
    return 1
}

_stop_clients() {
    pkill -f "${DATA_DIR:-/nonexistent}/client.py" 2>/dev/null || true
}

# _flow <protocol number> <port> <pid> - the agent's row for that client's
# flow to the namespace, once it carries a workload.
_flow() {
    local proto="$1" port="$2" pid="$3" attempt=0 row
    while [ "$attempt" -lt 20 ]; do
        row="$(api_get '/api/v1/conntrack/connections?limit=10000' 2>/dev/null |
            jq -c --arg dst "$EBPF_NS_IP" --argjson port "$port" --argjson proto "$proto" \
                --argjson pid "$pid" \
                '[.[] | select(.dst_ip == $dst and .dst_port == $port and .protocol == $proto
                    and .workload != null and .workload.pid == $pid)] | first // empty' \
                2>/dev/null)" || row=""
        [ -n "$row" ] && { echo "$row"; return 0; }
        sleep 1
        attempt=$((attempt + 1))
    done
    api_get '/api/v1/conntrack/connections?limit=10000' 2>/dev/null |
        jq -c --arg dst "$EBPF_NS_IP" '[.[] | select(.dst_ip == $dst)]' >&2 || true
    return 1
}

# ── Tests ───────────────────────────────────────────────────────────

@test "a TCP connection is named by the cgroup of the client that opened it" {
    local row
    row="$(_flow 6 "$TCP_PORT" "$CLIENT_A_PID")"
    [ -n "$row" ]
    jq -e --argjson cg "$CGROUP_A_ID" '.workload.cgroup == $cg' <<<"$row"
}

@test "the same program in another cgroup is named by that other cgroup" {
    local row
    row="$(_flow 6 "$TCP_PORT" "$CLIENT_B_PID")"
    [ -n "$row" ]
    jq -e --argjson cg "$CGROUP_B_ID" '.workload.cgroup == $cg' <<<"$row"
    jq -e --argjson cg "$CGROUP_A_ID" '.workload.cgroup != $cg' <<<"$row"
}

@test "a UDP datagram is named by the cgroup of the client that sent it" {
    local row
    row="$(_flow 17 "$UDP_PORT" "$CLIENT_A_PID")"
    [ -n "$row" ]
    jq -e --argjson cg "$CGROUP_A_ID" '.workload.cgroup == $cg' <<<"$row"
}

@test "a burst of datagrams through one socket does not rewrite its identity per datagram" {
    local burst=5000 before after sent
    wait_for_ebpf_counters ATTRIBUTION_METRICS 25
    before="$(ebpf_counter ATTRIBUTION_METRICS sendmsg)"
    [ -n "$before" ]

    # One socket, the burst sent as fast as python goes, which is well under
    # the second an identity is kept for before it is written again.
    sent="$(bash -c 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"' _ \
        "/sys/fs/cgroup/${CGROUP_A}" python3 -c '
import socket, sys
host, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(count):
    udp.sendto(b"burst\n", (host, port))
print(count)
' "$EBPF_NS_IP" "$UDP_PORT" "$burst")"
    [ "$sent" = "$burst" ]

    # Two polls of the kernel counters, so every write the burst made is on
    # /metrics before it is read.
    sleep 21
    after="$(ebpf_counter ATTRIBUTION_METRICS sendmsg)"
    [ -n "$after" ]
    echo "sendmsg writes: before=${before} after=${after} burst=${burst}" >&2
    # The two clients beside it add about one write a second each; a write
    # per datagram would add the whole burst.
    [ "$(awk -v a="$after" -v b="$before" 'BEGIN { print int(a - b) }')" -lt 1000 ]
}
