#!/usr/bin/env bats
# 171-host-refuse.bats - a host rule asking for `refuse` is decided in the
# kernel, at bprm_check_security, socket_connect, socket_bind and
# path_chroot, and, with no fallback, at task_fix_setuid,
# kernel_load_data, ptrace_access_check and sb_mount.
#
# The suite asserts:
#
#   * /api/v1/host-rules/refusals lists every rule decided in the kernel
#     with the mechanism deciding them, and /api/v1/host-rules says of each
#     refusing rule whether the kernel refuses here and, where it cannot,
#     what happens instead.
#   * In shadow, one rule per hook counts the act it would have refused and
#     the act goes through: the exec runs, the connect reaches its listener,
#     the bind holds its port, the chroot is made.
#   * Promoted to enforce, each act fails with EPERM and the rule counts it
#     refused, on the route and on ebpfsentinel_host_refusals_total.
#   * An executable reached through an overlay whose layers sit on two
#     filesystems, where stat(2) and the kernel name different devices, is
#     refused like any other the rule names.
#   * A socket connected or listening before the exec that hands it to the
#     executable a rule names is decided on its use: the send is the
#     connect to the peer's port, the accept the bind of the local port.
#   * While a rule in enforce names an executable, a task that unmaps
#     itself and names a ruled copy as its executable through prctl is
#     refused the replacement, and counted.
#   * The agent itself is never refused: a rule refusing every connect to
#     the OTLP sink refuses the suite's connect while the agent's own,
#     exporting an alert, reaches the sink.
#   * A rule narrowed by `protocol` matches only its protocol: a TCP connect
#     counts on the TCP rule and not on the UDP one, a UDP connect the
#     reverse, on the route the host loads and, with `bpf` left out of the
#     security modules the agent reads, on the sys_enter fallback, which
#     reads the protocol from the socket the descriptor names.
#   * Through the BPF LSM, a set*uid back to root, a module handed over in
#     memory, an open of another process's memory and a tmpfs mount are
#     counted in shadow and go through, and refused with EPERM in enforce.
#     Without it, the four intents are not applicable and say why.
#
# The shadow half runs wherever the refusal program loads: through the BPF
# LSM, or through the sys_enter fallback, which reports the connect, the
# bind and the chroot after the act. The enforce half needs the BPF LSM
# active at boot (`bpf` in /sys/kernel/security/lsm). The last test presents
# the agent a module list without `bpf` through a bind mount in its own
# mount namespace, so one boot covers both routes.

load '../lib/helpers'
load '../lib/ebpf_helpers'

CONNECT_PORT=47101
BIND_PORT=47102
TCP_PORT=47103
UDP_PORT=47104
OTLP_PORT=47187

setup_file() {
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_root

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 171 makes its calls on the agent's host (local lane only)"
    fi

    export DATA_DIR="/var/tmp/ebpfsentinel-test-data-host-refuse-$$"
    mkdir -p "${DATA_DIR}"
    # Copies, so each is a file of its own the rules name by device and
    # inode, and the originals stay executables no rule names.
    install -m 0755 "$(readlink -f "$(command -v python3)")" "${DATA_DIR}/hr-py"
    install -m 0755 "$(readlink -f "$(command -v bash)")" "${DATA_DIR}/hr-exec"
    install -m 0755 "$(readlink -f "$(command -v bash)")" "${DATA_DIR}/hr-notice"
    install -m 0755 "$(readlink -f "$(command -v sleep)")" "${DATA_DIR}/hr-sleep"
    mkdir -p "${DATA_DIR}/mnt"
    # Lower and upper layers on two filesystems of their own, without xino:
    # stat(2) answers a regular file with the lower layer's device, the
    # kernel reads the overlay's.
    local ovl="${DATA_DIR}/ovl"
    mkdir -p "${ovl}/a" "${ovl}/b" "${ovl}/merged"
    mount -t tmpfs hr-ovl-lower "${ovl}/a"
    mount -t tmpfs hr-ovl-upper "${ovl}/b"
    mkdir -p "${ovl}/a/lower" "${ovl}/b/up" "${ovl}/b/work"
    install -m 0755 "$(readlink -f "$(command -v bash)")" "${ovl}/a/lower/hr-ovl"
    mount -t overlay hr-ovl \
        -o "lowerdir=${ovl}/a/lower,upperdir=${ovl}/b/up,workdir=${ovl}/b/work,xino=off" \
        "${ovl}/merged"

    export OTLP_LOG="${DATA_DIR}/otlp.jsonl"
    setsid python3 "${BATS_TEST_DIRNAME}/../scripts/otlp-sink.py" \
        --bind 127.0.0.1 --port "${OTLP_PORT}" --log "${OTLP_LOG}" \
        </dev/null >>"${DATA_DIR}/sink.stderr" 2>&1 &
    echo "$!" >"${DATA_DIR}/otlp.pid"
    # The connect target: a listener the suite's copy reaches in shadow.
    setsid python3 - "${CONNECT_PORT}" >>"${DATA_DIR}/sink.stderr" 2>&1 <<'PY' &
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
while True:
    conn, _ = s.accept()
    conn.close()
PY
    echo "$!" >"${DATA_DIR}/listener.pid"

    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    create_test_netns
    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-host-refuse.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
    _wait_refusals || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "the kernel rules were never listed" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    local pid
    for pid in otlp listener; do
        [ -f "${DATA_DIR}/${pid}.pid" ] && kill "$(cat "${DATA_DIR}/${pid}.pid")" 2>/dev/null || true
    done
    umount "${DATA_DIR}/mnt" 2>/dev/null || true
    local m
    for m in merged b a; do
        umount "${DATA_DIR}/ovl/${m}" 2>/dev/null || true
    done
    rm -rf "${DATA_DIR:-/var/tmp/ebpfsentinel-test-data-host-refuse-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _wait_refusals - poll until the eleven kernel rules are listed. The host
# rules are loaded after the datapath reports itself up.
_wait_refusals() {
    local attempt=0
    while [ "${attempt}" -lt 30 ]; do
        [ "$(api_get /api/v1/host-rules/refusals 2>/dev/null | jq '.rules | length' 2>/dev/null)" = "11" ] \
            && return 0
        sleep 0.5
        attempt=$((attempt + 1))
    done
    return 1
}

# _count <rule> <field> - `refused` or `would_have` for the rule, 0 if none.
_count() {
    api_get /api/v1/host-rules/refusals \
        | jq -r --arg r "$1" --arg f "$2" '[.rules[] | select(.id == $r) | .[$f]] | first // 0'
}

# _wait_count <rule> <field> <at_least> - poll until the rule counted that many.
_wait_count() {
    local attempt=0
    while [ "${attempt}" -lt 20 ]; do
        [ "$(_count "$1" "$2")" -ge "$3" ] && return 0
        sleep 0.5
        attempt=$((attempt + 1))
    done
    return 1
}

# _route - lsm, tracepoint or none.
_route() {
    api_get /api/v1/host-rules/refusals | jq -r '.route'
}

# _act <exec|connect|connect-udp|sendto-udp|bind|chroot|root|module|trace|mount> [arg] - make the call as the suite's copy
# of python3 and print `ok`, or the error the call returned by name.
_act() {
    "${DATA_DIR}/hr-py" - "$@" 2>/dev/null <<'PY'
import errno, os, socket, subprocess, sys

kind = sys.argv[1]
arg = sys.argv[2] if len(sys.argv) > 2 else ""
try:
    if kind == "exec":
        subprocess.run([arg, "-c", "true"], check=True)
    elif kind == "connect":
        s = socket.create_connection(("127.0.0.1", int(arg)), timeout=3)
        s.close()
    elif kind == "connect-udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("127.0.0.1", int(arg)))
        s.close()
    elif kind == "sendto-udp":
        # A datagram sent to an address on a socket never connected: no
        # connect for the connect hook to hear.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"x", ("127.0.0.1", int(arg)))
        s.close()
    elif kind == "bind":
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", int(arg)))
        s.close()
    elif kind == "chroot":
        os.chroot("/")
    elif kind == "root":
        # Not root any more but able to come back: the saved id stays 0.
        os.setresuid(65534, 65534, 0)
        os.setresuid(0, 0, 0)
    elif kind == "module":
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        # Longer than an ELF header: a shorter image is refused with ENOEXEC
        # before the kernel asks the security modules.
        image = b"\0" * 128
        if libc.init_module(image, len(image), b"") != 0:
            raise OSError(ctypes.get_errno(), "init_module")
    elif kind == "trace":
        with open(f"/proc/{arg}/mem", "rb"):
            pass
    elif kind == "mount":
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.mount(b"hr-tmpfs", arg.encode(), b"tmpfs", 0, None) != 0:
            raise OSError(ctypes.get_errno(), "mount")
        libc.umount2(arg.encode(), 0)
    print("ok")
except OSError as e:
    print(errno.errorcode.get(e.errno, str(e.errno)))
PY
}

# _hooks_reported - the hooks the loaded route reports: every one through
# the BPF LSM, all but the exec through the sys_enter fallback.
_hooks_reported() {
    case "$(_route)" in
        lsm) echo "exec connect bind chroot" ;;
        tracepoint) echo "connect bind chroot" ;;
        *) echo "" ;;
    esac
}

_requires_bpf_lsm() {
    if ! tr ',' '\n' </sys/kernel/security/lsm 2>/dev/null | grep -qx bpf; then
        lane_skip bpf-lsm "the BPF LSM is not active on this host (lsm=bpf at boot)"
    fi
    if [ "$(_route)" != "lsm" ]; then
        echo "the BPF LSM is active but the refusal program is not on it" >&2
        api_get /api/v1/host-rules/refusals >&2
        return 1
    fi
}

# _protocol_narrows <refused|would_have> - each protocol rule counts the
# connect of its protocol to its port, and not the other protocol's connect
# to the same port.
_protocol_narrows() {
    local field="$1"
    local tcp_before udp_before
    tcp_before="$(_count hr-tcp "${field}")"
    udp_before="$(_count hr-udp "${field}")"

    # The other protocol on each rule's port first: neither rule holds.
    _act connect-udp "${TCP_PORT}" >/dev/null
    _act connect "${UDP_PORT}" >/dev/null
    # Then each rule's own.
    _act connect "${TCP_PORT}" >/dev/null
    _act connect-udp "${UDP_PORT}" >/dev/null

    _wait_count hr-tcp "${field}" $((tcp_before + 1))
    _wait_count hr-udp "${field}" $((udp_before + 1))
    sleep 1
    [ "$(_count hr-tcp "${field}")" -eq $((tcp_before + 1)) ]
    [ "$(_count hr-udp "${field}")" -eq $((udp_before + 1)) ]
}

# _host_hooks <pattern...> - the four host hooks give, in order, root,
# module, trace and mount an outcome the glob matches.
_host_hooks() {
    "${DATA_DIR}/hr-sleep" 60 &
    local target=$!
    local root module trace mount
    root="$(_act root)"
    module="$(_act module)"
    trace="$(_act trace "${target}")"
    mount="$(_act mount "${DATA_DIR}/mnt")"
    kill "${target}" 2>/dev/null || true
    wait "${target}" 2>/dev/null || true
    echo "root=${root} module=${module} trace=${trace} mount=${mount}" >&2
    [[ "${root}" == $1 ]]
    [[ "${module}" == $2 ]]
    [[ "${trace}" == $3 ]]
    [[ "${mount}" == $4 ]]
}

# _inherited <connected|listening> - a socket opened by the system's
# python3, which no rule names: connected to the connect rule's port, or
# listening on the bind rule's port with a connection waiting. The suite's
# copy then inherits it through exec and sends on it, or accepts on it, and
# prints `ok` or the error by name.
_inherited() {
    python3 - "$1" "${DATA_DIR}/hr-py" "${CONNECT_PORT}" "${BIND_PORT}" 2>/dev/null <<'PY'
import os, socket, sys

kind, copy, connect_port, bind_port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
if kind == "connected":
    s = socket.create_connection(("127.0.0.1", connect_port), timeout=3)
    use = "s.send(b'x')"
else:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", bind_port))
    s.listen(4)
    # The connection completes into the backlog before the copy accepts.
    c = socket.create_connection(("127.0.0.1", bind_port), timeout=3)
    use = "s.accept()[0].close()"
s.set_inheritable(True)
code = (
    "import errno, socket, sys\n"
    "s = socket.socket(fileno=int(sys.argv[1]))\n"
    "s.settimeout(3)\n"
    "try:\n"
    f"    {use}\n"
    "    print('ok')\n"
    "except OSError as e:\n"
    "    print(errno.errorcode.get(e.errno, str(e.errno)))\n"
)
os.execv(copy, [copy, "-c", code, str(s.fileno())])
PY
}

_promote() {
    stop_ebpf_agent
    sed -i 's/^      mode: shadow$/      mode: enforce/' "${PREPARED_CONFIG}"
    if grep -q '^      mode: shadow$' "${PREPARED_CONFIG}"; then
        return 1
    fi
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30
    _wait_refusals
}

# ── Tests ───────────────────────────────────────────────────────────

@test "the refusals list the kernel rules and the mechanism deciding them" {
    local body
    body="$(api_get /api/v1/host-rules/refusals)"
    echo "${body}" >&2
    jq -e '.route | IN("lsm", "tracepoint", "none")' <<<"${body}"
    jq -e '[.rules[].id] == ["hr-exec", "hr-connect", "hr-bind", "hr-chroot", "hr-tcp", "hr-udp", "hr-agent", "hr-root", "hr-module", "hr-trace", "hr-mount"]' <<<"${body}"
    if [ "$(jq -r '.route' <<<"${body}")" = "lsm" ]; then
        jq -e '.attached and (.reason == null) and (.fallback == null)' <<<"${body}"
    else
        # Where nothing is refused, the route says why and what happens
        # instead; the fixture leaves response.kill_process off.
        jq -e '(.reason | length) > 0 and .fallback == "none"' <<<"${body}"
    fi

    local rules
    rules="$(api_get /api/v1/host-rules)"
    jq -e '[.rules[] | select(.id == "hr-notice") | has("refuse")] == [false]' <<<"${rules}"
    if [ "$(jq -r '.route' <<<"${body}")" = "lsm" ]; then
        jq -e '[.rules[] | select(.id | startswith("hr-")) | select(.id != "hr-notice") | .refuse] | all(. == "available")' <<<"${rules}"
    else
        jq -e '[.rules[] | select(.id == "hr-chroot")][0] | .refuse == "unavailable" and .refuse_fallback == "none" and (.refuse_reason | length) > 0' <<<"${rules}"
    fi
}

@test "in shadow each hook counts the act it would have refused and lets it through" {
    local hooks
    hooks="$(_hooks_reported)"
    local route
    route="$(_route)"
    [ -n "${hooks}" ] || soft_skip "the refusal program did not load here (${route})"

    local before_exec before_connect before_bind before_chroot
    before_exec="$(_count hr-exec would_have)"
    before_connect="$(_count hr-connect would_have)"
    before_bind="$(_count hr-bind would_have)"
    before_chroot="$(_count hr-chroot would_have)"

    [ "$(_act exec "${DATA_DIR}/hr-exec")" = "ok" ]
    [ "$(_act connect "${CONNECT_PORT}")" = "ok" ]
    [ "$(_act bind "${BIND_PORT}")" = "ok" ]
    [ "$(_act chroot)" = "ok" ]

    case " ${hooks} " in *" exec "*) _wait_count hr-exec would_have $((before_exec + 1)) ;; esac
    _wait_count hr-connect would_have $((before_connect + 1))
    _wait_count hr-bind would_have $((before_bind + 1))
    _wait_count hr-chroot would_have $((before_chroot + 1))
    [ "$(_count hr-connect refused)" -eq 0 ]
    [ "$(_count hr-chroot refused)" -eq 0 ]

    # A rule in shadow raises no alert.
    run wait_for_alert '.[] | select(.rule_id == "hr-chroot")' 3 1
    [ "$status" -ne 0 ]
}

@test "in shadow a rule narrowed by protocol counts only its protocol" {
    local route
    route="$(_route)"
    [ -n "$(_hooks_reported)" ] || soft_skip "the refusal program did not load here (${route})"
    _protocol_narrows would_have
}

@test "the host hooks are served through the BPF LSM only, and say why elsewhere" {
    local intents
    intents="$(api_get /api/v1/host-rules/intents)"
    local name
    for name in process.gains_root kernel_module.loads process.traces process.mounts; do
        if [ "$(_route)" = "lsm" ]; then
            jq -e --arg n "${name}" '.intents[] | select(.name == $n) | .state == "applicable"' <<<"${intents}"
        else
            jq -e --arg n "${name}" '.intents[] | select(.name == $n) | .state == "not_applicable" and (.reason | startswith("host_refusal_lsm:"))' <<<"${intents}"
        fi
    done
}

@test "in shadow the host hooks count the act they would have refused and let it through" {
    _requires_bpf_lsm
    local rule
    declare -A before
    for rule in hr-root hr-module hr-trace hr-mount; do
        before[${rule}]="$(_count "${rule}" would_have)"
    done
    # The module is no module: in shadow the kernel goes on and refuses it,
    # as malformed or unsigned, so the call fails whichever way it does.
    _host_hooks ok 'E*' ok ok
    for rule in hr-root hr-module hr-trace hr-mount; do
        _wait_count "${rule}" would_have $((before[${rule}] + 1))
        [ "$(_count "${rule}" refused)" -eq 0 ]
    done
}

@test "in enforce each hook refuses with EPERM and counts it refused" {
    _requires_bpf_lsm
    _promote
    [ "$(api_get /api/v1/host-rules | jq -r '.rules[] | select(.id == "hr-exec") | .mode')" = "enforce" ]

    [ "$(_act exec "${DATA_DIR}/hr-exec")" = "EPERM" ]
    [ "$(_act connect "${CONNECT_PORT}")" = "EPERM" ]
    [ "$(_act bind "${BIND_PORT}")" = "EPERM" ]
    [ "$(_act chroot)" = "EPERM" ]

    # A rule narrowed by protocol refuses its protocol only.
    [ "$(_act connect "${TCP_PORT}")" = "EPERM" ]
    [ "$(_act connect-udp "${UDP_PORT}")" = "EPERM" ]
    [ "$(_act connect-udp "${TCP_PORT}")" = "ok" ]
    [ "$(_act connect "${UDP_PORT}")" = "ECONNREFUSED" ]

    # A datagram sent to the address without a connect is the same connect.
    [ "$(_act sendto-udp "${UDP_PORT}")" = "EPERM" ]
    [ "$(_act sendto-udp "${TCP_PORT}")" = "ok" ]

    # The same calls by another executable are not the rules' business.
    run python3 -c "import socket; socket.create_connection(('127.0.0.1', ${CONNECT_PORT}), timeout=3).close()"
    [ "$status" -eq 0 ]

    # The trace is an open of /proc/<pid>/mem, which the kernel answers
    # with EACCES whatever refused the access (mm_access); ptrace(2) itself
    # returns the hook's EPERM.
    _host_hooks EPERM EPERM EACCES EPERM

    local rule
    for rule in hr-exec hr-connect hr-bind hr-chroot hr-root hr-module hr-trace hr-mount; do
        _wait_count "${rule}" refused 1
    done
    wait_for_alert '.[] | select(.rule_id == "hr-mount" and .component == "host_rule")' 15 1
    wait_for_alert '.[] | select(.rule_id == "hr-chroot" and .component == "host_rule")' 15 1

    local metrics
    metrics="$(scrape_metrics)"
    grep -E '^ebpfsentinel_host_refusals_total\{[^}]*rule="hr-connect"[^}]*outcome="refused"[^}]*\} [1-9]' \
        <<<"${metrics}"
}

@test "in enforce an executable on an overlay over two filesystems is refused" {
    _requires_bpf_lsm
    [ "$(api_get /api/v1/host-rules | jq -r '.rules[] | select(.id == "hr-exec") | .mode')" = "enforce" ] \
        || _promote

    local exe="${DATA_DIR}/ovl/merged/hr-ovl"
    # The case this test is for: stat answers another device than the
    # overlay's own, the one the kernel keys the file by.
    local stat_dev overlay_dev
    stat_dev="$(stat -c '%Hd:%Ld' "${exe}")"
    overlay_dev="$(findmnt -n -o MAJ:MIN --mountpoint "${DATA_DIR}/ovl/merged" | tr -d ' ')"
    [ -n "${overlay_dev}" ]
    [ "${stat_dev}" != "${overlay_dev}" ] || {
        echo "# stat and the overlay agree on ${stat_dev}: the layers share a device" >&3
        false
    }

    local before
    before="$(_count hr-exec refused)"
    [ "$(_act exec "${exe}")" = "EPERM" ]
    _wait_count hr-exec refused $((before + 1))
}

@test "in enforce a socket opened before the exec is decided on its use" {
    _requires_bpf_lsm
    [ "$(api_get /api/v1/host-rules | jq -r '.rules[] | select(.id == "hr-connect") | .mode')" = "enforce" ] \
        || _promote

    local before
    before="$(_count hr-connect refused)"
    # Connected by an executable no rule names, then sent on by the copy
    # the connect rule names: the send is the connect to the peer's port.
    [ "$(_inherited connected)" = "EPERM" ]
    _wait_count hr-connect refused $((before + 1))

    before="$(_count hr-bind refused)"
    # Listening by an executable no rule names, then accepted on by the
    # copy the bind rule names: the accept is the bind of the port.
    [ "$(_inherited listening)" = "EPERM" ]
    _wait_count hr-bind refused $((before + 1))
}

@test "in enforce no task may name a ruled executable as its own through prctl" {
    _requires_bpf_lsm
    require_tool gcc
    [ "$(api_get /api/v1/host-rules | jq -r '.rules[] | select(.id == "hr-connect") | .mode')" = "enforce" ] \
        || _promote

    local poc="${BATS_TEST_TMPDIR}/exe-replace"
    gcc -O2 -fno-stack-protector -fcf-protection=none -fno-pic -no-pie \
        -o "$poc" "${PROJECT_ROOT}/tests/integration/scripts/exe-replace.c"
    # It unmaps itself and names the copy the connect rule names as its
    # executable: refused while a rule in enforce names an executable.
    run "$poc" "${DATA_DIR}/hr-py" 127.0.0.1 "${OTLP_PORT}"
    case "$status" in
        101 | 113) ;;
        *)
            echo "# the replacement was not refused: exit ${status}" >&3
            false
            ;;
    esac
    local replaced
    replaced="$(wait_for_metric ebpfsentinel_packets_total 1 30 '{interface="HOST_REFUSE_METRICS",action="executable_replaced"}')"
    [ "${replaced%.*}" -ge 1 ]
}

@test "the agent's own connect is never refused" {
    _requires_bpf_lsm
    [ "$(api_get /api/v1/host-rules | jq -r '.rules[] | select(.id == "hr-agent") | .mode')" = "enforce" ] \
        || _promote

    # The suite's connect to the OTLP sink is refused.
    [ "$(_act connect "${OTLP_PORT}")" = "EPERM" ]
    _wait_count hr-agent refused 1

    # The agent's, exporting the alert hr-notice raises, reaches it. The
    # exporter batches, so the record lands a beat after the alert.
    "${DATA_DIR}/hr-notice" -c true
    wait_for_alert '.[] | select(.rule_id == "hr-notice")' 15 1
    local attempt=0
    while [ "${attempt}" -lt 60 ]; do
        [ -s "${OTLP_LOG}" ] && grep -q 'hr-notice' "${OTLP_LOG}" && break
        sleep 0.5
        attempt=$((attempt + 1))
    done
    echo "OTLP log: $(cat "${OTLP_LOG}" 2>/dev/null)" >&2
    grep -q 'hr-notice' "${OTLP_LOG}"
}

@test "on the sys_enter fallback a rule narrowed by protocol counts only its protocol" {
    [ -r /sys/kernel/security/lsm ] || env_skip "securityfs is not mounted on this host"
    local fake="${DATA_DIR}/lsm"
    tr ',' '\n' </sys/kernel/security/lsm | grep -vx 'bpf' | paste -sd, - | tr -d '\n' >"${fake}"
    stop_ebpf_agent
    export EBPF_AGENT_LSM_FILE="${fake}"
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30
    _wait_refusals

    local route
    route="$(_route)"
    [ "${route}" = "tracepoint" ] || soft_skip "the sys_enter fallback did not load here (${route})"
    # Whatever mode the rules are in, the fallback refuses nothing: each
    # match is counted as one it would have refused.
    _protocol_narrows would_have
    [ "$(_count hr-tcp refused)" -eq 0 ]
    [ "$(_count hr-udp refused)" -eq 0 ]
}
