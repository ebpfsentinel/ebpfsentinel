#!/usr/bin/env bats
# 162-tamper-guard-effect.bats - what the tamper guard refuses, read from
# the side of the task it refuses.
#
# The suite asserts, where the agent under test arms the guard:
#
#   * SIGTERM and SIGKILL sent to the agent by root fail with EPERM, and
#     the agent is still answering afterwards.
#   * Opening the agent's /proc/<pid>/mem, an attach-mode access, fails with
#     EACCES, and the refusal is alerted under rule id tamper-trace-refused.
#     The open never answers EPERM: mm_access folds ptrace_may_access, a
#     boolean, into -EACCES, so the alert is what names the guard as the
#     refuser rather than another check on the way.
#   * The refused signal is alerted under component tamper_protection with
#     rule id tamper-signal-refused.
#   * Binding a file over the agent's configuration fails with EPERM through
#     both mount(2) and the move_mount(2) util-linux uses, alerted as
#     tamper-mount-refused.
#   * A lazy unmount of the BPF filesystem holding the pins fails with EPERM,
#     alerted as tamper-unmount-refused, and the pins are still there.
#
# The community agent never arms the guard: arming belongs
# to a build that also brings the signed stop that ends a guarded agent.
# A lane running such a build (EBPFSENTINEL_AGENT_BIN) claims
# `tamper-guard`, hands the arming keys through EBPFSENTINEL_CONFIG_OVERLAY
# and the signed stop through EBPFSENTINEL_AGENT_STOP_HOOK. Every other lane
# asserts the guard is reported unarmed, so a build that arms it on a lane
# that does not claim it fails here instead of skipping.
#
# Requires: root, kernel >= 6.18, the BPF LSM, jq, python3, ss. Local lane.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool ss

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 162 signals the agent from beside it (local lane only)"
    fi

    export DATA_DIR="/tmp/ebpfsentinel-test-data-tamper-$$"
    mkdir -p "$DATA_DIR"

    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-identity-across-hosts.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }

    # The task serving the API is the agent the guard protects; the
    # processes that launched it are not.
    export GUARDED_PID
    GUARDED_PID="$(ss -Htlnp "sport = :${AGENT_HTTP_PORT}" 2>/dev/null \
        | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)"
    [ -n "$GUARDED_PID" ] || { echo "no process holds the API port" >&2; return 1; }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-tamper-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _guard_armed - the agent's own word on the guard, true or false.
_guard_armed() {
    api_get /api/v1/ebpf/status |
        jq -r '[.programs[] | select((.name | gsub("_"; "-")) == "lsm-tamper-guard") | .loaded][0] // false'
}

# _errno_of <action> <pid> - the errno the attempt failed with, 0 when it
# went through. Actions: signal-<n>, open-mem, bind-over and
# bind-private-over (the argument is the path, the second also carries
# MS_PRIVATE, which the kernel reads after MS_BIND), lazy-umount (the
# argument is the mount point).
_errno_of() {
    python3 - "$1" "$2" <<'PY'
import ctypes, os, sys
action, arg = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
MS_BIND, MS_PRIVATE, MNT_DETACH = 0x1000, 1 << 18, 0x2
try:
    if action.startswith("signal-"):
        os.kill(int(arg), int(action.split("-", 1)[1]))
    elif action == "open-mem":
        os.close(os.open(f"/proc/{int(arg)}/mem", os.O_RDONLY))
    elif action in ("bind-over", "bind-private-over"):
        flags = MS_BIND | (MS_PRIVATE if action == "bind-private-over" else 0)
        if libc.mount(b"/dev/null", arg.encode(), None, flags, None) != 0:
            raise OSError(ctypes.get_errno(), "mount")
        libc.umount2(arg.encode(), MNT_DETACH)
    elif action == "lazy-umount":
        if libc.umount2(arg.encode(), MNT_DETACH) != 0:
            raise OSError(ctypes.get_errno(), "umount2")
    print(0)
except OSError as e:
    print(e.errno)
PY
}

# _require_armed - skip where the lane does not claim the guard; where it
# does, the guard needs the BPF LSM at boot.
_require_armed() {
    lane_claims tamper-guard \
        || lane_skip tamper-guard "the agent under test does not arm the tamper guard"
    grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
        || lane_skip bpf-lsm "the BPF LSM is not active on this host (lsm=bpf at boot)"
}

# ── Tests ───────────────────────────────────────────────────────────

@test "a lane that does not claim the guard runs an agent that leaves it unarmed" {
    if lane_claims tamper-guard; then
        env_skip "this lane claims the tamper guard; the refusals below are its assertions"
    fi
    [ "$(_guard_armed)" = "false" ]
}

@test "SIGTERM from root is refused with EPERM and the agent keeps answering" {
    _require_armed
    [ "$(_guard_armed)" = "true" ]
    [ "$(_errno_of signal-15 "$GUARDED_PID")" = "1" ]
    sleep 1
    kill -0 "$GUARDED_PID"
    api_get /healthz >/dev/null
}

@test "SIGKILL from root is refused with EPERM" {
    _require_armed
    [ "$(_errno_of signal-9 "$GUARDED_PID")" = "1" ]
    sleep 1
    kill -0 "$GUARDED_PID"
}

@test "opening the agent's memory is refused with EACCES and alerted as a trace" {
    _require_armed
    [ "$(_errno_of open-mem "$GUARDED_PID")" = "13" ]
    local alert
    alert="$(wait_for_alert '[.[] | select(.component == "tamper_protection" and .rule_id == "tamper-trace-refused")] | first // empty' 30)"
    [ -n "$alert" ]
}

@test "the refused signal is alerted under tamper_protection" {
    _require_armed
    local alert
    alert="$(wait_for_alert '[.[] | select(.component == "tamper_protection" and .rule_id == "tamper-signal-refused")] | first // empty' 30)"
    [ -n "$alert" ]
}

@test "binding a file over the configuration is refused with EPERM through either mount call" {
    _require_armed
    [ "$(_errno_of bind-over "$PREPARED_CONFIG")" = "1" ]
    # A propagation flag beside MS_BIND is still a bind to the kernel.
    [ "$(_errno_of bind-private-over "$PREPARED_CONFIG")" = "1" ]
    # util-linux mounts through open_tree and move_mount where it can.
    run mount --bind /dev/null "$PREPARED_CONFIG"
    [ "$status" -ne 0 ]
    ! findmnt -n --mountpoint "$PREPARED_CONFIG" >/dev/null
    local alert
    alert="$(wait_for_alert '[.[] | select(.component == "tamper_protection" and .rule_id == "tamper-mount-refused")] | first // empty' 30)"
    [ -n "$alert" ]
}

@test "a lazy unmount of the filesystem holding the pins is refused with EPERM" {
    _require_armed
    local pins="${EBPFSENTINEL_PIN_DIR:-/sys/fs/bpf/ebpfsentinel-links}"
    [ -d "$pins" ] || env_skip "the agent under test pins nothing under $pins"
    local holder
    holder="$(findmnt -n -o TARGET --target "$pins")"
    [ -n "$holder" ] && [ "$holder" != "/" ]
    [ "$(_errno_of lazy-umount "$holder")" = "1" ]
    [ -d "$pins" ]
    [ "$(findmnt -n -o FSTYPE --target "$pins")" = "bpf" ]
    local alert
    alert="$(wait_for_alert '[.[] | select(.component == "tamper_protection" and .rule_id == "tamper-unmount-refused")] | first // empty' 30)"
    [ -n "$alert" ]
}
