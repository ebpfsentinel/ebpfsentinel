#!/usr/bin/env bats
# 88-host-integrity.bats - who else reads the node's traffic, who else sits on
# its network path, and whether the agent's own programs can be taken away.
#
# The suite asserts:
#
#   * A packet socket opened after the agent started is listed with the
#     process and executable holding it and raises one raw-socket-opened
#     alert; one carrying a classic filter is listed with the filter's
#     length.
#   * An XDP program another tool attaches is listed as foreign, on the
#     interface it was attached to, and none of the agent's own programs is.
#   * Where the kernel runs the BPF LSM, the guard reports itself protected
#     and a detach of the agent's XDP link from another process is refused,
#     the link staying where it was; so is opening one of the agent's maps
#     for writing.
#   * With `bpf` masked out of the security modules, the guard reports the
#     node unprotected with a reason, the same detach succeeds, and the
#     inventory raises network-path-link-detached for it; a program put in
#     the agent's place at once raises network-path-program-replaced naming
#     it. The module list is shown through a bind mount in a private mount
#     namespace, as in 86.
#
# Requires: root, kernel >= 6.18, jq, python3, bpftool, unshare.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-integrity-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-host-integrity.yaml")"
    export PREPARED_CONFIG
}

teardown() {
    [ -f "${DATA_DIR}/holder.pid" ] && kill "$(cat "${DATA_DIR}/holder.pid")" 2>/dev/null
    rm -f "${DATA_DIR}/holder.pid"
    ip link del fp-dummy0 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

_start() {
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
}

# Wait for the inventory to have read at least twice: the first reading
# primes and raises nothing, so a socket opened before the second one would
# be taken for part of the node.
_wait_inventory_primed() {
    local first waited=0 now
    first="$(api_get /api/v1/ebpf/raw-sockets | jq -r '.scanned_at_ns')"
    while [ "$waited" -lt 20 ]; do
        now="$(api_get /api/v1/ebpf/raw-sockets | jq -r '.scanned_at_ns')"
        [ "$now" != "0" ] && [ "$now" != "$first" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

# Open a packet socket and hold it. With an argument, attach a classic
# filter of that many instructions, each accepting the whole packet.
_hold_packet_socket() {
    local instructions="${1:-0}"
    python3 - "$instructions" <<'PY' &
import ctypes, socket, struct, sys, time
n = int(sys.argv[1])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
if n:
    insns = b"".join(struct.pack("HBBI", 0x06, 0, 0, 0xFFFF) for _ in range(n))
    buf = ctypes.create_string_buffer(insns)
    prog = struct.pack("HL", n, ctypes.addressof(buf))
    s.setsockopt(socket.SOL_SOCKET, 26, prog)
time.sleep(120)
PY
    echo "$!" > "${DATA_DIR}/holder.pid"
}

_wait_socket_of() {
    local pid="$1" waited=0 entry=""
    while [ "$waited" -lt 20 ]; do
        entry="$(api_get /api/v1/ebpf/raw-sockets \
            | jq -c --argjson pid "$pid" '[.sockets[] | select(.pid == $pid)] | first // empty')"
        [ -n "$entry" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    echo "$entry"
}

# The agent's XDP link: the link whose program is the firewall. Read from
# the descriptors that hold it rather than listed by id, because with the
# guard on the kernel refuses even root a descriptor to the link, and a
# listing stops at the first link it cannot open.
_agent_xdp_link_and_prog() {
    # Every loaded xdp_firewall, not the first: a program an earlier run left
    # behind through a pinned map is still listed, and its id is lower.
    local prog
    prog="$(bpftool -j prog show 2>/dev/null \
        | jq -r '[.[] | select(.name == "xdp_firewall") | .id | tostring] | join(",")')"
    [ -n "$prog" ] || return 1
    # grep, not awk over the glob: a process that exits between the glob and
    # the read takes its fdinfo with it, and awk stops on the first file it
    # cannot open where grep reports it and reads on.
    grep -H -E '^(link_type|link_id|prog_id):' /proc/[0-9]*/fdinfo/* 2>/dev/null \
        | awk -v p="$prog" '
            BEGIN { n = split(p, ids, ","); for (i = 1; i <= n; i++) want[ids[i]] = 1 }
            {
                split($0, part, ":")
                file = part[1]; key = part[2]; value = $NF
                if (file != seen) { seen = file; id = ""; xdp = 0 }
            }
            key == "link_type" && value == "xdp" { xdp = 1 }
            key == "link_id" { id = value }
            key == "prog_id" && (value in want) && xdp && id != "" { print id, value; exit }
        '
}

_agent_xdp_link() {
    local pair
    pair="$(_agent_xdp_link_and_prog)" || return 1
    printf '%s\n' "${pair%% *}"
}

@test "a packet socket opened after start-up is listed with its holder and alerts once" {
    _start
    _wait_inventory_primed

    local body
    body="$(api_get /api/v1/ebpf/raw-sockets)"
    [ "$(echo "$body" | jq -r '.reading')" = "true" ]

    _hold_packet_socket
    local pid entry
    pid="$(cat "${DATA_DIR}/holder.pid")"
    entry="$(_wait_socket_of "$pid")"
    [ -n "$entry" ] || {
        echo "# pid ${pid} never listed: $(api_get /api/v1/ebpf/raw-sockets | jq -c .)" >&3
        false
    }
    [ "$(echo "$entry" | jq -r '.kind')" = "raw" ]
    [ "$(echo "$entry" | jq -r '.protocol')" = "all" ]
    [ "$(echo "$entry" | jq -r '.filter')" = "absent" ]
    [ "$(echo "$entry" | jq -r '.host_netns')" = "true" ]
    assert_contains "$(echo "$entry" | jq -r '.executable // ""')" "python3"

    run wait_for_alert '.[] | select(.rule_id == "raw-socket-opened" and .component == "raw_socket") | .rule_id' 20 1
    [ "$status" -eq 0 ]
}

@test "a packet socket carrying a classic filter is listed with the filter's length" {
    _start
    _wait_inventory_primed

    _hold_packet_socket 3
    local pid entry
    pid="$(cat "${DATA_DIR}/holder.pid")"
    entry="$(_wait_socket_of "$pid")"
    [ -n "$entry" ]
    [ "$(echo "$entry" | jq -r '.filter')" = "classic" ] || {
        echo "# ${entry}" >&3
        false
    }
    [ "$(echo "$entry" | jq -r '.filter_instructions')" = "3" ]
}

@test "an XDP program another tool attaches is listed as foreign, and the agent's are not" {
    local obj="${EBPF_PROGRAM_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}/xdp-pass"
    [ -f "$obj" ] || soft_skip "no xdp-pass object at $obj"
    _start
    _wait_inventory_primed

    ip link add fp-dummy0 type dummy
    ip link set fp-dummy0 up
    ip link set dev fp-dummy0 xdpgeneric obj "$obj" sec xdp.frags

    local waited=0 body="" entry=""
    while [ "$waited" -lt 20 ]; do
        body="$(api_get /api/v1/ebpf/foreign-programs)"
        entry="$(echo "$body" | jq -c '[.programs[] | select(.interface == "fp-dummy0")] | first // empty')"
        [ -n "$entry" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    [ -n "$entry" ] || {
        echo "# fp-dummy0 never listed: $(echo "$body" | jq -c .)" >&3
        false
    }
    [ "$(echo "$entry" | jq -r '.hook')" = "xdp" ]
    [ "$(echo "$body" | jq -r '.own_programs')" -gt 0 ]
    [ "$(echo "$body" | jq '[.programs[] | select(.name == "xdp_firewall")] | length')" = "0" ] || {
        echo "# the agent's own firewall listed as foreign: $(echo "$body" | jq -c .)" >&3
        false
    }
}

@test "with the BPF LSM active, a detach of the agent's XDP link is refused" {
    grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
        || lane_skip bpf-lsm "the BPF LSM is not among this host's security modules"
    _start

    local report waited=0
    while [ "$waited" -lt 30 ]; do
        report="$(api_get /api/v1/ebpf/kernel-features | jq -c '.self_protection')"
        [ "$(echo "$report" | jq -r '.protected')" = "true" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    [ "$(echo "$report" | jq -r '.protected')" = "true" ] || {
        echo "# ${report}" >&3
        false
    }
    [ "$(echo "$report" | jq -r '.links')" -gt 0 ]
    [ "$(echo "$report" | jq -r '.maps')" -gt 0 ]

    local link
    link="$(_agent_xdp_link)"
    [ -n "$link" ]
    run bpftool link detach id "$link"
    [ "$status" -ne 0 ]
    [ "$(_agent_xdp_link)" = "$link" ]

    # The same link reached through its pin: the open itself is refused, so
    # no descriptor exists for a second thread to swap under the detach.
    local pins="${EBPFSENTINEL_LINK_PIN_DIR:-/sys/fs/bpf/ebpfsentinel-links}" pin opened=0
    [ -n "$(ls -A "$pins" 2>/dev/null)" ] || {
        echo "# the agent pinned no link under ${pins}" >&3
        false
    }
    for pin in "$pins"/*; do
        [ -e "$pin" ] || continue
        run bpftool -j link show pinned "$pin"
        if [ "$status" -eq 0 ]; then
            opened=$((opened + 1))
            echo "# ${pin} opened by another process: ${output}" >&3
        fi
    done
    [ "$opened" -eq 0 ]
    run bpftool link detach pinned "$(printf '%s\n' "$pins"/* | head -1)"
    [ "$status" -ne 0 ]
    [ "$(_agent_xdp_link)" = "$link" ]

    # A map the firewall reads, opened for writing by another process.
    # Read off the program the agent's link holds, not a leftover one.
    local map prog
    # The guard refuses another process the link itself, so the program id
    # comes from the agent's own descriptor.
    prog="$(_agent_xdp_link_and_prog)"
    prog="${prog##* }"
    map="$(bpftool -j prog show id "$prog" | jq -r '.map_ids[0] // empty')"
    [ -n "$map" ]
    run bpftool map update id "$map" key 0 0 0 0 value 0 0 0 0
    echo "# ${output}" >&3
    [ "$status" -ne 0 ]
    [[ "$output" == *"Operation not permitted"* ]]
}

# One TCX hook the agent classifies on, as `<ifindex> <attach_type>`. On the
# test host the agent is the only holder of a TCX link.
_agent_tcx_hook() {
    grep -H -E '^(link_type|ifindex|attach_type):' /proc/[0-9]*/fdinfo/* 2>/dev/null \
        | awk '
            {
                split($0, part, ":")
                file = part[1]; key = part[2]; sub(/^[^:]*:[^:]*:[ \t]*/, "", $0); value = $1
                if (file != seen) { seen = file; tcx = 0; ifindex = "" }
            }
            key == "link_type" && value == "tcx" { tcx = 1 }
            key == "ifindex" { ifindex = value }
            key == "attach_type" && tcx && ifindex != "" { print ifindex, value; exit }
        '
}

# _prog_attach_after <ifindex> <attach_type> <pin> <prog_id> - the errno of a
# BPF_PROG_ATTACH placing the pinned classifier right after program
# <prog_id> through BPF_F_AFTER and a relative descriptor, 0 when it went
# through. The descriptor sits after replace_bpf_fd in this command, four
# bytes further than in link_create.
_prog_attach_after() {
    python3 - "$@" <<'PY'
import ctypes, struct, sys
ifindex, attach_type, pin, prog_id = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
libc = ctypes.CDLL(None, use_errno=True)
SYS_BPF, OBJ_GET, PROG_ATTACH, PROG_GET_FD_BY_ID, F_AFTER = 321, 7, 8, 13, 1 << 4
def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, 64)
    rc = libc.syscall(SYS_BPF, cmd, buf, 64)
    if rc < 0:
        raise OSError(ctypes.get_errno(), "bpf")
    return rc
path = ctypes.create_string_buffer(pin.encode())
try:
    prog = bpf(OBJ_GET, struct.pack("=QII", ctypes.addressof(path), 0, 0))
    relative = bpf(PROG_GET_FD_BY_ID, struct.pack("=III", prog_id, 0, 0))
    bpf(PROG_ATTACH, struct.pack("=IIIIII", ifindex, prog, attach_type, F_AFTER, 0, relative))
    print(0)
except OSError as e:
    print(e.errno)
PY
}

@test "with the BPF LSM active, a program put ahead of the agent's classifiers is refused, and one at the tail is not" {
    grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
        || lane_skip bpf-lsm "the BPF LSM is not among this host's security modules"
    local obj="${EBPF_PROGRAM_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}/xdp-pass"
    [ -f "$obj" ] || soft_skip "no xdp-pass object at $obj"
    _start

    local report waited=0
    while [ "$waited" -lt 30 ]; do
        report="$(api_get /api/v1/ebpf/kernel-features | jq -c '.self_protection')"
        [ "$(echo "$report" | jq -r '.protected')" = "true" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    [ "$(echo "$report" | jq -r '.protected')" = "true" ]

    local hook ifindex attach dev direction
    hook="$(_agent_tcx_hook)"
    [ -n "$hook" ] || {
        echo "# the agent holds no TCX link" >&3
        false
    }
    read -r ifindex attach <<<"$hook"
    dev="$(ip -j link show | jq -r --argjson i "$ifindex" '.[] | select(.ifindex == $i) | .ifname')"
    [ -n "$dev" ]
    direction=tcx_ingress
    [ "$attach" = 47 ] && direction=tcx_egress
    local before
    before="$(bpftool -j net show dev "$dev" | jq -c '[.[].tc[]? | .id]')"

    # Any classifier will do; the pass program loaded as one returns 2, which
    # tc reads as a drop, so it never stays on the hook.
    local pin="/sys/fs/bpf/ebpfsentinel-test-tcx-$$"
    bpftool prog load "$obj" "$pin" type tc
    run bpftool net attach "$direction" pinned "$pin" dev "$dev" prepend
    echo "# prepend: ${output}" >&3
    [ "$status" -ne 0 ] || {
        bpftool net detach "$direction" dev "$dev" 2>/dev/null || true
        rm -f "$pin"
        false
    }
    [ "$(bpftool -j net show dev "$dev" | jq -c '[.[].tc[]? | .id]')" = "$before" ]

    # Right after the agent's first classifier is among them, not the tail.
    local first after_errno
    first="$(echo "$before" | jq -r '.[0] // empty')"
    if [ -n "$first" ] && [ "$(echo "$before" | jq 'length')" -gt 1 ]; then
        after_errno="$(_prog_attach_after "$ifindex" "$attach" "$pin" "$first")"
        echo "# attach after ${first}: errno ${after_errno}" >&3
        [ "$after_errno" != 0 ] || bpftool net detach "$direction" dev "$dev" 2>/dev/null || true
        [ "$after_errno" = 1 ] || {
            rm -f "$pin"
            false
        }
        [ "$(bpftool -j net show dev "$dev" | jq -c '[.[].tc[]? | .id]')" = "$before" ]
    fi

    run bpftool net attach "$direction" pinned "$pin" dev "$dev"
    local tail_status="$status" tail_output="$output"
    local prog
    prog="$(bpftool -j prog show pinned "$pin" | jq -r '.id')"
    bpftool -j net show dev "$dev" | jq -e --argjson p "$prog" '[.[].tc[]? | select(.id == $p)] | length == 1' >/dev/null \
        && bpftool net detach "$direction" dev "$dev" 2>/dev/null
    rm -f "$pin"
    [ "$tail_status" -eq 0 ] || {
        echo "# tail: ${tail_output}" >&3
        false
    }
}

@test "with bpf masked out of the modules, the node is unprotected and a detach alerts" {
    [ -r /sys/kernel/security/lsm ] || env_skip "securityfs is not mounted on this host"
    local fake="${DATA_DIR}/lsm"
    tr ',' '\n' </sys/kernel/security/lsm | grep -vx 'bpf' | paste -sd, - | tr -d '\n' >"$fake"
    EBPF_AGENT_LSM_FILE="$fake" start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
    _wait_inventory_primed

    local report
    report="$(api_get /api/v1/ebpf/kernel-features | jq -c '.self_protection')"
    [ "$(echo "$report" | jq -r '.protected')" = "false" ]
    [ -n "$(echo "$report" | jq -r '.reason // empty')" ]

    local link
    link="$(_agent_xdp_link)"
    [ -n "$link" ]
    run bpftool link detach id "$link"
    [ "$status" -eq 0 ] || {
        echo "# detach refused without the guard: ${output}" >&3
        false
    }

    run wait_for_alert '.[] | select(.rule_id == "network-path-link-detached" and .component == "network_path") | .rule_id' 20 1
    [ "$status" -eq 0 ]
}

@test "with bpf masked out, a program put in the agent's place is reported as replacing it" {
    [ -r /sys/kernel/security/lsm ] || env_skip "securityfs is not mounted on this host"
    local obj="${EBPF_PROGRAM_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}/xdp-pass"
    [ -f "$obj" ] || soft_skip "no xdp-pass object at $obj"
    local fake="${DATA_DIR}/lsm"
    tr ',' '\n' </sys/kernel/security/lsm | grep -vx 'bpf' | paste -sd, - | tr -d '\n' >"$fake"
    EBPF_AGENT_LSM_FILE="$fake" start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
    _wait_inventory_primed

    local link
    link="$(_agent_xdp_link)"
    [ -n "$link" ]
    # Both inside one reading of the inventory: the agent's program goes and
    # another takes the hook it held.
    bpftool link detach id "$link"
    ip link set dev "$EBPF_VETH_HOST" xdp obj "$obj" sec xdp.frags

    run wait_for_alert '[.[] | select(.rule_id == "network-path-program-replaced")] | first' 20 1
    ip link set dev "$EBPF_VETH_HOST" xdp off 2>/dev/null || true
    [ "$status" -eq 0 ] || {
        api_get /api/v1/alerts | jq -c '[(.alerts // .)[] | select(.rule_id | startswith("network-path"))]' >&3
        false
    }
    echo "$output" | jq -c '{rule_id, message}'
    assert_contains "$(echo "$output" | jq -r '.message')" "$EBPF_VETH_HOST"
}
