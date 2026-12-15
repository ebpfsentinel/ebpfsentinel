#!/usr/bin/env bats
# 91-network-executables.bats - only the executables in the list open an
# internet socket on this host, or use one, decided in the kernel at
# socket_create, socket_connect, socket_sendmsg, socket_recvmsg and
# socket_accept.
#
# The suite asserts:
#
#   * In observe, an executable outside the list still gets its socket, and
#     one alert names its pid and the device and inode of its binary, read
#     off the task by the kernel, as what would have been refused.
#   * An executable in the list raises nothing.
#   * In enforce, the same call is refused with a permission error, the
#     alert says refused, and the listed executable and the agent's own API
#     keep working.
#   * In enforce, a datagram socket that existed before the list started
#     sends nothing to an address from an executable outside it.
#   * In enforce, a socket connected before the list started, as one handed
#     down across exec would be, neither sends nor receives, and a listening
#     socket opened before it, as a service manager opens one for socket
#     activation, accepts nothing.
#   * An unlisted executable that unmaps itself and names a listed one as
#     its executable through prctl is refused the replacement.
#   * With the agent stopped, the refusal is gone: the call goes through.
#
# Requires: root, kernel >= 6.18, the BPF LSM active at boot, jq, python3,
# curl, gcc.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool curl

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-execnet-$$"
    mkdir -p "$DATA_DIR"
    create_test_netns

    export PYTHON_BIN CURL_BIN
    PYTHON_BIN="$(readlink -f "$(command -v python3)")"
    CURL_BIN="$(readlink -f "$(command -v curl)")"
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "${PREPARED_CONFIG:-}"
}

teardown() {
    stop_ebpf_agent 2>/dev/null || true
}

_require_bpf_lsm() {
    grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
        || lane_skip bpf-lsm "the BPF LSM is not among this host's security modules"
}

# _start <observe|enforce>
_start() {
    local mode="$1" fixture="${DATA_DIR}/config-${1}.yaml"
    sed -e "s|__EXEC_MODE__|${mode}|" -e "s|__CURL__|${CURL_BIN}|" \
        "${FIXTURE_DIR}/config-ebpf-network-executables.yaml" > "$fixture"
    PREPARED_CONFIG="$(prepare_ebpf_config "$fixture")"
    export PREPARED_CONFIG
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
    # The list attaches after the datapath reports ready.
    local attempt=0
    while ! grep -q "network executables ${mode}" "$AGENT_LOG_FILE" && [ "$attempt" -lt 30 ]; do
        sleep 0.5
        attempt=$((attempt + 1))
    done
    grep -q "network executables ${mode}" "$AGENT_LOG_FILE" || {
        echo "# the list did not start in ${mode}" >&3
        tail -30 "$AGENT_LOG_FILE" >&3
        false
    }
}

# _python_socket - open and connect an internet socket from the unlisted
# binary; prints "ok <pid>" or "refused <errno> <pid>".
_python_socket() {
    "$PYTHON_BIN" - "$EBPF_NS_IP" <<'PY'
import errno, os, socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((sys.argv[1], 9))
    print("ok", os.getpid())
except OSError as e:
    print("refused", errno.errorcode.get(e.errno, e.errno), os.getpid())
PY
}

# _binary_identity [path] - the identity the kernel reads for an executable,
# the interpreter unless named: its inode, and the device of its superblock as
# /proc/self/mountinfo prints it.
# stat answers with another device on btrfs and on an overlay whose layers sit
# on two filesystems (the datapath lane's floor guest).
_binary_identity() {
    "$PYTHON_BIN" - "${1:-$PYTHON_BIN}" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_PATH)
ino = os.fstat(fd).st_ino
with open(f"/proc/self/fdinfo/{fd}") as f:
    mnt = next(l.split()[1] for l in f if l.startswith("mnt_id:"))
with open("/proc/self/mountinfo") as f:
    major, minor = next(l.split()[2] for l in f if l.split()[0] == mnt).split(":")
print(f"executable dev {os.makedev(int(major), int(minor))} inode {ino}")
PY
}

@test "in observe an unlisted executable keeps its socket and is reported by pid and inode" {
    _require_bpf_lsm
    _start observe

    local out pid identity
    out="$(_python_socket)"
    [ "${out%% *}" = "ok" ] || {
        echo "# observe refused the call: ${out}" >&3
        false
    }
    pid="${out##* }"
    identity="$(_binary_identity)"

    run wait_for_alert ".[] | select(.rule_id == \"network-executables\" and (.message | contains(\"pid ${pid} \"))) | .message" 15 1
    [ "$status" -eq 0 ] || {
        echo "# no alert for pid ${pid}" >&3
        api_get /api/v1/alerts | jq -c '[.alerts // . | .[] | select(.rule_id == "network-executables")]' >&3
        false
    }
    assert_contains "$output" "would refuse"
    assert_contains "$output" "$identity"

    # curl is listed: its calls to the agent raise nothing. Read by curl's
    # own identity rather than by a count, since the helper's connect is a
    # second event of its own that may land after any count taken here.
    local curl_identity
    curl_identity="$(_binary_identity "$CURL_BIN")"
    api_get /healthz >/dev/null
    sleep 2
    [ "$(api_get /api/v1/alerts | jq --arg id "$curl_identity" \
        '[.alerts // . | .[] | select(.rule_id == "network-executables"
            and (.message | contains($id)))] | length')" = 0 ]
}

@test "in enforce an unlisted executable is refused, and the listed one and the agent keep working" {
    _require_bpf_lsm
    _start enforce

    local out pid
    out="$(_python_socket)"
    [ "${out%% *}" = "refused" ] || {
        echo "# enforce let the call through: ${out}" >&3
        false
    }
    case "$out" in
        "refused EPERM "* | "refused EACCES "*) ;;
        *)
            echo "# refused with an unexpected error: ${out}" >&3
            false
            ;;
    esac
    pid="${out##* }"

    run wait_for_alert ".[] | select(.rule_id == \"network-executables\" and (.message | contains(\"pid ${pid} \"))) | .message" 15 1
    [ "$status" -eq 0 ]
    assert_contains "$output" "network executables refused"
    assert_contains "$output" "$(_binary_identity)"

    api_get /healthz >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
}

@test "in enforce a datagram socket opened before the list sends nothing to an address" {
    _require_bpf_lsm

    # The socket exists before the agent starts, as one handed down by a
    # parent would: neither socket_create nor socket_connect is ever asked
    # about it, so the send to an address is the only call left to decide.
    local go="${BATS_TEST_TMPDIR}/go" out="${BATS_TEST_TMPDIR}/out"
    mkfifo "$go"
    "$PYTHON_BIN" - "$EBPF_NS_IP" "$go" "$out" 3>&- <<'PY' &
import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
open(sys.argv[3] + ".ready", "w").close()
open(sys.argv[2]).read()
try:
    s.sendto(b"x", (sys.argv[1], 9))
    result = "ok"
except OSError as e:
    result = "refused " + errno.errorcode.get(e.errno, str(e.errno))
with open(sys.argv[3], "w") as f:
    f.write(result)
PY
    local holder=$! attempt=0
    while [ ! -e "${out}.ready" ] && [ "$attempt" -lt 50 ]; do
        sleep 0.1
        attempt=$((attempt + 1))
    done
    [ -e "${out}.ready" ]

    _start enforce
    echo go > "$go"
    wait "$holder"
    case "$(cat "$out")" in
        "refused EPERM" | "refused EACCES") ;;
        *)
            echo "# the send went through: $(cat "$out")" >&3
            false
            ;;
    esac
}

# _held <connected|listening> - a socket opened by the unlisted binary before
# the agent starts, used once the list enforces. Prints the outcome of each
# use, one per line.
_held() {
    local kind="$1" go="${BATS_TEST_TMPDIR}/go-$1" out="${BATS_TEST_TMPDIR}/out-$1"
    mkfifo "$go"
    "$PYTHON_BIN" - "$kind" "$EBPF_NS_IP" "$go" "$out" 3>&- <<'PY' &
import errno, socket, sys
kind, peer, go, out = sys.argv[1:5]
if kind == "connected":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((peer, 9))
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    with open(out + ".port", "w") as f:
        f.write(str(s.getsockname()[1]))
open(out + ".ready", "w").close()
open(go).read()
results = []
def attempt(name, call):
    try:
        call()
        results.append(name + " ok")
    except BlockingIOError:
        results.append(name + " ok")
    except OSError as e:
        results.append(name + " refused " + errno.errorcode.get(e.errno, str(e.errno)))
if kind == "connected":
    attempt("send", lambda: s.send(b"x"))
    s.setblocking(False)
    attempt("recv", lambda: s.recv(16))
else:
    s.settimeout(5)
    attempt("accept", lambda: s.accept())
with open(out, "w") as f:
    f.write("\n".join(results))
PY
    HELD_PID=$!
    local attempt=0
    while [ ! -e "${out}.ready" ] && [ "$attempt" -lt 50 ]; do
        sleep 0.1
        attempt=$((attempt + 1))
    done
    [ -e "${out}.ready" ]
}

@test "in enforce a socket connected before the list neither sends nor receives" {
    _require_bpf_lsm
    _held connected
    _start enforce
    echo go > "${BATS_TEST_TMPDIR}/go-connected"
    wait "$HELD_PID"
    local out
    out="$(cat "${BATS_TEST_TMPDIR}/out-connected")"
    case "$out" in
        *"send refused EPERM"* | *"send refused EACCES"*) ;;
        *)
            echo "# the connected send went through: ${out}" >&3
            false
            ;;
    esac
    case "$out" in
        *"recv refused EPERM"* | *"recv refused EACCES"*) ;;
        *)
            echo "# the receive went through: ${out}" >&3
            false
            ;;
    esac
}

@test "in enforce a listening socket opened before the list accepts nothing" {
    _require_bpf_lsm
    _held listening
    _start enforce
    local port
    port="$(cat "${BATS_TEST_TMPDIR}/out-listening.port")"
    echo go > "${BATS_TEST_TMPDIR}/go-listening"
    # curl is listed: its connection is queued by the kernel, and the
    # unlisted holder's accept is what the list decides.
    "$CURL_BIN" -s -m 3 "http://127.0.0.1:${port}/" >/dev/null 2>&1 || true
    wait "$HELD_PID"
    local out
    out="$(cat "${BATS_TEST_TMPDIR}/out-listening")"
    case "$out" in
        "accept refused EPERM" | "accept refused EACCES") ;;
        *)
            echo "# the accept went through: ${out}" >&3
            false
            ;;
    esac
}

@test "in enforce an unlisted executable cannot take a listed one's identity" {
    _require_bpf_lsm
    require_tool gcc
    local poc="${BATS_TEST_TMPDIR}/exe-replace"
    # Plain code at a fixed address: the payload is copied out of the
    # binary and run after the binary is unmapped.
    gcc -O2 -fno-stack-protector -fcf-protection=none -fno-pic -no-pie \
        -o "$poc" "${PROJECT_ROOT}/tests/integration/scripts/exe-replace.c"
    _start enforce
    # It unmaps itself, names curl as its executable, then connects: the
    # replacement is refused, so it is never judged as curl.
    run "$poc" "$CURL_BIN" "$EBPF_NS_IP" 9
    case "$status" in
        101 | 113) ;;
        *)
            echo "# the replacement was not refused: exit ${status}" >&3
            false
            ;;
    esac
}

@test "with the agent stopped the refusal is gone" {
    _require_bpf_lsm
    _start enforce
    [ "$(_python_socket | cut -d' ' -f1)" = "refused" ]
    stop_ebpf_agent
    sleep 1
    local out
    out="$(_python_socket)"
    [ "${out%% *}" = "ok" ] || {
        echo "# the call is still refused with the agent gone: ${out}" >&3
        false
    }
}
