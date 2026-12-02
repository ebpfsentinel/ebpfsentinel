#!/usr/bin/env bats
# 84-a-write-is-refused-without-the-bpf-lsm.bats - the write refusal on its
# fanotify route: a permission group on the inodes of the watched paths,
# for the hosts whose kernel has no BPF LSM active.
#
# The suite asserts:
#
#   * The kernel-features report names the route and counts its inode
#     marks: one per directory under a watched directory, one per watched
#     file.
#   * A process creating files under the watched directory is refused at
#     the tenth write-open, and only nine files carry a byte.
#   * Reading the same files again and again is never counted.
#   * Under a system directory, and on a system file, the first write-open
#     by an unexpected executable is refused, the expected writer writes,
#     and a file beside the held one is free.
#   * The alerts and the route's own counters say what was refused.
#   * With the agent stopped, every write goes through: closing the group
#     allows what it held.
#   * Killed with SIGKILL while a writer is working, the agent leaves the
#     node writable at once: no open hangs and nothing more is refused.
#   * In shadow every write goes through, no alert is raised, and the
#     reading at /api/v1/host-rules/write-refusal counts the writer that
#     would have been refused under its workload, with when it started
#     counting.
#
# Runs on any host: the route is named in the configuration rather than
# chosen for want of the BPF LSM.

load '../lib/helpers'
load '../lib/ebpf_helpers'

THRESHOLD=10
ATTEMPTS=20

setup_file() {
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_root

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 84 writes its files on the agent's host (local lane only)"
    fi

    export DATA_DIR="/var/tmp/ebpfsentinel-test-data-fanotify-refusal-$$"
    # Every directory the tests write in exists before the agent walks the
    # set: a directory created later is marked at the next refresh.
    mkdir -p "${DATA_DIR}/watched/run" "${DATA_DIR}/watched/read" \
        "${DATA_DIR}/outside" "${DATA_DIR}/system" "${DATA_DIR}/bin"
    # A copy of perl, not of tee: where coreutils is one binary (uutils), it
    # refuses to run under any name but its own.
    install -m 0755 "$(readlink -f "$(command -v perl)")" "${DATA_DIR}/bin/expected-writer"
    echo original >"${DATA_DIR}/held.conf"
    for n in 0 1 2 3 4; do echo "kept" >"${DATA_DIR}/watched/read/doc${n}.txt"; done

    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    create_test_netns
    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-fanotify-write-refusal.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
    _wait_enforcing || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "the fanotify route never reported itself in force" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/var/tmp/ebpfsentinel-test-data-fanotify-refusal-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _wait_enforcing [false] - the refusal reports itself attached and in
# force, or with `false` attached and counting in shadow.
_wait_enforcing() {
    local attempt=0 body
    while [ "${attempt}" -lt 30 ]; do
        body="$(api_get /api/v1/ebpf/kernel-features 2>/dev/null)" || body=""
        [ "$(jq -r '.write_refusal.route' <<<"${body}" 2>/dev/null)" = "fanotify" ] &&
            [ "$(jq -r '.write_refusal.attached' <<<"${body}" 2>/dev/null)" = "true" ] &&
            [ "$(jq -r '.write_refusal.enforcing' <<<"${body}" 2>/dev/null)" = "${1:-true}" ] && return 0
        sleep 0.5
        attempt=$((attempt + 1))
    done
    return 1
}

# _write <dir> <count> - one process creating <count> files under <dir>;
# prints one line per open, `ok` or the errno.
_write() {
    python3 - "$1" "$2" <<'PY'
import errno, os, sys
root, count = sys.argv[1], int(sys.argv[2])
for n in range(count):
    try:
        with open(os.path.join(root, f"doc{n}.txt"), "w") as f:
            f.write("payload\n")
        print("ok")
    except OSError as e:
        print(errno.errorcode[e.errno])
PY
}

# _read <dir> <rounds> - one process reading every file under <dir>
# <rounds> times; prints how many reads failed.
_read() {
    python3 - "$1" "$2" <<'PY'
import os, sys
root, rounds = sys.argv[1], int(sys.argv[2])
failed = 0
for _ in range(rounds):
    for name in os.listdir(root):
        try:
            with open(os.path.join(root, name)) as f:
                f.read()
        except OSError:
            failed += 1
print(failed)
PY
}

# _kill_agent_while_writing <dir> - SIGKILL the agent's whole group while a
# second writer is creating files under <dir>, and wait for it to be gone.
# Prints the background writer's exit status: 124 means an open hung.
_kill_agent_while_writing() {
    local dir="$1" pid bg n=0
    mkdir -p "${dir}"
    timeout 15 bash -c 'for n in $(seq 0 199); do echo x >"$1/bg${n}.txt" 2>/dev/null; sleep 0.01; done; exit 0' _ "${dir}" &
    bg=$!
    sleep 0.3
    pid="$(cat "${AGENT_PID_FILE}")"
    kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "${pid}"
    while kill -0 "${pid}" 2>/dev/null && [ "${n}" -lt 50 ]; do
        sleep 0.1
        n=$((n + 1))
    done
    wait "${bg}"
    echo "$?"
}

# ── Tests ───────────────────────────────────────────────────────────

@test "the report names the fanotify route and counts its inode marks" {
    local body
    body="$(api_get /api/v1/ebpf/kernel-features)"
    [ "$(jq -r '.write_refusal.directories' <<<"${body}")" = "3" ]
    [ "$(jq -r '.write_refusal.system_paths' <<<"${body}")" = "2" ]
    [ "$(jq -r '.write_refusal.expected_writers' <<<"${body}")" = "1" ]
    # watched, watched/run, watched/read, system, held.conf
    [ "$(jq -r '.write_refusal.marks' <<<"${body}")" = "5" ]
}

@test "a writer past the threshold is refused at the tenth write-open and nine files carry a byte" {
    local dir="${DATA_DIR}/watched/run"
    run _write "${dir}" "${ATTEMPTS}"
    [ "$status" -eq 0 ]
    [ "$(grep -cx ok <<<"${output}")" -eq $((THRESHOLD - 1)) ]
    [ "$(grep -cx EPERM <<<"${output}")" -eq $((ATTEMPTS - THRESHOLD + 1)) ]
    [ "$(sed -n "${THRESHOLD}p" <<<"${output}")" = "EPERM" ]
    [ "$(find "${dir}" -type f -size +0 | wc -l)" -eq $((THRESHOLD - 1)) ]
}

@test "reading the same files again and again is never counted" {
    run _read "${DATA_DIR}/watched/read" 10
    [ "$status" -eq 0 ]
    [ "${output}" = "0" ]
}

@test "writes outside the watched paths are never counted" {
    run _write "${DATA_DIR}/outside" "${ATTEMPTS}"
    [ "$(grep -cx ok <<<"${output}")" -eq "${ATTEMPTS}" ]
}

@test "under a system path the first write by an unexpected executable is refused" {
    run _write "${DATA_DIR}/system" 3
    [ "$(head -n 1 <<<"${output}")" = "EPERM" ]
    [ "$(grep -cx ok <<<"${output}")" -eq 0 ]
    run tee "${DATA_DIR}/held.conf" <<<"tampered"
    [ "$status" -ne 0 ]
    [ "$(cat "${DATA_DIR}/held.conf")" = "original" ]
    run cat "${DATA_DIR}/held.conf"
    [ "$status" -eq 0 ]
}

# _expected_write <file> - write stdin to <file> as the expected writer,
# failing when the open or the write is refused, as tee would.
_expected_write() {
    "${DATA_DIR}/bin/expected-writer" -e '
        open(my $f, ">", $ARGV[0]) or die "$!\n";
        print {$f} <STDIN> or die "$!\n";
        close($f) or die "$!\n";
    ' "$1"
}

@test "the expected writer writes under a system path, and a file beside the held one is free" {
    run _expected_write "${DATA_DIR}/system/unit.conf" <<<"expected"
    [ "$status" -eq 0 ]
    [ "$(cat "${DATA_DIR}/system/unit.conf")" = "expected" ]
    run _expected_write "${DATA_DIR}/held.conf" <<<"updated"
    [ "$status" -eq 0 ]
    [ "$(cat "${DATA_DIR}/held.conf")" = "updated" ]
    run tee "${DATA_DIR}/beside.conf" <<<"free"
    [ "$status" -eq 0 ]
}

@test "the alerts and the route's counters say what was refused" {
    local alert
    alert="$(wait_for_alert "[.[] | select(.rule_id == \"write-refusal\" and (.message | contains(\"${DATA_DIR}/watched\")))] | first" 30 1)"
    [ -n "${alert}" ]
    jq -e '.message | contains("opening for writing `doc9.txt`")' <<<"${alert}"
    alert="$(wait_for_alert "[.[] | select(.rule_id == \"write-refusal\" and (.message | contains(\"under the system path\")))] | first" 30 1)"
    [ -n "${alert}" ]
    local refused expected
    refused="$(wait_for_metric ebpfsentinel_packets_total 1 30 '{interface="WRITE_REFUSAL_FALLBACK",action="refused"}')"
    [ "${refused%.*}" -ge $((ATTEMPTS - THRESHOLD + 1)) ]
    expected="$(wait_for_metric ebpfsentinel_packets_total 1 30 '{interface="WRITE_REFUSAL_FALLBACK",action="expected"}')"
    [ "${expected%.*}" -ge 2 ]
}

@test "with the agent stopped every write goes through: closing the group fails open" {
    stop_ebpf_agent
    local dir="${DATA_DIR}/watched/run"
    rm -f "${dir}"/doc*.txt
    run _write "${dir}" "${ATTEMPTS}"
    [ "$(grep -cx ok <<<"${output}")" -eq "${ATTEMPTS}" ]
    run tee "${DATA_DIR}/held.conf" <<<"after"
    [ "$status" -eq 0 ]
}

@test "killed with SIGKILL mid-enforcement, the agent leaves the node writable at once" {
    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30
    _wait_enforcing
    # In force: the same run is refused before the kill.
    # The marks are on the directories that existed at start, so every
    # phase writes in the same one.
    local dir="${DATA_DIR}/watched/run"
    rm -f "${dir}"/*.txt
    run _write "${dir}" "${ATTEMPTS}"
    grep -qx EPERM <<<"${output}"
    run tee "${DATA_DIR}/held.conf" <<<"refused"
    [ "$status" -ne 0 ]

    rm -f "${dir}"/*.txt
    run _kill_agent_while_writing "${dir}"
    [ "$(tail -n 1 <<<"${output}")" = "0" ]
    if kill -0 "$(cat "${AGENT_PID_FILE}")" 2>/dev/null; then
        echo "the agent outlived the kill" >&2
        return 1
    fi

    rm -f "${dir}"/*.txt
    run timeout 10 bash -c "$(declare -f _write); _write '${dir}' ${ATTEMPTS}"
    [ "$status" -eq 0 ]
    [ "$(grep -cx ok <<<"${output}")" -eq "${ATTEMPTS}" ]
    run timeout 5 tee "${DATA_DIR}/held.conf" <<<"after the kill"
    [ "$status" -eq 0 ]
}

@test "in shadow every write goes through, nothing is raised and the reading counts what would be refused" {
    stop_ebpf_agent 2>/dev/null || true
    local shadow_config="${PREPARED_CONFIG}.shadow"
    sed 's/^    mode: enforce$/    mode: shadow/' "${PREPARED_CONFIG}" >"${shadow_config}"
    grep -qx '    mode: shadow' "${shadow_config}"
    start_ebpf_agent "${shadow_config}"
    wait_for_ebpf_loaded 30
    _wait_enforcing false
    # The alerts the enforcing runs above raised are kept across restarts, so
    # what this run raises is the difference.
    local before
    before="$(api_get /api/v1/alerts | jq '[(.alerts // .)[] | select(.rule_id == "write-refusal")] | length')"

    local dir="${DATA_DIR}/watched/run"
    rm -f "${dir}"/*.txt
    run _write "${dir}" "${ATTEMPTS}"
    if grep -qx EPERM <<<"${output}"; then
        echo "a write was refused with EPERM: ${output}" >&2
        return 1
    fi
    [ "$(grep -cx ok <<<"${output}")" -eq "${ATTEMPTS}" ]

    local body="" attempt=0
    while [ "${attempt}" -lt 30 ]; do
        body="$(api_get /api/v1/host-rules/write-refusal 2>/dev/null)" || body=""
        [ "$(jq -r '.shadow.events // 0' <<<"${body}" 2>/dev/null)" -ge 1 ] && break
        sleep 0.5
        attempt=$((attempt + 1))
    done
    jq -e '.enabled == true and .mode == "shadow" and .counting_since_ns > 0' <<<"${body}"
    # One count per writer and window, as one alert would have been.
    jq -e '.shadow.events >= 1' <<<"${body}"
    jq -e '.shadow.workloads | length > 0' <<<"${body}"
    jq -e '.recent | last | .message | contains("would refuse")' <<<"${body}"
    local raised
    raised="$(api_get /api/v1/alerts | jq '[(.alerts // .)[] | select(.rule_id == "write-refusal")] | length')"
    [ "${raised}" -eq "${before}" ]
    rm -f "${shadow_config}"
}
