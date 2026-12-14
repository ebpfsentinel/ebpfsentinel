#!/usr/bin/env bats
# 180-timed-block-ends-without-the-agent.bats - a block given a lifetime ends
# in the kernel at its time, even when no agent is left to take it out.
#
# The suite asserts:
#
#   * An address blacklisted through the API with a short `ttl_secs` is
#     refused at once by the firewall.
#   * Killed with SIGKILL, the agent leaves its links pinned and the block
#     still holds before its deadline: the datapath keeps enforcing.
#   * Past the deadline, with still no agent running, the address passes
#     again: the firewall reads the deadline the entry carries and deletes
#     the entry itself, so a timed block never outlives its time because the
#     process that set it is gone.
#
# Local lane only: the client is the test namespace, and the agent and the
# listener run on the host the suite runs on.
#
# Requires: root, kernel >= 6.18, bpftool, ncat, jq, the eBPF objects of this
# checkout (`cargo xtask ebpf-build`).

load '../lib/helpers'
load '../lib/ebpf_helpers'

PORT=9988
TTL_SECS=8

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool
    require_tool ncat
    require_tool jq
    if [ "${EBPF_2VM_MODE:-false}" = "true" ] || [ "${EBPF_3VM_MODE:-false}" = "true" ]; then
        env_skip "suite 180 restarts the agent on its own host (local lane only)"
    fi

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-timed-block-$$"
    mkdir -p "$DATA_DIR"

    stop_ebpf_agent 2>/dev/null || true
    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-ips.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
}

teardown_file() {
    pkill -f "ncat -l -p ${PORT}" 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    env -u EBPFSENTINEL_WARDEN_SOCK "${PROJECT_ROOT}/target/release/ebpfsentinel-agent" \
        uninstall >/dev/null 2>&1 || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-timed-block-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _listen - a listener on the host that answers each connection, for the
# length of one test.
_listen() {
    nohup timeout 30 ncat -l -p "$PORT" -k -e /bin/cat >/dev/null 2>&1 &
    sleep 0.5
}

# _reaches - whether a connection from the test namespace to the host
# completes and gets an answer.
_reaches() {
    local out
    out="$(echo HELLO | ip netns exec "$EBPF_TEST_NS" \
        timeout 4 ncat -w 2 --no-shutdown "$EBPF_HOST_IP" "$PORT" 2>/dev/null)" || true
    [ -n "$out" ]
}

# _refused - the opposite, written out: bats does not fail a test on a
# negated command that is not its last.
_refused() {
    if _reaches; then
        echo "# port ${PORT} was reached" >&3
        return 1
    fi
}

@test "the namespace reaches the host before any block" {
    _listen
    _reaches
}

@test "a blacklisted address with a short lifetime is refused at once" {
    api_post /api/v1/ips/blacklist \
        "{\"ip\":\"${EBPF_NS_IP}\",\"reason\":\"timed-block-suite\",\"ttl_secs\":${TTL_SECS}}" \
        >/dev/null
    _load_http_status
    [[ "$HTTP_STATUS" =~ ^20[01]$ ]]
    # Kept for the later tests: each runs in a subshell of its own.
    date +%s > "${DATA_DIR}/blocked-at"
    _listen
    _refused
}

@test "with the agent killed the block still holds before its deadline" {
    pkill -9 -f 'ebpfsentinel-agent(-staged)? .*--config' 2>/dev/null || true
    local waited=0
    while pgrep -f 'ebpfsentinel-agent(-staged)? .*--config' >/dev/null 2>&1; do
        waited=$((waited + 1))
        [ "$waited" -lt 20 ]
        sleep 0.2
    done
    local blocked_at
    blocked_at="$(cat "${DATA_DIR}/blocked-at")"
    [ $(($(date +%s) - blocked_at)) -lt $((TTL_SECS - 2)) ] || soft_skip "the deadline passed before the check"
    _listen
    _refused
}

@test "past its deadline the address passes with no agent running" {
    local blocked_at now
    blocked_at="$(cat "${DATA_DIR}/blocked-at")"
    now="$(date +%s)"
    local wait_for=$((blocked_at + TTL_SECS + 1 - now))
    [ "$wait_for" -le 0 ] || sleep "$wait_for"
    run pgrep -f 'ebpfsentinel-agent(-staged)? .*--config'
    [ "$status" -ne 0 ]
    _listen
    _reaches
}
