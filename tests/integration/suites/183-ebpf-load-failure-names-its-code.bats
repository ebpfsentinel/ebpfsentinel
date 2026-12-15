#!/usr/bin/env bats
# 183-ebpf-load-failure-names-its-code.bats - a program the kernel would not
# attach is reported with the code and the page that explain it.
#
# The host side of the test veth is given an XDP program through netlink
# before the agent starts, so the firewall's link attach is refused there.
# The agent keeps running without its firewall, and the suite asserts:
#
#   * `/api/v1/ebpf/status` lists the firewall as not loaded, with the
#     attach code and its page, and the refused attach carries the same code.
#   * `/api/v1/ebpf/kernel-features` lists the failure under `load_failures`.
#   * The agent's log names the code beside the program.
#
# Requires: root, kernel >= 6.18, jq.

load '../lib/helpers'
load '../lib/ebpf_helpers'

ATTACH_CODE="EBPF-005"
ATTACH_DOC="https://docs.ebpfsentinel.io/errors/EBPF-005"

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 183 occupies the host side of the test veth (local lane only)"
    fi

    local obj="${EBPF_PROGRAM_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}/xdp-pass"
    [ -f "$obj" ] || { echo "no xdp-pass object at ${obj}" >&2; return 1; }

    export DATA_DIR="/tmp/ebpfsentinel-test-data-loadfail-$$"
    mkdir -p "$DATA_DIR"
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    create_test_netns

    # Attached through netlink, which no link can replace: the agent's
    # BPF_LINK_CREATE on this interface is refused while it stays.
    ip link set dev "$EBPF_VETH_HOST" xdp obj "$obj" sec xdp.frags \
        || { echo "xdp-pass did not attach to ${EBPF_VETH_HOST}" >&2; return 1; }

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-firewall.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "$PREPARED_CONFIG"
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    ip link set dev "$EBPF_VETH_HOST" xdp off 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-loadfail-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# The status body once the firewall has been answered for, loaded or not.
_firewall_status() {
    local waited=0 body=""
    while [ "$waited" -lt 60 ]; do
        body="$(api_get /api/v1/ebpf/status 2>/dev/null)" || true
        if [ -n "$(jq -r '.programs[]? | select(.name == "xdp-firewall") | .name' <<<"$body" 2>/dev/null)" ]; then
            echo "$body"
            return 0
        fi
        sleep 1
        waited=$((waited + 1))
    done
    echo "$body"
    return 1
}

@test "the firewall is reported not loaded with the attach code and its page" {
    local body fw
    body="$(_firewall_status)" || { echo "# ${body}" >&3; false; }
    fw="$(jq -c '.programs[] | select(.name == "xdp-firewall")' <<<"$body")"
    [ "$(jq -r '.loaded' <<<"$fw")" = "false" ] || { echo "# ${fw}" >&3; false; }
    [ "$(jq -r '.error_code' <<<"$fw")" = "$ATTACH_CODE" ] || { echo "# ${fw}" >&3; false; }
    [ "$(jq -r '.doc' <<<"$fw")" = "$ATTACH_DOC" ] || { echo "# ${fw}" >&3; false; }
    [ -n "$(jq -r '.error // empty' <<<"$fw")" ]

    local block
    block="$(jq -c --arg i "$EBPF_VETH_HOST" '.attach_blocked[]? | select(.interface == $i)' <<<"$body")"
    [ "$(jq -r '.error_code' <<<"$block")" = "$ATTACH_CODE" ] || { echo "# ${body}" >&3; false; }
}

@test "the kernel features list the failure with its code" {
    _firewall_status >/dev/null || true
    local body entry
    body="$(api_get /api/v1/ebpf/kernel-features)"
    entry="$(jq -c '.load_failures[]? | select(.program == "xdp-firewall")' <<<"$body")"
    [ "$(jq -r '.error_code' <<<"$entry")" = "$ATTACH_CODE" ] || { echo "# ${entry:-none}" >&3; false; }
    [ "$(jq -r '.doc' <<<"$entry")" = "$ATTACH_DOC" ]
}

@test "the agent log names the code beside the program" {
    _firewall_status >/dev/null || true
    grep "eBPF program not loaded" "$AGENT_LOG_FILE" | grep "xdp-firewall" | grep -q "$ATTACH_CODE" \
        || { grep -i "xdp-firewall" "$AGENT_LOG_FILE" | tail -5 >&3; false; }
}
