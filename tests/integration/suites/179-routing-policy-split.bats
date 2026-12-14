#!/usr/bin/env bats
# 179-routing-policy-split.bats - routing policies send chosen traffic through
# the uplink the gateway election did not pick, on the 3-VM lane.
#
# The transit agent has two uplinks: eth2 towards the backend VM (the elected
# default, priority 10) and eth1 towards the client VM (priority 20). Two
# policies send traffic through the client instead: one by source
# (10.99.0.0/24, an address put on the agent's loopback), one by zone (what
# enters on eth2). A third is disabled.
#
# Asserted:
#   1. the policies API lists the three with their state, and the capability
#      report reads policy routing active;
#   2. the kernel holds the agent's rules: the main table consulted first
#      without its default route, one rule per enabled policy, and the
#      client's table with a default route through it;
#   3. split by source: a ping from 10.99.0.1 reaches the wire on the client's
#      link while the agent's other traffic keeps the backend's, and the
#      selected source still reaches its connected neighbour directly;
#   4. split by zone: a ping the backend sends through the agent leaves by
#      the client's link;
#   5. with the client's gateway failing its health check the policies are
#      withdrawn and the selected source follows the elected default; with it
#      back they are in force again.
#
# Teardown removes the loopback address, the backend's route, the client's
# echo setting and every rule and route the agent wrote.
#
# Requires: 3-VM mode, kernel >= 6.18, jq, tcpdump on the client and the
# backend.

load '../lib/helpers'
load '../lib/ebpf_helpers'

# Beyond both uplinks: TEST-NET-2, so nothing answers and nothing is harmed.
FAR_ADDRESS="198.51.100.78"
POLICY_SOURCE="10.99.0.1"
BACKEND_GW="192.168.57.30"
CLIENT_GW="192.168.56.20"
AGENT_BACKEND_SIDE="192.168.57.10"
CLIENT_TABLE=2002

setup_file() {
    skip_if_not_3vm
    require_kernel 6 18
    require_tool jq
    require_tool tcpdump

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-routing-policy-$$"
    mkdir -p "$DATA_DIR"

    _client_echo on
    _agent_ssh_sudo ip addr replace "${POLICY_SOURCE}/32" dev lo
    # Docker on the agent VM sets the forward policy to drop; let the
    # backend-side zone through to the client's link for the zone policy.
    _agent_ssh_sudo iptables -I DOCKER-USER -i eth2 -o eth1 -j ACCEPT

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-routing-policy-transit.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    _client_echo on
    _backend_ssh_sudo ip route del 198.51.100.0/24 via "$AGENT_BACKEND_SIDE" >/dev/null 2>&1 || true
    _agent_ssh_sudo ip addr del "${POLICY_SOURCE}/32" dev lo >/dev/null 2>&1 || true
    _agent_ssh_sudo iptables -D DOCKER-USER -i eth2 -o eth1 -j ACCEPT >/dev/null 2>&1 || true
    # The agent leaves its rules and routes behind on stop, as it does its
    # default route.
    local pref
    for pref in $(_agent_ssh_sudo ip -4 -j rule show 2>/dev/null \
        | jq -r '.[] | select(.priority >= 19999 and .priority <= 29999) | .priority' 2>/dev/null); do
        _agent_ssh_sudo ip -4 rule del pref "$pref" >/dev/null 2>&1 || true
    done
    _agent_ssh_sudo ip -4 route flush table "$CLIENT_TABLE" >/dev/null 2>&1 || true
    _agent_ssh_sudo ip route del 0.0.0.0/0 via "$BACKEND_GW" dev eth2 >/dev/null 2>&1 || true
    _agent_ssh_sudo ip route del 0.0.0.0/0 via "$CLIENT_GW" dev eth1 >/dev/null 2>&1 || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-routing-policy-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _client_echo <on|off> - whether the client VM answers echo requests, which
# is what the agent's health check of the client's gateway reads.
_client_echo() {
    local ignore=0
    [ "$1" = "off" ] && ignore=1
    ssh -i "${AGENT_SSH_KEY%agent_key}attacker_key" \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes \
        "vagrant@${ATTACKER_VM_IP}" -- \
        sudo sysctl -qw "net.ipv4.icmp_echo_ignore_all=${ignore}" >/dev/null 2>&1 || true
}

# _route_get <args...> - "<gateway> <device>" the agent VM picks.
_route_get() {
    _agent_ssh_sudo ip -o route get "$@" 2>/dev/null \
        | awk '{for (i = 1; i < NF; i++) { if ($i == "via") gw = $(i + 1); if ($i == "dev") dev = $(i + 1) } } END { print gw, dev }'
}

# _policy_state <id> - the state the policies API reports for one policy.
_policy_state() {
    api_get /api/v1/routing/policies \
        | jq -r --arg id "$1" '.policies[] | select(.id == $id) | .state' 2>/dev/null
}

# _wait_for_state <id> <state> - within twenty seconds.
_wait_for_state() {
    local got attempt
    for attempt in $(seq 1 20); do
        got="$(_policy_state "$1")"
        [ "$got" = "$2" ] && return 0
        sleep 1
    done
    echo "policy $1 is '${got}', expected '$2'" >&2
    api_get /api/v1/routing/policies >&2 || true
    return 1
}

# _seen_on <vm> <iface> <filter> <command...> - packets matching the filter
# crossing that link while the command runs on the agent VM.
_seen_on() {
    local vm="$1" iface="$2" filter="$3" pcap local_pcap
    shift 3
    pcap="$(capture_on "$vm" "$iface" "$filter")" || {
        echo 0
        return 0
    }
    "$@" >/dev/null 2>&1 || true
    sleep 1
    local_pcap="$(stop_capture "$vm" "$pcap")"
    tcpdump -nr "$local_pcap" 2>/dev/null | wc -l
}

@test "the policies API lists every policy with its state" {
    skip_if_not_3vm
    _wait_for_state by-source in_force
    _wait_for_state by-zone in_force
    [ "$(_policy_state marked)" = "disabled" ]

    local body
    body="$(api_get /api/v1/routing/policies)"
    echo "$body" | jq -e '.written == true and .error == null
        and ([.policies[] | select(.id == "by-source" or .id == "by-zone") | .rules] == [1, 1])' >/dev/null || {
        echo "unexpected write state: ${body}" >&2
        return 1
    }
    echo "$body" | jq -e '.policies[] | select(.id == "marked") | .table == 100 and .fwmark == 42 and .dscp == 46' >/dev/null
}

@test "the capability report reads policy routing active" {
    skip_if_not_3vm
    local entry
    entry="$(api_get /api/v1/ebpf/kernel-features \
        | jq -c '.capabilities[]? | select(.id == "routing_policies")')"
    echo "$entry" | jq -e '.active == true' >/dev/null || {
        echo "routing_policies: ${entry}" >&2
        return 1
    }
}

@test "the kernel holds the agent's rules and the client's table" {
    skip_if_not_3vm
    _wait_for_state by-source in_force
    local rules
    rules="$(_agent_ssh_sudo ip -4 -j rule show)"
    echo "$rules" | jq -e '.[] | select(.priority == 19999 and .table == "main" and (.suppress_prefixlen // .suppress_prefixlength) == 0)' >/dev/null || {
        echo "no rule keeping the main table's specific routes first: ${rules}" >&2
        return 1
    }
    echo "$rules" | jq -e --arg t "$CLIENT_TABLE" '.[] | select(.priority == 20010 and .src == "10.99.0.0" and .srclen == 24 and .table == $t)' >/dev/null || {
        echo "no rule for by-source: ${rules}" >&2
        return 1
    }
    echo "$rules" | jq -e --arg t "$CLIENT_TABLE" '.[] | select(.priority == 20020 and .iif == "eth2" and .table == $t)' >/dev/null || {
        echo "no rule for by-zone: ${rules}" >&2
        return 1
    }
    # The disabled policy wrote nothing.
    if echo "$rules" | jq -e '.[] | select(.priority == 20030)' >/dev/null; then
        echo "the disabled policy has a rule: ${rules}" >&2
        return 1
    fi
    _agent_ssh_sudo ip -4 route show table "$CLIENT_TABLE" | grep -q "default via ${CLIENT_GW} dev eth1"
}

@test "traffic from the selected source leaves by the client's link" {
    skip_if_not_3vm
    _wait_for_state by-source in_force
    [ "$(_route_get "$FAR_ADDRESS" from "$POLICY_SOURCE")" = "${CLIENT_GW} eth1" ]
    [ "$(_route_get "$FAR_ADDRESS")" = "${BACKEND_GW} eth2" ]
    # A connected neighbour is still reached directly, whatever the source.
    [ "$(_route_get "$BACKEND_GW" from "$POLICY_SOURCE" | awk '{print $NF}')" = "eth2" ]

    local seen
    seen="$(_seen_on client eth1 "icmp and src host ${POLICY_SOURCE} and dst host ${FAR_ADDRESS}" \
        _agent_ssh_sudo ping -n -c 5 -i 0.2 -I "$POLICY_SOURCE" "$FAR_ADDRESS")"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the client's link saw ${seen} of five echo requests from ${POLICY_SOURCE}" >&2
        return 1
    }
    seen="$(_seen_on backend eth1 "icmp and dst host ${FAR_ADDRESS}" \
        _agent_ssh_sudo ping -n -c 5 -i 0.2 "$FAR_ADDRESS")"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the backend's link saw ${seen} of five echo requests from the agent's own address" >&2
        return 1
    }
}

@test "traffic entering from the backend-side zone leaves by the client's link" {
    skip_if_not_3vm
    _wait_for_state by-zone in_force
    _backend_ssh_sudo ip route replace 198.51.100.0/24 via "$AGENT_BACKEND_SIDE"
    [ "$(_route_get "$FAR_ADDRESS" from "$BACKEND_GW" iif eth2)" = "${CLIENT_GW} eth1" ]

    local seen
    seen="$(_seen_on client eth1 "icmp and src host ${BACKEND_GW} and dst host ${FAR_ADDRESS}" \
        _backend_ssh_sudo ping -n -c 5 -i 0.2 "$FAR_ADDRESS")"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the client's link saw ${seen} of the backend's five echo requests" >&2
        return 1
    }
}

@test "a gateway failing its health check withdraws its policies until it recovers" {
    skip_if_not_3vm
    _wait_for_state by-source in_force

    _client_echo off
    _wait_for_state by-source withdrawn
    _wait_for_state by-zone withdrawn
    if _agent_ssh_sudo ip -4 -j rule show | jq -e '.[] | select(.priority == 20010)' >/dev/null; then
        echo "by-source still has its rule with its gateway down" >&2
        return 1
    fi
    [ "$(_route_get "$FAR_ADDRESS" from "$POLICY_SOURCE")" = "${BACKEND_GW} eth2" ]

    _client_echo on
    _wait_for_state by-source in_force
    [ "$(_route_get "$FAR_ADDRESS" from "$POLICY_SOURCE")" = "${CLIENT_GW} eth1" ]
}
