#!/usr/bin/env bats
# 182-zone-follows-routing-policy.bats - the zone pair the firewall judges a
# forwarded packet by names the interface a routing policy sends it out of,
# on the 3-VM lane.
#
# The transit agent elects eth2 (towards the backend) as its default and a
# policy sends what enters on eth2 out of eth1 (towards the client). The main
# table alone would name eth2 for a far destination, so a packet the backend
# sends through the agent would be judged backend-side to backend-side and
# allowed; the policy rules name eth1, so the pair is backend-side to
# client-side, and a deny on that pair holds.
#
# Asserted:
#   1. with no deny the backend's echo requests leave by the client's link;
#   2. with a deny on backend-side to client-side none of them reaches the
#      client's link and the backend-side zone counts the drops;
#   3. with the deny removed they leave by the client's link again.
#
# Requires: 3-VM mode, kernel >= 6.18, jq, tcpdump on the client.

load '../lib/helpers'
load '../lib/ebpf_helpers'

# Beyond both uplinks: TEST-NET-2, so nothing answers and nothing is harmed.
FAR_ADDRESS="198.51.100.82"
BACKEND_GW="192.168.57.30"
CLIENT_GW="192.168.56.20"
AGENT_BACKEND_SIDE="192.168.57.10"
CLIENT_TABLE=2002
PAIR="backend-side__client-side"

setup_file() {
    skip_if_not_3vm
    require_kernel 6 18
    require_tool jq
    require_tool tcpdump

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-zone-routing-$$"
    mkdir -p "$DATA_DIR"

    # Docker on the agent VM sets the forward policy to drop; let the
    # backend-side zone through to the client's link, so only the agent
    # decides.
    _agent_ssh_sudo iptables -I DOCKER-USER -i eth2 -o eth1 -j ACCEPT
    _backend_ssh_sudo ip route replace 198.51.100.0/24 via "$AGENT_BACKEND_SIDE"

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-zone-follows-routing-policy.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    api_delete "/api/v1/zones/policies/${PAIR}" >/dev/null 2>&1 || true
    stop_ebpf_agent 2>/dev/null || true
    _backend_ssh_sudo ip route del 198.51.100.0/24 via "$AGENT_BACKEND_SIDE" >/dev/null 2>&1 || true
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
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-zone-routing-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _wait_in_force - the by-zone policy in force within twenty seconds.
_wait_in_force() {
    local got attempt
    for attempt in $(seq 1 20); do
        got="$(api_get /api/v1/routing/policies \
            | jq -r '.policies[] | select(.id == "by-zone") | .state' 2>/dev/null)"
        [ "$got" = "in_force" ] && return 0
        sleep 1
    done
    echo "policy by-zone is '${got}', expected 'in_force'" >&2
    return 1
}

# _zone_dropped <zone> - the dropped count Prometheus mirrors for a zone.
_zone_dropped() {
    local v
    v="$(get_metrics_value ebpfsentinel_zone_packets_total "{zone=\"$1\",action=\"dropped\"}")" || true
    echo "${v:-0}"
}

# _seen_on_client - the backend's echo requests to the far address crossing
# the client's link while the backend sends five.
_seen_on_client() {
    local pcap local_pcap
    pcap="$(capture_on client eth1 "icmp and src host ${BACKEND_GW} and dst host ${FAR_ADDRESS}")" || {
        echo 0
        return 0
    }
    _backend_ssh_sudo ping -n -c 5 -i 0.2 "$FAR_ADDRESS" >/dev/null 2>&1 || true
    sleep 1
    local_pcap="$(stop_capture client "$pcap")"
    tcpdump -nr "$local_pcap" 2>/dev/null | wc -l
}

# ── Tests ──────────────────────────────────────────────────────────

@test "with no deny the backend's traffic leaves by the client's link" {
    skip_if_not_3vm
    _wait_in_force
    local seen
    seen="$(_seen_on_client)"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the client's link saw ${seen} of the backend's five echo requests" >&2
        return 1
    }
}

@test "a deny on the pair the policy routes into holds" {
    skip_if_not_3vm
    _wait_in_force
    local body before after seen
    body="$(api_post /api/v1/zones/policies \
        '{"source_zone":"backend-side","dest_zone":"client-side","action":"deny"}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ] || {
        echo "deny policy refused: ${HTTP_STATUS} ${body}" >&2
        return 1
    }
    sleep 2
    before="$(_zone_dropped backend-side)"
    seen="$(_seen_on_client)"
    sleep 3
    after="$(_zone_dropped backend-side)"
    [ "${seen:-0}" -eq 0 ] || {
        echo "the client's link saw ${seen} echo requests under the deny" >&2
        return 1
    }
    [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "zone backend-side dropped count did not move: ${before} -> ${after}" >&2
        return 1
    }
}

@test "with the deny removed the traffic leaves again" {
    skip_if_not_3vm
    api_delete "/api/v1/zones/policies/${PAIR}" >/dev/null
    sleep 2
    local seen
    seen="$(_seen_on_client)"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the client's link saw ${seen} of five echo requests after the deny went" >&2
        return 1
    }
}
