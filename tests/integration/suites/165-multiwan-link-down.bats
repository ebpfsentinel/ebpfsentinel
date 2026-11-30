#!/usr/bin/env bats
# 165-multiwan-link-down.bats - egress moves to the backup WAN when the
# primary uplink goes down, with traffic in flight, on the 3-VM lane.
#
# Suites 32 and 53 read the routing surface on one machine, where no
# gateway answers and no link can be taken away. Here the transit agent
# has two real uplinks: eth2 towards the backend VM (the primary, priority
# 10) and eth1 towards the client VM (the backup, priority 20), each probed
# on its own link.
#
# Asserted:
#   1. at start the agent's default route goes through the primary, and a
#      ping the agent keeps sending to an address beyond both uplinks
#      reaches the wire on the backend's link;
#   2. with eth2 taken down mid-ping, the primary is reported down, the
#      failover counter moves, the default route now goes through the
#      backup, and the same ping now reaches the wire on the client's link;
#   3. with eth2 back up, the primary recovers and the default route goes
#      through it again.
#
# The agent VM's own default route (the NAT uplink) has a metric of its own,
# so the route the agent writes sits beside it rather than replacing it;
# teardown deletes the agent's route and brings eth2 back whatever the tests
# left behind.
#
# Requires: 3-VM mode, kernel >= 6.18, jq, tcpdump on the client and the
# backend.

load '../lib/helpers'
load '../lib/ebpf_helpers'

# Beyond both uplinks: TEST-NET-2, so nothing answers and nothing is harmed.
FAR_ADDRESS="198.51.100.77"
PRIMARY_GW="192.168.57.30"
BACKUP_GW="192.168.56.20"
PING_UNIT="ebpf-multiwan-ping"

setup_file() {
    skip_if_not_3vm
    require_kernel 6 18
    require_tool jq
    require_tool tcpdump

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-multiwan-link-$$"
    mkdir -p "$DATA_DIR"

    # A run interrupted with eth2 down leaves the next one without its
    # primary: bring it back before the agent reads it.
    _restore_primary_link

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-multiwan-transit.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }

    # The traffic in flight: one echo request every fifth of a second for
    # as long as the suite can last, owned by systemd so it survives the
    # SSH session that started it.
    _agent_ssh_sudo systemctl stop "$PING_UNIT" >/dev/null 2>&1 || true
    _agent_ssh_sudo systemd-run --unit="$PING_UNIT" --collect \
        ping -n -i 0.2 -w 300 "$FAR_ADDRESS" >/dev/null 2>&1 || {
        echo "could not start the ping on the agent VM" >&2
        return 1
    }
}

teardown_file() {
    _agent_ssh_sudo systemctl stop "$PING_UNIT" >/dev/null 2>&1 || true
    stop_ebpf_agent 2>/dev/null || true
    _restore_primary_link
    # The agent writes a metric-less default route and leaves it on stop.
    _agent_ssh_sudo ip route del 0.0.0.0/0 via "$BACKUP_GW" dev eth1 >/dev/null 2>&1 || true
    _agent_ssh_sudo ip route del 0.0.0.0/0 via "$PRIMARY_GW" dev eth2 >/dev/null 2>&1 || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-multiwan-link-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _restore_primary_link - eth2 up with both its addresses. The IPv6 one goes
# with the link (IPv4 addresses are kept on down, IPv6 ones are not), and
# the transit suites that follow need it.
_restore_primary_link() {
    _agent_ssh_sudo ip link set eth2 up >/dev/null 2>&1 || true
    _agent_ssh_sudo ip -6 addr replace fd00:57::10/64 dev eth2 >/dev/null 2>&1 || true
}

# _route_to_far - the next hop and device the agent VM uses for the far
# address, as "<gateway> <device>".
_route_to_far() {
    _agent_ssh_sudo ip -o route get "$FAR_ADDRESS" 2>/dev/null \
        | awk '{for (i = 1; i < NF; i++) { if ($i == "via") gw = $(i + 1); if ($i == "dev") dev = $(i + 1) } } END { print gw, dev }'
}

# _wait_for_route <gateway> <device> - the default route goes through that
# gateway within twenty seconds.
_wait_for_route() {
    local want="$1 $2" got attempt
    for attempt in $(seq 1 20); do
        got="$(_route_to_far)"
        [ "$got" = "$want" ] && return 0
        sleep 1
    done
    echo "route to ${FAR_ADDRESS} is '${got}', expected '${want}'" >&2
    _agent_ssh_sudo ip route show >&2 || true
    return 1
}

# _gateway_status <name> - the status the routing API reports for a gateway.
_gateway_status() {
    api_get /api/v1/routing/gateways \
        | jq -r --arg name "$1" '
            (if type == "array" then . else (.gateways // []) end)
            | .[] | select(.name == $name) | .status' 2>/dev/null
}

# _failovers - the failover counter, 0 when the series is not there yet.
_failovers() {
    scrape_metrics | awk '/^ebpfsentinel_routing_failovers(_total)? / { print int($2); found = 1 } END { if (!found) print 0 }'
}

# _ping_seen_on <vm> <iface> - how many of the agent's echo requests to the
# far address cross that link in three seconds.
_ping_seen_on() {
    local pcap local_pcap
    pcap="$(capture_on "$1" "$2" "icmp and dst host ${FAR_ADDRESS}")" || {
        echo 0
        return 0
    }
    sleep 3
    local_pcap="$(stop_capture "$1" "$pcap")"
    tcpdump -nr "$local_pcap" 2>/dev/null | wc -l
}

@test "at start egress goes through the primary uplink" {
    skip_if_not_3vm
    _wait_for_route "$PRIMARY_GW" eth2
    local seen
    seen="$(_ping_seen_on backend eth1)"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the backend's link saw ${seen} of the agent's echo requests in three seconds" >&2
        return 1
    }
}

@test "with the primary link down, egress moves to the backup with the ping still running" {
    skip_if_not_3vm
    _wait_for_route "$PRIMARY_GW" eth2
    local before after status attempt
    before="$(_failovers)"

    _agent_ssh_sudo ip link set eth2 down

    for attempt in $(seq 1 20); do
        status="$(_gateway_status wan-primary)"
        [ "$status" = "down" ] && break
        sleep 1
    done
    [ "$status" = "down" ] || {
        echo "wan-primary is '${status}' twenty seconds after its link went down" >&2
        api_get /api/v1/routing/gateways >&2
        return 1
    }
    [ "$(_gateway_status wan-backup)" != "down" ]

    after="$(_failovers)"
    [ "${after:-0}" -gt "${before:-0}" ] || {
        echo "failover counter went from ${before} to ${after}" >&2
        return 1
    }

    _wait_for_route "$BACKUP_GW" eth1

    # The same ping, never restarted, now leaves by the client's link.
    local seen
    seen="$(_ping_seen_on client eth1)"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the client's link saw ${seen} of the agent's echo requests in three seconds" >&2
        return 1
    }
}

@test "with the primary link back, egress returns to it" {
    skip_if_not_3vm
    _restore_primary_link

    local status attempt
    for attempt in $(seq 1 20); do
        status="$(_gateway_status wan-primary)"
        [ -n "$status" ] && [ "$status" != "down" ] && break
        sleep 1
    done
    [ -n "$status" ] && [ "$status" != "down" ] || {
        echo "wan-primary is still '${status}' twenty seconds after its link came back" >&2
        return 1
    }
    _wait_for_route "$PRIMARY_GW" eth2

    local seen
    seen="$(_ping_seen_on backend eth1)"
    [ "${seen:-0}" -ge 3 ] || {
        echo "the backend's link saw ${seen} of the agent's echo requests after recovery" >&2
        return 1
    }
}
