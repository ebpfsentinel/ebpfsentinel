#!/usr/bin/env bats
# 143-interface-groups.bats - a rule scoped to a group of interfaces applies
# on the group's members and nowhere else, in each of the six programs that
# read groups, and `!group` is its exact complement.
#
# The fixture puts the test link in `inside` and a second watched link, a
# dummy, in `outside`. Traffic between the namespace and the host crosses the
# test link only, so every rule scoped to `inside` must act on it and every
# twin scoped to `outside` must leave it alone:
#   - xdp-firewall denies one port per scope: refused under `inside`,
#     `!outside` and the link named alone, answered under `outside` and
#     `!inside`;
#   - tc-ids raises an alert for the `inside` rule and none for its twin;
#   - tc-nat-ingress redirects the `inside` port and not the `outside` one;
#   - tc-nat-egress rewrites the source of a datagram only under `inside`;
#   - tc-qos sends the `inside` port into a pipe that loses every packet;
#   - xdp-ratelimit drops a flood from the source its `inside` rule names
#     and none from the source of its twin.
#     A source no rule names passes as passed, never as an error.
# A program that ignored the scope would act on both twins; one that never
# matched a group would act on neither.
#
# Requires: root, kernel >= 6.18, ncat, jq, hping3, python3.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool ncat
    require_tool jq
    require_tool hping3
    require_tool python3

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-iface-groups-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns
    ip link add ebpfgrp0 type dummy
    ip link set ebpfgrp0 up

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-interface-groups.yaml")"
    export PREPARED_CONFIG
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        echo "eBPF programs not loaded (degraded mode)" >&2
        return 1
    }

    # Nothing listens on 7321: a connection there is answered only once the
    # redirect carried it to 7331.
    local port
    for port in 7301 7302 7303 7304 7305 7311 7312 7322 7351 7352; do
        timeout 180 ncat -lk "$EBPF_HOST_IP" "$port" -c 'printf "GROUP-ANSWER\n"' >/dev/null 2>&1 &
    done
    for port in 7331 7332; do
        timeout 180 ncat -lk "$EBPF_HOST_IP" "$port" -c 'printf "NAT-TRANSLATED\n"' >/dev/null 2>&1 &
    done
    sleep 0.5
}

teardown_file() {
    pkill -f "ncat -lk ${EBPF_HOST_IP} 73" 2>/dev/null || true
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    ip link del ebpfgrp0 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-iface-groups-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _reads <port> <word> - the namespace reached the host on <port> and the
# listener that answered wrote <word>.
_reads() {
    ip netns exec "$EBPF_TEST_NS" timeout 3 ncat --recv-only -w 2 "$EBPF_HOST_IP" "$1" </dev/null 2>/dev/null \
        | grep -q "$2"
}

# _answered <port> - the namespace reached the host listener on that very port.
_answered() {
    _reads "$1" GROUP-ANSWER
}

# _rl_counter <action> - one xdp-ratelimit counter, 0 while it has no line.
_rl_counter() {
    local value
    value="$(ebpf_counter RATELIMIT_METRICS "$1")"
    echo "${value:-0}"
}

# _flood_as <source> - 300 SYNs to the host at about 10 000 a second, sent
# from the namespace under a source address nothing else uses, so only the
# rate limit rule naming that address can count them.
_flood_as() {
    ip netns exec "$EBPF_TEST_NS" \
        hping3 -S -a "$1" -p 7361 -c 300 -i u100 "$EBPF_HOST_IP" >/dev/null 2>&1 || true
}

# _peer_seen_by_ns <port> - the source address of the first datagram the host
# sends to the namespace on <port>, as the namespace's socket reads it.
_peer_seen_by_ns() {
    local port="$1" out="${DATA_DIR}/peer-${1}.out" pid
    rm -f "$out"
    ip netns exec "$EBPF_TEST_NS" python3 - "$EBPF_NS_IP" "$port" "$out" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(10)
s.bind((host, port))
_, peer = s.recvfrom(2048)
with open(out, "w") as f:
    f.write(peer[0])
PY
    pid=$!
    sleep 1
    python3 - "$EBPF_NS_IP" "$port" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3):
    s.sendto(b"GROUP-DATAGRAM", (sys.argv[1], int(sys.argv[2])))
    time.sleep(0.2)
PY
    wait "$pid" || true
    cat "$out" 2>/dev/null || true
}

@test "the agent loaded both groups and the five scoped rules" {
    api_get /api/v1/firewall/rules | jq -e '
        [.[] | select(.id | startswith("fw-group-") or . == "fw-iface-by-name")] | length == 5
    ' >/dev/null
}

@test "a rule scoped to the group holding the link refuses on it" {
    ! _answered 7301
}

@test "a rule scoped to a group the link is not in lets it through" {
    _answered 7302
}

@test "the complement of a group the link is not in refuses on it" {
    ! _answered 7303
}

@test "the complement of the group holding the link lets it through" {
    _answered 7304
}

@test "a rule naming the link alone refuses on it" {
    ! _answered 7305
}

@test "an IDS rule scoped to the group holding the link alerts on it, its twin does not" {
    # The twin's port first: once the alert of the second connection is in,
    # the first one has been inspected too.
    _answered 7312
    _answered 7311
    wait_for_alert '.[] | select(.rule_id == "ids-group-inside") | .id' 15 1 >/dev/null || {
        echo "no alert of ids-group-inside after a connection to 7311" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }
    sleep 2
    api_get /api/v1/alerts | jq -e '
        [(.alerts // .)[] | select(.rule_id == "ids-group-outside")] | length == 0
    ' >/dev/null || {
        echo "ids-group-outside alerted on a link outside its group" >&2
        return 1
    }
}

@test "a redirect scoped to the group holding the link moves the port on it" {
    _reads 7321 NAT-TRANSLATED || {
        echo "a connection to 7321 was not carried to 7331 and back" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }
}

@test "a redirect scoped to a group the link is not in leaves the port alone" {
    _answered 7322 || {
        echo "a connection to 7322 did not reach the listener on 7322" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }
}

@test "a source translation scoped to the group holding the link rewrites the source on it" {
    local peer
    peer="$(_peer_seen_by_ns 7341)"
    [ "$peer" = "10.200.0.77" ] || {
        echo "the namespace read ${peer:-nothing} as the source on 7341, not 10.200.0.77" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }
}

@test "a source translation scoped to a group the link is not in keeps the source" {
    local peer
    peer="$(_peer_seen_by_ns 7342)"
    [ "$peer" = "$EBPF_HOST_IP" ] || {
        echo "the namespace read ${peer:-nothing} as the source on 7342, not ${EBPF_HOST_IP}" >&2
        return 1
    }
}

@test "a QoS classifier scoped to the group holding the link sends its port into the pipe" {
    # The pipe loses every packet, so the handshake never completes.
    ! _answered 7351
}

@test "a QoS classifier scoped to a group the link is not in leaves its port unshaped" {
    _answered 7352
}

@test "a rate limit scoped to a group the link is not in drops nothing on it" {
    wait_for_ebpf_counters RATELIMIT_METRICS

    local dropped_before passed_before passed_after
    dropped_before="$(_rl_counter dropped)"
    passed_before="$(_rl_counter passed)"
    _flood_as 10.200.0.4
    # Wait for the poll that holds the whole flood before reading the drops.
    passed_after="$(ebpf_counter_above RATELIMIT_METRICS passed "$((passed_before + 299))")"

    [ $((passed_after - passed_before)) -ge 300 ] || {
        echo "the flood from 10.200.0.4 was not seen passing (before ${passed_before}, after ${passed_after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
    [ "$(_rl_counter dropped)" = "$dropped_before" ] || {
        echo "rl-group-outside dropped on a link outside its group" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}

@test "a source no rate limit rule names is passed and not counted as an error" {
    wait_for_ebpf_counters RATELIMIT_METRICS

    local errors_before passed_before passed_after
    errors_before="$(_rl_counter errors)"
    passed_before="$(_rl_counter passed)"
    # No default bucket in the fixture and no rule names this address.
    _flood_as 10.200.0.9
    passed_after="$(ebpf_counter_above RATELIMIT_METRICS passed "$((passed_before + 299))")"

    [ $((passed_after - passed_before)) -ge 300 ] || {
        echo "the flood from 10.200.0.9 was not seen passing (before ${passed_before}, after ${passed_after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
    [ "$(_rl_counter errors)" = "$errors_before" ] || {
        echo "a source without a rule was counted as an error" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}

@test "a rate limit scoped to the group holding the link drops a flood past its burst on it" {
    wait_for_ebpf_counters RATELIMIT_METRICS

    local before after
    before="$(_rl_counter dropped)"
    _flood_as 10.200.0.3
    after="$(ebpf_counter_above RATELIMIT_METRICS dropped "$before")"

    [ "$after" -gt "$before" ] || {
        echo "rl-group-inside dropped nothing (before ${before}, after ${after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}
