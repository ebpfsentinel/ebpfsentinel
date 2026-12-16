#!/usr/bin/env bats
# 178-qos-shaping-paces.bats - an egress pipe in shape mode paces a bulk TCP
# transfer to its rate through fq, instead of dropping above it.
#
# The suite asserts:
#
#   * With `qos.install_fq` the interface the agent shapes has fq at its root,
#     or mq with fq under every queue (left as the host set it), and the
#     capability report says departure-time pacing is active.
#   * A TCP transfer leaving through a 10 Mbit/s pipe in shape mode arrives
#     within 5% of the rate (the rate counts the Ethernet frame, iperf3 the
#     TCP payload, so the expectation is scaled by 1448/1514).
#   * The same transfer through the same pipe in police mode retransmits more:
#     policing drops above the rate and TCP recovers by retransmitting, pacing
#     holds the packets back and loses none of them.
#   * The classifier's `set_dscp` marks what it matches: the transfer arrives
#     carrying DSCP 10 (AF11), written by the agent on the way out.
#
# Two machines: bats and the iperf3 server on the attacker VM, the agent and
# the iperf3 client on the agent VM, so the transfer leaves through the
# agent's egress hook.
#
# Requires: root, jq, iperf3 and tcpdump on both machines, ssh to the agent VM
# (the 2VM lane).

load '../lib/helpers'
load '../lib/ebpf_helpers'

IPERF_PORT=5201
RATE_BPS=10000000
DURATION=15

setup_file() {
    require_root
    require_tool jq
    require_tool iperf3
    require_tool tcpdump

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" != "true" ]; then
        env_skip "suite 178 sends from the agent's machine to another one (2VM lane only)"
    fi
    _agent_ssh true || env_skip "cannot SSH to the agent VM"
    _agent_ssh command -v iperf3 >/dev/null || soft_skip "iperf3 is not installed on the agent VM"

    export ATTACKER_IP="${ATTACKER_VM_IP:-192.168.56.20}"
    export DATA_DIR="/tmp/ebpfsentinel-test-data-qos-shape-$$"
    mkdir -p "${DATA_DIR}"

    stop_ebpf_agent 2>/dev/null || true
    pkill -f "iperf3 -s -p ${IPERF_PORT}" 2>/dev/null || true
    iperf3 -s -p "${IPERF_PORT}" -D --logfile "${DATA_DIR}/iperf3-server.log"
    sleep 1

    # Policed first, then paced: the agent is left running in shape mode for
    # the tests that read its state.
    _run_mode police
    _run_mode shape
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    pkill -f "iperf3 -s -p ${IPERF_PORT}" 2>/dev/null || true
    # Hand the interface back to the default root qdisc.
    _agent_ssh_sudo tc qdisc del dev "${EBPF_AGENT_INTERFACE}" root 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-qos-shape-$$}"
}

# _run_mode <shape|police>: start the agent with the pipe in that mode, send
# one transfer, keep iperf3's JSON in ${DATA_DIR}/<mode>.json.
_run_mode() {
    local mode="$1" config
    stop_ebpf_agent 2>/dev/null || true
    config="$(prepare_ebpf_config "${FIXTURE_DIR}/config-qos-shape-2vm.yaml" \
        "${DATA_DIR}/config-${mode}.yaml")"
    sed -i "s|__QOS_MODE__|${mode}|" "${config}"
    start_ebpf_agent "${config}"
    wait_for_ebpf_loaded 30 || {
        echo "eBPF programs not loaded in ${mode} mode" >&2
        return 1
    }
    # The pipes reach the shaper after the load; give the fq install a beat.
    sleep 3
    _agent_ssh iperf3 -c "${ATTACKER_IP}" -p "${IPERF_PORT}" -t "${DURATION}" -J \
        >"${DATA_DIR}/${mode}.json" || {
        echo "iperf3 in ${mode} mode failed" >&2
        return 1
    }
}

_received_bps() {
    jq -r '.end.sum_received.bits_per_second | floor' "${DATA_DIR}/$1.json"
}

# fq at the root, or mq with fq under every queue: the agent leaves the second
# in place (a host whose default_qdisc is fq has it), the departure time is
# honoured either way.
@test "the interface the agent shapes has fq where the departure time is read" {
    local all root children
    all="$(_agent_ssh tc qdisc show dev "${EBPF_AGENT_INTERFACE}")"
    root="$(echo "${all}" | grep -E ' root' | head -1)"
    if echo "${root}" | grep -qE '^qdisc fq '; then
        return 0
    fi
    children="$(echo "${all}" | grep -E ' parent :[0-9a-f]+ ' || true)"
    echo "${root}" | grep -qE '^qdisc mq ' \
        && [ -n "${children}" ] \
        && ! echo "${children}" | grep -qvE '^qdisc fq ' || {
        echo "no fq where the departure time is read: ${all}" >&2
        return 1
    }
}

@test "the capability report says departure-time pacing is active" {
    local entry
    entry="$(api_get /api/v1/ebpf/kernel-features \
        | jq -c '.capabilities[]? | select(.id == "qos_departure_time")')"
    [ -n "${entry}" ] || {
        echo "no qos_departure_time entry in the capability report" >&2
        return 1
    }
    echo "${entry}" | jq -e '.active == true' >/dev/null || {
        echo "qos_departure_time inactive: ${entry}" >&2
        return 1
    }
}

@test "a paced transfer arrives within 5% of the pipe's rate" {
    local bps expected low high
    bps="$(_received_bps shape)"
    # The pipe counts 1514-byte frames, iperf3 counts 1448 bytes of payload.
    expected=$((RATE_BPS * 1448 / 1514))
    low=$((expected * 95 / 100))
    high=$((expected * 105 / 100))
    [ "${bps}" -ge "${low}" ] && [ "${bps}" -le "${high}" ] || {
        echo "paced goodput ${bps} bit/s outside [${low}, ${high}]" >&2
        return 1
    }
}

@test "pacing delivers more of the rate than policing at the same rate" {
    local shaped policed
    # The pipe shapes the sender's own egress: a packet the policer drops is
    # refused to the local TCP stack, which sends it again without counting a
    # retransmission, so the cost of policing shows in what arrives.
    shaped="$(_received_bps shape)"
    policed="$(_received_bps police)"
    [ "${shaped}" -gt "${policed}" ] || {
        echo "goodput: paced ${shaped}, policed ${policed} bit/s" >&2
        return 1
    }
}

@test "the classifier marks what it matches with its DSCP" {
    local pcap="${DATA_DIR}/dscp.pcap" marked
    # DSCP 10 is the top six bits of the TOS byte: 10 << 2 = 0x28.
    # bats runs unprivileged on the attacker VM, so the capture takes sudo;
    # -Z root keeps tcpdump from dropping to its own user before it opens a
    # file in a directory that user cannot write.
    timeout 10 sudo -n tcpdump -Z root -i any -nn -c 20 -w "${pcap}" \
        "ip and tcp dst port ${IPERF_PORT}" 2>"${DATA_DIR}/dscp-tcpdump.txt" &
    local cap=$!
    sleep 1
    _agent_ssh iperf3 -c "${ATTACKER_IP}" -p "${IPERF_PORT}" -t 2 >"${DATA_DIR}/dscp-iperf.txt" 2>&1 || true
    wait "${cap}" 2>/dev/null || true
    marked="$(tcpdump -nr "${pcap}" "(ip[1] & 0xfc) == 0x28" 2>/dev/null | wc -l)"
    [ "${marked:-0}" -ge 1 ] || {
        echo "no packet to port ${IPERF_PORT} arrived carrying DSCP 10; seen:" >&2
        tcpdump -vnr "${pcap}" 2>/dev/null | grep -o 'tos 0x[0-9a-f]*' | sort | uniq -c >&2
        tail -3 "${DATA_DIR}/dscp-iperf.txt" >&2
        cat "${DATA_DIR}/dscp-tcpdump.txt" >&2
        return 1
    }
}
