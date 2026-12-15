#!/usr/bin/env bats
# 184-firewall-fragments.bats - fragments through the firewall, 3-VM.
#
# Only the first fragment of a datagram carries its transport header. The
# firewall remembers the ports that fragment carried and judges the later
# ones by them, so a deny rule on a port refuses the whole datagram, and a
# datagram to a port no rule names reaches the backend whole. Crafted by
# scapy on the attacker VM, captured on the backend's NIC:
#
#   * every fragment of a UDP datagram to a denied port is refused, while
#     every fragment of one to the next port arrives;
#   * a first TCP fragment too short for the TCP header, and a TCP fragment
#     at offset eight bytes, are refused (RFC 1858);
#   * tc-scrub, drawing a fresh IP identification per packet, leaves a
#     fragment's alone, so the fragments of one datagram still share it.
#
# Requires: 3-VM mode, kernel >= 6.18, scapy on attacker
# (/opt/scapy-venv), tshark on the bats runner.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    skip_if_not_3vm
    require_kernel 6 18
    require_tool tshark

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-frag-$$"
    mkdir -p "$DATA_DIR"

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-firewall-fragments.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }

    route_via_agent backend >/dev/null 2>&1 || true
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-frag-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _send_fragments <mode> <dst_port> <ip_id>
#
# mode `whole`: one UDP datagram that needs no fragmenting. Mode `udp`: one UDP datagram of 2000 bytes cut in four fragments of at most
# 576 bytes. Mode `tinytcp`: a first fragment carrying eight bytes of a TCP
# header. Mode `overlap`: a TCP fragment at offset eight bytes, where the
# first fragment's flags would sit.
_send_fragments() {
    ssh -i "${AGENT_SSH_KEY%agent_key}attacker_key" \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes \
        "vagrant@${ATTACKER_VM_IP}" -- \
        sudo /opt/scapy-venv/bin/python3 - "${BACKEND_VM_IP:-192.168.57.30}" "$1" "$2" "$3" <<'PY'
import random
import sys
from scapy.all import IP, TCP, UDP, Raw, fragment, send

dst, mode, dport, ip_id = sys.argv[1:]
dport = int(dport); ip_id = int(ip_id)
sport = random.randint(20000, 60000)
if mode == "udp":
    pkt = IP(dst=dst, id=ip_id) / UDP(sport=sport, dport=dport) / (b"X" * 2000)
    for frag in fragment(pkt, fragsize=576):
        send(frag, verbose=0)
elif mode == "whole":
    send(IP(dst=dst, id=ip_id) / UDP(sport=sport, dport=dport) / (b"X" * 64), verbose=0)
elif mode == "tinytcp":
    head = bytes(TCP(sport=sport, dport=dport, flags="S"))[:8]
    send(IP(dst=dst, id=ip_id, flags="MF", proto=6) / Raw(head), verbose=0)
elif mode == "overlap":
    send(IP(dst=dst, id=ip_id, frag=1, proto=6) / Raw(b"\x00" * 16), verbose=0)
PY
}

# _frames <pcap> <ip_id>: how many captured frames carry that identification.
_frames() {
    tshark -r "$1" -Y "ip.id == $2" 2>/dev/null | wc -l
}

@test "every fragment of a datagram to a denied port is refused" {
    local pcap
    pcap="$(capture_on backend "${EBPF_BACKEND_IFACE:-eth1}" \
        "src host ${ATTACKER_VM_IP} and dst host ${BACKEND_VM_IP:-192.168.57.30}")"
    [ -n "$pcap" ] || soft_skip "capture_on backend returned no pcap"

    _send_fragments whole 5009 41000
    _send_fragments udp 5009 41001
    _send_fragments udp 5010 41002
    sleep 2

    local local_pcap
    local_pcap="$(stop_capture backend "$pcap")"
    [ -s "$local_pcap" ] || soft_skip "pcap empty - transit path did not deliver"

    local denied allowed
    denied="$(_frames "$local_pcap" 41001)"
    allowed="$(_frames "$local_pcap" 41002)"
    [ "${allowed:-0}" -ge 4 ] || soft_skip "only ${allowed} fragments of the control datagram arrived"
    # tc-scrub draws a fresh identification for a whole datagram: it is
    # found by its port instead.
    [ "$(tshark -r "$local_pcap" -Y 'udp.dstport == 5009 and ip.flags.mf == 0 and ip.frag_offset == 0' 2>/dev/null | wc -l)" -eq 0 ] || {
        echo "a whole datagram to the denied port reached the backend: the rule is not in force" >&2
        return 1
    }
    [ "${denied:-0}" -eq 0 ] || {
        echo "${denied} fragments of the datagram to the denied port reached the backend" >&2
        return 1
    }
}

@test "a first TCP fragment too short for the header and a fragment at offset eight are refused" {
    local pcap
    pcap="$(capture_on backend "${EBPF_BACKEND_IFACE:-eth1}" \
        "src host ${ATTACKER_VM_IP} and dst host ${BACKEND_VM_IP:-192.168.57.30}")"
    [ -n "$pcap" ] || soft_skip "capture_on backend returned no pcap"

    _send_fragments tinytcp 80 41003
    _send_fragments overlap 80 41004
    _send_fragments udp 5010 41005
    sleep 2

    local local_pcap
    local_pcap="$(stop_capture backend "$pcap")"
    [ -s "$local_pcap" ] || soft_skip "pcap empty - transit path did not deliver"

    [ "$(_frames "$local_pcap" 41005)" -ge 4 ] || soft_skip "the control datagram did not arrive"
    local tiny overlap
    tiny="$(_frames "$local_pcap" 41003)"
    overlap="$(_frames "$local_pcap" 41004)"
    [ "${tiny:-0}" -eq 0 ] || { echo "the tiny first fragment reached the backend" >&2; return 1; }
    [ "${overlap:-0}" -eq 0 ] || { echo "the fragment at offset eight reached the backend" >&2; return 1; }
}

@test "tc-scrub leaves the identification of fragments alone" {
    local pcap
    pcap="$(capture_on backend "${EBPF_BACKEND_IFACE:-eth1}" \
        "src host ${ATTACKER_VM_IP} and dst host ${BACKEND_VM_IP:-192.168.57.30}")"
    [ -n "$pcap" ] || soft_skip "capture_on backend returned no pcap"

    _send_fragments udp 5010 41006
    sleep 2

    local local_pcap
    local_pcap="$(stop_capture backend "$pcap")"
    [ -s "$local_pcap" ] || soft_skip "pcap empty - transit path did not deliver"

    local same total
    same="$(_frames "$local_pcap" 41006)"
    total="$(tshark -r "$local_pcap" -Y 'ip.flags.mf == 1 or ip.frag_offset > 0' 2>/dev/null | wc -l)"
    [ "${total:-0}" -ge 4 ] || soft_skip "only ${total} fragments arrived"
    [ "$same" -eq "$total" ] || {
        echo "${total} fragments arrived, ${same} with the identification they were sent with" >&2
        return 1
    }
}
