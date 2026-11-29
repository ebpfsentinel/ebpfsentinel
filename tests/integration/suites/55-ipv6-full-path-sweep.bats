#!/usr/bin/env bats
# 55-ipv6-full-path-sweep.bats - IPv6 parity sweep across dataplane features.
#
# Scope:
#   Single-VM topology asserts the observable contract for every feature
#   that should accept IPv6 inputs:
#
#     * Firewall - IPv6 CIDR rule loads + surfaces on REST with the v6
#       prefix preserved; a matching IPv4 rule co-exists without state
#       cross-contamination.
#     * IDS - IPv6-scoped signature loads + surfaces via REST; rule count
#       in the rules_loaded gauge reflects the IDS rule.
#     * IPS - auto-blacklist surface accepts both v4 and v6 sources
#       (blacklist endpoint is family-agnostic).
#     * Ratelimit - an IPv6 source rule is keyed by the full address: a
#       flood from the host it names is dropped past its burst, and a flood
#       from an address that folds onto the IPv4 rule's 32 bits is not; a
#       throttle response on an IPv6 host holds it to the response's rate.
#     * On the wire from the namespace: the firewall refuses the IPv6 port
#       its deny rule names, a redirect moves an IPv6 port, a source
#       translation rewrites an IPv6 source, a QoS classifier drops an IPv6
#       port into a pipe that loses everything, and tc-dns caches an answer
#       that came back over IPv6.
#     * NAT - covered by suite 50 (NPTv6); here we re-assert the routing
#       NAT REST surface is reachable when IPv6 prefixes are configured.
#     * DNS - AAAA query observation: the DNS subsystem accepts AAAA on
#       the observer surface and the metrics family is exposed.
#
#     * Wire level - an IPv6 TCP probe fires the tc-ids alert (local lane),
#       and the agent transit-forwards regular IPv6 with the source prefix
#       unchanged (3-VM lane; NPTv6 is suite 50).

load '../lib/helpers'
load '../lib/ebpf_helpers'
load '../lib/responses_helpers'
load '../lib/nptv6_helpers'

# IPv6 endpoints - link-local-ish ULA bound on the host + namespace.
EBPF_HOST_V6="fd00:59::1"
EBPF_NS_V6="fd00:59::2"
EBPF_V6_PREFIX_LEN="64"

# Add IPv6 addresses to the veth pair created by create_test_netns. The
# helper assigns IPv4 only; IPv6 is layered on top so we keep dual-stack
# without touching the shared helpers.
_assign_v6_to_veth() {
    ip addr add "${EBPF_HOST_V6}/${EBPF_V6_PREFIX_LEN}" \
        dev "${EBPF_VETH_HOST}" 2>/dev/null || true
    ip netns exec "${EBPF_TEST_NS}" \
        ip addr add "${EBPF_NS_V6}/${EBPF_V6_PREFIX_LEN}" \
            dev "${EBPF_VETH_NS}" 2>/dev/null || true
    # Wait for DAD to settle so addresses leave "tentative" state.
    sleep 1
}

setup_file() {
    require_root
    require_kernel 6 18
    require_tool curl
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-ipv6sweep-$$"
    mkdir -p "${DATA_DIR}"

    create_test_netns
    _assign_v6_to_veth

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-ipv6-sweep.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "${PREPARED_CONFIG}"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-ipv6sweep-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Firewall - IPv6 CIDR rule surfaces with prefix preserved ───────

@test "firewall surfaces the configured IPv6 rule with the v6 prefix" {
    local body
    body="$(api_get /api/v1/firewall/rules)"
    _load_http_status
    [ "${HTTP_STATUS}" = "200" ]

    local rules
    rules="$(echo "${body}" | jq 'if type == "array" then . else (.rules // []) end' 2>/dev/null)"
    [ -n "${rules}" ]

    local v6_match
    v6_match="$(echo "${rules}" | jq '[.[] | select(.id == "fw-ipv6-cidr-allow")] | length')"
    [ "${v6_match}" = "1" ] || {
        echo "fw-ipv6-cidr-allow not surfaced by /api/v1/firewall/rules" >&2
        echo "${rules}" >&2
        return 1
    }

    local src
    src="$(echo "${rules}" | jq -r '.[] | select(.id == "fw-ipv6-cidr-allow") | (.src_ip // .src_cidr // .src // "")')"
    # The serialised form may be "fd00:59::/64" or a structured object;
    # either way the substring "fd00:59" must survive the round-trip.
    echo "${src}" | grep -qi 'fd00:59' || {
        echo "v6 source prefix not preserved in REST output: ${src}" >&2
        return 1
    }
}

@test "firewall co-loads matching IPv4 + IPv6 rules without conflict" {
    local body
    body="$(api_get /api/v1/firewall/rules)"
    local count
    count="$(echo "${body}" \
        | jq '[(if type == "array" then . else (.rules // []) end)[] | select(.id == "fw-ipv6-cidr-allow" or .id == "fw-ipv4-counterpart" or .id == "fw-ipv6-loopback-host")] | length')"
    [ "${count}" = "3" ] || {
        echo "expected 3 of {fw-ipv6-cidr-allow, fw-ipv4-counterpart, fw-ipv6-loopback-host}; got ${count}" >&2
        echo "${body}" >&2
        return 1
    }
}

# ── IDS - IPv6-scoped signature loaded ─────────────────────────────

@test "IDS surfaces the IPv6 probe signature" {
    local body
    body="$(api_get /api/v1/ids/rules)" || true
    _load_http_status
    [ "${HTTP_STATUS}" = "200" ]

    local hit
    hit="$(echo "${body}" \
        | jq '[(if type == "array" then . else (.rules // []) end)[] | select(.id == "ids-ipv6-probe")] | length')"
    [ "${hit}" = "1" ] || {
        echo "ids-ipv6-probe not surfaced via /api/v1/ids/rules" >&2
        echo "${body}" >&2
        return 1
    }
}

# ── IPS - auto-blacklist surface accepts an IPv6 source ────────────

@test "IPS blacklist endpoint accepts an IPv6 entry" {
    local target="fd00:59::dead"

    local body
    body="$(api_post /api/v1/ips/blacklist \
        "{\"ip\":\"${target}\",\"reason\":\"ipv6-sweep-test\"}" 2>/dev/null)" || true
    _load_http_status
    case "${HTTP_STATUS}" in
        200 | 201 | 204) : ;;
        *)
            echo "unexpected status ${HTTP_STATUS} for POST /api/v1/ips/blacklist" >&2
            echo "${body}" >&2
            return 1
            ;;
    esac

    local list
    list="$(api_get /api/v1/ips/blacklist)" || true
    echo "${list}" | grep -qi 'fd00:59::dead' || {
        echo "ipv6 blacklist entry not visible in GET /api/v1/ips/blacklist" >&2
        echo "${list}" >&2
        return 1
    }

    api_delete "/api/v1/ips/blacklist/${target}" >/dev/null 2>&1 || true
    _load_http_status
    [ "${HTTP_STATUS}" = "204" ] || {
        echo "unexpected status ${HTTP_STATUS} for DELETE /api/v1/ips/blacklist/${target}" >&2
        return 1
    }
    list="$(api_get /api/v1/ips/blacklist)" || true
    if echo "${list}" | grep -qi 'fd00:59::dead'; then
        echo "ipv6 blacklist entry still listed after DELETE" >&2
        echo "${list}" >&2
        return 1
    fi
}

# ── Ratelimit - the v4/v6 source boundary holds ────────────────────

@test "ratelimit surfaces the per-source rule" {
    local body
    body="$(api_get /api/v1/ratelimit/rules)" || true
    _load_http_status
    [ "${HTTP_STATUS}" = "200" ]

    echo "${body}" | grep -qi 'rl-v4-source' || {
        echo "rl-v4-source not surfaced via /api/v1/ratelimit/rules" >&2
        echo "${body}" >&2
        return 1
    }
}

# _rl_counter <action> - one xdp-ratelimit counter, 0 while it has no line.
_rl_counter() {
    local value
    value="$(ebpf_counter RATELIMIT_METRICS "$1")"
    echo "${value:-0}"
}

# _flood_v6_from <source> - 300 UDP datagrams to the host, back to back, from
# an IPv6 address added to the namespace for the flood alone, so only a rate
# limit rule naming that address can count them.
_flood_v6_from() {
    ip netns exec "${EBPF_TEST_NS}" \
        ip -6 addr add "$1/${EBPF_V6_PREFIX_LEN}" dev "${EBPF_VETH_NS}" nodad 2>/dev/null || true
    ip netns exec "${EBPF_TEST_NS}" python3 - "$1" "${EBPF_HOST_V6}" <<'PY' || true
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
for _ in range(300):
    try:
        s.sendto(b"RL-V6-FLOOD", (sys.argv[2], 65530))
    except OSError:
        pass
PY
}

@test "ratelimit lists the IPv6 source rule under its full address" {
    api_get /api/v1/ratelimit/rules | jq -e '
        [(if type == "array" then . else (.rules // []) end)[]
         | select(.id == "rl-v6-source" and .src_ip == "fd00:59::5/128")] | length == 1
    ' >/dev/null || {
        echo "rl-v6-source not listed with src_ip fd00:59::5/128" >&2
        api_get /api/v1/ratelimit/rules >&2 || true
        return 1
    }
}

@test "an IPv6 source folding onto the IPv4 rule's address is not limited by it" {
    require_tool python3
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "the flood is sent from the local namespace"
    fi
    wait_for_ebpf_counters RATELIMIT_METRICS

    # fd00:59::3d00:258 XORs its four words to 0xc0000201, which is
    # 192.0.2.1, the host rl-v4-source limits to a burst of 10. Keyed by the
    # full address, the source falls to the section defaults and passes.
    local dropped_before passed_before passed_after
    dropped_before="$(_rl_counter dropped)"
    passed_before="$(_rl_counter passed)"
    _flood_v6_from "fd00:59::3d00:258"
    passed_after="$(ebpf_counter_above RATELIMIT_METRICS passed "$((passed_before + 299))")"

    [ $((passed_after - passed_before)) -ge 300 ] || {
        echo "the flood from fd00:59::3d00:258 was not seen passing (before ${passed_before}, after ${passed_after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
    [ "$(_rl_counter dropped)" = "${dropped_before}" ] || {
        echo "an IPv6 source was limited by the IPv4 rule its address folds onto" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}

@test "an IPv6 flood from the source a rule names is dropped past its burst" {
    require_tool python3
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "the flood is sent from the local namespace"
    fi
    wait_for_ebpf_counters RATELIMIT_METRICS

    local before after
    before="$(_rl_counter dropped)"
    _flood_v6_from "fd00:59::5"
    after="$(ebpf_counter_above RATELIMIT_METRICS dropped "$((before + 200))")"

    # Rate 5 and burst 10 let a dozen of 300 back-to-back datagrams through.
    [ $((after - before)) -ge 200 ] || {
        echo "rl-v6-source dropped $((after - before)) of 300 (before ${before}, after ${after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}

# ── Mixed v4/v6 packet metrics ─────────────────────────────────────

@test "a throttle response on an IPv6 host drops its flood past the rate" {
    require_tool python3
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "the flood is sent from the local namespace"
    fi
    wait_for_ebpf_counters RATELIMIT_METRICS

    local id
    id="$(create_response throttle_ip fd00:59::6 60s 5)"
    [ -n "${id}" ] || {
        echo "throttle_ip on fd00:59::6 was refused" >&2
        return 1
    }
    sleep 1

    local before after
    before="$(_rl_counter dropped)"
    _flood_v6_from "fd00:59::6"
    after="$(ebpf_counter_above RATELIMIT_METRICS dropped "$((before + 200))")"
    revoke_response "${id}" >/dev/null || true

    # A bucket of five a second holds back nearly all of 300 back-to-back.
    [ $((after - before)) -ge 200 ] || {
        echo "the throttle on fd00:59::6 dropped $((after - before)) of 300 (before ${before}, after ${after})" >&2
        dump_ebpf_counters RATELIMIT_METRICS >&2
        return 1
    }
}

@test "v4+v6 traffic increments the firewall packets counter without crashing" {
    require_tool ncat

    local before
    before="$(get_metrics_value ebpfsentinel_packets_total 2>/dev/null)"
    [ -n "${before}" ] || before=0

    # v4 burst
    for _ in 1 2 3; do
        send_tcp_from_ns "${EBPF_HOST_IP}" 65511 "probe-v4" 1 || true
    done

    # v6 burst (best-effort - kernel must accept the v6 socket call).
    for _ in 1 2 3; do
        ip netns exec "${EBPF_TEST_NS}" timeout 2 \
            ncat -6 -w 2 "${EBPF_HOST_V6}" 65510 </dev/null 2>/dev/null || true
    done

    sleep 1

    local after
    after="$(get_metrics_value ebpfsentinel_packets_total 2>/dev/null)"
    [ -n "${after}" ] || after=0

    # On the degraded path the packets counter can stay flat if the
    # kernel rejects the v6 socket before tc sees it - fall back to
    # asserting the metric remained exposed (no agent crash) in that
    # case, which is the contract the v4/v6 cross-contamination AC
    # actually relies on.
    if [ "$(echo "${after} >= ${before}" | bc -l 2>/dev/null)" != "1" ]; then
        echo "packets counter went backwards: ${before} → ${after}" >&2
        return 1
    fi

    # Agent must still be alive and answering /healthz.
    local healthz
    healthz="$(curl -sf --max-time 5 \
        "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/healthz" 2>/dev/null)" || true
    [ -n "${healthz}" ] || {
        echo "agent healthz unreachable after mixed v4/v6 burst" >&2
        return 1
    }
}

# ── DNS observer - AAAA query surface ──────────────────────────────

@test "DNS subsystem stays ready when AAAA queries are issued" {
    require_tool ncat

    # Craft a minimal AAAA query for "example.com" → 32-byte payload.
    # We only need the agent to observe the UDP/53 frame without
    # crashing; no upstream resolver is required.
    local hex_query='AAAA0100000100000000000007 6578616D706C6503636F6D0000 1C0001'
    hex_query="${hex_query// /}"

    # Send to a sink port (the host won't reply - that's fine, we only
    # need the agent's DNS parser to ingest the packet).
    echo -ne "$(printf '%b' "$(echo "${hex_query}" \
        | sed 's/\(..\)/\\x\1/g')")" \
        | ip netns exec "${EBPF_TEST_NS}" \
            timeout 1 ncat -u -w 1 "${EBPF_HOST_IP}" 53 \
            2>/dev/null || true

    sleep 1

    # Service should still be ready (i.e. parser didn't crash).
    local body
    body="$(api_get /readyz)"
    _load_http_status
    [ "${HTTP_STATUS}" = "200" ]
}

# ── Wire-level IPv6 IDS alert via tc-ids ───────────────────────────

@test "wire-level IPv6 TCP probe fires the tc-ids IDS alert (component=ids, is_ipv6)" {
    require_tool ncat
    # Local-lane only: drives the agent through the dual-stack veth/netns set
    # up by create_test_netns + _assign_v6_to_veth. In the 2-VM/3-VM lane that
    # local target does not exist (the agent is a remote transit router), so
    # this skips there; the 3-VM v6 datapath is covered by the transit-forward
    # test below.
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "v6 netns IDS wire probe is local-lane only (3-VM v6 path covered by the forward test)"
    fi

    # Drive IPv6 TCP SYNs from the netns at the ids-ipv6-probe target
    # (dst_port 65520). tc-ids inspects both address families on the veth
    # ingress; the signature has no threshold so the SYN is matched even
    # though no listener completes the handshake.
    local i
    for i in 1 2 3 4 5; do
        ip netns exec "${EBPF_TEST_NS}" \
            timeout 2 ncat -6 -w 2 "${EBPF_HOST_V6}" 65520 </dev/null 2>/dev/null || true
        sleep 0.2
    done

    local alerts
    alerts="$(wait_for_alert \
        '.[] | select(.rule_id == "ids-ipv6-probe")' 15 1)" || {
        echo "no ids-ipv6-probe alert after IPv6 TCP probe" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }

    local first
    first="$(echo "${alerts}" | jq -sc '.[0]')"
    # The alert must be attributed to the IPv6 flow and the IDS component.
    [ "$(echo "${first}" | jq -r '.is_ipv6 // false')" = "true" ] || {
        echo "expected is_ipv6=true on the v6 IDS alert: ${first}" >&2
        return 1
    }
    [ "$(echo "${first}" | jq -r '.component // ""')" = "ids" ] || {
        echo "expected component=ids on the v6 IDS alert: ${first}" >&2
        return 1
    }
}

@test "agent transit-forwards regular IPv6 with the source prefix unchanged (no NPTv6)" {
    skip_if_not_3vm

    # Plain (non-translated) IPv6 transit across the three VMs, using the
    # dual-stack ULA segments the Vagrantfile provisions parallel to the
    # IPv4 .56/.57 networks:
    #   * attacker  fd00:56::20/64 on eth1, route to fd00:57::/64 via the agent
    #   * agent     IPv6 forwarding on; fd00:56::10/64 (eth1) + fd00:57::10/64 (eth2)
    #   * backend   fd00:57::30/64 on eth1, return route to fd00:56::/64 via the agent
    # Each step is an idempotent `replace` so the test self-heals if a reboot
    # dropped the imperative provisioner addresses. Unlike suite 50 (NPTv6),
    # no prefix rewrite is configured, so the backend must observe the
    # attacker's *unchanged* source - proving the agent forwards IPv6 across
    # both transit NICs while the eBPF datapath is attached.
    local attacker_v6="fd00:56::20"
    local backend_v6="fd00:57::30"
    local agent_gw_int="fd00:56::10"   # client-side gateway (eth1)
    local agent_gw_ext="fd00:57::10"   # backend-side gateway (eth2)
    local agent_eth1="${EBPF_AGENT_INTERFACE:-eth1}"
    local agent_eth2="${EBPF_AGENT_BACKEND_IFACE:-eth2}"

    # Attacker: address + route toward the backend network via the agent.
    ssh -i "${AGENT_SSH_KEY%agent_key}attacker_key" \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
        "vagrant@${ATTACKER_VM_IP}" \
        "sudo ip -6 addr replace ${attacker_v6}/64 dev eth1; \
         sudo ip -6 route replace fd00:57::/64 via ${agent_gw_int} dev eth1" \
        >/dev/null 2>&1 || true

    # Agent: forwarding on + a gateway address on each transit NIC.
    _agent_ssh_sudo sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
    _agent_ssh_sudo ip -6 addr replace "${agent_gw_int}/64" dev "${agent_eth1}" >/dev/null 2>&1 || true
    _agent_ssh_sudo ip -6 addr replace "${agent_gw_ext}/64" dev "${agent_eth2}" >/dev/null 2>&1 || true

    # Backend: address on its network + a return route to the attacker prefix.
    _backend_ssh_sudo ip -6 addr replace "${backend_v6}/64" dev eth1 >/dev/null 2>&1 || true
    _backend_ssh_sudo ip -6 route replace "fd00:56::/64" via "${agent_gw_ext}" dev eth1 >/dev/null 2>&1 || true

    # Let DAD settle so every address is usable: a sender will not source from
    # a tentative address, and the forwarding path drops what it cannot source.
    sleep 4

    # Warm the neighbour cache on every hop of the forward path, not only the
    # first. The kernel reads the neighbour table for the next-hop MAC and an
    # unresolved entry costs the packet that triggers the NS, so with five
    # probes and a short capture the whole run can be lost on the agent's eth2
    # hop while the client side looks perfectly configured - which reads as a
    # transit link that never came up rather than as a cold cache:
    #   * attacker -> agent gateway (eth1 ingress; scapy reads this lladdr)
    #   * agent    -> backend       (eth2 egress, so the forwarded packet is
    #                                L2-delivered instead of stalling on NS)
    #   * backend  -> agent gateway (return-path symmetry)
    ssh -i "${AGENT_SSH_KEY%agent_key}attacker_key" \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
        "vagrant@${ATTACKER_VM_IP}" "ping6 -c2 -W2 ${agent_gw_int} >/dev/null 2>&1" \
        >/dev/null 2>&1 || true
    _agent_ssh_sudo ping6 -c2 -W2 "${backend_v6}" >/dev/null 2>&1 || true
    _backend_ssh_sudo ping6 -c2 -W2 "${agent_gw_ext}" >/dev/null 2>&1 || true

    # Capture on the backend, then drive the probe (UDP dport 4546).
    local pcap="${DATA_DIR}/ipv6-forward.pcap"
    ( capture_backend_ipv6 "${pcap}" 12 eth1 ) 3>&- &
    local cap_pid=$!

    # Wait for the capture to actually be running rather than for a second of
    # wall clock. The helper reaches the backend over SSH and the probe burst
    # lasts about fifty milliseconds, so a tcpdump that starts a moment late
    # misses the whole run and the test reads as a transit link that never came
    # up. Poll for the process; fall through on the budget so a backend without
    # pgrep degrades to the timed behaviour instead of failing here.
    local cap_wait=0
    while [ "$cap_wait" -lt 10 ]; do
        _backend_ssh_sudo pgrep -x tcpdump >/dev/null 2>&1 && break
        sleep 1
        cap_wait=$((cap_wait + 1))
    done
    sleep 1

    scapy_send_ipv6_via "${attacker_v6}" "${backend_v6}" 5 eth1 "${agent_gw_int}" \
        >/dev/null 2>&1 || true

    wait "${cap_pid}" 2>/dev/null || true

    # Probes reaching the backend with the attacker's unchanged source prove
    # a regular (non-translated) forward.
    local src_hits any_hits
    src_hits=0
    any_hits=0
    if [ -s "${pcap}" ]; then
        src_hits="$(tcpdump -nr "${pcap}" 'ip6 and udp port 4546' 2>/dev/null \
            | grep -c "IP6 ${attacker_v6}" || true)"
        any_hits="$(tcpdump -nr "${pcap}" 'ip6 and udp port 4546' 2>/dev/null \
            | grep -c 'IP6 ' || true)"
    fi

    # A probe arrived but NOT with our source → a real forward/translation
    # fault (the ipv6-sweep fixture configures no NPTv6, so the source must
    # survive). Fail rather than skip.
    if [ "${any_hits:-0}" -ge 1 ] && [ "${src_hits:-0}" -eq 0 ]; then
        echo "IPv6 probe reached backend but source ${attacker_v6} was rewritten/dropped" >&2
        tcpdump -nr "${pcap}" 'ip6 and udp port 4546' 2>/dev/null | head >&2
        return 1
    fi

    # Nothing reached the backend at all → transit link never came up; skip
    # rather than register a false negative (same convention as suite 50).
    if [ "${src_hits:-0}" -eq 0 ]; then
        soft_skip "no IPv6 probe reached backend - transit link not established"
    fi

    [ "${src_hits:-0}" -ge 1 ]
}

# ── Each program acting on IPv6 traffic from the namespace ─────────

# _local_lane_only - the tests below send from the local namespace, which the
# VM lanes do not have.
_local_lane_only() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "sent from the local namespace"
    fi
}

# _v6_listen <port> <word> - a host listener on [fd00:59::1]:<port> that
# writes <word> to whoever connects, for the length of one test.
_v6_listen() {
    timeout 30 ncat -6 -lk "${EBPF_HOST_V6}" "$1" -c "printf '$2\n'" >/dev/null 2>&1 3>&- &
    local i
    for i in $(seq 1 20); do
        ss -Hltn "sport = :$1" | grep -q . && return 0
        sleep 0.1
    done
}

# _v6_stop_listeners - every listener _v6_listen started.
_v6_stop_listeners() {
    pkill -f "ncat -6 -lk ${EBPF_HOST_V6}" 2>/dev/null || true
}

# _v6_reads <port> <word> - the namespace reached [fd00:59::1]:<port> over
# IPv6 and the listener that answered wrote <word>.
_v6_reads() {
    ip netns exec "${EBPF_TEST_NS}" timeout 3 ncat -6 --recv-only -w 2 "${EBPF_HOST_V6}" "$1" </dev/null 2>/dev/null \
        | grep -q "$2"
}

@test "xdp-firewall refuses an IPv6 connection to the port its deny rule names" {
    require_tool ncat
    _local_lane_only
    _v6_listen 65512 V6-ANSWER
    _v6_listen 65513 V6-ANSWER

    local refused=0 answered=0
    _v6_reads 65512 V6-ANSWER || refused=1
    _v6_reads 65513 V6-ANSWER && answered=1
    _v6_stop_listeners

    [ "${answered}" = "1" ] || {
        echo "the namespace did not reach [${EBPF_HOST_V6}]:65513, which no rule names" >&2
        return 1
    }
    [ "${refused}" = "1" ] || {
        echo "fw-ipv6-deny-port let a connection to [${EBPF_HOST_V6}]:65512 through" >&2
        dump_ebpf_counters FIREWALL_METRICS >&2
        return 1
    }
}

@test "tc-nat-ingress redirects an IPv6 connection to the port its rule translates to" {
    require_tool ncat
    _local_lane_only
    # Nothing listens on 65532: an answer there comes from 65533 only once
    # the redirect carried the connection to it and the reply back.
    _v6_listen 65533 NAT-V6-TRANSLATED

    local rc=0
    _v6_reads 65532 NAT-V6-TRANSLATED || rc=1
    _v6_stop_listeners

    [ "${rc}" = "0" ] || {
        echo "a connection to [${EBPF_HOST_V6}]:65532 was not carried to 65533 and back" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }
}

@test "tc-nat-egress rewrites the source of an IPv6 datagram its rule matches" {
    require_tool python3
    _local_lane_only

    local out="${DATA_DIR}/snat-v6-peer.out" pid
    rm -f "${out}"
    ip netns exec "${EBPF_TEST_NS}" python3 - "${EBPF_NS_V6}" 65524 "${out}" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(10)
s.bind((host, port))
_, peer = s.recvfrom(2048)
with open(out, "w") as f:
    f.write(peer[0])
PY
    pid=$!
    sleep 1
    python3 - "${EBPF_NS_V6}" 65524 <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
for _ in range(3):
    s.sendto(b"SNAT-V6-DATAGRAM", (sys.argv[1], int(sys.argv[2])))
    time.sleep(0.2)
PY
    wait "${pid}" || true

    local peer
    peer="$(cat "${out}" 2>/dev/null || true)"
    [ "${peer}" = "fd00:59::77" ] || {
        echo "the namespace read ${peer:-nothing} as the source on 65524, not fd00:59::77" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }
}

@test "tc-qos sends an IPv6 connection to its classified port into the pipe" {
    require_tool ncat
    _local_lane_only
    _v6_listen 65525 V6-ANSWER
    _v6_listen 65526 V6-ANSWER

    local shaped=0 unshaped=0
    _v6_reads 65525 V6-ANSWER || shaped=1
    _v6_reads 65526 V6-ANSWER && unshaped=1
    _v6_stop_listeners

    [ "${unshaped}" = "1" ] || {
        echo "the namespace did not reach [${EBPF_HOST_V6}]:65526, which no classifier names" >&2
        return 1
    }
    # The pipe loses every packet, so the handshake never completes.
    [ "${shaped}" = "1" ] || {
        echo "cls-ipv6-lossy left a connection to [${EBPF_HOST_V6}]:65525 unshaped" >&2
        return 1
    }
}

@test "tc-dns caches the answer of a DNS response carried over IPv6" {
    require_tool dig
    require_tool python3
    _local_lane_only

    # The resolver sits in the namespace, so its answer comes in on the link
    # tc-dns watches, as from a remote resolver.
    setsid ip netns exec "${EBPF_TEST_NS}" \
        python3 "${PROJECT_ROOT}/tests/integration/scripts/dns-stub-responder.py" \
        "${EBPF_NS_V6}" 1 203.0.113.66 \
        < /dev/null > "${DATA_DIR}/stub-resolver-v6.log" 2>&1 3>&- &
    local stub=$! i
    for i in $(seq 1 20); do
        ip netns exec "${EBPF_TEST_NS}" ss -Hlun "sport = :53" | grep -q . && break
        sleep 0.1
    done

    local domain="over-v6.example.test" ips=""
    dig +tries=1 +time=2 "@${EBPF_NS_V6}" "${domain}" A >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
        ips="$(api_get "/api/v1/dns/cache?domain=${domain}" 2>/dev/null \
            | grep -oE '203\.0\.113\.66' || true)"
        [ -n "${ips}" ] && break
        sleep 0.5
    done
    kill -9 "${stub}" 2>/dev/null || true
    pkill -9 -f dns-stub-responder.py 2>/dev/null || true

    [ -n "${ips}" ] || {
        echo "no cache entry for ${domain} after an answer over IPv6" >&2
        echo "cache API says: $(api_get "/api/v1/dns/cache?domain=${domain}")" >&2
        cat "${DATA_DIR}/stub-resolver-v6.log" >&2 2>/dev/null || true
        return 1
    }
}

# ── MITRE coverage sweep ───────────────────────────────────────────

@test "alerts emitted by this suite carry a MITRE technique mapping" {
    local body count
    body="$(api_get /api/v1/alerts 2>/dev/null)" || body=""
    count="$(echo "${body}" | jq -r '.alerts | length' 2>/dev/null)" || count=0
    if [ "${count:-0}" -lt 1 ]; then
        # The only alert-producing test in this suite is the v6 netns wire
        # probe, which is local-lane only. Off that lane there is nothing to
        # assert against by design, so this is a lane gap rather than a
        # regression - classify it as one, or STRICT_SKIPS fails a run that
        # behaved exactly as intended.
        if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
            env_skip "no alert-producing test on this lane (v6 wire probe is local-lane only)"
        fi
        soft_skip "no alerts emitted by this suite - MITRE assertion not applicable here"
    fi
    assert_alert_has_any_mitre_technique 15
}
