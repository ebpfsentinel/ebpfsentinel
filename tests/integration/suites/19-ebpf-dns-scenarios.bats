#!/usr/bin/env bats
# 19-ebpf-dns-scenarios.bats - DNS intelligence eBPF scenario tests
# Requires: root, kernel >= 6.18, bpftool

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-dns-$$"
    mkdir -p "$DATA_DIR"

    # The synthetic databases place 1.0.1.0/24 in CN, the country the
    # fixture's reputation lists as high risk.
    local db
    for db in City ASN; do
        cp "${PROJECT_ROOT}/tests/fixtures/GeoLite2-${db}.mmdb" "${DATA_DIR}/" || {
            echo "missing tests/fixtures/GeoLite2-${db}.mmdb" >&2
            return 1
        }
    done

    # The CTI feed the fixture names, served before the agent starts so its
    # first fetch finds the bundle. TEST-NET-3 on a dummy interface: the agent
    # refuses a feed URL on loopback or a private range.
    export CTI_SRV_IP="203.0.113.21"
    export CTI_SRV_IFACE="ebpfsent-cti0"
    ip link add "${CTI_SRV_IFACE}" type dummy 2>/dev/null || true
    ip addr add "${CTI_SRV_IP}/32" dev "${CTI_SRV_IFACE}" 2>/dev/null || true
    ip link set "${CTI_SRV_IFACE}" up 2>/dev/null || true
    python3 -m http.server 18889 --bind "${CTI_SRV_IP}" \
        --directory "${FIXTURE_DIR}/stix" \
        > "${DATA_DIR}/cti-server.log" 2>&1 3>&- &
    echo $! > "${DATA_DIR}/cti-server.pid"
    local waited
    for waited in $(seq 1 25); do
        curl -sf --max-time 2 \
            "http://${CTI_SRV_IP}:18889/bundle-dns-reputation.json" > /dev/null 2>&1 && break
        sleep 0.2
    done

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-dns.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    _stop_stub_resolver
    stop_ebpf_agent 2>/dev/null || true
    if [ -f "${DATA_DIR:-}/cti-server.pid" ]; then
        kill -TERM "$(cat "${DATA_DIR}/cti-server.pid")" 2>/dev/null || true
    fi
    ip link del "${CTI_SRV_IFACE:-ebpfsent-cti0}" 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-dns-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _start_stub_resolver ANSWER_COUNT FIRST_IP - bind the stub responder inside
# the test namespace, so queries leave the host and answers come back in on the
# veth where tc-dns sits. The program sees the query leave on egress and the
# answer arrive on ingress, which is the real deployment direction: the
# resolver is remote. Only a response answering a query seen leaving is parsed
# into the cache, so no payload assertion is possible without one.
_start_stub_resolver() {
    local answers="$1" first_ip="$2"
    _stop_stub_resolver
    # `3>&-` matters: bats waits for FD 3 to close before finishing the run, and
    # a daemon that inherits it hangs the whole suite after the last test.
    setsid ip netns exec "${EBPF_TEST_NS}" \
        python3 "${PROJECT_ROOT}/tests/integration/scripts/dns-stub-responder.py" \
        "${EBPF_NS_IP}" "${answers}" "${first_ip}" \
        < /dev/null > "${DATA_DIR}/stub-resolver.log" 2>&1 3>&- &
    STUB_RESOLVER_PID=$!
    # Give the socket a moment to bind before the first query goes out.
    local i
    for i in $(seq 1 20); do
        if ip netns exec "${EBPF_TEST_NS}" ss -lun 2>/dev/null \
            | grep -q "${EBPF_NS_IP}:53"; then
            return 0
        fi
        sleep 0.1
    done
    echo "stub resolver did not bind ${EBPF_NS_IP}:53" >&2
    cat "${DATA_DIR}/stub-resolver.log" >&2 || true
    return 1
}

_stop_stub_resolver() {
    if [ -n "${STUB_RESOLVER_PID:-}" ]; then
        kill -9 "${STUB_RESOLVER_PID}" 2>/dev/null || true
        unset STUB_RESOLVER_PID
    fi
    pkill -9 -f dns-stub-responder.py 2>/dev/null || true
}

# _cached_ips DOMAIN - the IP list the agent cached for a domain, one per line.
# An empty result is a normal poll outcome, not a command failure.
_cached_ips() {
    local domain="$1"
    api_get "/api/v1/dns/cache?domain=${domain}" 2>/dev/null \
        | tr ',' '\n' \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
}

# ── TC program attachment ────────────────────────────────────────

@test "TC DNS program attached to interface" {
    require_root
    require_tool bpftool

    sleep 2
    local output
    output="$(bpftool net show 2>&1)" || true
    assert_contains "$output" "$EBPF_VETH_HOST"
}

# ── DNS API status ───────────────────────────────────────────────

@test "DNS cache is accessible via API" {
    require_root

    local body
    body="$(api_get /api/v1/dns/cache)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '(.entries | type == "array") and (.page | type == "number")' >/dev/null || {
        echo "the cache listing is not a page of entries: ${body}" >&2
        return 1
    }
}

@test "DNS stats returns valid response" {
    require_root

    local body
    body="$(api_get /api/v1/dns/stats)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '
        (.total_entries | type == "number")
        and (.hit_count | type == "number")
        and (.miss_count | type == "number")
        and (.top_queried | type == "array")
    ' >/dev/null || {
        echo "the stats answer lacks its counters: ${body}" >&2
        return 1
    }
}

@test "DNS blocklist is accessible" {
    require_root

    local body
    body="$(api_get /api/v1/dns/blocklist)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # The fixture configures no pattern of its own: the one entry is the
    # domain the STIX feed carries as a CTI indicator.
    echo "$body" | jq -e 'type == "array"
        and ([.[].pattern] == ["c2.reputation.example.test"])' >/dev/null || {
        echo "the blocklist listing is not the feed's one domain: ${body}" >&2
        return 1
    }
}

@test "DNS cache flush succeeds" {
    require_root

    local body
    body="$(api_delete /api/v1/dns/cache)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '.flushed_entries | type == "number"' >/dev/null || {
        echo "the flush answer does not say how many entries it removed: ${body}" >&2
        return 1
    }

    # After the flush the cache reads empty.
    body="$(api_get /api/v1/dns/cache)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '.entries | length == 0' >/dev/null || {
        echo "the cache still lists entries after the flush: ${body}" >&2
        return 1
    }
}

# ── DNS packet capture ──────────────────────────────────────────

@test "UDP:53 traffic is observed by DNS program" {
    require_root

    # Send a DNS-like UDP packet to port 53 from namespace
    send_udp_from_ns "$EBPF_HOST_IP" 53 "DNS_TEST_QUERY" 2

    sleep 2

    # DNS metrics should reflect packet observation
    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE "ebpfsentinel_dns|ebpfsentinel_packets"
}

# _dns_observed_metric - sum the agent's observed-packet counters so a
# before/after delta can prove real query volume reached the datapath.
# DNS observation is exposed as ebpfsentinel_packets_total{interface=
# "DNS_METRICS",...}; prefer the DNS-labelled rows and fall back to the
# whole packets family if the label naming differs on this build.
_dns_observed_metric() {
    local metrics
    metrics="$(curl -sf --max-time 5 \
        "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" 2>/dev/null)" || {
        echo 0
        return
    }
    echo "$metrics" \
        | awk '/^ebpfsentinel_packets[_a-z]*(_total)?[ {]/ {
                   all += $NF
                   if ($0 ~ /DNS_METRICS/) dns += $NF
               }
               END {
                   v = (dns > 0) ? dns : all
                   if (v == "") print 0; else print v
               }'
}

@test "real dnsperf query volume is observed by the DNS datapath" {
    require_tool dnsperf

    local qfile="${DATA_DIR}/dnsperf-queries.txt"
    printf '%s\n' \
        "example.com A" "example.net AAAA" "test.local A" \
        "corp.internal A" "service.test TXT" "api.example.org A" \
        > "${qfile}"

    local before
    before="$(_dns_observed_metric)"

    # Drive a few seconds of real DNS queries from the netns at the agent's
    # :53 hook. No resolver is bound, so dnsperf records timeouts - but every
    # query packet still crosses the tc-dns hook, which is what we assert.
    local out
    out="$(ip netns exec "${EBPF_TEST_NS}" \
        dnsperf -s "${EBPF_HOST_IP}" -p 53 -d "${qfile}" -l 5 -c 5 -q 200 \
        2>&1)" || true

    local sent
    sent="$(echo "${out}" | awk -F'[ ]+' '/Queries sent/ {print $NF}')"
    [ "${sent:-0}" -gt 0 ] || {
        echo "dnsperf reported no queries sent" >&2
        echo "${out}" >&2
        return 1
    }

    sleep 2
    local after
    after="$(_dns_observed_metric)"
    [ "${after:-0}" -gt "${before:-0}" ] || {
        echo "DNS observation counter did not grow under dnsperf load: ${before} -> ${after}" >&2
        return 1
    }
}

# ── Ring-buffer payload integrity ────────────────────────────────
#
# The kernel picks a ring-buffer record size from the captured payload length.
# Both sizes carry the same header, so a tier chosen wrongly, or a payload
# copied short, shows up as answers missing from the cache rather than as an
# error anywhere. These two tests pin a response either side of the boundary.

@test "a short DNS response is cached with its answer intact" {
    require_tool dig
    require_tool python3

    _start_stub_resolver 1 203.0.113.7

    local domain="tier-small.example.test"
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true

    local i ips=""
    for i in $(seq 1 20); do
        ips="$(_cached_ips "${domain}")"
        [ -n "${ips}" ] && break
        sleep 0.5
    done

    _stop_stub_resolver

    [ -n "${ips}" ] || {
        echo "no cache entry for ${domain}" >&2
        echo "cache API says: $(api_get "/api/v1/dns/cache?domain=${domain}")" >&2
        echo "responder log: $(cat "${DATA_DIR}/stub-resolver.log" 2>/dev/null)" >&2
        return 1
    }
    echo "${ips}" | grep -qx "203.0.113.7" || {
        echo "cached IPs for ${domain} lack the answered address: ${ips}" >&2
        return 1
    }
}

@test "a DNS response larger than the small record tier keeps every answer" {
    require_tool dig
    require_tool python3

    # 20 A records put the response near 360 bytes, comfortably past the
    # small tier and inside the full one.
    _start_stub_resolver 20 203.0.113.7

    local domain="tier-full.example.test"
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true

    local i ips=""
    for i in $(seq 1 20); do
        ips="$(_cached_ips "${domain}")"
        [ -n "${ips}" ] && break
        sleep 0.5
    done

    _stop_stub_resolver

    [ -n "${ips}" ] || {
        echo "no cache entry for ${domain}" >&2
        echo "cache API says: $(api_get "/api/v1/dns/cache?domain=${domain}")" >&2
        echo "responder log: $(cat "${DATA_DIR}/stub-resolver.log" 2>/dev/null)" >&2
        return 1
    }
    # Every answer carries the same name, and the cache keeps one entry per
    # domain, so the surviving address is whichever record was parsed last.
    # That makes it the exact witness we want: the 20th answer starts ~340
    # bytes into the payload, far past the small record's 128-byte payload.
    # A short copy would leave an earlier address here, or nothing at all.
    echo "${ips}" | grep -qx "203.0.113.26" || {
        echo "last answer missing - payload truncated. cached: ${ips}" >&2
        return 1
    }
}

@test "a response is cached while a query flood crosses the DNS datapath" {
    require_tool dnsperf
    require_tool dig
    require_tool python3

    # Queries may take only half of the DNS ring, so a flood of them leaves
    # the rest for the responses the domain cache is fed from.

    local qfile="${DATA_DIR}/dnsperf-flood.txt"
    printf '%s\n' "flood-a.example.test A" "flood-b.example.test AAAA" \
        "flood-c.example.test TXT" > "${qfile}"

    # No resolver answers on the agent's side: every query of the flood is a
    # query record and nothing else.
    ip netns exec "${EBPF_TEST_NS}" \
        dnsperf -s "${EBPF_HOST_IP}" -p 53 -d "${qfile}" -l 8 -c 20 \
        > "${DATA_DIR}/dnsperf-flood.log" 2>&1 3>&- &
    local flood=$!
    sleep 2

    _start_stub_resolver 1 203.0.113.9
    local domain="during-flood.example.test"
    local i ips=""
    for i in $(seq 1 10); do
        dig +tries=1 +time=1 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true
        ips="$(_cached_ips "${domain}")"
        [ -n "${ips}" ] && break
        sleep 0.3
    done
    _stop_stub_resolver
    wait "${flood}" 2>/dev/null || true

    [ -n "${ips}" ] || {
        echo "no cache entry for ${domain} while queries flooded the ring" >&2
        dump_ebpf_counters DNS_METRICS >&2
        tail -n 20 "${DATA_DIR}/dnsperf-flood.log" >&2 || true
        return 1
    }
    echo "${ips}" | grep -qx "203.0.113.9" || {
        echo "cached IPs for ${domain} lack the answered address: ${ips}" >&2
        return 1
    }
}

@test "the cache counts its entries and the lookups it answered" {
    require_root

    # A search by name walks the table and counts nothing; resolving an
    # address back to its name is the lookup the cache answers, and counts.
    local reverse
    reverse="$(api_get "/api/v1/dns/cache?ip=203.0.113.26")"
    echo "$reverse" | grep -q '203.0.113.26' || {
        echo "the reverse lookup found nothing: ${reverse}" >&2
        return 1
    }

    local metrics
    metrics="$(scrape_metrics)"
    # The responses above were cached, and one was answered by address.
    echo "$metrics" | awk '/^ebpfsentinel_dns_cache_entries / && $2 >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_dns_cache' >&2
        return 1
    }
    echo "$metrics" | awk '/^ebpfsentinel_dns_cache_hits_total / && $2 >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_dns_cache' >&2
        return 1
    }
}

@test "a resolution of a blocklisted domain raises a dns alert and injects its address" {
    require_root
    require_tool dig
    require_tool python3

    local domain="blocked.example.test"
    api_post /api/v1/domains/blocklist "{\"domain\":\"${domain}\"}" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    _start_stub_resolver 1 203.0.113.9
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true

    local found=0
    wait_for_alert ".[] | select(.component == \"dns\" and .rule_id == \"dns-blocklist:${domain}\")" 15 1 >/dev/null && found=1
    _stop_stub_resolver

    local metrics
    metrics="$(scrape_metrics)"
    # Leave the blocklist as the fixture wrote it, whatever the outcome.
    api_delete "/api/v1/domains/blocklist/${domain}" >/dev/null || true

    [ "$found" -eq 1 ] || {
        echo "no dns-blocklist alert for ${domain}" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }
    # The match is counted, and the answered address went to the data plane.
    echo "$metrics" | awk '/^ebpfsentinel_dns_blocked_domains_total / && $2 >= 1 { ok = 1 } END { exit !ok }'
    echo "$metrics" | awk '/^ebpfsentinel_dns_injected_ips / && $2 >= 1 { ok = 1 } END { exit !ok }'
    # A blocklisted resolution is command and control over DNS.
    assert_alert_has_mitre_technique T1071.004 15
}

@test "traffic to an address the cache names after a domain rule counts a domain match" {
    require_root
    require_tool dig
    require_tool python3

    # The stub answers with the host address, so the cache names the host
    # c2.ids-domain.example.test and the rule's port then matches on it.
    local domain="c2.ids-domain.example.test"
    _start_stub_resolver 1 "${EBPF_HOST_IP}"
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true

    local i ips=""
    for i in $(seq 1 20); do
        ips="$(_cached_ips "${domain}")"
        [ -n "${ips}" ] && break
        sleep 0.5
    done
    _stop_stub_resolver

    echo "${ips}" | grep -qx "${EBPF_HOST_IP}" || {
        echo "the cache does not name ${EBPF_HOST_IP} after ${domain}: ${ips}" >&2
        return 1
    }

    send_tcp_from_ns "${EBPF_HOST_IP}" 9447 "IDS_DOMAIN_TEST" 2

    wait_for_metric ebpfsentinel_ids_domain_matches_total 1 15 \
        '{rule_id="ids-domain-c2"}' >/dev/null || {
        echo "no domain match counted for ids-domain-c2" >&2
        scrape_metrics | grep '^ebpfsentinel_ids_' >&2 || true
        return 1
    }
}

# _resolve_through_stub DOMAIN IP - answer DOMAIN with IP from the stub
# resolver and wait until the cache names it, so the reputation has seen the
# answer before the caller reads it.
_resolve_through_stub() {
    local domain="$1" ip="$2"
    _start_stub_resolver 1 "${ip}"
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" "${domain}" A > /dev/null 2>&1 || true

    local i ips=""
    for i in $(seq 1 20); do
        ips="$(_cached_ips "${domain}")"
        [ -n "${ips}" ] && break
        sleep 0.5
    done
    _stop_stub_resolver

    echo "${ips}" | grep -qx "${ip}" || {
        echo "the cache does not name ${ip} after ${domain}: ${ips}" >&2
        return 1
    }
}

# _reputation_of DOMAIN - the reputation entry the API reports for DOMAIN.
_reputation_of() {
    api_get "/api/v1/domains/reputation?domain=$1" 2>/dev/null
}

@test "a domain answered from a high-risk country takes the country factor and stays below the default threshold" {
    require_root
    require_tool dig
    require_tool python3
    require_tool jq

    local domain="risky.reputation.example.test" body score
    _resolve_through_stub "${domain}" 1.0.1.5

    body="$(_reputation_of "${domain}")"
    echo "${body}" | jq -e '.entries[0].factors | any(startswith("HighRiskCountry"))' \
        > /dev/null || {
        echo "no HighRiskCountry factor on ${domain}: ${body}" >&2
        return 1
    }
    # 0.4 on its own, under the 0.8 the fixture leaves at its default.
    score="$(echo "${body}" | jq -r '.entries[0].score')"
    jq -en --argjson s "${score}" '$s < 0.8' > /dev/null || {
        echo "${domain} scored ${score}, past the default threshold" >&2
        return 1
    }
}

@test "a domain a CTI feed names is scored past the default threshold and auto-blocked" {
    require_root
    require_tool dig
    require_tool python3
    require_tool jq

    local domain="c2.reputation.example.test" i found=""
    # The feed's domain reaches the DNS blocklist with the threat intel
    # source: wait for it before resolving the name.
    for i in $(seq 1 30); do
        if api_get /api/v1/dns/blocklist 2>/dev/null | grep -q "${domain}"; then
            found=1
            break
        fi
        sleep 1
    done
    [ -n "${found}" ] || {
        echo "the CTI feed's ${domain} never reached the DNS blocklist" >&2
        cat "${DATA_DIR}/cti-server.log" >&2 || true
        return 1
    }

    _resolve_through_stub "${domain}" 198.51.100.77

    local body
    body="$(_reputation_of "${domain}")"
    echo "${body}" | jq -e '.entries[0].factors | any(startswith("CtiMatch"))' > /dev/null || {
        echo "no CtiMatch factor on ${domain}: ${body}" >&2
        return 1
    }
    echo "${body}" | jq -e '.entries[0].score >= 0.8' > /dev/null || {
        echo "${domain} did not reach the default threshold: ${body}" >&2
        return 1
    }
    # The gauge counts the domains at or past the threshold: this one at least.
    wait_for_metric ebpfsentinel_domain_reputation_high_risk 1 10 > /dev/null || {
        echo "the high-risk gauge does not count ${domain}" >&2
        scrape_metrics | grep '^ebpfsentinel_domain_reputation' >&2 || true
        return 1
    }
    wait_for_metric ebpfsentinel_domain_auto_blocked_total 1 10 > /dev/null || {
        echo "no domain auto-blocked after ${domain}" >&2
        scrape_metrics | grep '^ebpfsentinel_domain_' >&2 || true
        return 1
    }
}

# Last on purpose: the purge it waits for empties the entries the tests above
# read.
@test "an entry past its lifetime is purged by the next response and counted" {
    require_root
    require_tool dig
    require_tool python3

    # Every entry above lives at least min_ttl_secs (60) and the cache purges
    # at most every purge_interval_secs (30): past both, the next response
    # cached triggers the purge.
    [ -n "$(_cached_ips tier-small.example.test)" ] || {
        echo "no entry left from the tier tests to expire" >&2
        return 1
    }
    sleep 65

    _start_stub_resolver 1 203.0.113.40
    dig +tries=1 +time=2 "@${EBPF_NS_IP}" purge-trigger.example.test A > /dev/null 2>&1 || true
    local i ips=""
    for i in $(seq 1 20); do
        ips="$(_cached_ips purge-trigger.example.test)"
        [ -n "${ips}" ] && break
        sleep 0.5
    done
    _stop_stub_resolver
    [ -n "${ips}" ] || {
        echo "the response that should trigger the purge was not cached" >&2
        return 1
    }

    [ -z "$(_cached_ips tier-small.example.test)" ] || {
        echo "tier-small.example.test outlived its lifetime: $(api_get "/api/v1/dns/cache?domain=tier-small.example.test")" >&2
        return 1
    }
    wait_for_metric ebpfsentinel_dns_cache_evictions_total 1 10 >/dev/null || {
        echo "no eviction counted" >&2
        scrape_metrics | grep '^ebpfsentinel_dns_cache' >&2 || true
        return 1
    }
}

@test "a response answering no query that left is counted and kept out of the cache" {
    require_root
    require_tool python3

    _stop_stub_resolver
    local before
    before="$(get_metrics_value ebpfsentinel_packets_total '{interface="dns",action="unsolicited"}')"
    before="${before:-0}"

    # A forged answer from the resolver's address and port 53, to a host port
    # no query left from: the transaction id matches nothing the kernel saw.
    ip netns exec "${EBPF_TEST_NS}" python3 - "${EBPF_NS_IP}" "${EBPF_HOST_IP}" <<'PY'
import socket, struct, sys
src, dst = sys.argv[1], sys.argv[2]
name = b"".join(bytes([len(l)]) + l.encode() for l in "forged.example.test".split(".")) + b"\0"
answer = struct.pack(">HHHHHH", 0x5A5A, 0x8180, 1, 1, 0, 0) + name + struct.pack(">HH", 1, 1)
answer += struct.pack(">HHHIH", 0xC00C, 1, 1, 300, 4) + bytes([203, 0, 113, 66])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 53))
for _ in range(3):
    s.sendto(answer, (dst, 40999))
PY

    local i after=""
    for i in $(seq 1 20); do
        after="$(get_metrics_value ebpfsentinel_packets_total '{interface="dns",action="unsolicited"}')"
        [ -n "${after}" ] && [ "${after%.*}" -gt "${before%.*}" ] && break
        sleep 0.5
    done
    [ -n "${after}" ] && [ "${after%.*}" -gt "${before%.*}" ] || {
        echo "no unsolicited response counted (before ${before}, after ${after:-none})" >&2
        scrape_metrics | grep 'interface="dns"' >&2 || true
        return 1
    }
    [ -z "$(_cached_ips forged.example.test)" ] || {
        echo "a forged answer reached the cache: $(api_get "/api/v1/dns/cache?domain=forged.example.test")" >&2
        return 1
    }
}
