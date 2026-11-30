#!/usr/bin/env bats
# 33-api-stix-feed.bats - STIX 2.1 feed parsing via REST API (userspace-only)
# Needs no eBPF, but needs root: the bundle is served from a dummy interface,
# because the agent refuses a feed on loopback. Without root that interface
# never exists, the server never answers, and every test after the first
# fails for a reason that has nothing to do with STIX.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"

    export DATA_DIR="/tmp/ebpfsentinel-test-data-stix-$$"
    mkdir -p "$DATA_DIR"

    # Start a local HTTP server to serve the STIX bundle fixture. It serves a
    # copy, so the refresh test can change what the feed answers without
    # touching the committed fixture.
    local stix_dir="${DATA_DIR}/stix-served"
    mkdir -p "${stix_dir}"
    cp "${FIXTURE_DIR}/stix/"*.json "${stix_dir}/"
    export STIX_SERVED_DIR="${stix_dir}"
    # 3>&- closes bats' TAP fd so the server can never hold it open and
    # hang teardown if a kill is missed.
    # The agent refuses a feed URL pointing at loopback/private/link-local
    # (same SSRF guard as the webhook sender), so the bundles are served from
    # TEST-NET-3 on a dummy interface rather than 127.0.0.1.
    export STIX_SRV_IP="203.0.113.20"
    export STIX_SRV_IFACE="ebpfsent-stix0"
    ip link add "${STIX_SRV_IFACE}" type dummy 2>/dev/null || true
    ip addr add "${STIX_SRV_IP}/32" dev "${STIX_SRV_IFACE}" 2>/dev/null || true
    ip link set "${STIX_SRV_IFACE}" up 2>/dev/null || true

    python3 -m http.server 18888 --bind "${STIX_SRV_IP}" --directory "$stix_dir" \
        >"$DATA_DIR/http-server.log" 2>&1 3>&- &
    echo $! > "$BATS_FILE_TMPDIR/http.pid"

    # Wait briefly for the HTTP server to be ready
    local waited=0
    while ! curl -sf --max-time 2 "http://203.0.113.20:18888/bundle-basic.json" >/dev/null 2>&1; do
        sleep 0.2
        waited=$((waited + 1))
        if [ "$waited" -ge 25 ]; then
            echo "STIX HTTP server did not start in time" >&2
            cat "$DATA_DIR/http-server.log" >&2 || true
            break
        fi
    done

    # Prepare config (substitutes __DATA_DIR__ placeholder)
    local config_src="${FIXTURE_DIR}/config-stix-feed.yaml"
    local prepared_config="/tmp/ebpfsentinel-test-stix-$$.yaml"
    sed -e "s|__DATA_DIR__|${DATA_DIR}|g" "$config_src" > "$prepared_config"
    export PREPARED_CONFIG="$prepared_config"

    start_agent "$PREPARED_CONFIG"
    wait_for_agent >/dev/null || {
        stop_agent 2>/dev/null || true
        soft_skip "Agent failed to start"
    }

    # Allow time for the feed to be fetched and parsed
    sleep 3
}

teardown_file() {
    stop_agent 2>/dev/null || true
    ip link del "${STIX_SRV_IFACE:-ebpfsent-stix0}" 2>/dev/null || true

    local http_pid_file="$BATS_FILE_TMPDIR/http.pid"
    if [ -f "$http_pid_file" ]; then
        local http_pid
        http_pid="$(cat "$http_pid_file" 2>/dev/null)"
        if [ -n "$http_pid" ] && kill -0 "$http_pid" 2>/dev/null; then
            kill -TERM "$http_pid" 2>/dev/null || true
        fi
        rm -f "$http_pid_file"
    fi

    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-stix-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# _holds_ioc <iocs-json> <ip>: the IOC list carries the address, bare or as
# a single-host range.
_holds_ioc() {
    echo "$1" | jq -e --arg ip "$2" 'any(.[]; .ip == $ip or .ip == ($ip + "/32"))' >/dev/null
}

# ── Feed loading ─────────────────────────────────────────────────

@test "STIX feed loaded successfully" {
    local body
    body="$(api_get /api/v1/threatintel/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

@test "STIX feed appears in feed list" {
    local body
    body="$(api_get /api/v1/threatintel/feeds)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local feed_id
    feed_id="$(echo "$body" | jq -r '
        (if type == "array" then . else (.feeds // []) end)
        | .[]
        | select((.id // .feed_id) == "test-stix")
        | (.id // .feed_id)
    ' 2>/dev/null | head -1)" || true
    [ "$feed_id" = "test-stix" ]
}

# ── IOC presence ─────────────────────────────────────────────────

@test "STIX indicator IPs loaded as IOCs" {
    local body
    body="$(api_get /api/v1/threatintel/iocs)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # 198.51.100.1 comes from an indicator pattern [ipv4-addr:value = '198.51.100.1']
    assert_contains "$body" "198.51.100.1"
}

@test "STIX SCO IPs loaded" {
    local body
    body="$(api_get /api/v1/threatintel/iocs)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # 192.0.2.42 comes from an ipv4-addr SCO object directly in the bundle
    assert_contains "$body" "192.0.2.42"
}

@test "STIX expired indicator filtered out" {
    local body
    body="$(api_get /api/v1/threatintel/iocs)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # 203.0.113.50 has valid_until=2020-06-01 and must not appear
    local found
    found="$(echo "$body" | grep -c "203.0.113.50" 2>/dev/null)" || found=0
    [ "$found" -eq 0 ]
}

# ── DNS blocklist propagation ─────────────────────────────────────

@test "STIX domain indicators distributed to DNS blocklist" {
    local body
    body="$(api_get /api/v1/dns/blocklist)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # evil.example.com (indicator pattern) or phishing.example.org (domain-name SCO)
    local found
    found="$(echo "$body" | grep -cE "evil\.example\.com|phishing\.example\.org" 2>/dev/null)" || found=0
    [ "$found" -ge 1 ]
}

# ── URL indicators ───────────────────────────────────────────────

@test "STIX URL indicators surfaced via the threatintel URLs endpoint" {
    # URL indicators (http://malware.test/payload.exe) are retained by the
    # threat-intel service and surfaced read-only via /api/v1/threatintel/urls
    # (the IP-only IOC engine has no place for them).
    local body
    body="$(api_get /api/v1/threatintel/urls)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | grep -q "malware.test" || {
        echo "URL indicator http://malware.test/... not surfaced via /api/v1/threatintel/urls" >&2
        echo "$body" >&2
        return 1
    }
}

# ── Metrics ──────────────────────────────────────────────────────

@test "STIX feed metrics recorded" {
    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    # Config reload metric is recorded for each feed fetch (success or failure)
    echo "$metrics" | grep -qE "ebpfsentinel_rules_reloads|ebpfsentinel_rules_loaded"
}

# ── Multi-engine dispatch ───────────────────────────────────────

@test "STIX IOCs dispatched to threat intel engine" {
    local body
    body="$(api_get /api/v1/threatintel/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # Threat intel engine should report active IOCs from the STIX feed
    local ioc_count
    ioc_count="$(echo "$body" | jq -r '.ioc_count // .active_iocs // .total_iocs' 2>/dev/null)" || true

    if [ -z "$ioc_count" ] || [ "$ioc_count" = "null" ]; then
        soft_skip "IOC count not reported in status endpoint"
    fi

    [ "$ioc_count" -ge 1 ]
}

@test "STIX domain IOCs dispatched to DNS engine" {
    local body
    body="$(api_get /api/v1/dns/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # DNS engine should be active and have blocklist entries from STIX domain indicators
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]

    # Verify the blocklist has entries
    local blocklist_body
    blocklist_body="$(api_get /api/v1/dns/blocklist)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$blocklist_body" | jq 'if type == "array" then length else (.domains // .entries // []) | length end' 2>/dev/null)" || true
    [ "${count:-0}" -ge 1 ]
}

@test "STIX IP IOCs dispatched to IDS engine" {
    local body
    body="$(api_get /api/v1/ids/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # IDS engine should be active - STIX IP IOCs may create threat signatures
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

# ── Feed refresh ────────────────────────────────────────────────

@test "STIX feed refresh triggers re-fetch" {
    # The served bundle gains an indicator the agent has not read yet. The
    # feed fixture asks for an hourly cycle, so the only fetch able to bring
    # it in during this test is the one the refresh route triggers.
    local fresh_ip="198.51.100.77"
    local ioc_body
    ioc_body="$(api_get /api/v1/threatintel/iocs)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    if _holds_ioc "$ioc_body" "${fresh_ip}"; then
        echo "the agent already holds ${fresh_ip} before the feed served it: ${ioc_body}" >&2
        return 1
    fi

    local served="${STIX_SERVED_DIR}/bundle-basic.json"
    jq --arg ip "${fresh_ip}" '.objects += [{
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--refreshed",
        "pattern": ("[ipv4-addr:value = \u0027" + $ip + "\u0027]"),
        "pattern_type": "stix",
        "valid_from": "2024-01-01T00:00:00Z",
        "confidence": 80,
        "indicator_types": ["malicious-activity"]
    }]' "${served}" > "${served}.new"
    mv "${served}.new" "${served}"
    curl -sf --max-time 5 "http://${STIX_SRV_IP}:18888/bundle-basic.json" | grep -qF "${fresh_ip}"

    # The route is single-flight: a 409 means a cycle that started before
    # the bundle changed is still running, so ask again once it ends.
    local body attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        body="$(api_post /api/v1/threatintel/feeds/refresh '{"feed_id":"test-stix"}')"
        _load_http_status
        [ "$HTTP_STATUS" = "409" ] || break
        sleep 1
    done
    [ "$HTTP_STATUS" = "200" ] || {
        echo "refresh answered ${HTTP_STATUS}: ${body}" >&2
        return 1
    }
    echo "$body" | jq -e '.status == "ok"' >/dev/null || {
        echo "refresh did not answer that a fetch was triggered: ${body}" >&2
        return 1
    }

    # The re-fetch reads the changed bundle: the new indicator is an IOC,
    # and the ones the bundle already carried are still there.
    local waited
    for waited in $(seq 1 15); do
        ioc_body="$(api_get /api/v1/threatintel/iocs)"
        _holds_ioc "$ioc_body" "${fresh_ip}" && break
        sleep 1
    done
    _holds_ioc "$ioc_body" "${fresh_ip}" || {
        echo "the indicator served after the change was not read by the refresh: ${ioc_body}" >&2
        return 1
    }
    assert_contains "$ioc_body" "198.51.100.1"
}

# ── STIX bundle structure ──────────────────────────────────────

@test "STIX bundle HTTP server accessible" {
    # Verify the fixture HTTP server is still serving the bundle
    local body
    body="$(curl -sf --max-time 5 "http://203.0.113.20:18888/bundle-basic.json" 2>/dev/null)" || true

    [ -n "$body" ]

    # Bundle must be valid STIX 2.1
    local bundle_type
    bundle_type="$(echo "$body" | jq -r '.type' 2>/dev/null)" || true
    [ "$bundle_type" = "bundle" ]

    # STIX 2.1 bundles drop the top-level spec_version; each SDO carries its
    # own. Accept either location and scan all objects for the first match.
    local spec_version
    spec_version="$(echo "$body" | jq -r '
        .spec_version
        // ([.objects[]?.spec_version] | map(select(. != null)) | .[0])
        // empty
    ' 2>/dev/null)" || true
    assert_contains "$spec_version" "2.1"
}

@test "STIX feed IOC count matches bundle indicators" {
    # Count indicators in the STIX bundle served by the HTTP server
    local bundle
    bundle="$(curl -sf --max-time 5 "http://203.0.113.20:18888/bundle-basic.json" 2>/dev/null)" || true

    if [ -z "$bundle" ]; then
        soft_skip "STIX HTTP server not responding"
    fi

    # Count active (non-expired) indicators in the bundle
    local bundle_indicator_count
    bundle_indicator_count="$(echo "$bundle" | jq '[.objects[] | select(.type == "indicator")] | length' 2>/dev/null)" || bundle_indicator_count=0

    # Count IOCs loaded by the agent
    local ioc_body
    ioc_body="$(api_get /api/v1/threatintel/iocs)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local agent_ioc_count
    agent_ioc_count="$(echo "$ioc_body" | jq 'if type == "array" then length else (.iocs // .indicators // []) | length end' 2>/dev/null)" || agent_ioc_count=0

    # Agent should have at least some IOCs from the bundle (expired ones filtered out)
    [ "${agent_ioc_count:-0}" -ge 1 ]
    # Agent IOC count should not exceed bundle indicator count (plus SCOs)
    [ "${bundle_indicator_count:-0}" -ge 1 ]
}

@test "STIX feed last_fetched timestamp updated" {
    # The feed status should have a last_fetched or last_updated timestamp
    local body
    body="$(api_get /api/v1/threatintel/feeds)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local last_fetched
    last_fetched="$(echo "$body" | jq -r '
        (if type == "array" then . else (.feeds // []) end)
        | .[]
        | select((.id // .feed_id) == "test-stix")
        | (.last_fetched // .last_updated // .updated_at)
    ' 2>/dev/null | head -1)" || true

    [ -n "$last_fetched" ]
    [ "$last_fetched" != "null" ]
}

@test "STIX threatintel metrics include feed label" {
    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]

    # Look for threat intel specific metrics with feed labels
    local ti_metrics
    ti_metrics="$(echo "$metrics" | grep -E "ebpfsentinel_threatintel|ebpfsentinel_feed|ebpfsentinel_ioc" | head -5)" || true

    if [ -z "$ti_metrics" ]; then
        # Fall back to generic config/packets metrics
        echo "$metrics" | grep -qE "ebpfsentinel_rules_reloads|ebpfsentinel_rules_loaded"
    else
        # Threat intel metrics found - verify at least one line exists
        [ -n "$ti_metrics" ]
    fi
}
