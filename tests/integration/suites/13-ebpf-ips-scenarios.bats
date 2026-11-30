#!/usr/bin/env bats
# 13-ebpf-ips-scenarios.bats - IPS eBPF auto-blacklisting scenario tests
# Requires: root, kernel >= 6.18, bpftool, ncat

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool
    require_tool ncat

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-ips-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-ips.yaml")"
    export PREPARED_CONFIG

    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        destroy_test_netns 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-ips-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Tests ──────────────────────────────────────────────────────────

@test "blacklist is initially empty" {
    require_root

    local count
    count="$(get_blacklist_count 5)"

    [ "$count" -eq 0 ]
}

@test "IPS rules loaded with block mode" {
    require_root

    local body
    body="$(api_get /api/v1/ips/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true
    [ "$count" -ge 2 ]

    # Verify at least one rule has block mode
    local block_rules
    block_rules="$(echo "$body" | jq '[.[] | select(.mode == "block")] | length' 2>/dev/null)" || true
    [ "${block_rules:-0}" -ge 1 ]
}

@test "repeated detections trigger auto-blacklist" {
    require_root
    require_tool ncat

    # Start listener on port 4444 (reverse shell target)
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        _agent_ssh_sudo bash -c "timeout 30 ncat -l -k 0.0.0.0 4444 >/dev/null 2>&1 &"
    else
        timeout 30 ncat -l -k "$EBPF_HOST_IP" 4444 >/dev/null 2>&1 &
    fi
    sleep 0.5

    # Send enough connections to exceed auto_blacklist_threshold (3)
    for i in $(seq 1 5); do
        send_tcp_from_ns "$EBPF_HOST_IP" 4444 "TRIGGER_${i}" 1
        sleep 0.5
    done

    if [ "${EBPF_2VM_MODE:-false}" != "true" ]; then
        kill %1 2>/dev/null || true
        wait 2>/dev/null || true
    fi

    # Wait for blacklist to be populated
    sleep 5

    local count
    count="$(get_blacklist_count 10)"

    [ "$count" -ge 1 ]
}

@test "the auto-blacklist raises an ips alert and moves the IPS counters" {
    require_root

    local rule
    rule="$(wait_for_alert '[.[] | select(.component == "ips" and (.rule_id | startswith("ips-blacklist:")))] | first | .rule_id // empty' 15 1)" || {
        echo "no ips alert announced the auto-blacklist" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }

    local metrics
    metrics="$(scrape_metrics)"
    # One block decided, at least one address held, and the alert counted
    # under the rule that raised it.
    echo "$metrics" | awk '/^ebpfsentinel_ips_blocks_total / && $2 >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_ips_' >&2
        return 1
    }
    echo "$metrics" | awk '/^ebpfsentinel_ips_blacklist_size / && $2 >= 1 { ok = 1 } END { exit !ok }' || {
        echo "$metrics" | grep '^ebpfsentinel_ips_' >&2
        return 1
    }
    echo "$metrics" | grep -F "ebpfsentinel_alerts_by_rule_total{component=\"ips\",rule_id=\"${rule}\"}" >/dev/null || {
        echo "$metrics" | grep '^ebpfsentinel_alerts_by_rule_total' >&2
        return 1
    }
}

@test "blacklist entry has auto_generated flag" {
    require_root

    local body
    body="$(api_get /api/v1/ips/blacklist)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    # Check that at least one entry has auto_generated=true
    local auto_count
    auto_count="$(echo "$body" | jq '[.[] | select(.auto_generated == true)] | length' 2>/dev/null)" || true

    [ "${auto_count:-0}" -ge 1 ] || {
        echo "no blacklist entry is marked auto_generated: ${body}" >&2
        return 1
    }
}

@test "IPS rule mode toggleable via PATCH" {
    require_root

    # Toggle the reverse-shell rule to alert mode
    local patch_body
    patch_body='{"mode":"alert"}'
    local patch_resp
    patch_resp="$(api_patch /api/v1/ips/rules/ips-reverse-shell-block "$patch_body")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # Verify the mode changed via the PATCH response or a list query
    local mode
    mode="$(echo "$patch_resp" | jq -r '.mode' 2>/dev/null)" || true
    if [ -z "$mode" ] || [ "$mode" = "null" ]; then
        # Fallback: GET all rules and filter
        local rules_body
        rules_body="$(api_get /api/v1/ips/rules)"
        mode="$(echo "$rules_body" | jq -r '.[] | select(.id == "ips-reverse-shell-block") | .mode' 2>/dev/null)" || true
    fi
    [ "$mode" = "alert" ]

    # Toggle back to block
    patch_body='{"mode":"block"}'
    api_patch /api/v1/ips/rules/ips-reverse-shell-block "$patch_body" >/dev/null 2>&1
}

@test "blacklist entry has TTL" {
    require_root

    local body
    body="$(api_get /api/v1/ips/blacklist)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true

    [ "${count:-0}" -ge 1 ] || {
        echo "the auto-blacklist test left no entry to read a TTL from" >&2
        return 1
    }
    # An automatic entry expires: its remaining time is a positive number.
    local timed
    timed="$(echo "$body" | jq '[.[] | select(.auto_generated == true and (.ttl_remaining_secs // 0) > 0)] | length' 2>/dev/null)" || timed=0
    [ "${timed:-0}" -ge 1 ] || {
        echo "no automatic entry carries a remaining TTL: ${body}" >&2
        return 1
    }
}

# ── Extended IPS tests ──────────────────────────────────────────

@test "IPS domain blocks list accessible" {
    require_root

    local body
    body="$(api_get /api/v1/ips/domain-blocks)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || {
        echo "domain blocks answered ${HTTP_STATUS}: ${body}" >&2
        return 1
    }
    [ "$(echo "$body" | jq -r 'type')" = "array" ]
}

@test "IPS rule mode override via API" {
    require_root

    # Retrieve the current list of IPS rules to get a valid rule id
    local rules
    rules="$(api_get /api/v1/ips/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local rule_id
    rule_id="$(echo "$rules" | jq -r '.[0].id' 2>/dev/null)" || true

    if [ -z "$rule_id" ] || [ "$rule_id" = "null" ]; then
        soft_skip "no IPS rules available to patch"
    fi

    # Set the rule to the mode it is not in, read it back from the listing
    # (a handler that answered 200 and ignored the body would leave the
    # stored mode as it was), then restore and read that back too.
    local original target
    original="$(echo "$rules" | jq -r --arg id "$rule_id" '.[] | select(.id == $id) | .mode')"
    if [ "$original" = "alert" ]; then target="block"; else target="alert"; fi

    api_patch "/api/v1/ips/rules/${rule_id}" "{\"mode\":\"${target}\"}" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    local stored
    stored="$(api_get /api/v1/ips/rules | jq -r --arg id "$rule_id" '.[] | select(.id == $id) | .mode')"
    [ "$stored" = "$target" ] || {
        echo "rule ${rule_id} reads mode '${stored}' after being set to '${target}'" >&2
        api_patch "/api/v1/ips/rules/${rule_id}" "{\"mode\":\"${original}\"}" >/dev/null 2>&1 || true
        return 1
    }

    api_patch "/api/v1/ips/rules/${rule_id}" "{\"mode\":\"${original}\"}" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]
    stored="$(api_get /api/v1/ips/rules | jq -r --arg id "$rule_id" '.[] | select(.id == $id) | .mode')"
    [ "$stored" = "$original" ] || {
        echo "rule ${rule_id} reads mode '${stored}' after being restored to '${original}'" >&2
        return 1
    }
}

# ── MITRE coverage sweep ───────────────────────────────────────────

@test "alerts emitted by this suite carry a MITRE technique mapping" {
    local body count
    body="$(api_get /api/v1/alerts 2>/dev/null)" || body=""
    count="$(echo "${body}" | jq -r '.alerts | length' 2>/dev/null)" || count=0
    if [ "${count:-0}" -lt 1 ]; then
        soft_skip "no alerts emitted by this suite - MITRE assertion not applicable here"
    fi
    assert_alert_has_any_mitre_technique 15
}

# ── Blacklist expiry ──────────────────────────────────────────────

# _attacker_reaches_agent: one new connection from the attacker to the
# agent's API port, which no IPS rule watches. A blacklisted source is
# dropped before it reaches the socket, a released one is answered.
_attacker_reaches_agent() {
    local url="http://${EBPF_HOST_IP}:${AGENT_HTTP_PORT}/healthz"
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        curl -s -o /dev/null --max-time 2 "${url}"
    else
        ip netns exec "${EBPF_TEST_NS}" curl -s -o /dev/null --max-time 2 "${url}"
    fi
}

@test "an auto-blacklisted source is released when its TTL runs out" {
    require_root
    require_tool ncat
    require_tool curl

    # A fresh agent whose automatic blocks last 15 seconds, so the expiry
    # sweep (once a minute) lifts the block inside the test. It writes to its
    # own data directory: the earlier tests' blocks sit in the mitigation store
    # under a 300 second TTL, and a restarted agent puts them back in force.
    local short_dir="${DATA_DIR}/short-ttl"
    mkdir -p "${short_dir}"
    local short_config="${short_dir}/config-ebpf-ips-short-ttl.yaml"
    sed -E -e 's|^([[:space:]]*)max_blacklist_duration_secs:.*|\1max_blacklist_duration_secs: 15|' \
        -e "s|${DATA_DIR}/|${short_dir}/|g" \
        "${PREPARED_CONFIG}" > "${short_config}"
    grep -q 'max_blacklist_duration_secs: 15' "${short_config}"
    start_ebpf_agent "${short_config}"
    wait_for_ebpf_loaded 30 || {
        echo "the agent did not load its eBPF programs with the short TTL" >&2
        return 1
    }
    [ "$(get_blacklist_count 5)" -eq 0 ]
    _attacker_reaches_agent || {
        echo "the attacker does not reach the agent before any block" >&2
        return 1
    }

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        _agent_ssh_sudo bash -c "timeout 20 ncat -l -k 0.0.0.0 4444 >/dev/null 2>&1 &"
    else
        timeout 20 ncat -l -k "$EBPF_HOST_IP" 4444 >/dev/null 2>&1 &
    fi
    sleep 0.5
    local i
    for i in $(seq 1 5); do
        send_tcp_from_ns "$EBPF_HOST_IP" 4444 "TRIGGER_${i}" 1
        sleep 0.5
    done

    # Blocked: listed with a TTL no longer than the one configured, and the
    # attacker's connections dropped.
    local body waited
    for waited in $(seq 1 10); do
        body="$(api_get /api/v1/ips/blacklist 2>/dev/null)" || body="[]"
        echo "$body" | jq -e --arg ip "${EBPF_NS_IP}" 'any(.[]; (.ip == $ip or .ip == ($ip + "/32")))' >/dev/null && break
        sleep 1
    done
    echo "$body" | jq -e --arg ip "${EBPF_NS_IP}" \
        'any(.[]; (.ip == $ip or .ip == ($ip + "/32")) and .auto_generated == true and .ttl_remaining_secs <= 15)' >/dev/null || {
        echo "the attacker is not listed with the short TTL: ${body}" >&2
        return 1
    }
    if _attacker_reaches_agent; then
        echo "a blacklisted attacker still reaches the agent" >&2
        return 1
    fi

    # Released: the entry leaves the list once its TTL runs out, and the
    # sweep removes it from the kernel map, so the attacker passes again.
    for waited in $(seq 1 90); do
        body="$(api_get /api/v1/ips/blacklist 2>/dev/null)" || body=""
        if [ -n "$body" ] && echo "$body" | jq -e --arg ip "${EBPF_NS_IP}" \
            'type == "array" and (any(.[]; (.ip == $ip or .ip == ($ip + "/32"))) | not)' >/dev/null \
            && _attacker_reaches_agent; then
            break
        fi
        sleep 1
    done
    echo "$body" | jq -e --arg ip "${EBPF_NS_IP}" \
        'type == "array" and (any(.[]; (.ip == $ip or .ip == ($ip + "/32"))) | not)' >/dev/null || {
        echo "the attacker is still listed after its TTL ran out: ${body}" >&2
        return 1
    }
    _attacker_reaches_agent || {
        echo "the attacker is unlisted but still dropped after the expiry sweep" >&2
        return 1
    }
}
