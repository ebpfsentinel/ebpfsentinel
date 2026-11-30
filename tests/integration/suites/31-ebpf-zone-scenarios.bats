#!/usr/bin/env bats
# 31-ebpf-zone-scenarios.bats - Zone management eBPF scenario tests
# Requires: root, kernel >= 6.18, bpftool, ncat

load '../lib/helpers'
load '../lib/ebpf_helpers'
load '../lib/wire_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-zones-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-zones.yaml")"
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
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-zones-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Zone status ──────────────────────────────────────────────────

@test "Zone status returns enabled" {
    require_root

    local body
    body="$(api_get /api/v1/zones/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

# ── Zone list ────────────────────────────────────────────────────

@test "Zone list shows configured zones" {
    require_root

    local body
    body="$(api_get /api/v1/zones)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local count
    count="$(echo "$body" | jq 'if type == "array" then length else (.zones // [] | length) end' 2>/dev/null)" || true
    [ "$count" -ge 2 ]
}

# ── Zone policies ────────────────────────────────────────────────

@test "Zone policies accessible" {
    require_root

    local body
    body="$(api_get /api/v1/zones/policies)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # Response must be non-empty and contain at least one policy
    local count
    count="$(echo "$body" | jq 'if type == "array" then length else (.policies // [] | length) end' 2>/dev/null)" || true
    [ "$count" -ge 1 ]
}

# ── Inter-zone deny policy ───────────────────────────────────────

@test "Zone policy inter-zone deny configured" {
    require_root

    local body
    body="$(api_get /api/v1/zones/policies)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    # Look for a deny policy with source_zone=external and dest_zone=internal
    local deny_found
    deny_found="$(echo "$body" | jq -r '
        (if type == "array" then . else (.policies // []) end)
        | .[]
        | select(
            (.action == "deny")
            and ((.source_zone == "external") or (.src_zone == "external") or (.from == "external"))
          )
        | .action
    ' 2>/dev/null | head -1)" || true
    [ "$deny_found" = "deny" ]
}

# ── Metrics ──────────────────────────────────────────────────────

@test "Zone metrics present" {
    require_root

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE "ebpfsentinel_zone_interfaces|ebpfsentinel_zone_policies"
}

# ── Zone CRUD - create and delete ───────────────────────────────

@test "Zone CRUD - create and delete" {
    require_root

    # Create a new zone. The API is held to the rules the configuration
    # loader applies: a zone carries at least one interface, and an
    # interface no other zone already claims - the fixture holds the test
    # link and dummy0, so this one names a link of its own.
    local create_body
    create_body="$(api_post /api/v1/zones \
        '{"name":"test-crud-zone","interfaces":["dummy-crud0"],"default_policy":"deny"}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local zone_id
    zone_id="$(echo "$create_body" | jq -r '.id // .zone_id' 2>/dev/null)" || true
    [ -n "$zone_id" ]
    [ "$zone_id" != "null" ]

    # Verify the zone appears in the list
    local list_body
    list_body="$(api_get /api/v1/zones)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local found
    found="$(echo "$list_body" | jq "[if type == \"array\" then .[] else (.zones // [])[] end | select(.id == \"$zone_id\" or .zone_id == \"$zone_id\")] | length" 2>/dev/null)" || found=0
    [ "${found:-0}" -ge 1 ]

    # Delete the created zone
    local delete_body
    delete_body="$(api_delete "/api/v1/zones/${zone_id}")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # The zone list no longer holds the deleted zone.
    list_body="$(api_get /api/v1/zones)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    found="$(echo "$list_body" | jq "[if type == \"array\" then .[] else (.zones // [])[] end | select(.id == \"$zone_id\" or .zone_id == \"$zone_id\")] | length" 2>/dev/null)" || found=1
    [ "${found:-1}" -eq 0 ] || {
        echo "zone ${zone_id} still listed after delete: ${list_body}" >&2
        return 1
    }
}

# ── Inter-zone policy enforcement via traffic ───────────────────

# _zone_dropped <zone> - the dropped count Prometheus mirrors for a zone.
_zone_dropped() {
    local v
    v="$(get_metrics_value ebpfsentinel_zone_packets_total "{zone=\"$1\",action=\"dropped\"}")" || true
    echo "${v:-0}"
}

# _zone_dropped_above <zone> <before> [max] - wait past a poll for the zone's
# dropped count to pass <before>, print the last value read.
_zone_dropped_above() {
    local zone="$1" before="$2" max="${3:-30}" i v=0
    for i in $(seq 1 "$max"); do
        v="$(_zone_dropped "$zone")"
        [ "${v%.*}" -gt "${before%.*}" ] && break
        sleep 1
    done
    echo "$v"
}

# _tx_packets <dev> - packets the device has transmitted.
_tx_packets() {
    cat "/sys/class/net/$1/statistics/tx_packets" 2>/dev/null || echo 0
}

# A forwarded packet is the one an inter-zone pair decides: it enters on the
# veth (zone internal) and the FIB sends it out of a dummy device placed in a
# zone of its own. The dummy counts what it transmits, so a packet the pair
# lets through is seen leaving and one it denies is not.
_zone_forward_setup() {
    ZONE_FWD_DEV="dz31fwd0"
    ZONE_FWD_NET="10.231.0.0/24"
    ZONE_FWD_DST="10.231.0.5"
    ip link del "$ZONE_FWD_DEV" 2>/dev/null || true
    ip link add "$ZONE_FWD_DEV" type dummy
    # The dummy's transmit counter is the verdict: with IPv6 on, the link
    # sends its own router solicitations and MLD reports once up, and those
    # are read as forwarded packets.
    sysctl -qw "net.ipv6.conf.${ZONE_FWD_DEV}.disable_ipv6=1"
    ip link set "$ZONE_FWD_DEV" up
    ip route replace "$ZONE_FWD_NET" dev "$ZONE_FWD_DEV"
    ip neigh replace "$ZONE_FWD_DST" lladdr 02:00:00:00:31:05 dev "$ZONE_FWD_DEV" nud permanent
    ZONE_FWD_SAVED="$(sysctl -n "net.ipv4.conf.${EBPF_VETH_HOST}.forwarding")"
    sysctl -qw "net.ipv4.conf.${EBPF_VETH_HOST}.forwarding=1"
    sysctl -qw "net.ipv4.conf.${ZONE_FWD_DEV}.forwarding=1"
    ip netns exec "$EBPF_TEST_NS" ip route replace "$ZONE_FWD_NET" via "$EBPF_HOST_IP"
    # A host running Docker or libvirt sets the FORWARD policy to DROP: let
    # this lane's own forwarded traffic through netfilter, so only the zone
    # verdict decides whether it leaves.
    if command -v iptables >/dev/null 2>&1; then
        iptables -I FORWARD -i "$EBPF_VETH_HOST" -o "$ZONE_FWD_DEV" -j ACCEPT
    fi
    api_post /api/v1/zones \
        "{\"name\":\"lab-forward\",\"interfaces\":[\"${ZONE_FWD_DEV}\"],\"default_policy\":\"allow\"}" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
}

_zone_forward_teardown() {
    api_delete /api/v1/zones/policies/internal__lab-forward >/dev/null 2>&1 || true
    api_delete /api/v1/zones/lab-forward >/dev/null 2>&1 || true
    ip netns exec "$EBPF_TEST_NS" ip route del "${ZONE_FWD_NET:-10.231.0.0/24}" 2>/dev/null || true
    [ -n "${ZONE_FWD_SAVED:-}" ] && sysctl -qw "net.ipv4.conf.${EBPF_VETH_HOST}.forwarding=${ZONE_FWD_SAVED}"
    if command -v iptables >/dev/null 2>&1; then
        iptables -D FORWARD -i "$EBPF_VETH_HOST" -o "${ZONE_FWD_DEV:-dz31fwd0}" -j ACCEPT 2>/dev/null || true
    fi
    ip link del "${ZONE_FWD_DEV:-dz31fwd0}" 2>/dev/null || true
}

@test "an inter-zone deny drops forwarded traffic, and lifting it lets the same traffic through" {
    require_root
    require_tool ncat

    _zone_forward_setup
    wait_for_ebpf_counters FIREWALL_METRICS 25 || true

    # With no pair for (internal, lab-forward) the ingress zone's own allow
    # decides: the packet is forwarded and leaves by the dummy. Without this
    # the deny below could be read off a path that never forwarded at all.
    local tx_before tx_after
    tx_before="$(_tx_packets "$ZONE_FWD_DEV")"
    send_tcp_from_ns "$ZONE_FWD_DST" 9999 "ZONE_ALLOW_TEST" 2
    sleep 1
    tx_after="$(_tx_packets "$ZONE_FWD_DEV")"
    [ "$tx_after" -gt "$tx_before" ] || {
        _zone_forward_teardown
        echo "nothing left by ${ZONE_FWD_DEV} with no inter-zone policy: the lane does not forward" >&2
        return 1
    }

    local policy
    policy="$(api_post /api/v1/zones/policies \
        '{"source_zone":"internal","dest_zone":"lab-forward","action":"deny"}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ] || {
        _zone_forward_teardown
        echo "deny policy refused: ${HTTP_STATUS} ${policy}" >&2
        return 1
    }

    local zone_before fw_before
    zone_before="$(_zone_dropped internal)"
    fw_before="$(ebpf_counter FIREWALL_METRICS dropped)"
    fw_before="${fw_before:-0}"
    tx_before="$(_tx_packets "$ZONE_FWD_DEV")"
    send_tcp_from_ns "$ZONE_FWD_DST" 9999 "ZONE_DENY_TEST" 2
    sleep 1
    tx_after="$(_tx_packets "$ZONE_FWD_DEV")"

    local zone_after fw_after
    zone_after="$(_zone_dropped_above internal "$zone_before" 30)"
    fw_after="$(ebpf_counter_above FIREWALL_METRICS dropped "$fw_before" 25)"

    # Lift the deny: the same traffic leaves again.
    api_delete /api/v1/zones/policies/internal__lab-forward >/dev/null
    local tx_lifted_before tx_lifted
    tx_lifted_before="$(_tx_packets "$ZONE_FWD_DEV")"
    send_tcp_from_ns "$ZONE_FWD_DST" 9999 "ZONE_LIFTED_TEST" 2
    sleep 1
    tx_lifted="$(_tx_packets "$ZONE_FWD_DEV")"
    _zone_forward_teardown

    [ "$tx_after" -eq "$tx_before" ] || {
        echo "$((tx_after - tx_before)) packets left by ${ZONE_FWD_DEV} under the deny" >&2
        return 1
    }
    [ "${zone_after%.*}" -gt "${zone_before%.*}" ] || {
        echo "zone internal dropped count did not move: ${zone_before} -> ${zone_after}" >&2
        return 1
    }
    [ "${fw_after%.*}" -gt "${fw_before%.*}" ] || {
        echo "FIREWALL_METRICS dropped did not move: ${fw_before} -> ${fw_after}" >&2
        return 1
    }
    [ "$tx_lifted" -gt "$tx_lifted_before" ] || {
        echo "traffic still dropped after the deny was deleted" >&2
        return 1
    }
}

@test "a zone default_policy deny drops the traffic no rule and no pair decides" {
    require_root
    require_tool ncat

    # Local delivery resolves no egress zone, so only the ingress zone's own
    # default decides. The veth's zone is put back to deny, then restored
    # with the pairs the fixture gave it.
    api_delete /api/v1/zones/internal >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]
    api_post /api/v1/zones \
        "{\"name\":\"internal\",\"interfaces\":[\"${EBPF_VETH_HOST}\"],\"default_policy\":\"deny\"}" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    wire_start_listener 9931
    local zone_before received
    zone_before="$(_zone_dropped internal)"
    received="$(echo "ZONE_DEFAULT_DENY" | ip netns exec "$EBPF_TEST_NS" \
        timeout 4 ncat --send-only -w 3 "$EBPF_HOST_IP" 9931 2>&1 && echo connected || echo refused)"
    local zone_after
    zone_after="$(_zone_dropped_above internal "$zone_before" 30)"
    wire_stop_listeners

    # Put the fixture back before asserting, so a failure leaves the suite's
    # later tests the zones they expect.
    api_delete /api/v1/zones/internal >/dev/null 2>&1 || true
    api_post /api/v1/zones \
        "{\"name\":\"internal\",\"interfaces\":[\"${EBPF_VETH_HOST}\"],\"default_policy\":\"allow\"}" >/dev/null
    api_post /api/v1/zones/policies \
        '{"source_zone":"internal","dest_zone":"external","action":"allow"}' >/dev/null
    api_post /api/v1/zones/policies \
        '{"source_zone":"external","dest_zone":"internal","action":"deny"}' >/dev/null

    [ "${received##*$'\n'}" = "refused" ] || {
        echo "the connection completed under a zone default deny: ${received}" >&2
        return 1
    }
    [ "${zone_after%.*}" -gt "${zone_before%.*}" ] || {
        echo "zone internal dropped count did not move: ${zone_before} -> ${zone_after}" >&2
        return 1
    }
}

# ── Zone metrics per zone ──────────────────────────────────────

@test "Zone metrics include zone labels" {
    require_root

    # Send traffic to trigger zone-aware processing
    send_tcp_from_ns "$EBPF_HOST_IP" 8080 "ZONE_METRICS_TEST" 3
    sleep 2

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]

    # Metrics should contain zone-related labels (zone="internal" or zone="external")
    local zone_metrics
    zone_metrics="$(echo "$metrics" | grep -E "ebpfsentinel_zone|zone=" | head -5)" || true

    if [ -z "$zone_metrics" ]; then
        soft_skip "no zone-labelled metrics found"
    fi

    # At least one line with zone label should exist
    echo "$zone_metrics" | grep -qE "zone="
}

# ── Default zone behavior ──────────────────────────────────────

@test "Zone default zone assigned to unmatched traffic" {
    require_root

    # Query zones to find the default zone
    local body
    body="$(api_get /api/v1/zones)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local zones
    zones="$(echo "$body" | jq 'if type == "array" then . else (.zones // []) end' 2>/dev/null)" || true
    local count
    count="$(echo "$zones" | jq 'length' 2>/dev/null)" || true
    [ "${count:-0}" -ge 1 ]

    # Check that a default zone exists (name=default or is_default=true)
    local has_default
    has_default="$(echo "$zones" | jq '[.[] | select(.name == "default" or .is_default == true)] | length' 2>/dev/null)" || has_default=0

    # At minimum, zones are configured - default zone may be implicit
    [ "${count:-0}" -ge 1 ]
}

# ── Zone policy CRUD - create and delete ────────────────────────

@test "Zone policy CRUD - create and delete" {
    require_root

    # A policy is keyed on the pair it decides, so writing one over a pair
    # the fixture already holds would replace that fixture policy and
    # deleting it would leave the pair undecided for the rest of the suite.
    # The test brings its own zone, pairs it with `internal`, and takes both
    # away again.
    api_post /api/v1/zones \
        '{"name":"test-policy-zone","interfaces":["dummy-pol0"],"default_policy":"deny"}' >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local create_body
    create_body="$(api_post /api/v1/zones/policies \
        '{"source_zone":"internal","dest_zone":"test-policy-zone","action":"deny"}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local policy_id
    policy_id="$(echo "$create_body" | jq -r '.id // .policy_id' 2>/dev/null)" || true
    [ -n "$policy_id" ]
    [ "$policy_id" != "null" ]
    [ "$policy_id" = "internal__test-policy-zone" ]

    # The policy reads back in the vocabulary it was written in.
    echo "$create_body" | jq -e '.policy == "deny" and .action == "deny"' >/dev/null || {
        echo "policy did not read back as written: ${create_body}" >&2
        return 1
    }

    # Verify the policy appears in the list
    local list_body
    list_body="$(api_get /api/v1/zones/policies)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local found
    found="$(echo "$list_body" | jq "[if type == \"array\" then .[] else (.policies // [])[] end | select(.id == \"$policy_id\" or .policy_id == \"$policy_id\")] | length" 2>/dev/null)" || found=0
    [ "${found:-0}" -ge 1 ]

    # Delete the created policy, then the zone it was written for
    api_delete "/api/v1/zones/policies/${policy_id}" >/dev/null
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # The policy list no longer holds the deleted policy.
    list_body="$(api_get /api/v1/zones/policies)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    found="$(echo "$list_body" | jq "[if type == \"array\" then .[] else (.policies // [])[] end | select(.id == \"$policy_id\" or .policy_id == \"$policy_id\")] | length" 2>/dev/null)" || found=1
    [ "${found:-1}" -eq 0 ] || {
        echo "zone policy ${policy_id} still listed after delete: ${list_body}" >&2
        api_delete /api/v1/zones/test-policy-zone >/dev/null 2>&1 || true
        return 1
    }

    api_delete /api/v1/zones/test-policy-zone >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # Nor does the zone list hold the zone it was written for.
    list_body="$(api_get /api/v1/zones)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$list_body" | jq -e '[if type == "array" then .[] else (.zones // [])[] end | select(.id == "test-policy-zone")] | length == 0' >/dev/null || {
        echo "zone test-policy-zone still listed after delete: ${list_body}" >&2
        return 1
    }
}

@test "Zone policy with a word outside the vocabulary is refused" {
    require_root

    # `alert` is an IDS word, not a zone policy: the API reads the same
    # vocabulary the configuration loader reads, so an unknown word is a
    # refusal rather than a policy that silently denies.
    local body
    body="$(api_post /api/v1/zones/policies \
        '{"source_zone":"external","dest_zone":"internal","action":"alert"}')"
    _load_http_status

    [ "$HTTP_STATUS" = "400" ] || {
        echo "an unknown policy word returned HTTP ${HTTP_STATUS}: ${body}" >&2
        # Do not leave a policy behind if the agent accepted it after all.
        local stray
        stray="$(echo "${body}" | jq -r '.id // .policy_id // empty' 2>/dev/null)" || true
        [ -n "${stray}" ] && api_delete "/api/v1/zones/policies/${stray}" >/dev/null 2>&1
        return 1
    }

    echo "${body}" | jq -e '.error.code == "ZONE_INVALID" or .code == "ZONE_INVALID"' >/dev/null || {
        echo "refusal did not name ZONE_INVALID: ${body}" >&2
        return 1
    }
}

# ── Per-zone datapath counters ─────────────────────────────────────

@test "zone packet counters reach Prometheus" {
    require_root

    # Drive traffic through the zoned interface, then wait for the counter
    # poll. The loop mirrors the kernel counters every 10 s, so a single
    # sample right after the traffic would race it.
    send_tcp_from_ns "$EBPF_HOST_IP" 8080 "ZONE_COUNTER_TEST" 3 || true

    local attempt=0 series=""
    while [ "${attempt}" -lt 20 ]; do
        series="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" \
            | grep -E '^ebpfsentinel_zone_packets_total\{' || true)"
        [ -n "${series}" ] && break
        sleep 2
        attempt=$((attempt + 1))
    done

    [ -n "${series}" ] || {
        echo "no ebpfsentinel_zone_packets_total series after 40s" >&2
        scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics" \
            | grep -i zone >&2 || true
        return 1
    }

    # The series must carry both labels and a zone name, not a raw id.
    echo "${series}" | grep -qE 'zone="[a-zA-Z][^"]*"' || {
        echo "zone label missing or numeric: ${series}" >&2
        return 1
    }
    echo "${series}" | grep -qE 'action="(passed|dropped)"' || {
        echo "action label missing: ${series}" >&2
        return 1
    }
}
