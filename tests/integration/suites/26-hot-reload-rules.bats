#!/usr/bin/env bats
# 26-hot-reload-rules.bats - Configuration hot-reload tests
# Requires: root, kernel >= 6.18, bpftool, jq
#
# Tests hot-reload of firewall rules via SIGHUP:
#   1. Verify initial rule count
#   2. Append rules to config and SIGHUP -> rules increase
#   3. Corrupt config and SIGHUP -> rules unchanged (rollback)
#   4. A rule naming an undeclared schedule -> reload refused, rules unchanged
#   5. Agent stays healthy after failed reload
#   6. A rule written through the API states its lifetime and survives a
#      reload, in the listing and in the kernel
#   7. The file's rules still reload beside it
#   8. The file wins when it names a rule the API wrote

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root
    require_kernel 6 18
    require_tool bpftool
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-reload-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    # Ensure no stale agent from previous suite (wait for ports to free)
    stop_ebpf_agent 2>/dev/null || true
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        _agent_ssh_sudo pkill -9 -f ebpfsentinel-agent 2>/dev/null || true
        sleep 2
    fi

    # Create initial config with 3 rules
    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-hot-reload.yaml")"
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
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-reload-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Tests ──────────────────────────────────────────────────────────

@test "initial config has expected firewall rules" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    local body
    body="$(api_get /api/v1/firewall/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true

    # Agent may add anti-lockout rules; check we have at least our 3 configured rules
    [ "$count" -ge 3 ]

    # Persist initial count so we can compare after reload
    echo "$count" > "${DATA_DIR}/initial_rule_count.txt"

    # Verify our specific rules exist
    local has_ssh has_4444 has_any
    has_ssh="$(echo "$body" | jq '[.[] | select(.id == "fw-reload-allow-ssh")] | length' 2>/dev/null)" || true
    has_4444="$(echo "$body" | jq '[.[] | select(.id == "fw-reload-deny-4444")] | length' 2>/dev/null)" || true
    has_any="$(echo "$body" | jq '[.[] | select(.id == "fw-reload-allow-any")] | length' 2>/dev/null)" || true
    [ "${has_ssh:-0}" -eq 1 ]
    [ "${has_4444:-0}" -eq 1 ]
    [ "${has_any:-0}" -eq 1 ]
}

@test "add 2 rules and SIGHUP reloads" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    # Append 2 additional firewall rules under firewall.rules
    # Use Python to insert rules into the YAML array correctly
    python3 -c "
import sys
with open(sys.argv[1], 'r') as f:
    lines = f.readlines()
# Find the line 'ids:' at column 0 - insert new rules before it
insert_idx = next(i for i, l in enumerate(lines) if l.startswith('ids:'))
new_rules = [
    '\n',
    '    # Hot-reload: added rule 4\n',
    '    - id: fw-reload-deny-5555\n',
    '      priority: 40\n',
    '      action: deny\n',
    '      protocol: tcp\n',
    '      dst_port: 5555\n',
    '      scope: global\n',
    '      enabled: true\n',
    '\n',
    '    # Hot-reload: added rule 5\n',
    '    - id: fw-reload-allow-6666\n',
    '      priority: 50\n',
    '      action: allow\n',
    '      protocol: tcp\n',
    '      dst_port: 6666\n',
    '      scope: global\n',
    '      enabled: true\n',
    '\n',
]
lines[insert_idx:insert_idx] = new_rules
# Rewritten in place, never opened with O_CREAT: the file belongs to the
# agent's user in a sticky /tmp, where fs.protected_regular refuses root an
# O_CREAT open of it.
import os
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC), 'w') as f:
    f.writelines(lines)
" "$PREPARED_CONFIG"

    # In 2VM mode, rewrite data paths and update the remote config
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        local remote_config="${_REMOTE_CONFIG_DIR}/$(basename "$PREPARED_CONFIG")"
        local rewritten="/tmp/ebpfsentinel-2vm-reload-$$.yaml"
        sed -e "s|/tmp/ebpfsentinel-test-data[^/]*|${_REMOTE_DATA_DIR}|g" \
            "$PREPARED_CONFIG" > "$rewritten"
        _agent_push_config "$rewritten" "$remote_config"
        rm -f "$rewritten"
    fi

    # Send SIGHUP to trigger config reload
    if type signal_agent &>/dev/null; then
        signal_agent HUP
    else
        local pid
        pid="$(cat "$AGENT_PID_FILE" 2>/dev/null)"
        [ -n "$pid" ] && kill -HUP "$pid"
    fi

    # Count should have increased by 2 from initial. A reload rebuilds every
    # engine and reattaches what changed, which takes longer on a shared
    # runner than on a quiet VM, so the answer is polled rather than read
    # once after a fixed pause.
    local initial_count
    initial_count="$(cat "${DATA_DIR}/initial_rule_count.txt" 2>/dev/null)" || initial_count=3
    local expected=$(( initial_count + 2 ))

    local body count=0 waited=0
    while [ "$waited" -lt 30 ]; do
        body="$(api_get /api/v1/firewall/rules)"
        _load_http_status
        if [ "$HTTP_STATUS" = "200" ]; then
            count="$(echo "$body" | jq 'length' 2>/dev/null)" || count=0
            [ "${count:-0}" -ge "$expected" ] && break
        fi
        sleep 1
        waited=$((waited + 1))
    done

    [ "${count:-0}" -ge "$expected" ] || {
        echo "rules after reload: ${count:-none}, expected ${expected}" >&2
        grep -iE "reload|config" "$AGENT_LOG_FILE" 2>/dev/null | tail -20 >&2
        return 1
    }

    # Verify the new rules exist
    local has_5555 has_6666
    has_5555="$(echo "$body" | jq '[.[] | select(.id == "fw-reload-deny-5555")] | length' 2>/dev/null)" || true
    has_6666="$(echo "$body" | jq '[.[] | select(.id == "fw-reload-allow-6666")] | length' 2>/dev/null)" || true
    [ "${has_5555:-0}" -eq 1 ]
    [ "${has_6666:-0}" -eq 1 ]

    # Persist count for test 3
    echo "$count" > "${DATA_DIR}/reload_rule_count.txt"
}

@test "invalid config SIGHUP does not break rules" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    # Back up valid config
    cp "$PREPARED_CONFIG" "${PREPARED_CONFIG}.bak"

    # Corrupt the config with invalid YAML. dd with nocreat, as every write to
    # the config here: the file belongs to the agent's user in a sticky /tmp,
    # where fs.protected_regular refuses root an O_CREAT open, which `>>` is.
    echo ":::INVALID_YAML{{{{" |
        dd of="$PREPARED_CONFIG" conv=nocreat,notrunc oflag=append status=none

    # In 2VM mode, update the remote config
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        local remote_config="${_REMOTE_CONFIG_DIR}/$(basename "$PREPARED_CONFIG")"
        _agent_push_config "$PREPARED_CONFIG" "$remote_config"
    fi

    # Send SIGHUP with the corrupted config
    if type signal_agent &>/dev/null; then
        signal_agent HUP
    else
        local pid
        pid="$(cat "$AGENT_PID_FILE" 2>/dev/null)"
        [ -n "$pid" ] && kill -HUP "$pid"
    fi

    # Wait for reload attempt
    sleep 2

    # Rules should be unchanged (rollback on invalid config)
    local body
    body="$(api_get /api/v1/firewall/rules)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]

    local count
    count="$(echo "$body" | jq 'length' 2>/dev/null)" || true

    # Count should match the post-reload count from test 2
    local expected_count
    expected_count="$(cat "${DATA_DIR}/reload_rule_count.txt" 2>/dev/null)" || true
    if [ -n "$expected_count" ]; then
        [ "$count" -eq "$expected_count" ]
    else
        # Fallback: at least our 5 user rules should exist
        [ "$count" -ge 5 ]
    fi

    # Restore valid config for subsequent tests
    # Copied back into the agent's file rather than moved over it, which would
    # leave the config root's and unreadable to the agent.
    dd if="${PREPARED_CONFIG}.bak" of="$PREPARED_CONFIG" conv=nocreat status=none
    rm -f "${PREPARED_CONFIG}.bak"
}

@test "a rule naming a schedule nobody declares is refused and leaves the rules as they ran" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    cp "$PREPARED_CONFIG" "${PREPARED_CONFIG}.bak"
    python3 -c "
import os, sys
with open(sys.argv[1]) as f:
    lines = f.readlines()
at = next(i for i, l in enumerate(lines) if l.startswith('ids:'))
lines[at:at] = [
    '    - id: fw-reload-unscheduled\\n',
    '      priority: 60\\n',
    '      action: deny\\n',
    '      protocol: tcp\\n',
    '      dst_port: 7777\\n',
    '      schedule: no-such-schedule\\n',
    '\\n',
]
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC), 'w') as f:
    f.writelines(lines)
" "$PREPARED_CONFIG"
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        local remote_config="${_REMOTE_CONFIG_DIR}/$(basename "$PREPARED_CONFIG")"
        local rewritten="/tmp/ebpfsentinel-2vm-reload-$$.yaml"
        sed -e "s|/tmp/ebpfsentinel-test-data[^/]*|${_REMOTE_DATA_DIR}|g" \
            "$PREPARED_CONFIG" > "$rewritten"
        _agent_push_config "$rewritten" "$remote_config"
        rm -f "$rewritten"
    fi

    local body status
    body="$(api_post /api/v1/config/reload '{}' --max-time 30)"
    _load_http_status
    status="$HTTP_STATUS"

    dd if="${PREPARED_CONFIG}.bak" of="$PREPARED_CONFIG" conv=nocreat status=none
    rm -f "${PREPARED_CONFIG}.bak"
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        local remote_config="${_REMOTE_CONFIG_DIR}/$(basename "$PREPARED_CONFIG")"
        local rewritten="/tmp/ebpfsentinel-2vm-reload-$$.yaml"
        sed -e "s|/tmp/ebpfsentinel-test-data[^/]*|${_REMOTE_DATA_DIR}|g" \
            "$PREPARED_CONFIG" > "$rewritten"
        _agent_push_config "$rewritten" "$remote_config"
        rm -f "$rewritten"
    fi

    [ "$status" = "400" ] || {
        echo "expected the reload to be refused, got ${status}: ${body}" >&2
        return 1
    }
    echo "$body" | grep -q "firewall.rules\[[0-9]*\].schedule" || {
        echo "the refusal did not name the rule's schedule field: ${body}" >&2
        return 1
    }

    local rules
    rules="$(api_get /api/v1/firewall/rules)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    [ "$(echo "$rules" | jq '[.[] | select(.id == "fw-reload-unscheduled")] | length')" -eq 0 ]
    local expected_count
    expected_count="$(cat "${DATA_DIR}/reload_rule_count.txt" 2>/dev/null)" || true
    if [ -n "$expected_count" ]; then
        [ "$(echo "$rules" | jq 'length')" -eq "$expected_count" ]
    fi
}

@test "agent stays healthy after failed reload" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    local body
    body="$(api_get /healthz)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
}

# ── Rules written through the API across a reload ──────────────────

# _push_reload_config - hand the edited configuration to the agent's host in
# the 2VM lane, with the data paths rewritten; a no-op on the local lane.
_push_reload_config() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        local remote_config="${_REMOTE_CONFIG_DIR}/$(basename "$PREPARED_CONFIG")"
        local rewritten="/tmp/ebpfsentinel-2vm-reload-$$.yaml"
        sed -e "s|/tmp/ebpfsentinel-test-data[^/]*|${_REMOTE_DATA_DIR}|g" \
            "$PREPARED_CONFIG" > "$rewritten"
        _agent_push_config "$rewritten" "$remote_config"
        rm -f "$rewritten"
    fi
}

# _insert_config_rule <id> <priority> <dst_port> - add a firewall rule to the
# configuration file, before the ids block, rewriting the file in place.
_insert_config_rule() {
    python3 -c "
import os, sys
rule_id, priority, port = sys.argv[2], sys.argv[3], sys.argv[4]
with open(sys.argv[1]) as f:
    lines = f.readlines()
at = next(i for i, l in enumerate(lines) if l.startswith('ids:'))
lines[at:at] = [
    '    - id: ' + rule_id + '\n',
    '      priority: ' + priority + '\n',
    '      action: deny\n',
    '      protocol: tcp\n',
    '      dst_port: ' + port + '\n',
    '      scope: global\n',
    '      enabled: true\n',
    '\n',
]
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC), 'w') as f:
    f.writelines(lines)
" "$PREPARED_CONFIG" "$1" "$2" "$3"
}

# _rule_field <rules-json> <id> <field> - one field of one listed rule.
_rule_field() {
    echo "$1" | jq -r --arg id "$2" --arg f "$3" '.[] | select(.id == $id) | .[$f]'
}

@test "a rule written through the API says it lasts until a restart and survives a reload" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root
    require_tool ncat

    local headers="${DATA_DIR}/api-rule-headers.txt"
    local body
    body="$(api_post /api/v1/firewall/rules \
        '{"id":"fw-api-kept","priority":70,"action":"deny","protocol":"tcp","dst_port":7070}' \
        -D "$headers")"
    _load_http_status
    [ "$HTTP_STATUS" = "201" ] || {
        echo "rule not created (${HTTP_STATUS}): ${body}" >&2
        return 1
    }
    [ "$(echo "$body" | jq -r '.origin')" = "api" ]
    grep -qi '^ebpfsentinel-lifetime: until-restart' "$headers" || {
        echo "the answer did not state the rule's lifetime:" >&2
        cat "$headers" >&2
        return 1
    }

    body="$(api_post /api/v1/config/reload '{}' --max-time 30)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || {
        echo "reload refused (${HTTP_STATUS}): ${body}" >&2
        return 1
    }

    local rules
    rules="$(api_get /api/v1/firewall/rules)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    [ "$(_rule_field "$rules" fw-api-kept origin)" = "api" ] || {
        echo "the API rule did not survive the reload: ${rules}" >&2
        return 1
    }
    [ "$(_rule_field "$rules" fw-api-kept priority)" = "70" ]
    [ "$(_rule_field "$rules" fw-reload-allow-ssh origin)" = "config" ]

    # Listed is not enforced: the kernel must still drop what the rule names
    # after the reload rebuilt the firewall map.
    wait_for_ebpf_counters FIREWALL_METRICS
    local before after
    before="$(ebpf_counter FIREWALL_METRICS dropped)"
    send_tcp_from_ns "$EBPF_HOST_IP" 7070 "API-RULE-AFTER-RELOAD" 2
    send_tcp_from_ns "$EBPF_HOST_IP" 7070 "API-RULE-AFTER-RELOAD" 2
    after="$(ebpf_counter_above FIREWALL_METRICS dropped "${before:-0}")"
    [ "${after:-0}" -gt "${before:-0}" ] || {
        echo "the API rule is listed after the reload but the kernel did not drop tcp/7070 (before ${before:-0}, after ${after:-0})" >&2
        dump_ebpf_counters FIREWALL_METRICS >&2
        return 1
    }
}

@test "the configuration still reloads beside a rule written through the API" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    cp "$PREPARED_CONFIG" "${PREPARED_CONFIG}.bak"
    _insert_config_rule fw-reload-after-api 80 8181
    _push_reload_config

    if type signal_agent &>/dev/null; then
        signal_agent HUP
    else
        local pid
        pid="$(cat "$AGENT_PID_FILE" 2>/dev/null)"
        [ -n "$pid" ] && kill -HUP "$pid"
    fi

    local rules="" waited=0
    while [ "$waited" -lt 30 ]; do
        rules="$(api_get /api/v1/firewall/rules)"
        _load_http_status
        if [ "$HTTP_STATUS" = "200" ] &&
            [ "$(_rule_field "$rules" fw-reload-after-api origin)" = "config" ]; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done

    dd if="${PREPARED_CONFIG}.bak" of="$PREPARED_CONFIG" conv=nocreat status=none
    rm -f "${PREPARED_CONFIG}.bak"
    _push_reload_config

    [ "$(_rule_field "$rules" fw-reload-after-api origin)" = "config" ] || {
        echo "the rule added to the file was not installed by the reload: ${rules}" >&2
        grep -iE "reload|config" "$AGENT_LOG_FILE" 2>/dev/null | tail -20 >&2
        return 1
    }
    [ "$(_rule_field "$rules" fw-api-kept origin)" = "api" ] || {
        echo "the API rule did not survive the SIGHUP reload: ${rules}" >&2
        return 1
    }
}

@test "the file wins when it names a rule the API wrote" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] || require_root

    cp "$PREPARED_CONFIG" "${PREPARED_CONFIG}.bak"
    _insert_config_rule fw-api-kept 75 7575
    _push_reload_config

    local body
    body="$(api_post /api/v1/config/reload '{}' --max-time 30)"
    _load_http_status
    local status="$HTTP_STATUS"

    # A reload past the endpoint's wait answers `pending`, so the result is
    # polled rather than read once.
    local rules="" waited=0
    while [ "$waited" -lt 30 ]; do
        rules="$(api_get /api/v1/firewall/rules)"
        [ "$(_rule_field "$rules" fw-api-kept priority)" = "75" ] && break
        sleep 1
        waited=$((waited + 1))
    done

    # Back to the file without the rule: it goes, and the API's version does
    # not come back from underneath.
    dd if="${PREPARED_CONFIG}.bak" of="$PREPARED_CONFIG" conv=nocreat status=none
    rm -f "${PREPARED_CONFIG}.bak"
    _push_reload_config
    api_post /api/v1/config/reload '{}' --max-time 30 >/dev/null
    local after="" waited_after=0
    while [ "$waited_after" -lt 30 ]; do
        after="$(api_get /api/v1/firewall/rules)"
        [ "$(echo "$after" | jq '[.[] | select(.id == "fw-api-kept")] | length')" = "0" ] && break
        sleep 1
        waited_after=$((waited_after + 1))
    done

    [ "$status" = "200" ] || {
        echo "reload refused (${status}): ${body}" >&2
        return 1
    }
    [ "$(_rule_field "$rules" fw-api-kept origin)" = "config" ]
    [ "$(_rule_field "$rules" fw-api-kept priority)" = "75" ]
    [ "$(echo "$after" | jq '[.[] | select(.id == "fw-api-kept")] | length')" -eq 0 ]
}
