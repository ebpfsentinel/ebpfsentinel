#!/usr/bin/env bats
# 164-audit-trail.bats - every change to a rule leaves a version in that
# rule's history, naming the channel it came through and holding the rule as
# it was before and after, and a manual response leaves a log entry.
#
#   - a rule created then deleted through the REST API has two versions,
#     both under `api`: added with no `before`, removed with no `after`;
#   - a reload that moves a rule's port records that rule as updated under
#     `config_reload`, with the old port in `before` and the new one in
#     `after`, and records nothing for a rule it left as it was;
#   - a manual response action is in the log under `responses`.
#
# Requires: jq.

load '../lib/helpers'
load '../lib/responses_helpers'

setup_file() {
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    export AGENT_BIN="${AGENT_BIN:-${PROJECT_ROOT}/target/release/ebpfsentinel-agent}"
    export DATA_DIR="/tmp/ebpfsentinel-test-data-audit-trail-$$"
    mkdir -p "$DATA_DIR"

    export PREPARED_CONFIG="/tmp/ebpfsentinel-test-config-audit-trail-$$.yaml"
    prepare_full_config "$PREPARED_CONFIG"

    start_agent "$PREPARED_CONFIG"
}

teardown_file() {
    stop_agent 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

# _history <rule id> - the versions of one rule, oldest first.
_history() {
    api_get "/api/v1/audit/rules/$1/history" | jq -c '.entries | sort_by(.version)'
}

@test "a rule created then deleted through the API has two versions under api" {
    local rule='{"id":"fw-audit-api","priority":300,"action":"deny","protocol":"tcp","dst_port":7401,"scope":"global","enabled":true}'
    api_post /api/v1/firewall/rules "$rule" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
    api_delete /api/v1/firewall/rules/fw-audit-api >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    local history
    history="$(_history fw-audit-api)"
    echo "$history" | jq -e '
        length == 2
        and .[0].action == "rule_added" and .[0].actor == "api"
        and .[0].before == null and (.[0].after | contains("7401"))
        and .[1].action == "rule_removed" and .[1].actor == "api"
        and (.[1].before | contains("7401")) and .[1].after == null
    ' >/dev/null || {
        echo "history of fw-audit-api: ${history}" >&2
        return 1
    }
}

@test "a reload that moves a rule records it as updated with both snapshots" {
    _history fw-test-001 | jq -e 'length == 0' >/dev/null || {
        echo "fw-test-001 had a history before the reload" >&2
        return 1
    }

    # fw-test-001 is the one rule of the fixture on 9999; only it moves.
    sed -i '/- id: fw-test-001$/,/dst_port:/ s/dst_port: 9999/dst_port: 7402/' "$PREPARED_CONFIG"
    grep -q 'dst_port: 7402' "$PREPARED_CONFIG"
    api_post /api/v1/config/reload '{}' --max-time 30 >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local history
    history="$(_history fw-test-001)"
    echo "$history" | jq -e '
        length == 1
        and .[0].action == "rule_updated" and .[0].actor == "config_reload"
        and (.[0].before | contains("9999")) and (.[0].before | contains("7402") | not)
        and (.[0].after | contains("7402"))
    ' >/dev/null || {
        echo "history of fw-test-001 after the reload: ${history}" >&2
        return 1
    }

    # A rule the reload left as it was gets no version.
    _history fw-test-tcp-shape | jq -e 'length == 0' >/dev/null || {
        echo "fw-test-tcp-shape was recorded although the reload did not change it" >&2
        return 1
    }

    api_get '/api/v1/audit/logs?component=config' | jq -e '
        [.entries[] | select(.action == "config_changed")] | length >= 1
    ' >/dev/null
}

@test "a manual response is in the log under responses" {
    local id
    id="$(create_response block_ip 198.51.100.64 60s)"
    [ -n "$id" ]
    api_get '/api/v1/audit/logs?component=responses' | jq -e '.entries | length >= 1' >/dev/null
}
