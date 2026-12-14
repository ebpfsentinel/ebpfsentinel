#!/usr/bin/env bats
# 177-api-writes-survive-a-reload.bats - what the API writes is kept in the
# configuration overlay, laid over the file by a reload and by a restart,
# until it is dropped.
#
# Lane: local (the agent runs on this host, the suite reaches it on
# localhost).
#
# The suite asserts:
#
#   * A rate limit rule written through the API answers `stored`, is listed
#     after a reload and after a restart, beside the file's own rule.
#   * A rule the file gave and the API deleted stays deleted across a reload.
#   * The overlay route lists both entries, the metric counts them under their
#     section, and the agent's log names the section the overlay changes.
#   * Dropping an entry through the overlay route gives the file its say back
#     at once: the API rule is gone, the file rule is back.
#   * `ebpfsentinel-agent config overlay list` prints what the route answers.
#   * With `agent.api_writes: refuse` the same write is refused with 409
#     API_WRITES_REFUSED, and nothing is written.
#
# Requires: root, kernel >= 6.18, jq.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-overlay-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-overlay.yaml")"
    export PREPARED_CONFIG
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

_start() {
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
}

_ensure_running() {
    api_get /api/v1/ratelimit/rules >/dev/null 2>&1
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] && return 0
    _start
}

_reload() {
    local body
    body="$(api_post /api/v1/config/reload '{}' --max-time 30)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || {
        echo "# reload refused (${HTTP_STATUS}): ${body}" >&3
        return 1
    }
}

# _listed <id> - whether the rate limiter lists rule <id>.
_listed() {
    api_get /api/v1/ratelimit/rules \
        | jq -e --arg id "$1" 'map(.id) | index($id) != null' >/dev/null
}

@test "a rule written through the API answers stored and survives a reload and a restart" {
    _start

    local headers="${DATA_DIR}/overlay-headers.txt"
    local body
    body="$(api_post /api/v1/ratelimit/rules \
        '{"id":"rl-api-kept","src_ip":"203.0.113.21/32","rate":50,"burst":100,"action":"drop","algorithm":"token_bucket"}' \
        -D "$headers")"
    _load_http_status
    [ "$HTTP_STATUS" = "201" ] || {
        echo "# rule not created (${HTTP_STATUS}): ${body}" >&3
        false
    }
    grep -qi '^ebpfsentinel-lifetime: stored' "$headers" || {
        echo "# the answer did not say the rule is stored:" >&3
        cat "$headers" >&3
        false
    }

    api_delete /api/v1/ratelimit/rules/rl-file-kept >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "204" ]

    _reload
    _listed rl-api-kept
    ! _listed rl-file-kept

    stop_ebpf_agent
    _start
    _listed rl-api-kept || {
        echo "# the API rule did not come back after a restart" >&3
        false
    }
    ! _listed rl-file-kept
}

@test "the overlay route, the metric and the log name what the overlay holds" {
    _ensure_running

    local body
    body="$(api_get /api/v1/config/overlay)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$body" | jq -e '
        [.entries[] | select(.section == "ratelimit.rules")]
        | (map(select(.id == "rl-api-kept" and .change == "put")) | length) == 1
          and (map(select(.id == "rl-file-kept" and .change == "remove")) | length) == 1
    ' >/dev/null || {
        echo "# ${body}" >&3
        false
    }

    scrape_metrics | grep -E '^ebpfsentinel_config_overlay_entries\{section="ratelimit\.rules"\} 2$' || {
        echo "# the metric does not count two entries for ratelimit.rules" >&3
        false
    }

    grep -q 'configuration overlay changes what the file says' "$AGENT_LOG_FILE" || {
        echo "# the start did not log what the overlay changes" >&3
        false
    }

    run "$AGENT_BIN" --output json config overlay list
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.entries | length == 2' >/dev/null
}

@test "dropping an entry gives the file its say back at once" {
    _ensure_running

    local body
    body="$(api_delete '/api/v1/config/overlay?section=ratelimit.rules&id=rl-api-kept')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || {
        echo "# drop refused (${HTTP_STATUS}): ${body}" >&3
        false
    }
    ! _listed rl-api-kept

    run "$AGENT_BIN" config overlay drop --all
    [ "$status" -eq 0 ]
    _listed rl-file-kept || {
        echo "# the file rule did not come back once its removal was dropped" >&3
        false
    }
    [ "$(api_get /api/v1/config/overlay | jq '.entries | length')" = "0" ]
}

@test "with api_writes refuse the write answers 409 and nothing is kept" {
    stop_ebpf_agent 2>/dev/null || true
    sed -i 's/^  api_writes: overlay$/  api_writes: refuse/' "$PREPARED_CONFIG"
    grep -q '^  api_writes: refuse$' "$PREPARED_CONFIG"
    _start

    local body
    body="$(api_post /api/v1/ratelimit/rules \
        '{"id":"rl-api-refused","src_ip":"203.0.113.22/32","rate":50,"burst":100,"action":"drop","algorithm":"token_bucket"}')"
    _load_http_status
    [ "$HTTP_STATUS" = "409" ] || {
        echo "# expected 409, got ${HTTP_STATUS}: ${body}" >&3
        false
    }
    [ "$(echo "$body" | jq -r '.error.code')" = "API_WRITES_REFUSED" ]
    echo "$body" | jq -r '.error.message' | grep -q 'agent.api_writes'
    ! _listed rl-api-refused
    [ "$(api_get /api/v1/config/overlay | jq '.entries | length')" = "0" ]
}
