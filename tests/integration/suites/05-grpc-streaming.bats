#!/usr/bin/env bats
# 05-grpc-streaming.bats - gRPC service tests (health, reflection, streaming)
# Requires: grpcurl

load '../lib/helpers'

setup_file() {
    # Skip entire suite if grpcurl is not available
    if ! command -v grpcurl &>/dev/null; then
        { echo "grpcurl not installed" >&2; return 1; }
    fi

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    export AGENT_BIN="${AGENT_BIN:-${PROJECT_ROOT}/target/release/ebpfsentinel-agent}"
    export DATA_DIR="/tmp/ebpfsentinel-test-data-$$"
    mkdir -p "$DATA_DIR"

    export PREPARED_CONFIG="/tmp/ebpfsentinel-test-config-$$.yaml"
    sed "s|__DATA_DIR__|${DATA_DIR}|g" \
        "${FIXTURE_DIR}/config-minimal.yaml" > "$PREPARED_CONFIG"

    start_agent "$PREPARED_CONFIG"
}

teardown_file() {
    stop_agent 2>/dev/null || true
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

# ── Tests ──────────────────────────────────────────────────────────

@test "gRPC health check returns SERVING" {
    command -v grpcurl &>/dev/null || { echo "grpcurl not installed" >&2; return 1; }

    local output
    output="$(grpcurl -plaintext -import-path "${FIXTURE_DIR}" -proto health.proto \
        "$GRPC_ADDR" grpc.health.v1.Health/Check 2>&1)" || true
    assert_contains "$output" "SERVING"
}

@test "gRPC reflection lists AlertStreamService" {
    command -v grpcurl &>/dev/null || { echo "grpcurl not installed" >&2; return 1; }

    local output
    output="$(grpcurl -plaintext "$GRPC_ADDR" list 2>&1)" || true
    assert_contains "$output" "AlertStream"
}

# _stream_alerts <request_json> - call StreamAlerts through the published
# proto, so the method is resolved from the contract a client builds against
# rather than from what reflection happens to list, and hold the stream for
# three seconds. This lane carries no datapath, so no alert arrives: the
# server's answer is the stream held open until the client's own deadline.
_stream_alerts() {
    grpcurl -plaintext -max-time 3 \
        -import-path "${PROJECT_ROOT}/proto" -proto ebpfsentinel/v1/alerts.proto \
        -d "$1" "$GRPC_ADDR" \
        ebpfsentinel.v1.AlertStreamService/StreamAlerts 2>&1
}

# _agent_log - the agent's log wherever it runs: on the agent VM in the
# two-machine lane, beside the suite otherwise.
_agent_log() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        _agent_ssh_sudo cat "${_REMOTE_LOG_FILE}" 2>/dev/null
    else
        cat "$AGENT_LOG_FILE" 2>/dev/null
    fi
}

@test "StreamAlerts holds the stream open until the client's deadline" {
    command -v grpcurl &>/dev/null || { echo "grpcurl not installed" >&2; return 1; }

    local output
    output="$(_stream_alerts '{}')" || true
    # A method the server does not serve answers Unimplemented at once, a
    # refused connection names the dial; only a served stream reaches the
    # deadline the client set.
    assert_contains "$output" "DeadlineExceeded"
    _agent_log | grep -F 'gRPC client subscribed to alert stream' | grep -q '"min_severity":""' || {
        echo "the agent logged no subscription without a filter" >&2
        _agent_log | grep -F 'alert stream' >&2 || true
        return 1
    }
}

@test "StreamAlerts with a severity filter is subscribed with that filter" {
    command -v grpcurl &>/dev/null || { echo "grpcurl not installed" >&2; return 1; }

    local output
    output="$(_stream_alerts '{"min_severity":"high"}')" || true
    assert_contains "$output" "DeadlineExceeded"
    _agent_log | grep -F 'gRPC client subscribed to alert stream' | grep -q '"min_severity":"high"' || {
        echo "the agent logged no subscription filtered on min_severity high" >&2
        _agent_log | grep -F 'alert stream' >&2 || true
        return 1
    }
}
