#!/usr/bin/env bats
# 61-alert-sink-delivery.bats - outbound alert delivery to an OTLP collector.
#
# Everything upstream of the senders is already covered (25 asserts the
# alert lands in the store, 34 asserts the SSE fan-out). This suite covers
# the egress half: what the agent hands to a collector over OTLP, the
# destination besides its own log that this agent delivers. A collector
# forwards from there to mail, a chat or a webhook; the agent's own email
# and webhook senders are a licensed destination, tested with the binary
# that carries them.
#
#   * An IDS alert on TCP/4444 reaches the OTLP sink as an export on
#     /v1/logs, and the export is counted on alerts_exported_total.
#   * The OTLP sinks decode what they receive, so the resource attributes,
#     the severity number and the record clock are asserted rather than
#     matched as substrings inside an encoded payload.
#   * The export lands over gRPC as well as HTTP, gRPC being the protocol a
#     deployment that configures nothing actually uses.
#   * A route naming the email or webhook destination is refused at load,
#     and the refusal names the alert-notifications licence feature.
#
# Lane: local (the sinks and the agent share the host).
#
# Requires: root, kernel >= 6.18, python3, ncat, jq.

load '../lib/helpers'
load '../lib/ebpf_helpers'

OTLP_SINK_PORT="18088"
OTLP_GRPC_SINK_PORT="18089"

_start_script_sink() {
    local script="${1}" bind="${2}" port="${3}" log="${4}"

    setsid python3 "${BATS_TEST_DIRNAME}/../scripts/${script}" \
        --bind "${bind}" --port "${port}" --log "${log}" \
        </dev/null >>"${DATA_DIR}/sink.stderr" 2>&1 &
    echo "$!"
}

# _wait_for_tcp <host> <port> - the gRPC sink answers no HTTP request, so
# readiness is a plain connect.
_wait_for_tcp() {
    local host="${1}" port="${2}" attempt=0
    while [ "${attempt}" -lt 30 ]; do
        if timeout 1 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
        attempt=$((attempt + 1))
    done
    return 1
}

_wait_for_sink() {
    local url="${1}" attempt=0
    while [ "${attempt}" -lt 30 ]; do
        if curl -sf --max-time 1 "${url}" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
        attempt=$((attempt + 1))
    done
    return 1
}

# _drive_ids_alert - send traffic matching the ids-sink-test rule.
_drive_ids_alert() {
    timeout 10 ncat -l "$EBPF_HOST_IP" 4444 >/dev/null 2>&1 &
    local listener_pid=$!
    sleep 0.5
    send_tcp_from_ns "$EBPF_HOST_IP" 4444 "ALERT_SINK_TEST" 3
    kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true
}

setup_file() {
    require_root
    require_kernel 6 18
    require_tool python3
    require_tool ncat
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-alert-sink-$$"
    mkdir -p "$DATA_DIR"
    export OTLP_SINK_LOG="${DATA_DIR}/otlp-sink.jsonl"
    export OTLP_GRPC_SINK_LOG="${DATA_DIR}/otlp-grpc-sink.jsonl"

    OTLP_SINK_PID="$(_start_script_sink otlp-sink.py 127.0.0.1 "${OTLP_SINK_PORT}" "${OTLP_SINK_LOG}")"
    export OTLP_SINK_PID
    OTLP_GRPC_SINK_PID="$(_start_script_sink otlp-grpc-sink.py 127.0.0.1 \
        "${OTLP_GRPC_SINK_PORT}" "${OTLP_GRPC_SINK_LOG}")"
    export OTLP_GRPC_SINK_PID

    _wait_for_sink "http://127.0.0.1:${OTLP_SINK_PORT}/ready" || {
        echo "OTLP sink did not come up on ${OTLP_SINK_PORT}" >&2
        return 1
    }
    # The gRPC sink speaks h2c and answers no readiness request, so readiness
    # is a plain connect.
    _wait_for_tcp 127.0.0.1 "${OTLP_GRPC_SINK_PORT}" || {
        echo "OTLP gRPC sink did not come up on ${OTLP_GRPC_SINK_PORT}" >&2
        return 1
    }

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-alert-sink-otlp.yaml")"
    export PREPARED_CONFIG
    PREPARED_GRPC_CONFIG="$(prepare_ebpf_config \
        "${FIXTURE_DIR}/config-alert-sink-otlp-grpc.yaml" \
        "/tmp/ebpfsentinel-test-alert-sink-otlp-grpc-$$.yaml")"
    export PREPARED_GRPC_CONFIG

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
    kill "${OTLP_SINK_PID:-0}" 2>/dev/null || true
    kill "${OTLP_GRPC_SINK_PID:-0}" 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-alert-sink-$$}"
    rm -f "${PREPARED_CONFIG:-}" "${PREPARED_GRPC_CONFIG:-}" "${REFUSED_CONFIG:-}"
}

# ── OTLP sink ──────────────────────────────────────────────────────

# The sinks decode every export, so a record is asserted field by field. A
# substring match inside an encoded payload can only prove that something
# arrived: it cannot tell a record stamped 1970 from a correct one, and it
# reads a resource attribute and a body byte the same way.

# _otlp_match <log> - every decoded record the suite's alert produced, each
# carrying the resource and the transport of the export it arrived in.
_otlp_match() {
    jq -s '
        [ .[] as $export
          | ($export.records // [])[]
          | select((.body | fromjson? | .rule_id) == "ids-sink-test")
          | . + {resource: $export.resource, scope: $export.scope,
                 transport: $export.transport, path: $export.path,
                 content_type: $export.content_type} ]
    ' "${1}" 2>/dev/null
}

# _otlp_field <log> <filter> - one value off the matching records.
_otlp_field() {
    _otlp_match "${1}" | jq -r "${2}" 2>/dev/null
}

# _wait_for_otlp <log> <max_attempts> - the OTLP sender batches, so the
# export lands a beat after the alert.
_wait_for_otlp() {
    local log="${1}" max="${2:-30}" attempt=0 count
    while [ "${attempt}" -lt "${max}" ]; do
        count="$(_otlp_field "${log}" 'length')"
        case "${count}" in
            ''|*[!0-9]*) count=0 ;;
        esac
        [ "${count}" -ge 1 ] && return 0
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

# _assert_otlp_clock <log> - the record's own timestamp against this host's
# wall clock. The agent stamps the record from the alert, which the kernel
# stamped, so a record arriving with a 1970 or a far-future instant means
# that chain lost the clock somewhere.
_assert_otlp_clock() {
    local log="${1}" now stamp observed
    now="$(date +%s)"
    stamp="$(_otlp_field "${log}" '.[0].time_unix_seconds')"
    observed="$(_otlp_field "${log}" '.[0].observed_time_unix_seconds')"

    jq -ne --argjson now "${now}" --argjson stamp "${stamp:-0}" \
        --argjson observed "${observed:-0}" '
        ($stamp > 0) and ($observed > 0)
        and (($now - $stamp) | fabs) <= 300
        and (($now - $observed) | fabs) <= 300
    ' >/dev/null || {
        echo "OTLP record clock off the wall clock: record ${stamp}, observed ${observed}, now ${now}" >&2
        return 1
    }
}

@test "the alert is exported to the OTLP sink" {
    _drive_ids_alert

    # The alert must exist agent-side first; only then can a missing export
    # be attributed to the exporter rather than to a missing alert.
    wait_for_alert '.[] | select(.rule_id == "ids-sink-test")' 20 1 >/dev/null || {
        echo "no ids-sink-test alert produced - nothing to export" >&2
        api_get /api/v1/alerts >&2 || true
        return 1
    }

    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || {
        echo "OTLP sink received no export carrying ids-sink-test" >&2
        echo "sink log:" >&2
        jq -sc '[.[] | {index, path, content_type, format, length}]' "${OTLP_SINK_LOG}" >&2 2>/dev/null || true
        return 1
    }

    local path ctype
    path="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].path')"
    ctype="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].content_type')"

    # OTLP/HTTP logs are POSTed to <endpoint>/v1/logs as protobuf.
    [ "${path}" = "/v1/logs" ] || {
        echo "expected export on /v1/logs; got '${path}'" >&2
        return 1
    }
    case "${ctype}" in
        application/x-protobuf*|application/json*) ;;
        *) echo "unexpected OTLP content-type: '${ctype}'" >&2; return 1 ;;
    esac
}

@test "the OTLP record carries the alert and its attributes" {
    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || soft_skip "no OTLP export recorded yet"

    # The body is the serialized alert, so the identity the REST API reports
    # must be readable out of the decoded record.
    _otlp_match "${OTLP_SINK_LOG}" | jq -e '
        .[0] as $record
        | ($record.body | fromjson) as $alert
        | ($alert.rule_id == "ids-sink-test")
        and ($alert.id | type == "string" and length > 0)
        and ($record.attributes["alert.rule_id"] == "ids-sink-test")
        and ($record.attributes["alert.component"] | type == "string" and length > 0)
    ' >/dev/null || {
        echo "decoded OTLP record missing the alert or its attributes" >&2
        _otlp_match "${OTLP_SINK_LOG}" | jq -c '.[0]' >&2 2>/dev/null || true
        return 1
    }
}

@test "the OTLP resource names the service and its version" {
    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || soft_skip "no OTLP export recorded yet"

    local name version
    name="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].resource["service.name"] // ""')"
    version="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].resource["service.version"] // ""')"

    [ "${name}" = "ebpfsentinel" ] || {
        echo "expected service.name ebpfsentinel; got '${name}'" >&2
        return 1
    }
    # The version is the agent's own crate version, so it is asserted by shape
    # rather than by value: pinning the number here would fail on every bump.
    echo "${version}" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+' || {
        echo "service.version is not a version: '${version}'" >&2
        return 1
    }
}

@test "the OTLP record carries the product severity" {
    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || soft_skip "no OTLP export recorded yet"

    local number text
    number="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].severity_number')"
    text="$(_otlp_field "${OTLP_SINK_LOG}" '.[0].severity_text')"

    # The rule fires at high, which is ERROR on the OTLP scale; the text keeps
    # the product's own word beside it.
    [ "${number}" = "17" ] || {
        echo "expected severityNumber 17 for a high alert; got '${number}'" >&2
        return 1
    }
    [ "${text}" = "high" ] || {
        echo "expected severityText high; got '${text}'" >&2
        return 1
    }
}

@test "the OTLP record timestamp tracks the wall clock" {
    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || soft_skip "no OTLP export recorded yet"

    _assert_otlp_clock "${OTLP_SINK_LOG}"
}

@test "OTLP exports are counted on alerts_exported_total" {
    _wait_for_otlp "${OTLP_SINK_LOG}" 30 || soft_skip "no OTLP export recorded yet"

    local metrics count
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || metrics=""
    count="$(echo "${metrics}" \
        | grep -E '^ebpfsentinel_alerts_exported_total\{[^}]*destination="otlp"' \
        | awk '{print $2}' | head -1)"
    [ -n "${count}" ] && [ "${count%.*}" -ge 1 ] || {
        echo "no alerts_exported_total series for destination=otlp" >&2
        echo "${metrics}" | grep -E 'alerts_exported' >&2 || true
        return 1
    }
}

# ── OTLP over gRPC (restarts the agent onto the gRPC fixture) ───────

@test "the alert is exported over gRPC, the default protocol" {
    stop_ebpf_agent 2>/dev/null || true
    start_ebpf_agent "$PREPARED_GRPC_CONFIG"
    wait_for_ebpf_loaded 30 || soft_skip "agent did not reload with the gRPC fixture"

    _drive_ids_alert
    wait_for_alert '.[] | select(.rule_id == "ids-sink-test")' 20 1 >/dev/null || {
        echo "no alert produced under the gRPC fixture - nothing to export" >&2
        return 1
    }

    _wait_for_otlp "${OTLP_GRPC_SINK_LOG}" 30 || {
        echo "gRPC sink received no export carrying ids-sink-test" >&2
        cat "${DATA_DIR}/sink.stderr" >&2 2>/dev/null || true
        return 1
    }

    local transport
    transport="$(_otlp_field "${OTLP_GRPC_SINK_LOG}" '.[0].transport')"
    [ "${transport}" = "grpc" ] || {
        echo "expected the export over grpc; got '${transport}'" >&2
        return 1
    }
}

@test "the gRPC export carries the same record as the HTTP one" {
    _wait_for_otlp "${OTLP_GRPC_SINK_LOG}" 30 || soft_skip "no gRPC export recorded yet"

    _otlp_match "${OTLP_GRPC_SINK_LOG}" | jq -e '
        .[0] as $record
        | ($record.body | fromjson | .rule_id) == "ids-sink-test"
        and ($record.severity_number == 17)
        and ($record.severity_text == "high")
        and ($record.resource["service.name"] == "ebpfsentinel")
        and ($record.attributes["alert.rule_id"] == "ids-sink-test")
    ' >/dev/null || {
        echo "the gRPC export decoded to a different record than the HTTP one" >&2
        _otlp_match "${OTLP_GRPC_SINK_LOG}" | jq -c '.[0]' >&2 2>/dev/null || true
        return 1
    }

    _assert_otlp_clock "${OTLP_GRPC_SINK_LOG}"
}

# ── Licensed destinations (runs last: it stops the agent) ──────────

@test "an email or a webhook route is refused at load, naming alert-notifications" {
    stop_ebpf_agent 2>/dev/null || true
    export REFUSED_CONFIG="${DATA_DIR}/refused.yaml"

    local destination
    for destination in email webhook; do
        sed -e "/name: it-sink-log/{n;s/destination: log/destination: ${destination}/}" \
            "${PREPARED_CONFIG}" >"${REFUSED_CONFIG}"
        chmod 640 "${REFUSED_CONFIG}"
        grep -q "destination: ${destination}" "${REFUSED_CONFIG}"

        run timeout 30 "${AGENT_BIN}" --config "${REFUSED_CONFIG}"
        [ "${status}" -ne 0 ]
        [ "${status}" -ne 124 ]
        assert_contains "${output}" "alert-notifications"
    done
}
