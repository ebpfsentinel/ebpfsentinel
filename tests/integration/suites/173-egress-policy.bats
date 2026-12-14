#!/usr/bin/env bats
# 173-egress-policy.bats - every request the agent makes on its own initiative
# is held to the egress policy, and goes through the proxy it names.
#
#   * a threat intel feed on a private address is refused at load, the message
#     naming egress.allow_private;
#   * listed in egress.allow_private, the same feed loads and its address
#     becomes an IOC;
#   * an allow_private entry over the link-local range is refused at load;
#   * with egress.proxy set, a feed under a name only the proxy resolves loads,
#     and the proxy's log holds the request.
#
# The feed server and the proxy sit on a dummy interface beside the agent, so
# the suite runs on the one-machine lane. No eBPF program is loaded.

load '../lib/helpers'
load '../lib/ebpf_helpers'

FEED_IP="10.203.0.20"
PROXY_IP="10.203.0.21"
EGRESS_IFACE="ebpfsent-egr0"
FEED_IOC="198.51.100.77"

setup_file() {
    require_root
    require_tool python3
    require_tool jq

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 173 serves its feed and proxy beside the agent (local lane only)"
    fi

    export DATA_DIR="/tmp/ebpfsentinel-test-data-egress-$$"
    mkdir -p "${DATA_DIR}/feed"
    printf '# egress test feed\n%s\n' "${FEED_IOC}" > "${DATA_DIR}/feed/iocs.txt"

    ip link add "${EGRESS_IFACE}" type dummy 2>/dev/null || true
    ip addr add "${FEED_IP}/32" dev "${EGRESS_IFACE}" 2>/dev/null || true
    ip addr add "${PROXY_IP}/32" dev "${EGRESS_IFACE}" 2>/dev/null || true
    ip link set "${EGRESS_IFACE}" up 2>/dev/null || true

    # 3>&- closes bats' TAP fd so neither server can hold teardown open.
    python3 -m http.server 18889 --bind "${FEED_IP}" --directory "${DATA_DIR}/feed" \
        >"${DATA_DIR}/feed-server.log" 2>&1 3>&- &
    echo $! > "${BATS_FILE_TMPDIR}/feed.pid"

    export PROXY_LOG="${DATA_DIR}/proxy-requests.log"
    : > "${PROXY_LOG}"
    python3 "${PROJECT_ROOT}/tests/integration/scripts/egress-forward-proxy.py" \
        "${PROXY_IP}" 18890 "${PROXY_LOG}" "feeds.egress.invalid=${FEED_IP}" \
        >"${DATA_DIR}/proxy.log" 2>&1 3>&- &
    echo $! > "${BATS_FILE_TMPDIR}/proxy.pid"

    local waited=0
    while ! curl -sf --noproxy '*' --max-time 2 "http://${FEED_IP}:18889/iocs.txt" >/dev/null 2>&1; do
        sleep 0.2
        waited=$((waited + 1))
        if [ "$waited" -ge 25 ]; then
            echo "feed server did not start in time" >&2
            cat "${DATA_DIR}/feed-server.log" >&2 || true
            break
        fi
    done
}

teardown_file() {
    stop_agent 2>/dev/null || true
    local pid_file pid
    for pid_file in "${BATS_FILE_TMPDIR}/feed.pid" "${BATS_FILE_TMPDIR}/proxy.pid"; do
        [ -f "$pid_file" ] || continue
        pid="$(cat "$pid_file" 2>/dev/null)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    done
    ip link del "${EGRESS_IFACE}" 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-egress-$$}"
}

teardown() {
    stop_agent 2>/dev/null || true
}

# _prepare <fixture-name>: the fixture with its data directory filled in, on
# stdout as a path.
_prepare() {
    local out="${DATA_DIR}/$1"
    sed -e "s|__DATA_DIR__|${DATA_DIR}|g" "${FIXTURE_DIR}/$1" > "$out"
    chmod 640 "$out"
    echo "$out"
}

# _refused <config>: the agent exits non-zero on this configuration within 30
# seconds; its output is in $output.
_refused() {
    run timeout 30 "$AGENT_BIN" --config "$1"
    [ "$status" -ne 0 ]
    [ "$status" -ne 124 ]
}

# _ioc_loaded: the feed's address is an IOC within 15 seconds.
_ioc_loaded() {
    local body waited=0
    while [ "$waited" -lt 30 ]; do
        body="$(api_get /api/v1/threatintel/iocs)"
        if echo "$body" | jq -e --arg ip "${FEED_IOC}" \
            'any(.[]?; .ip == $ip or .ip == ($ip + "/32"))' >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
        waited=$((waited + 1))
    done
    echo "IOC ${FEED_IOC} not loaded; last answer: ${body}" >&2
    return 1
}

@test "a feed on a private address is refused at load, naming egress.allow_private" {
    local cfg
    cfg="$(_prepare config-egress-closed.yaml)"
    _refused "$cfg"
    assert_contains "$output" "egress.allow_private"
}

@test "the same feed, its network listed in egress.allow_private, loads" {
    local cfg
    cfg="$(_prepare config-egress-listed.yaml)"
    start_agent "$cfg"
    _ioc_loaded
}

@test "an allow_private entry over the link-local range is refused at load" {
    local cfg
    cfg="$(_prepare config-egress-listed.yaml)"
    sed -i -e 's|- 10.203.0.0/24|- 169.254.0.0/16|' "$cfg"
    _refused "$cfg"
    assert_contains "$output" "egress.allow_private"
}

@test "with egress.proxy set, a feed only the proxy resolves loads through it" {
    local cfg
    cfg="$(_prepare config-egress-proxy.yaml)"
    start_agent "$cfg"
    _ioc_loaded
    run grep -F "GET http://feeds.egress.invalid:18889/iocs.txt" "${PROXY_LOG}"
    [ "$status" -eq 0 ]
}

@test "an OTLP collector on loopback nobody listed is refused at load, naming its key" {
    local cfg
    cfg="$(_prepare config-alert-sink-otlp.yaml)"
    sed -i -e 's|allow_private: \["127.0.0.1"\]|allow_private: []|' "$cfg"
    _refused "$cfg"
    assert_contains "$output" "alerting.otlp.endpoint"
    assert_contains "$output" "egress.allow_private"
}
