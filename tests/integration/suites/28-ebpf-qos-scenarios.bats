#!/usr/bin/env bats
# 28-ebpf-qos-scenarios.bats - QoS eBPF scenario tests
# Requires: root, kernel >= 6.18, bpftool, iperf3

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-qos-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-qos.yaml")"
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
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-qos-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Program attachment ───────────────────────────────────────────

@test "QoS program attached to interface" {
    require_root
    require_tool bpftool

    sleep 2
    local output
    output="$(bpftool net show 2>&1)" || true
    assert_contains "$output" "$EBPF_VETH_HOST"
}

# ── QoS status ───────────────────────────────────────────────────

@test "QoS status returns enabled via API" {
    require_root

    local body
    body="$(api_get /api/v1/qos/status)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local enabled
    enabled="$(echo "$body" | jq -r '.enabled' 2>/dev/null)" || true
    [ "$enabled" = "true" ]
}

# ── Pipes ────────────────────────────────────────────────────────

@test "QoS pipes list via API" {
    require_root

    local body
    body="$(api_get /api/v1/qos/pipes)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local count
    count="$(echo "$body" | jq 'if type == "array" then length else .pipes | length end' 2>/dev/null)" || true
    [ "${count:-0}" -ge 1 ]
}

@test "QoS pipe CRUD - create and delete" {
    require_root

    # Create a new pipe
    local create_body
    create_body="$(api_post /api/v1/qos/pipes \
        '{"id":"test-crud-pipe","rate_bps":5242880,"burst_bytes":786432}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local pipe_id
    pipe_id="$(echo "$create_body" | jq -r '.id // .pipe_id' 2>/dev/null)" || true
    [ -n "$pipe_id" ]
    [ "$pipe_id" != "null" ]

    # Delete the created pipe
    local delete_body
    delete_body="$(api_delete "/api/v1/qos/pipes/${pipe_id}")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # The pipe list no longer holds the deleted entry.
    local listing
    listing="$(api_get /api/v1/qos/pipes)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$listing" | jq -e --arg id "${pipe_id}" \
        'type == "array" and (map(.id) | index($id) | not)' >/dev/null || {
        echo "pipe ${pipe_id} still listed after delete: ${listing}" >&2
        return 1
    }
}

# ── Bandwidth shaping ────────────────────────────────────────────

@test "QoS bandwidth limiting shapes traffic" {
    require_root
    require_tool iperf3

    # Start iperf3 server on host side (port 5201) in background
    iperf3 -s -p 5201 -D --logfile /tmp/iperf3-qos-server-$$.log 2>/dev/null || true
    sleep 1

    # Run iperf3 client from the network namespace at 50Mbps - pipe cap is 10Mbps
    local result
    result="$(iperf3_from_ns "$EBPF_HOST_IP" 5 "" -p 5201 -b 50M 2>/dev/null)" || true

    # Stop iperf3 server
    pkill -f "iperf3 -s -p 5201" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-server-$$.log

    # If iperf3 ran, parse throughput; otherwise skip (iperf3 requires a listening server)
    if [ -z "$result" ]; then
        soft_skip "iperf3 did not produce output"
    fi

    # Extract bits_per_second from iperf3 JSON output (sum/received section)
    local bps
    bps="$(echo "$result" | jq -r \
        '.end.sum_received.bits_per_second // .end.sum.bits_per_second' 2>/dev/null)" || true

    if [ -z "$bps" ] || [ "$bps" = "null" ]; then
        soft_skip "iperf3 JSON output not parseable"
    fi

    # Pipe cap is 10Mbps (10240 kbps); allow up to 12Mbps for burst
    local max_bps=12582912   # 12 * 1024 * 1024
    local bps_int
    bps_int="$(echo "$bps" | cut -d. -f1)"
    [ "$bps_int" -le "$max_bps" ] || {
        echo "throughput above the pipe cap: ${bps_int} bps (ceiling ${max_bps})" >&2
        echo "qos counters:" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
}

# ── Classifiers ──────────────────────────────────────────────────

@test "QoS classifier matches port traffic" {
    require_root

    local body
    body="$(api_get /api/v1/qos/classifiers)"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ]
    local count
    count="$(echo "$body" | jq 'if type == "array" then length else .classifiers | length end' 2>/dev/null)" || true
    [ "${count:-0}" -ge 1 ]
}

# ── Queues ───────────────────────────────────────────────────────

@test "QoS queue CRUD - create and delete" {
    require_root

    # Create a queue in the existing test pipe
    local create_body
    create_body="$(api_post /api/v1/qos/queues \
        '{"id":"test-crud-queue","pipe_id":"pipe-test-10m","weight":2}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local queue_id
    queue_id="$(echo "$create_body" | jq -r '.id // .queue_id' 2>/dev/null)" || true
    [ -n "$queue_id" ]
    [ "$queue_id" != "null" ]

    # Delete the created queue
    local delete_body
    delete_body="$(api_delete "/api/v1/qos/queues/${queue_id}")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # The queue list no longer holds the deleted entry.
    local listing
    listing="$(api_get /api/v1/qos/queues)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    echo "$listing" | jq -e --arg id "${queue_id}" \
        'type == "array" and (map(.id) | index($id) | not)' >/dev/null || {
        echo "queue ${queue_id} still listed after delete: ${listing}" >&2
        return 1
    }
}

# ── Metrics ──────────────────────────────────────────────────────

@test "QoS metrics present in Prometheus" {
    require_root

    # QoS counters surface through the generic kernel-metrics pipeline as
    # ebpfsentinel_packets_total{interface="QOS_METRICS",action="..."}. The
    # poller ticks on a 10s loop, so allow up to 20 attempts.
    wait_for_metric "ebpfsentinel_packets_total" 1 20 '{interface="QOS_METRICS",action="total_seen"}' >/dev/null || true

    local metrics
    metrics="$(scrape_metrics "http://${AGENT_HOST}:${AGENT_HTTP_PORT}/metrics")" || true

    [ -n "$metrics" ]
    echo "$metrics" | grep -qE 'ebpfsentinel_packets_total\{interface="QOS_METRICS"'
}

# ── Shaping beside security alerts ──────────────────────────────

# The shaper reports through its counters alone. A saturated pipe used to push
# one ring event per packet into the channel the firewall's alerts share, so a
# deny seen while shaping could be lost before it became an alert. Here a flow
# twice the pipe's rate runs while a denied port is probed: the counters must
# move, and the deny must still arrive as a firewall alert.
@test "QoS counters move under shaping while firewall alerts still arrive" {
    require_root
    require_tool iperf3
    require_tool ncat

    wait_for_ebpf_counters QOS_METRICS || return 1

    local seen_before shaped_before delayed_before queue_before
    seen_before="$(ebpf_counter QOS_METRICS total_seen)"
    shaped_before="$(ebpf_counter QOS_METRICS shaped)"
    delayed_before="$(ebpf_counter QOS_METRICS delayed)"
    queue_before="$(ebpf_counter QOS_METRICS dropped_queue)"
    seen_before="${seen_before:-0}"
    shaped_before="${shaped_before:-0}"
    delayed_before="${delayed_before:-0}"
    queue_before="${queue_before:-0}"

    local rule='{"id":"fw-deny-7790","priority":2,"action":"deny","protocol":"tcp","dst_port":7790,"scope":"global","enabled":true}'
    api_post /api/v1/firewall/rules "$rule" >/dev/null
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
    sleep 2

    iperf3 -s -p 5201 -D --logfile /tmp/iperf3-qos-alerts-$$.log 2>/dev/null || true
    sleep 1

    # 50 Mbit/s into the 10 Mbit/s pipe for long enough to probe during it.
    iperf3_from_ns "$EBPF_HOST_IP" 8 "" -p 5201 -b 50M >/dev/null 2>&1 &
    local load_pid=$!
    sleep 2

    local probe
    for probe in 1 2 3; do
        send_tcp_from_ns "$EBPF_HOST_IP" 7790 "DENIED_WHILE_SHAPING" 1
        sleep 0.5
    done

    local alert
    alert="$(wait_for_alert \
        '[.[] | select(.component == "firewall" and .dst_port == 7790)][0]' 15 1)" || true

    wait "$load_pid" 2>/dev/null || true
    pkill -f "iperf3 -s -p 5201" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-alerts-$$.log
    api_delete /api/v1/firewall/rules/fw-deny-7790 >/dev/null 2>&1 || true

    if [ -z "$alert" ] || [ "$alert" = "null" ]; then
        echo "no firewall alert for the denied port while the pipe was saturated" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    fi

    local shaped_after seen_after delayed_after queue_after
    shaped_after="$(ebpf_counter_above QOS_METRICS shaped "$shaped_before")"
    seen_after="$(ebpf_counter QOS_METRICS total_seen)"
    delayed_after="$(ebpf_counter QOS_METRICS delayed)"
    queue_after="$(ebpf_counter QOS_METRICS dropped_queue)"
    seen_after="${seen_after:-0}"
    delayed_after="${delayed_after:-0}"
    queue_after="${queue_after:-0}"

    [ "$shaped_after" -gt "$shaped_before" ] || {
        echo "shaped stayed at ${shaped_before} under a saturated pipe" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
    [ "$seen_after" -gt "$seen_before" ] || {
        echo "total_seen stayed at ${seen_before} under a saturated pipe" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }

    # Twice the pipe's rate cannot pass untouched: the excess is either held
    # back to its departure time or dropped at the queue.
    local acted=$(((delayed_after - delayed_before) + (queue_after - queue_before)))
    [ "$acted" -gt 0 ] || {
        echo "neither delayed nor dropped_queue moved under a saturated pipe" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }

    # The counters are the shaper's whole report: no slot for lost events.
    if dump_ebpf_counters QOS_METRICS | grep -q 'action="events_dropped"'; then
        echo "QOS_METRICS still exports an events_dropped slot" >&2
        return 1
    fi
}

# ── Pipe bandwidth enforcement ──────────────────────────────────

@test "QoS pipe bandwidth enforcement - upload capped" {
    require_root
    require_tool iperf3

    # The agent shapes ns->host (ingress) traffic. Bind a classifier to TCP/5202
    # so this upload flow lands on the 10Mbps test pipe, then drive it.
    api_post /api/v1/qos/classifiers \
        '{"id":"cls-upload-5202","queue_id":"queue-test-1","priority":10,"match_rule":{"dst_port":5202,"protocol":6}}' >/dev/null 2>&1 || true
    sleep 1

    # Start iperf3 server on host side (port 5202) in background
    iperf3 -s -p 5202 -D --logfile /tmp/iperf3-qos-upload-$$.log 2>/dev/null || true
    sleep 1

    # Run iperf3 client from the namespace - upload (ns->host) at 100Mbps
    local result
    result="$(iperf3_from_ns "$EBPF_HOST_IP" 3 "" -p 5202 -b 100M 2>/dev/null)" || true

    # Stop iperf3 server and remove the classifier
    pkill -f "iperf3 -s -p 5202" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-upload-$$.log
    api_delete /api/v1/qos/classifiers/cls-upload-5202 >/dev/null 2>&1 || true

    if [ -z "$result" ]; then
        soft_skip "iperf3 did not produce output"
    fi

    local bps
    bps="$(echo "$result" | jq -r \
        '.end.sum_received.bits_per_second // .end.sum.bits_per_second' 2>/dev/null)" || true

    if [ -z "$bps" ] || [ "$bps" = "null" ]; then
        soft_skip "iperf3 JSON output not parseable"
    fi

    # Pipe cap is 10Mbps (10240 kbps); allow up to 15Mbps for burst headroom
    local max_bps=15728640   # 15 * 1024 * 1024
    local bps_int
    bps_int="$(echo "$bps" | cut -d. -f1)"
    [ "$bps_int" -le "$max_bps" ] || {
        echo "upload above the pipe cap: ${bps_int} bps (ceiling ${max_bps})" >&2
        echo "qos counters:" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
}

# The ingress hook sees one skb per aggregated burst: tens of segments behind
# a linear head that holds little more than the headers. The policer charges
# the length the packet carries, so a bulk upload made of such packets is held
# to the pipe's rate all the same.
@test "QoS policer holds a segmentation-offloaded upload to the pipe rate" {
    require_root
    require_tool iperf3
    require_tool ethtool

    # The agent's native XDP program on the host end makes the kernel take
    # segmentation offload away from the namespace end, so the bursts are
    # built on the host side instead: a veth carrying XDP receives through
    # NAPI, and with receive offload on it aggregates the segments before the
    # tc ingress hook runs. A veth that refuses it is a broken test namespace,
    # not a lane to skip.
    ethtool -K "$EBPF_VETH_HOST" gro on >/dev/null 2>&1 || true
    ethtool -k "$EBPF_VETH_HOST" 2>/dev/null \
        | grep -q '^generic-receive-offload: on' || {
        echo "receive offload is off on ${EBPF_VETH_HOST}" >&2
        return 1
    }

    api_post /api/v1/qos/classifiers \
        '{"id":"cls-gso-5203","queue_id":"queue-test-1","priority":10,"match_rule":{"dst_port":5203,"protocol":6}}' >/dev/null 2>&1 || true
    sleep 1

    iperf3 -s -p 5203 -D --logfile /tmp/iperf3-qos-gso-$$.log 2>/dev/null || true
    sleep 1

    local result
    result="$(iperf3_from_ns "$EBPF_HOST_IP" 5 "" -p 5203 -b 200M 2>/dev/null)" || true

    pkill -f "iperf3 -s -p 5203" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-gso-$$.log
    api_delete /api/v1/qos/classifiers/cls-gso-5203 >/dev/null 2>&1 || true

    if [ -z "$result" ]; then
        soft_skip "iperf3 did not produce output"
    fi

    local bps
    bps="$(echo "$result" | jq -r \
        '.end.sum_received.bits_per_second // .end.sum.bits_per_second' 2>/dev/null)" || true
    if [ -z "$bps" ] || [ "$bps" = "null" ]; then
        soft_skip "iperf3 JSON output not parseable"
    fi

    # Charged by its linear head, a 64 KB TSO packet paid for a few hundred
    # bytes and the upload ran at many times the 10 Mbps pipe. Charged by its
    # length it stays within the cap plus the burst spread over five seconds.
    local max_bps=15728640   # 15 * 1024 * 1024
    local bps_int
    bps_int="$(echo "$bps" | cut -d. -f1)"
    [ "$bps_int" -le "$max_bps" ] || {
        echo "offloaded upload above the pipe cap: ${bps_int} bps (ceiling ${max_bps})" >&2
        echo "qos counters:" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
}

# One pipe's credit is drawn by every CPU that carries one of its flows. Eight
# parallel streams, each sent by its own iperf3 thread, reach the ingress hook
# from as many CPUs at once; a bucket updated by a plain load and store would
# lose charges between them and let the sum run past the rate.
@test "QoS pipe holds its rate when parallel streams charge it from several CPUs" {
    require_root
    require_tool iperf3

    if [ "$(nproc)" -lt 2 ]; then
        echo "this host has one CPU, the parallel charge cannot be exercised" >&2
        return 1
    fi

    api_post /api/v1/qos/classifiers \
        '{"id":"cls-parallel-5204","queue_id":"queue-test-1","priority":10,"match_rule":{"dst_port":5204,"protocol":6}}' >/dev/null 2>&1 || true
    sleep 1

    iperf3 -s -p 5204 -D --logfile /tmp/iperf3-qos-parallel-$$.log 2>/dev/null || true
    sleep 1

    local result
    result="$(iperf3_from_ns "$EBPF_HOST_IP" 5 "" -p 5204 -P 8 -b 50M 2>/dev/null)" || true

    pkill -f "iperf3 -s -p 5204" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-parallel-$$.log
    api_delete /api/v1/qos/classifiers/cls-parallel-5204 >/dev/null 2>&1 || true

    if [ -z "$result" ]; then
        soft_skip "iperf3 did not produce output"
    fi

    local bps
    bps="$(echo "$result" | jq -r \
        '.end.sum_received.bits_per_second // .end.sum.bits_per_second' 2>/dev/null)" || true
    if [ -z "$bps" ] || [ "$bps" = "null" ]; then
        soft_skip "iperf3 JSON output not parseable"
    fi

    # 400 Mbps offered into a 10 Mbps pipe: the sum of the eight streams is
    # held to the cap plus the burst, whichever CPUs charged it.
    local max_bps=15728640   # 15 * 1024 * 1024
    local bps_int
    bps_int="$(echo "$bps" | cut -d. -f1)"
    [ "$bps_int" -le "$max_bps" ] || {
        echo "eight parallel streams above the pipe cap: ${bps_int} bps (ceiling ${max_bps})" >&2
        echo "qos counters:" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
}

# A delayed pipe paces each flow against its own previous departure. The
# state is keyed by the whole 5-tuple: a key folded to 32 bits let two flows
# collide and the slower one wait behind the other's departure time.
@test "QoS pacing keeps one state per flow, keyed by the whole 5-tuple" {
    require_root
    require_tool iperf3
    require_tool bpftool

    local key_bytes
    key_bytes="$(bpftool map show name QOS_FLOW_STATE -j 2>/dev/null | jq -r '.bytes_key' 2>/dev/null)" || true
    [ "$key_bytes" = "40" ] || {
        echo "QOS_FLOW_STATE key is ${key_bytes:-unreadable} bytes, the 5-tuple key is 40" >&2
        return 1
    }

    api_post /api/v1/qos/pipes \
        '{"id":"pipe-delay","rate_bps":1000000000,"burst_bytes":1048576,"delay_ms":5,"direction":"egress"}' >/dev/null 2>&1 || true
    api_post /api/v1/qos/queues \
        '{"id":"queue-delay","pipe_id":"pipe-delay","weight":1}' >/dev/null 2>&1 || true
    api_post /api/v1/qos/classifiers \
        '{"id":"cls-delay-5205","queue_id":"queue-delay","priority":10,"match_rule":{"src_port":5205,"protocol":6}}' >/dev/null 2>&1 || true
    sleep 1

    iperf3 -s -p 5205 -D --logfile /tmp/iperf3-qos-delay-$$.log 2>/dev/null || true
    sleep 1

    # Reversed, so the host sends from port 5205 and the egress hook paces
    # four data connections, each its own flow.
    local result
    result="$(iperf3_from_ns "$EBPF_HOST_IP" 2 "" -p 5205 -R -P 4 -b 5M 2>/dev/null)" || true

    local flows
    flows="$(bpftool map dump name QOS_FLOW_STATE -j 2>/dev/null | jq 'length' 2>/dev/null)" || flows=0

    pkill -f "iperf3 -s -p 5205" 2>/dev/null || true
    rm -f /tmp/iperf3-qos-delay-$$.log
    api_delete /api/v1/qos/classifiers/cls-delay-5205 >/dev/null 2>&1 || true
    api_delete /api/v1/qos/queues/queue-delay >/dev/null 2>&1 || true
    api_delete /api/v1/qos/pipes/pipe-delay >/dev/null 2>&1 || true

    if [ -z "$result" ]; then
        soft_skip "iperf3 did not produce output"
    fi

    [ "${flows:-0}" -ge 4 ] || {
        echo "${flows:-0} paced flows for four connections" >&2
        dump_ebpf_counters QOS_METRICS >&2
        return 1
    }
}

# ── Classifier priority ordering ────────────────────────────────

@test "QoS classifier priority ordering" {
    require_root

    # Create two classifiers with different priorities
    local body_low body_high
    body_low="$(api_post /api/v1/qos/classifiers \
        '{"id":"prio-low-cls","queue_id":"queue-test-1","priority":90,"match_rule":{"dst_port":9090,"protocol":6}}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
    local id_low
    id_low="$(echo "$body_low" | jq -r '.id // .classifier_id' 2>/dev/null)" || true

    body_high="$(api_post /api/v1/qos/classifiers \
        '{"id":"prio-high-cls","queue_id":"queue-test-1","priority":5,"match_rule":{"dst_port":8080,"protocol":6}}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]
    local id_high
    id_high="$(echo "$body_high" | jq -r '.id // .classifier_id' 2>/dev/null)" || true

    # Fetch classifiers and verify both are present
    local list_body
    list_body="$(api_get /api/v1/qos/classifiers)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local classifiers
    classifiers="$(echo "$list_body" | jq 'if type == "array" then . else .classifiers end' 2>/dev/null)" || true
    local count
    count="$(echo "$classifiers" | jq 'length' 2>/dev/null)" || true
    [ "${count:-0}" -ge 2 ]

    # Of the two created classifiers, the high-priority one (priority=5) must
    # sort before the low-priority one (priority=90). Filter to just this pair so
    # any seeded classifiers (e.g. cls-test-iperf at priority 0) don't interfere.
    local pair_first
    pair_first="$(echo "$classifiers" | jq -r \
        "[.[] | select(.id == \"$id_low\" or .id == \"$id_high\")] | sort_by(.priority) | .[0].id" 2>/dev/null)" || true
    [ "$pair_first" = "$id_high" ]

    # Clean up
    api_delete "/api/v1/qos/classifiers/${id_low}" >/dev/null 2>&1 || true
    api_delete "/api/v1/qos/classifiers/${id_high}" >/dev/null 2>&1 || true
}

# ── Queue to pipe binding ───────────────────────────────────────

@test "QoS queues bind to their pipe and carry their weight" {
    require_root

    # A queue naming no weight is weighted one, an even split with its
    # neighbours; a queue naming one gets it back.
    local body_q1 body_q2
    body_q1="$(api_post /api/v1/qos/queues \
        '{"id":"bind-q1","pipe_id":"pipe-test-10m"}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    body_q2="$(api_post /api/v1/qos/queues \
        '{"id":"bind-q2","pipe_id":"pipe-test-10m","weight":3}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local list_body
    list_body="$(api_get /api/v1/qos/queues)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local queues
    queues="$(echo "$list_body" | jq 'if type == "array" then . else .queues end' 2>/dev/null)" || true

    local seen
    seen="$(echo "$queues" | jq -c '[.[]
        | select(.id == "bind-q1" or .id == "bind-q2")
        | select(.pipe_id == "pipe-test-10m")
        | [.id, .weight]] | sort' 2>/dev/null)" || seen=""
    api_delete /api/v1/qos/queues/bind-q1 >/dev/null 2>&1 || true
    api_delete /api/v1/qos/queues/bind-q2 >/dev/null 2>&1 || true
    [ "$seen" = '[["bind-q1",1],["bind-q2",3]]' ] || {
        echo "queues did not come back bound with their weights: ${seen}" >&2
        return 1
    }

    # A weight of zero would be owed nothing: refused, not stored.
    # The delete below writes its own status, so the answer is kept first.
    api_post /api/v1/qos/queues \
        '{"id":"bind-q0","pipe_id":"pipe-test-10m","weight":0}' >/dev/null
    _load_http_status
    local refused="$HTTP_STATUS"
    api_delete /api/v1/qos/queues/bind-q0 >/dev/null 2>&1 || true
    [ "$refused" = "400" ] || {
        echo "a queue weighted zero answered ${refused}" >&2
        return 1
    }
}

# ── Weighted share of a saturated pipe ───────────────────────────

# _udp_received_bps <server_log>
# Bits per second the iperf3 server on that log received. A UDP server
# reports what arrived under `sum_received`; its `sum` reads zero.
_udp_received_bps() {
    jq -r '.end.sum_received.bits_per_second // .end.sum.bits_per_second // empty' \
        "$1" 2>/dev/null | cut -d. -f1
}

@test "QoS queues weighted three to one split a saturated pipe three to one" {
    require_root
    require_tool iperf3

    # pipe-test-split carries 10 Mbit/s. queue-test-heavy (weight 3, UDP/5301)
    # is owed 7.5 of it and queue-test-light (weight 1, UDP/5302) 2.5. Each
    # stream offers 20 Mbit/s, twice the whole pipe, so neither leaves any
    # of its share to lend and the split measured is the weighted one. The
    # heavy stream's part of what got through must sit within ten points of
    # three quarters; the shaper itself is held to three in a unit test, the
    # rest is iperf3's own pacing and the length of a five second sample.
    local heavy_log="/tmp/iperf3-qos-heavy-$$.json"
    local light_log="/tmp/iperf3-qos-light-$$.json"
    rm -f "$heavy_log" "$light_log"
    iperf3 -s -p 5301 -1 -J -D --logfile "$heavy_log" 2>/dev/null || true
    iperf3 -s -p 5302 -1 -J -D --logfile "$light_log" 2>/dev/null || true
    sleep 1

    iperf3_from_ns "$EBPF_HOST_IP" 5 "-u" -p 5301 -b 20M >/dev/null 2>&1 &
    local heavy_pid=$!
    iperf3_from_ns "$EBPF_HOST_IP" 5 "-u" -p 5302 -b 20M >/dev/null 2>&1 &
    local light_pid=$!
    wait "$heavy_pid" "$light_pid" || true
    sleep 2

    local heavy light
    heavy="$(_udp_received_bps "$heavy_log")"
    light="$(_udp_received_bps "$light_log")"
    pkill -f "iperf3 -s -p 530[12]" 2>/dev/null || true
    rm -f "$heavy_log" "$light_log"

    [ -n "$heavy" ] && [ -n "$light" ] || {
        echo "an iperf3 server reported nothing: heavy='${heavy}' light='${light}'" >&2
        return 1
    }
    [ "$light" -gt 0 ] || {
        echo "the light queue was starved: heavy ${heavy} bps, light ${light} bps" >&2
        scrape_metrics | grep -i qos >&2 || true
        return 1
    }

    local total=$((heavy + light))
    local heavy_pct=$((heavy * 100 / total))
    echo "heavy ${heavy} bps, light ${light} bps, heavy share ${heavy_pct}%" >&2

    # Both streams together stay under the pipe, two bursts of headroom.
    [ "$total" -le 12582912 ] || {
        echo "the two queues together passed ${total} bps through a 10 Mbit/s pipe" >&2
        return 1
    }
    [ "$heavy_pct" -ge 65 ] && [ "$heavy_pct" -le 85 ] || {
        echo "heavy share ${heavy_pct}% is not within ten points of 75%" >&2
        return 1
    }
}

# ── Pipe rate persistence ───────────────────────────────────────

@test "QoS pipe rate_bps persisted on create" {
    require_root

    # Create a pipe and verify the returned rate matches what was requested
    local create_body
    create_body="$(api_post /api/v1/qos/pipes \
        '{"id":"rate-pipe","rate_bps":12582912,"burst_bytes":1572864}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local pipe_id
    pipe_id="$(echo "$create_body" | jq -r '.id // .pipe_id' 2>/dev/null)" || true
    [ -n "$pipe_id" ]
    [ "$pipe_id" != "null" ]

    local rate
    rate="$(echo "$create_body" | jq -r '.rate_bps' 2>/dev/null)" || true
    [ "$rate" = "12582912" ]

    # Clean up
    api_delete "/api/v1/qos/pipes/${pipe_id}" >/dev/null 2>&1 || true
}

# ── Pipe burst persistence ──────────────────────────────────────

@test "QoS pipe burst_bytes persisted on create" {
    require_root

    # Create a pipe and verify the returned burst matches what was requested
    local create_body
    create_body="$(api_post /api/v1/qos/pipes \
        '{"id":"burst-pipe","rate_bps":10485760,"burst_bytes":2097152}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local pipe_id
    pipe_id="$(echo "$create_body" | jq -r '.id // .pipe_id' 2>/dev/null)" || true
    [ -n "$pipe_id" ]
    [ "$pipe_id" != "null" ]

    # Verify the pipe has the burst_bytes field set
    local burst
    burst="$(echo "$create_body" | jq -r '.burst_bytes' 2>/dev/null)" || true
    [ "$burst" = "2097152" ]

    # Clean up
    api_delete "/api/v1/qos/pipes/${pipe_id}" >/dev/null 2>&1 || true
}

# ── Pipe list round-trip ────────────────────────────────────────

@test "QoS pipe appears in list after create" {
    require_root

    # Create a pipe, confirm it round-trips through the list endpoint
    local create_body
    create_body="$(api_post /api/v1/qos/pipes \
        '{"id":"list-pipe","rate_bps":20971520,"burst_bytes":2621440}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local pipe_id
    pipe_id="$(echo "$create_body" | jq -r '.id // .pipe_id' 2>/dev/null)" || true
    [ "$pipe_id" = "list-pipe" ]

    # Verify it is present in the list
    local list_body found
    list_body="$(api_get /api/v1/qos/pipes)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    found="$(echo "$list_body" | jq '[if type == "array" then .[] else .pipes[] end | select(.id == "list-pipe")] | length' 2>/dev/null)" || found=0
    [ "${found:-0}" -ge 1 ]

    # Clean up and verify removal
    api_delete "/api/v1/qos/pipes/${pipe_id}" >/dev/null 2>&1 || true
    list_body="$(api_get /api/v1/qos/pipes)"
    found="$(echo "$list_body" | jq '[if type == "array" then .[] else .pipes[] end | select(.id == "list-pipe")] | length' 2>/dev/null)" || found=0
    [ "${found:-0}" -eq 0 ]
}

# ── Classifier CRUD ─────────────────────────────────────────────

@test "QoS classifier CRUD - create and delete" {
    require_root

    # Create a new classifier
    local create_body
    create_body="$(api_post /api/v1/qos/classifiers \
        '{"id":"test-crud-cls","queue_id":"queue-test-1","priority":50,"match_rule":{"dst_port":7777,"protocol":6}}')"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    local cls_id
    cls_id="$(echo "$create_body" | jq -r '.id // .classifier_id' 2>/dev/null)" || true
    [ -n "$cls_id" ]
    [ "$cls_id" != "null" ]

    # Delete the created classifier
    local delete_body
    delete_body="$(api_delete "/api/v1/qos/classifiers/${cls_id}")"
    _load_http_status

    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "204" ]

    # Verify it no longer appears in the list
    local list_body
    list_body="$(api_get /api/v1/qos/classifiers)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    local found
    found="$(echo "$list_body" | jq "[if type == \"array\" then .[] else .classifiers[] end | select(.id == \"$cls_id\" or .classifier_id == \"$cls_id\")] | length" 2>/dev/null)" || found=0
    [ "${found:-0}" -eq 0 ]
}

# ── Pipe rate change ────────────────────────────────────────────

@test "QoS pipe rate change via recreate" {
    require_root

    # Create a pipe at an initial rate
    local create_body
    create_body="$(api_post /api/v1/qos/pipes \
        '{"id":"recreate-pipe","rate_bps":5242880,"burst_bytes":786432}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    # The API has no in-place update; a rate change is delete + recreate.
    api_delete "/api/v1/qos/pipes/recreate-pipe" >/dev/null 2>&1 || true

    local recreate_body
    recreate_body="$(api_post /api/v1/qos/pipes \
        '{"id":"recreate-pipe","rate_bps":20971520,"burst_bytes":2621440}')"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]

    # Verify the new rate is in effect
    local new_rate
    new_rate="$(echo "$recreate_body" | jq -r '.rate_bps' 2>/dev/null)" || true
    [ "$new_rate" = "20971520" ]

    # Clean up
    api_delete "/api/v1/qos/pipes/recreate-pipe" >/dev/null 2>&1 || true
}
