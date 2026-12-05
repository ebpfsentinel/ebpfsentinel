#!/usr/bin/env bats
# 77-kernel-floor-and-module-preflight.bats - the agent answers for its own
# kernel, refuses one below its floor, and names a missing module before a
# program fails on it.
#
# Four questions a host asks before anything else, each answered on the lane's
# real kernel rather than from a table:
#
#   - the kernel-features route reports the facts probed at startup, including
#     the file kfuncs and the kernel facts a program rests on, each with a
#     verdict rather than a version inferred from the release string;
#   - an agent shown a release below 6.18 stops at startup and says what to
#     upgrade, with no degraded mode. The release is shown through a bind mount
#     over /proc/sys/kernel/osrelease inside a private mount namespace, so the
#     host is untouched and the agent reads exactly what it reads in production;
#   - with fou unloaded, the NAT programs load with the FOU encapsulation call
#     neutralized: the agent starts, translation runs, and the rule carrying a
#     `fou` block is named as weakened, on the log and on kernel-features, with
#     the instruction to load the module and restart. fou is the module because
#     nothing but fou6 holds it;
#   - with nf_conntrack unloaded, a module still required, the programs that
#     call its kfuncs are refused by name, with the module and the command that
#     loads it, instead of the resolver's error that names neither. That test
#     skips where the iptables rules of Docker hold nf_conntrack.
#
# Requires: root, kernel >= 6.18, jq, unshare, modprobe, python3. The module
# tests skip when the module is built in or held by something else.

load '../lib/helpers'
load '../lib/ebpf_helpers'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool unshare
    require_tool modprobe

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    export DATA_DIR="/tmp/ebpfsentinel-test-data-floor-$$"
    mkdir -p "$DATA_DIR"

    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-conntrack.yaml")"
    export PREPARED_CONFIG
    NAT_FOU_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-nat-fou.yaml")"
    export NAT_FOU_CONFIG
}

teardown() {
    stop_ebpf_agent 2>/dev/null || true
}

teardown_file() {
    stop_ebpf_agent 2>/dev/null || true
    modprobe fou 2>/dev/null || true
    modprobe fou6 2>/dev/null || true
    modprobe nf_conntrack 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "$DATA_DIR"
}

@test "kernel-features reports the file kfuncs and the kernel facts a program rests on with a verdict each" {
    start_ebpf_agent "$PREPARED_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    local body
    body="$(api_get /api/v1/ebpf/kernel-features)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]

    # The helper sweep either ran or says why it did not; silence is the failure.
    echo "$body" | jq -e '.probed == true or ((.reason // "") != "")' >/dev/null
    [ "$(echo "$body" | jq -r '.file_kfuncs.probed')" = "true" ]
    echo "$body" | jq -e '.kfunc_features.features | length == 1' >/dev/null

    # Every fact carries its own verdict: confirmed, refused, or explicitly
    # unprobed with a reason, never a bare version comparison.
    local unexplained
    unexplained="$(echo "$body" | jq '[.kfunc_features.features[]
        | select(.usable == null and (.reason // "") == "")] | length')"
    [ "$unexplained" = "0" ]
}

@test "an agent shown a release below 6.18 refuses to start and names the upgrade" {
    local agent="${PROJECT_ROOT}/target/release/ebpfsentinel-agent"
    [ -x "$agent" ] || soft_skip "no local agent build at $agent"

    local fake="${DATA_DIR}/osrelease"
    printf '6.17.0-14-generic\n' >"$fake"

    run timeout 30 unshare --mount --propagation private sh -c \
        'mount --bind "$1" /proc/sys/kernel/osrelease && exec "$2" --config "$3"' \
        sh "$fake" "$agent" "$PREPARED_CONFIG"

    [ "$status" -ne 0 ]
    [ "$status" -ne 124 ]
    [[ "$output" == *"refuses to start"* ]]
    [[ "$output" == *"6.17"* ]]
    [[ "$output" == *"6.18"* ]]
    # An Ubuntu release string earns the Ubuntu way up, not a generic line.
    [[ "$output" == *"linux-generic-hwe-24.04"* ]]
}

# _udp_redirect_answers - send one datagram from the namespace to the match
# port of the fixture's redirect rule, with a listener on the translated port,
# and succeed when the marker comes back from the port it was sent to.
_udp_redirect_answers() {
    local out="${DATA_DIR}/fou-redirect.out" marker="fou-redirect-$$"
    rm -f "$out"
    python3 - "$EBPF_HOST_IP" "$out" >/dev/null 2>&1 3>&- <<'PY' &
import socket, sys
host, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(20)
s.bind((host, 18094))
data, peer = s.recvfrom(2048)
s.sendto(data, peer)
open(out, "wb").write(data)
PY
    local listener=$!
    sleep 1
    local echo
    echo="$(ip netns exec "$EBPF_TEST_NS" python3 -c '
import socket, sys
marker, host = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
for _ in range(3):
    s.sendto(marker.encode(), (host, 18093))
    try:
        data, peer = s.recvfrom(2048)
    except socket.timeout:
        continue
    if peer == (host, 18093):
        print(data.decode())
        break
' "$marker" "$EBPF_HOST_IP")"
    wait "$listener" || true
    [ -f "$out" ] && [ "$(cat "$out")" = "$marker" ] && [ "$echo" = "$marker" ]
}

@test "with fou unloaded, NAT loads and translates, and the FOU rule is named as weakened" {
    [ "${EBPF_2VM_MODE:-false}" = "true" ] \
        && env_skip "local lane: the redirect is driven from the namespace on the agent"
    require_tool python3
    if [ ! -d /sys/module/fou ]; then
        modprobe fou 2>/dev/null || env_skip "fou is not available on this kernel"
    fi
    [ -r /sys/module/fou/initstate ] || env_skip "fou is built into this kernel"
    modprobe -r fou6 fou 2>/dev/null || env_skip "fou is held by another user"
    [ ! -e /sys/kernel/btf/fou ]

    start_ebpf_agent "$NAT_FOU_CONFIG"
    wait_for_ebpf_loaded 30 || {
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    # Not refused: both NAT programs are up.
    local status
    status="$(api_get /api/v1/ebpf/status)"
    echo "$status" | jq -e '[.programs[] | select(.loaded and
        (.name == "tc_nat_ingress" or .name == "tc_nat_egress"))] | length == 2' >/dev/null || {
        echo "$status" >&2
        return 1
    }
    ! grep -q 'registered by kernel module `fou`' "$AGENT_LOG_FILE"

    # The endpoint names the degraded program and the rule it weakens.
    local body
    body="$(api_get /api/v1/ebpf/kernel-features)"
    echo "$body" | jq -e '[.degraded_programs[]
        | select(.kfuncs | index("bpf_skb_set_fou_encap"))] | length >= 1' >/dev/null || {
        echo "$body" | jq '.degraded_programs' >&2
        return 1
    }
    echo "$body" | jq -e '[.weakened_rules[] | select(.area == "nat"
        and (.detail | contains("nat-via-fou"))
        and (.detail | contains("restart the agent")))] | length == 1' >/dev/null || {
        echo "$body" | jq '.weakened_rules' >&2
        return 1
    }
    grep -q 'NAT rule nat-via-fou adds a FOU header' "$AGENT_LOG_FILE"

    # The translation the rules without a tunnel ask for still runs.
    _udp_redirect_answers || {
        echo "the UDP redirect did not answer with fou unloaded" >&2
        dump_ebpf_counters NAT_METRICS >&2
        return 1
    }

    stop_ebpf_agent
    modprobe fou
    modprobe fou6
}

@test "with nf_conntrack unloaded, the programs calling its kfuncs are refused naming the module" {
    if [ ! -d /sys/module/nf_conntrack ]; then
        modprobe nf_conntrack 2>/dev/null || env_skip "nf_conntrack is not available on this kernel"
    fi
    [ -r /sys/module/nf_conntrack/initstate ] || env_skip "nf_conntrack is built into this kernel"
    modprobe -r nf_conntrack 2>/dev/null \
        || env_skip "nf_conntrack is held (iptables or Docker rules on this host)"
    [ ! -e /sys/kernel/btf/nf_conntrack ]

    start_ebpf_agent "$PREPARED_CONFIG"

    local waited=0
    until grep -q 'registered by kernel module `nf_conntrack`' "$AGENT_LOG_FILE" 2>/dev/null \
        || [ "$waited" -ge 30 ]; do
        sleep 1
        waited=$((waited + 1))
    done

    stop_ebpf_agent
    modprobe nf_conntrack

    grep -q 'registered by kernel module `nf_conntrack`' "$AGENT_LOG_FILE"
    grep -q 'modprobe nf_conntrack' "$AGENT_LOG_FILE"
    grep -q 'then restart the agent' "$AGENT_LOG_FILE"
    ! grep -q 'not found in vmlinux or any loaded module BTF' "$AGENT_LOG_FILE"
}
