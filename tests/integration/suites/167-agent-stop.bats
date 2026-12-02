#!/usr/bin/env bats
# 167-agent-stop.bats - the stop route ends the agent in order, records why,
# and leaves the host the way `on_exit: detach` says.
#
# The suite asserts:
#
#   * POST /api/v1/agent/stop answers 202 with the outcome the agent decides
#     from where it runs, the same way the agent reads it (a `.service` in
#     its cgroup path): `stopping` with exit code 79 under a service, `armed`
#     with its window anywhere else, the agent still answering until the
#     supervisor's own stop arrives, its audit log listing the stop as
#     `agent_stopped` meanwhile. Either way the process ends.
#   * The run record beside the audit store names the end a command, by
#     `local` (no token on this lane) and with the reason sent.
#   * With `agent.on_exit: detach` the link the agent inspected carries no
#     XDP or TC program once it is gone, and the warden broker it loaded
#     through is still running and serves the next start.
#   * Under a systemd unit the stop ends the agent with status 79, which a
#     unit does not restart, and the start before it reads the previous
#     run as stopped through the stop command, not by a signal.
#
# Requires: root, kernel >= 6.18, jq, ss, bpftool, systemd-run for the unit
# test. Local lane: the agent is stopped and inspected from beside it.

load '../lib/helpers'
load '../lib/ebpf_helpers'

UNIT="ebpfsentinel-bats-stop"

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool ss
    require_tool bpftool

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 167 stops the agent from beside it (local lane only)"
    fi

    export DATA_DIR="/tmp/ebpfsentinel-test-data-stop-$$"
    mkdir -p "$DATA_DIR"
    export RUN_RECORD="${DATA_DIR}/run.json"

    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-firewall.yaml")"
    export PREPARED_CONFIG
    # A graceful end takes the programs off the link, so what is left on it
    # after the stop is what the stop left.
    sed -i 's|^agent:$|agent:\n  on_exit: detach|' "$PREPARED_CONFIG"
    grep -q '^  on_exit: detach$' "$PREPARED_CONFIG" || {
        echo "on_exit was not set in ${PREPARED_CONFIG}" >&2
        return 1
    }

    start_ebpf_agent "$PREPARED_CONFIG"
    [ "${EBPF_AGENT_VIA_DOCKER}" = "false" ] ||
        soft_skip "suite 167 reads the run record beside a local agent, not the Docker fallback"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        { echo "eBPF programs not loaded (degraded mode)" >&2; return 1; }
    }
}

teardown_file() {
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active -q "$UNIT" 2>/dev/null; then
        systemctl stop "$UNIT" 2>/dev/null || true
    fi
    stop_ebpf_agent 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-/tmp/ebpfsentinel-test-data-stop-$$}"
    rm -f "${PREPARED_CONFIG:-}"
}

# ── Helpers (suite-local) ───────────────────────────────────────────

# _programs_on_link - how many XDP and TC programs the inspected link carries.
_programs_on_link() {
    bpftool -j net show dev "${EBPF_VETH_HOST}" 2>/dev/null |
        jq '[.[] | ((.xdp // []) | length) + ((.tc // []) | length)] | add // 0'
}

# _link_clean - no program left on the link within ten seconds. A link the
# agent pinned is released by the kernel's own deferred work once the pin and
# the mount namespace holding it are gone, a moment after the process ends.
_link_clean() {
    local waited=0
    until [ "$(_programs_on_link)" -eq 0 ]; do
        [ "$waited" -lt 20 ] || return 1
        sleep 0.5
        waited=$((waited + 1))
    done
}

# _session_gone <sid> - every process of the agent's session ended within
# thirty seconds. The agent is started as a session leader and runs its
# loader in a child, so the session, not one pid, is the agent.
_session_gone() {
    local waited=0
    while pgrep -s "$1" >/dev/null 2>&1 && [ "$waited" -lt 60 ]; do
        sleep 0.5
        waited=$((waited + 1))
    done
    ! pgrep -s "$1" >/dev/null 2>&1
}

# _under_a_service - whether this suite, and so the agent it starts, runs in
# a cgroup a `.service` names: the agent's own test for ending itself rather
# than arming the stop.
_under_a_service() {
    grep '^0::' /proc/self/cgroup | cut -d: -f3- | tr '/' '\n' | grep -q '\.service$'
}

_warden_pid() {
    cat "${AGENT_PID_FILE}.warden" 2>/dev/null
}

@test "the stop answers 202, is audited, ends the agent and leaves its link clean" {
    local sid body
    sid="$(cat "$AGENT_PID_FILE")"
    [ -n "$sid" ]
    kill -0 "$sid"
    [ "$(_programs_on_link)" -gt 0 ] || {
        echo "nothing attached to ${EBPF_VETH_HOST} before the stop" >&2
        return 1
    }

    body="$(api_post /api/v1/agent/stop '{"reason":"bats agent stop"}')"
    _load_http_status
    echo "stop answered ${HTTP_STATUS}: ${body}"
    [ "$HTTP_STATUS" = "202" ]

    if _under_a_service; then
        jq -e '.status == "stopping" and .exit_code == 79 and .window_seconds == null' <<<"$body"
    else
        jq -e '.status == "armed" and .exit_code == null and .window_seconds == 300' <<<"$body"
        # Armed, the agent keeps running and answering until the stop its
        # supervisor sends arrives.
        sleep 1
        curl -sf --max-time "$HTTP_TIMEOUT" "${BASE_URL}/healthz" >/dev/null
        api_get '/api/v1/audit/logs' | jq -e '
            [.entries[] | select(.action == "agent_stopped"
                and (.detail | contains("stopped by local: bats agent stop")))]
            | length >= 1' >/dev/null || {
            echo "no agent_stopped entry in the audit log" >&2
            return 1
        }
        kill -TERM -- "-${sid}" 2>/dev/null || kill -TERM "$sid"
    fi

    _session_gone "$sid" || {
        echo "the agent's session outlived the stop" >&2
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }
    grep -q "agent stopped" "$AGENT_LOG_FILE"
    _link_clean || {
        echo "programs left on ${EBPF_VETH_HOST} after a stop under on_exit: detach:" >&2
        bpftool net show dev "${EBPF_VETH_HOST}" >&2
        return 1
    }
    # The broker is the host's, not the agent's: it outlives the agent.
    kill -0 "$(_warden_pid)"
}

@test "the run record names the stop a command, by local, with its reason" {
    [ -f "$RUN_RECORD" ] || {
        echo "no run record at ${RUN_RECORD}" >&2
        return 1
    }
    cat "$RUN_RECORD"
    jq -e '.ended.how == "command"
        and .ended.requested_by == "local"
        and .ended.reason == "bats agent stop"' "$RUN_RECORD"
}

@test "under a systemd unit the stop ends the agent with status 79 and the next start reads it as commanded" {
    command -v systemd-run >/dev/null 2>&1 ||
        env_skip "systemd-run not installed - cannot run the agent under a unit"
    # The datapath lane's floor guest boots the suites as its init, so
    # systemd-run is installed but has no manager to ask.
    [ -d /run/systemd/system ] ||
        env_skip "systemd is not PID 1 here - cannot run the agent under a unit"
    local sock="/tmp/ebpfsentinel-warden-${EBPF_VETH_HOST:-local}.sock"
    [ -S "$sock" ] || {
        echo "the warden's socket is gone after the agent's stop: ${sock}" >&2
        return 1
    }
    kill -0 "$(_warden_pid)"

    # The unit the package ships gives the agent the same tmpfs on
    # /sys/fs/bpf; the warden the stopped agent loaded through serves this
    # start too.
    systemctl reset-failed "$UNIT" 2>/dev/null || true
    systemd-run --unit="$UNIT" --collect \
        -p TemporaryFileSystem=/sys/fs/bpf:mode=1777 \
        --setenv=EBPF_PROGRAM_DIR=/tmp/ebpfsentinel-ebpf-staged \
        --setenv=EBPFSENTINEL_BPFFS=/sys/fs/bpf/ebpfsentinel \
        --setenv=EBPFSENTINEL_WARDEN_SOCK="$sock" \
        /tmp/ebpfsentinel-agent-staged --config "$PREPARED_CONFIG"
    wait_for_agent >/dev/null
    local waited=0
    until journalctl -u "$UNIT" --no-pager 2>/dev/null | grep -q "agent ready, waiting for shutdown signal"; do
        [ "$waited" -lt 60 ] || break
        sleep 1
        waited=$((waited + 1))
    done
    journalctl -u "$UNIT" --no-pager | grep -q "the previous run was stopped through the stop command"
    ! journalctl -u "$UNIT" --no-pager | grep -q "the previous run was ended by a signal"
    [ "$(_programs_on_link)" -gt 0 ]

    local body
    body="$(api_post /api/v1/agent/stop '{"reason":"bats unit stop"}')"
    _load_http_status
    echo "stop answered ${HTTP_STATUS}: ${body}"
    [ "$HTTP_STATUS" = "202" ]
    jq -e '.status == "stopping" and .exit_code == 79' <<<"$body"

    # The unit is collected once it ends, so its exit status is read off the
    # journal rather than off the unit.
    waited=0
    until journalctl -u "$UNIT" --no-pager | grep -q "Main process exited"; do
        [ "$waited" -lt 30 ] || break
        sleep 1
        waited=$((waited + 1))
    done
    journalctl -u "$UNIT" --no-pager | grep -q "Main process exited, code=exited, status=79"
    ! systemctl is-active -q "$UNIT"
    jq -e '.ended.how == "command" and .ended.reason == "bats unit stop"' "$RUN_RECORD"
    _link_clean || {
        echo "programs left on ${EBPF_VETH_HOST} after a stop under a unit:" >&2
        bpftool net show dev "${EBPF_VETH_HOST}" >&2
        bpftool link show >&2
        return 1
    }
    kill -0 "$(_warden_pid)"
}
