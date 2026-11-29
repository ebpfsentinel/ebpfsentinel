#!/usr/bin/env bash
# helpers.bash - Common helper functions for BATS integration tests

HELPERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Project root detection (must run before sourcing constants.bash) ──
find_project_root() {
    local dir="${BATS_TEST_DIRNAME:-$(pwd)}"
    while [ "$dir" != "/" ]; do
        if [ -f "$dir/Cargo.toml" ] && [ -d "$dir/crates" ]; then
            echo "$dir"
            return 0
        fi
        dir="$(dirname "$dir")"
    done
    echo "$(pwd)"
}

PROJECT_ROOT="${PROJECT_ROOT:-$(find_project_root)}"
export PROJECT_ROOT

# Source dependencies (constants.bash uses PROJECT_ROOT for AGENT_BIN)
source "${HELPERS_DIR}/constants.bash"
source "${HELPERS_DIR}/retry.bash"
source "${HELPERS_DIR}/assertions.bash"
source "${HELPERS_DIR}/alert_helpers.bash"
source "${HELPERS_DIR}/skip_policy.bash"

# ── Tool guard ────────────────────────────────────────────────────

# require_tool <command>
# Skip the current test when a needed CLI is absent, and fail it on a strict
# lane, which provisions every tool its suites name. Defined here on the
# base helper so plain (non-eBPF) suites get it too; ebpf_helpers.bash and
# the 2-VM vm_helpers.bash override this with lane-specific variants when
# they are loaded on top.
require_tool() {
    local tool="${1:?usage: require_tool <command>}"
    if ! command -v "$tool" &>/dev/null; then
        soft_skip "${tool} not installed"
    fi
}

# ── Port cleanup ──────────────────────────────────────────────────

# _kill_port_holders <port1> [port2] ...
# Kill any ebpfsentinel-agent processes listening on the given ports.
_kill_port_holders() {
    for port in "$@"; do
        local pids
        pids="$(ss -tlnp 2>/dev/null | grep ":${port} " | \
            sed -n 's/.*pid=\([0-9]*\).*/\1/p' | sort -u)"
        for pid in $pids; do
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done
    done
    # Brief pause for ports to release
    if ss -tlnp 2>/dev/null | grep -qE ":($(echo "$@" | tr ' ' '|')) "; then
        sleep 0.5
    fi
}

# ── Agent lifecycle ────────────────────────────────────────────────

# archive_agent_log [label]
# Copies the current agent log (and its warden sidecar) into
# TEST_ARTIFACT_DIR, whatever the outcome of the test that produced it.
#
# Called on every stop and before every start, because start truncates the
# log: a suite that dies between the two would otherwise take its evidence
# with it. The size of what was archived is remembered next to the log so a
# stop followed by a start does not file the same bytes twice.
archive_agent_log() {
    local label="${1:-}"
    [ -s "$AGENT_LOG_FILE" ] || return 0

    local size marker
    size="$(wc -c <"$AGENT_LOG_FILE" 2>/dev/null || echo 0)"
    marker="${AGENT_LOG_FILE}.archived"
    [ "$(cat "$marker" 2>/dev/null || echo -1)" = "$size" ] && return 0

    local suite="manual"
    if [ -n "${BATS_TEST_FILENAME:-}" ]; then
        suite="$(basename "$BATS_TEST_FILENAME" .bats)"
    fi
    local dir="${TEST_ARTIFACT_DIR}/${suite}"
    mkdir -p "$dir" 2>/dev/null || return 0

    local n=1
    while [ -e "${dir}/agent-${n}.log" ]; do
        n=$((n + 1))
    done
    local dest="${dir}/agent-${n}.log"
    [ -n "$label" ] && dest="${dir}/agent-${n}-${label}.log"

    cp "$AGENT_LOG_FILE" "$dest" 2>/dev/null || return 0
    [ -s "${AGENT_LOG_FILE}.warden" ] &&
        cp "${AGENT_LOG_FILE}.warden" "${dest%.log}.warden.log" 2>/dev/null
    echo "$size" >"$marker" 2>/dev/null || true
    return 0
}

# assert_config_loaded <config_file> [pid]
# Verifies the agent answering on the API port parsed the config file it was
# handed, and - when a pid is given - that it is still the process this call
# started.
#
# Two failures look identical from the outside and both leave a suite green
# while it measures built-in defaults: a fixture the agent refused (it exits
# before logging anything, and a stale agent from an earlier suite keeps
# answering on the same port), and a helper that started the agent without the
# fixture at all. The startup line carries the path the agent actually parsed,
# so it settles both. The pid is optional because the eBPF lane launches
# through setsid and a staged binary, where $! is not reliably the agent.
assert_config_loaded() {
    local config_file="${1:?usage: assert_config_loaded <config_file> [pid]}"
    local pid="${2:-}"

    # Written before the listener binds, so a healthy agent has emitted it
    # already; the retry only covers the writer's buffer.
    local attempt=0
    local found=false
    while [ "$attempt" -lt 10 ]; do
        if grep -F -- "$config_file" "$AGENT_LOG_FILE" 2>/dev/null |
            grep -q "eBPFsentinel agent starting"; then
            found=true
            break
        fi
        sleep 0.2
        attempt=$((attempt + 1))
    done

    if [ "$found" != true ]; then
        echo "Agent never reported loading ${config_file}; it is not running this fixture. Log tail:" >&2
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    fi

    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        echo "Agent ${pid} is gone yet the port still answers - a stale agent is serving this suite." >&2
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    fi

    return 0
}

# start_agent <config_file> [extra_args...]
# Starts the agent in the background with the given config.
# Sets AGENT_PID and writes to AGENT_PID_FILE.
# prepare_full_config <out> - write config-full.yaml with its data directory
# filled in, and the files it names outside the configuration created there:
# the BGP peer password is read at load even with announcement off, and an
# unreadable file refuses the whole configuration.
prepare_full_config() {
    local out="$1"
    sed "s|__DATA_DIR__|${DATA_DIR}|g" \
        "${FIXTURE_DIR}/config-full.yaml" > "$out"
    ( umask 077; printf 'it-peer-md5-secret\n' > "${DATA_DIR}/bgp-it-peer.secret" )
}

start_agent() {
    local config_file="${1:?usage: start_agent <config_file> [extra_args...]}"
    shift

    # Kill stale agent if PID file exists
    stop_agent 2>/dev/null || true

    # The redirection below truncates the log, so anything a previous run
    # left is preserved first.
    archive_agent_log "pre-start"

    # Kill any process still listening on our ports (catches stale agents from previous runs)
    _kill_port_holders "${AGENT_HTTP_PORT}" "${AGENT_GRPC_PORT}"

    # Wait for ports to be fully freed
    local port_wait=0
    while { ss -tlnp 2>/dev/null | grep -qE ":(${AGENT_HTTP_PORT}|${AGENT_GRPC_PORT}) "; } && [ "$port_wait" -lt 10 ]; do
        sleep 0.3
        port_wait=$((port_wait + 1))
    done

    # Ensure data directory exists
    mkdir -p "$DATA_DIR"

    # Config must not be world-readable (agent enforces strict permissions)
    chmod 640 "$config_file"

    "$AGENT_BIN" --config "$config_file" "$@" \
        >"$AGENT_LOG_FILE" 2>&1 &
    AGENT_PID=$!
    echo "$AGENT_PID" > "$AGENT_PID_FILE"

    # Brief pause then verify the process is still alive (catches immediate exit)
    sleep 0.3
    if ! kill -0 "$AGENT_PID" 2>/dev/null; then
        echo "Agent process exited immediately. Log tail:" >&2
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    fi

    # Wait for agent to be healthy (suppress curl body output)
    wait_for_agent >/dev/null || {
        echo "Agent failed to start. Log tail:" >&2
        tail -20 "$AGENT_LOG_FILE" >&2
        return 1
    }

    assert_config_loaded "$config_file" "$AGENT_PID"
}

# start_agent_expect_fail <config_file> [extra_args...]
# Starts the agent and expects it to exit with non-zero.
start_agent_expect_fail() {
    local config_file="${1:?usage: start_agent_expect_fail <config_file>}"
    shift

    stop_agent 2>/dev/null || true
    mkdir -p "$DATA_DIR"

    "$AGENT_BIN" --config "$config_file" "$@" \
        >"$AGENT_LOG_FILE" 2>&1
    local exit_code=$?
    return $exit_code
}

# stop_agent
# Gracefully stops the agent via SIGTERM, falls back to SIGKILL.
stop_agent() {
    local pid=""

    if [ -f "$AGENT_PID_FILE" ]; then
        pid="$(cat "$AGENT_PID_FILE" 2>/dev/null)"
    elif [ -n "${AGENT_PID:-}" ]; then
        pid="$AGENT_PID"
    fi

    if [ -z "$pid" ]; then
        archive_agent_log
        return 0
    fi

    # Check if process is still alive
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$AGENT_PID_FILE"
        archive_agent_log
        return 0
    fi

    # Graceful SIGTERM. The agent is a setsid session leader (pid == pgid), so
    # signal the whole process group: when started via the BPF-token launcher
    # the real agent runs as a child in that group, and killing only the leader
    # would orphan it. Fall back to the bare pid if group signalling is refused.
    kill -TERM -"$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null

    # Wait for shutdown
    local waited=0
    while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$AGENT_STOP_TIMEOUT" ]; do
        sleep 0.5
        waited=$((waited + 1))
    done

    # Fallback SIGKILL if still alive
    if kill -0 "$pid" 2>/dev/null; then
        kill -KILL -"$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null
        sleep 0.5
    fi

    rm -f "$AGENT_PID_FILE"
    unset AGENT_PID
    archive_agent_log
}

# wait_for_agent [url] [max_attempts]
# Polls the healthz endpoint until 200 or timeout.
wait_for_agent() {
    local url="${1:-${BASE_URL}/healthz}"
    local max="${2:-${RETRY_MAX_ATTEMPTS}}"

    retry "$max" curl -sf --max-time "$HTTP_TIMEOUT" "$url"
}

# wait_for_agent_tls [url] [ca_cert] [max_attempts]
wait_for_agent_tls() {
    local url="${1:-${TLS_URL}/healthz}"
    local ca_cert="${2:-${CERT_DIR}/ca.pem}"
    local max="${3:-${RETRY_MAX_ATTEMPTS}}"

    retry "$max" curl -sf --max-time "$HTTP_TIMEOUT" --cacert "$ca_cert" "$url"
}

# ── HTTP helpers ───────────────────────────────────────────────────
#
# NOTE: When calling api_get/api_post/api_delete/api_patch inside command
# substitution (e.g. body="$(api_get /path)"), HTTP_STATUS is set inside a
# subshell and lost.  Each function persists the status to $_HTTP_STATUS_FILE.
# Call _load_http_status after the substitution to recover it.

# _load_http_status - recover HTTP_STATUS lost in command substitution
_load_http_status() {
    HTTP_STATUS="$(cat "$_HTTP_STATUS_FILE" 2>/dev/null)"
}

# api_get <path> [extra_curl_args...]
# Returns the response body. HTTP status is stored in $HTTP_STATUS.
# scrape_metrics [url] - the exposition, waiting out the scrape limit.
# The agent answers at most ten scrapes at once and one every two seconds
# after that, per address, so a suite polling a counter once a second runs
# into 429 after ten reads; a 429 here waits and asks again, any other
# error fails.
scrape_metrics() {
    local url="${1:-${BASE_URL}/metrics}" i out code
    for i in $(seq 1 10); do
        out="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' "$url")" || return 1
        code="${out##*$'\n'}"
        case "$code" in
            200) printf '%s\n' "${out%$'\n'*}"; return 0 ;;
            429) sleep 2 ;;
            *) return 1 ;;
        esac
    done
    return 1
}

api_get() {
    local path="${1:?usage: api_get <path>}"
    shift
    local url="${BASE_URL}${path}"

    local response
    response="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' "$@" "$url")"
    HTTP_STATUS="$(echo "$response" | tail -1)"
    echo "$HTTP_STATUS" > "$_HTTP_STATUS_FILE"
    echo "$response" | sed '$d'
}

# api_post <path> <json_body> [extra_curl_args...]
api_post() {
    local path="${1:?usage: api_post <path> <json_body>}"
    local body="${2:?usage: api_post <path> <json_body>}"
    shift 2
    local url="${BASE_URL}${path}"

    local response
    response="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' \
        -H 'Content-Type: application/json' -d "$body" "$@" "$url")"
    HTTP_STATUS="$(echo "$response" | tail -1)"
    echo "$HTTP_STATUS" > "$_HTTP_STATUS_FILE"
    echo "$response" | sed '$d'
}

# api_delete <path> [extra_curl_args...]
api_delete() {
    local path="${1:?usage: api_delete <path>}"
    shift
    local url="${BASE_URL}${path}"

    local response
    response="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' -X DELETE "$@" "$url")"
    HTTP_STATUS="$(echo "$response" | tail -1)"
    echo "$HTTP_STATUS" > "$_HTTP_STATUS_FILE"
    echo "$response" | sed '$d'
}

# api_put <path> <json_body> [extra_curl_args...]
api_put() {
    local path="${1:?usage: api_put <path> <json_body>}"
    local body="${2:?usage: api_put <path> <json_body>}"
    shift 2
    local url="${BASE_URL}${path}"

    local response
    response="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' \
        -H 'Content-Type: application/json' -X PUT -d "$body" "$@" "$url")"
    HTTP_STATUS="$(echo "$response" | tail -1)"
    echo "$HTTP_STATUS" > "$_HTTP_STATUS_FILE"
    echo "$response" | sed '$d'
}

# api_patch <path> <json_body> [extra_curl_args...]
api_patch() {
    local path="${1:?usage: api_patch <path> <json_body>}"
    local body="${2:?usage: api_patch <path> <json_body>}"
    shift 2
    local url="${BASE_URL}${path}"

    local response
    response="$(curl -s --max-time "$HTTP_TIMEOUT" -w '\n%{http_code}' \
        -H 'Content-Type: application/json' -X PATCH -d "$body" "$@" "$url")"
    HTTP_STATUS="$(echo "$response" | tail -1)"
    echo "$HTTP_STATUS" > "$_HTTP_STATUS_FILE"
    echo "$response" | sed '$d'
}

# api_status <path> [extra_curl_args...]
# Returns only the HTTP status code.
api_status() {
    local path="${1:?usage: api_status <path>}"
    shift
    local url="${BASE_URL}${path}"

    curl -s -o /dev/null --max-time "$HTTP_TIMEOUT" -w '%{http_code}' "$@" "$url"
}

# ── Auth helpers ───────────────────────────────────────────────────

# auth_header <token_file>
# Returns: -H "Authorization: Bearer <token>"
auth_header() {
    local token_file="${1:?usage: auth_header <token_file>}"
    local token
    token="$(cat "$token_file" 2>/dev/null)"
    echo "-H" "Authorization: Bearer ${token}"
}

# ── Container image staging ────────────────────────────────────────
# Dockerfile.agent COPYs ebpf-out/ into the image, so the objects have to be
# staged there before any build. Where they come from depends on how the tree
# was built: the workspace target dir, the per-crate dirs xtask writes, or - on
# a VM that received them from sync-to-agent-vm.sh - the deployed object dir.
#
# Try all three, newest wins, and fail loudly when none of them yields
# anything. The previous version swallowed a miss with `|| true`, which left
# whatever ebpf-out/ happened to contain from an earlier build: the image then
# runs a datapath months older than the code under test and every assertion
# still passes. A silently stale datapath is the exact failure this harness
# exists to catch.
stage_ebpf_objects() {
    local root="${1:-$PROJECT_ROOT}"
    local out="${root}/ebpf-out"
    local src staged=0

    # Clear first, so an object for a program that no longer exists cannot
    # survive into the image. Guarded on the literal suffix: `root` is caller
    # supplied and this is an rm -rf.
    case "$out" in
        */ebpf-out) rm -rf "${out:?}" ;;
        *) echo "# ERROR: refusing to clear unexpected path ${out}" >&3; return 1 ;;
    esac

    mkdir -p "$out"
    for src in "${root}/target/bpfel-unknown-none/release" \
               "${root}/crates/ebpf-programs/"*/target/bpfel-unknown-none/release \
               /usr/local/lib/ebpfsentinel; do
        [ -d "$src" ] || continue
        while IFS= read -r obj; do
            cp -u "$obj" "$out/" 2>/dev/null && staged=$((staged + 1))
        done < <(find "$src" -maxdepth 1 -type f \
                   ! -name '*.d' ! -name '*.fingerprint' ! -name '.cargo*')
    done

    if [ "$staged" -eq 0 ]; then
        echo "# ERROR: no eBPF objects found to stage into ${out}" >&3
        echo "#        looked in target/bpfel-unknown-none/release," >&3
        echo "#        crates/ebpf-programs/*/target/..., /usr/local/lib/ebpfsentinel" >&3
        echo "#        Run 'cargo xtask ebpf-build' or sync-to-agent-vm.sh --ebpf." >&3
        return 1
    fi
    echo "# Staged ${staged} eBPF objects into ebpf-out/" >&3
    return 0
}

# Give back the disk Docker residue takes, so a suite that needs room to stand
# a cluster up is not defeated by the one that ran before it. No suite builds
# an image in the VM any more (scripts/push-docker-image.sh builds on the host
# and loads the result), but a load that replaces a tag leaves the old layers
# dangling, and a build cache from an older checkout can still be there: a few
# gigabytes nothing references, on a VM with a 31G rootfs, and a rootfs over ninety
# percent full does not announce itself - kubelet refuses to place a pod under
# disk pressure, so minikube waits out its timeout on an apiserver that never
# appears and the suite reads that as a host with no Kubernetes on it. Only the
# cache and the dangling layers go; a tagged image is either the agent under
# test or a base somebody would have to pull again over the network.
reclaim_docker_residue() {
    local free_kb required_kb=6291456

    command -v docker &>/dev/null || return 0
    free_kb="$(df -Pk / | awk 'NR==2 {print $4}')"
    [ -n "$free_kb" ] || return 0
    [ "$free_kb" -ge "$required_kb" ] && return 0

    echo "# Only $((free_kb / 1024))M free on / - reclaiming Docker build residue" >&3
    docker builder prune -af &>/dev/null || true
    docker image prune -f &>/dev/null || true
    echo "# $(df -Ph / | awk 'NR==2 {print $4}') free on / after reclaim" >&3
}

# ── Cleanup helper ─────────────────────────────────────────────────

cleanup_test_env() {
    stop_agent 2>/dev/null || true
    rm -rf "$DATA_DIR"
}

# ── 2-VM mode override ────────────────────────────────────────────────
# When EBPF_2VM_MODE=true, source vm_helpers.bash which overrides
# start_agent/stop_agent to run the agent on the agent VM via SSH.
if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
    source "${HELPERS_DIR}/vm_helpers.bash"
else
    # Local lane: the suite runs on the agent host itself. Supply local
    # equivalents of the remote-drive helpers, otherwise every
    # `_agent_ssh_sudo ... || true` in the fleet is a silent no-op.
    source "${HELPERS_DIR}/local_lane.bash"
fi
