#!/usr/bin/env bash
# ebpf_helpers.bash - Shared helpers for eBPF scenario tests (suites 11-15, 18-23)
#
# Agent launch strategy:
#   1. Local binary + local eBPF programs (cargo xtask ebpf-build)
#   2. Fallback: docker run with ebpfsentinel:latest (--network host --privileged)
#
# Provides:
#   - Skip guards (root, kernel version, tool availability)
#   - Network namespace / veth pair creation and teardown
#   - Packet generation wrappers (TCP, UDP, ICMP, SYN flood, iperf3)
#   - Config template preparation
#   - Alert / metrics polling helpers

EBPF_HELPERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source core helpers if not already loaded. Guard on a helper *function*,
# not on PROJECT_ROOT: that variable is exported and leaks into a later
# suite's bats subshell from an earlier suite's setup_file, but functions do
# not cross subshells - so keying off the variable would skip sourcing while
# api_get/assert_* are actually absent.
if ! declare -F api_get >/dev/null 2>&1; then
    source "${EBPF_HELPERS_DIR}/helpers.bash"
fi

# ── Constants ────────────────────────────────────────────────────────

# Scapy lives in a dedicated venv on the attacker VM (the system python
# has no scapy - see setup-attacker.sh). Resolve the interpreter once so
# every suite drives scapy through the venv and stops silently skipping;
# fall back to the bare interpreter only where the venv is absent.
EBPF_SCAPY_PY="${EBPF_SCAPY_PY:-/opt/scapy-venv/bin/python3}"
[ -x "$EBPF_SCAPY_PY" ] || EBPF_SCAPY_PY="python3"

EBPF_TEST_NS="${EBPF_TEST_NS:-ebpf-test-ns}"
EBPF_VETH_HOST="${EBPF_VETH_HOST:-veth-ebpf0}"
EBPF_VETH_NS="${EBPF_VETH_NS:-veth-ebpf1}"
EBPF_HOST_IP="${EBPF_HOST_IP:-10.200.0.1}"
EBPF_NS_IP="${EBPF_NS_IP:-10.200.0.2}"
EBPF_SUBNET="${EBPF_SUBNET:-24}"

# The agent build the datapath suites drive, its warden and its eBPF objects.
# Each defaults to the community build under target/; a lane that runs the
# same suites against another build of the agent names that build's files
# here and changes nothing else. See tests/integration/README.md.
EBPFSENTINEL_AGENT_BIN="${EBPFSENTINEL_AGENT_BIN:-${PROJECT_ROOT}/target/release/ebpfsentinel-agent}"
EBPFSENTINEL_WARDEN_BIN="${EBPFSENTINEL_WARDEN_BIN:-$(dirname "$EBPFSENTINEL_AGENT_BIN")/warden}"
EBPFSENTINEL_EBPF_DIR="${EBPFSENTINEL_EBPF_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}"
# A YAML file appended to every configuration prepare_ebpf_config writes, with
# the same placeholders substituted: the keys a build reads beyond the
# community ones (its licence, a block it arms). Empty by default.
EBPFSENTINEL_CONFIG_OVERLAY="${EBPFSENTINEL_CONFIG_OVERLAY:-}"
# An executable stop_ebpf_agent runs, with the agent's API base URL as its
# argument, before it signals the agent: the way a build that refuses signals
# is asked to stop. Empty by default.
EBPFSENTINEL_AGENT_STOP_HOOK="${EBPFSENTINEL_AGENT_STOP_HOOK:-}"

# Docker image for fallback agent launch
EBPF_DOCKER_IMAGE="${EBPF_DOCKER_IMAGE:-ebpfsentinel:latest}"

# Container name used when running via Docker
EBPF_DOCKER_CONTAINER="ebpfsentinel-test-$$"

# Tracks whether the agent was started via Docker (for stop_ebpf_agent)
EBPF_AGENT_VIA_DOCKER="false"

# ── Skip guards ──────────────────────────────────────────────────────

# require_root - skip test/suite if not running as root. A lane that runs
# its suites under sudo claims `root`, so there the skip is a failure.
require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        lane_skip root "requires root privileges"
    fi
}

# require_kernel <major> <minor> - skip if kernel is older than given version
# (a failure on a strict lane, whose kernel is chosen to meet the floor).
# In 2-VM / 3-VM mode the suite runs on the traffic-generating attacker VM, but
# the eBPF programs load on the agent VM - so the kernel floor must be checked
# against the agent's kernel, not the local one.
require_kernel() {
    local req_major="${1:-5}"
    local req_minor="${2:-17}"
    local kernel_str
    if { [ "${EBPF_2VM_MODE:-false}" = "true" ] || [ "${EBPF_3VM_MODE:-false}" = "true" ]; } \
       && [ -n "${AGENT_SSH_CMD:-}" ]; then
        kernel_str="$(${AGENT_SSH_CMD} 'uname -r' 2>/dev/null)" || kernel_str="$(uname -r)"
        [ -n "$kernel_str" ] || kernel_str="$(uname -r)"
    else
        kernel_str="$(uname -r)"
    fi
    local kernel_major kernel_minor
    kernel_major="$(echo "$kernel_str" | cut -d. -f1)"
    kernel_minor="$(echo "$kernel_str" | cut -d. -f2)"
    if [ "$kernel_major" -lt "$req_major" ] || \
       { [ "$kernel_major" -eq "$req_major" ] && [ "$kernel_minor" -lt "$req_minor" ]; }; then
        soft_skip "agent kernel $kernel_str < ${req_major}.${req_minor}"
    fi
}

# require_tool <command> - skip if command is not in PATH (fail when strict)
require_tool() {
    local tool="${1:?usage: require_tool <command>}"
    if ! command -v "$tool" &>/dev/null; then
        soft_skip "${tool} not installed"
    fi
}

# _has_local_ebpf - returns 0 if local binary + eBPF programs exist
_has_local_ebpf() {
    local ebpf_dir="${EBPFSENTINEL_EBPF_DIR}"
    [ -x "${EBPFSENTINEL_AGENT_BIN}" ] && \
    [ -d "$ebpf_dir" ] && \
    [ -f "${ebpf_dir}/xdp-firewall" ]
}

# _has_docker_image - returns 0 if Docker image is available
_has_docker_image() {
    command -v docker &>/dev/null && \
    docker image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -qF "$EBPF_DOCKER_IMAGE"
}

# require_ebpf_env - skip if neither local eBPF nor Docker image available.
# A soft skip: the datapath and VM lanes build the objects before they run, so
# under strict skips their absence there is a broken build step, not a host
# without the capability.
require_ebpf_env() {
    if _has_local_ebpf; then
        return 0
    fi
    if _has_docker_image; then
        return 0
    fi
    soft_skip "no eBPF environment (no local build, no Docker image '${EBPF_DOCKER_IMAGE}')"
}

# ── Network namespace / veth pair management ─────────────────────────

# create_test_netns - creates a veth pair with one end in a network namespace
#   Host side: $EBPF_VETH_HOST  with $EBPF_HOST_IP/$EBPF_SUBNET
#   NS side:   $EBPF_VETH_NS    with $EBPF_NS_IP/$EBPF_SUBNET   inside $EBPF_TEST_NS
create_test_netns() {
    # Clean up any leftover state
    destroy_test_netns 2>/dev/null || true

    # Create namespace
    ip netns add "$EBPF_TEST_NS"

    # Create veth pair
    ip link add "$EBPF_VETH_HOST" type veth peer name "$EBPF_VETH_NS"

    # Move peer into namespace
    ip link set "$EBPF_VETH_NS" netns "$EBPF_TEST_NS"

    # Configure host side
    ip addr add "${EBPF_HOST_IP}/${EBPF_SUBNET}" dev "$EBPF_VETH_HOST"
    ip link set "$EBPF_VETH_HOST" up

    # Configure namespace side
    ip netns exec "$EBPF_TEST_NS" ip addr add "${EBPF_NS_IP}/${EBPF_SUBNET}" dev "$EBPF_VETH_NS"
    ip netns exec "$EBPF_TEST_NS" ip link set "$EBPF_VETH_NS" up
    ip netns exec "$EBPF_TEST_NS" ip link set lo up

    # A veth offloads the transmit checksum: a datagram sent from the
    # namespace leaves with only the pseudo-header sum in its checksum field,
    # to be finished by a device that never comes. A frame the balancer
    # rewrites and redirects in XDP keeps that partial field and is dropped
    # by the backend as a bad checksum. A physical NIC finishes the sum before
    # the wire, so the namespace computes it in software the same way.
    ip netns exec "$EBPF_TEST_NS" ethtool -K "$EBPF_VETH_NS" tx off >/dev/null 2>&1 \
        || echo "# ethtool could not turn off transmit checksum offload on ${EBPF_VETH_NS}" >&2

    # Attach a pass-through XDP program on the namespace-side veth. The kernel
    # only arms a veth's receive-side XDP path - and therefore only delivers
    # XDP_TX'd frames sent from the host side - when that end carries a native
    # XDP program. The agent forges ARP replies (VIP announcer) and TCP RSTs
    # (firewall reject) and XDP_TX's them back out the host veth; without this
    # the reflections are silently dropped before reaching the namespace. A
    # physical NIC needs no such helper, so this is test-only. Best effort:
    # suites that never trigger XDP_TX are unaffected if the object is absent.
    local xdp_pass_obj="${EBPF_PROGRAM_DIR:-${PROJECT_ROOT}/target/bpfel-unknown-none/release}/xdp-pass"
    if [ -f "$xdp_pass_obj" ]; then
        ip netns exec "$EBPF_TEST_NS" \
            ip link set dev "$EBPF_VETH_NS" xdpdrv obj "$xdp_pass_obj" sec xdp.frags 2>/dev/null \
        || ip netns exec "$EBPF_TEST_NS" \
            ip link set dev "$EBPF_VETH_NS" xdp obj "$xdp_pass_obj" sec xdp.frags 2>/dev/null \
        || true
    fi

    # Wait for interfaces to be fully up
    sleep 0.5
}

# destroy_test_netns - tear down namespace and veth pair
destroy_test_netns() {
    ip netns del "$EBPF_TEST_NS" 2>/dev/null || true
    _release_buried_netns_mount "/run/netns/${EBPF_TEST_NS}"
    ip link delete "$EBPF_VETH_HOST" 2>/dev/null || true
}

# _release_buried_netns_mount <file> - free a namespace file `ip netns del`
# could not reach.
#
# A process holding another mount namespace while /run/netns lost its shared
# propagation (an `lxc-execute` on the node's own root does that) can leave
# the namespace mounted on the file underneath a second bind of /run/netns.
# The path then resolves to the upper bind, `umount` reports nothing mounted,
# the file cannot be unlinked, and the next `ip netns add` fails with "File
# exists". The upper bind is lifted only when no namespace is mounted on it,
# so no other named namespace is lost, and `ip netns add` lays it again.
_release_buried_netns_mount() {
    local file="$1"
    [ -e "$file" ] || return 0
    umount -l "$file" 2>/dev/null || true
    rm -f "$file" 2>/dev/null || true
    [ -e "$file" ] || return 0
    local top
    top="$(awk '$5 == "/run/netns" { id = $1 } END { print id }' /proc/self/mountinfo)"
    [ -n "$top" ] || return 0
    if awk -v p="$top" '$2 == p { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        return 0
    fi
    umount -l /run/netns 2>/dev/null || true
    umount -l "$file" 2>/dev/null || true
    rm -f "$file" 2>/dev/null || true
}

# ── Packet generation helpers ────────────────────────────────────────

# send_tcp_from_ns <dst_ip> <dst_port> [data] [timeout_secs]
send_tcp_from_ns() {
    local dst="${1:?usage: send_tcp_from_ns <dst_ip> <dst_port>}"
    local port="${2:?usage: send_tcp_from_ns <dst_ip> <dst_port>}"
    local data="${3:-TESTDATA}"
    local timeout="${4:-2}"

    echo "$data" | ip netns exec "$EBPF_TEST_NS" \
        timeout "$timeout" ncat -w "$timeout" "$dst" "$port" 2>/dev/null || true
}

# start_ns_tcp_listener <port> [duration_secs]
# Binds a TCP listener on $EBPF_NS_IP inside $EBPF_TEST_NS and prints its pid.
#
# The host side of the veth shares the box's port space, so a listener there
# collides with whatever the host already runs - sshd on 22 being the case that
# turns a threshold assertion into a measurement of sshd's banner behaviour.
# The namespace has its own port space and no daemons, so the port is always
# free. Traffic to it leaves the host through $EBPF_VETH_HOST, which the agent
# inspects on egress when `ids.inspect_egress` is set in the fixture.
start_ns_tcp_listener() {
    local port="${1:?usage: start_ns_tcp_listener <port> [duration_secs]}"
    local duration="${2:-15}"

    ip netns exec "$EBPF_TEST_NS" \
        timeout "$duration" ncat -l "$EBPF_NS_IP" "$port" -k >/dev/null 2>&1 &
    local pid=$!

    # Give ncat time to bind before the first probe, otherwise the connection
    # is refused and the payload never crosses the veth.
    local attempt=0
    while [ "$attempt" -lt 25 ]; do
        if ip netns exec "$EBPF_TEST_NS" ss -tlnH "sport = :${port}" 2>/dev/null \
            | grep -q .; then
            break
        fi
        sleep 0.1
        attempt=$((attempt + 1))
    done

    echo "$pid"
}

# send_tcp_to_ns <dst_port> [data] [timeout_secs]
# Drives a TCP connection from the host toward $EBPF_NS_IP, the mirror image of
# send_tcp_from_ns. Packets carry the tested destination port on the egress side
# of $EBPF_VETH_HOST.
send_tcp_to_ns() {
    local port="${1:?usage: send_tcp_to_ns <dst_port>}"
    local data="${2:-TESTDATA}"
    local timeout="${3:-2}"

    echo "$data" | timeout "$timeout" \
        ncat -w "$timeout" "$EBPF_NS_IP" "$port" 2>/dev/null || true
}

# send_udp_from_ns <dst_ip> <dst_port> [data] [timeout_secs]
send_udp_from_ns() {
    local dst="${1:?usage: send_udp_from_ns <dst_ip> <dst_port>}"
    local port="${2:?usage: send_udp_from_ns <dst_ip> <dst_port>}"
    local data="${3:-TESTDATA}"
    local timeout="${4:-2}"

    echo "$data" | ip netns exec "$EBPF_TEST_NS" \
        timeout "$timeout" ncat -u -w "$timeout" "$dst" "$port" 2>/dev/null || true
}

# send_icmp_from_ns <dst_ip> [count] [timeout_secs]
send_icmp_from_ns() {
    local dst="${1:?usage: send_icmp_from_ns <dst_ip>}"
    local count="${2:-3}"
    local timeout="${3:-5}"

    ip netns exec "$EBPF_TEST_NS" \
        ping -c "$count" -W 1 -i 0.2 "$dst" 2>/dev/null || true
}

# hping3_flood_from_ns <dst_ip> <dst_port> [count] [interval] [flags]
hping3_flood_from_ns() {
    local dst="${1:?usage: hping3_flood_from_ns <dst_ip> <dst_port>}"
    local port="${2:?usage: hping3_flood_from_ns <dst_ip> <dst_port>}"
    local count="${3:-100}"
    local interval="${4:-u1000}"   # microseconds between packets
    local flags="${5:--S}"         # TCP flags: -S, -R, -F, -A

    ip netns exec "$EBPF_TEST_NS" \
        hping3 "$flags" -p "$port" -c "$count" -i "$interval" "$dst" >/dev/null 2>&1 || true
}

# iperf3_from_ns <dst_ip> [duration_secs] [protocol_flag] [extra_args...]
iperf3_from_ns() {
    local dst="${1:?usage: iperf3_from_ns <dst_ip> [duration] [proto_flag]}"
    local duration="${2:-5}"
    local proto="${3:-}"
    shift 3 2>/dev/null || true

    ip netns exec "$EBPF_TEST_NS" \
        iperf3 -c "$dst" -t "$duration" $proto --json "$@" 2>/dev/null
}

# ── Agent lifecycle (eBPF-aware) ─────────────────────────────────────

# start_ebpf_agent <config_file> [extra_args...]
# Tries local binary first, falls back to docker run.
# Set FORCE_DOCKER=true to skip local binary check and always use Docker.
# Sets EBPF_AGENT_VIA_DOCKER so stop_ebpf_agent knows how to clean up.
start_ebpf_agent() {
    local config_file="${1:?usage: start_ebpf_agent <config_file> [extra_args...]}"
    shift

    # Kill stale agent / container
    stop_ebpf_agent 2>/dev/null || true

    # Kill any process still listening on our ports
    _kill_port_holders "${AGENT_HTTP_PORT}" "${AGENT_GRPC_PORT}"

    local port_wait=0
    while { ss -tlnp 2>/dev/null | grep -qE ":(${AGENT_HTTP_PORT}|${AGENT_GRPC_PORT}) "; } && [ "$port_wait" -lt 10 ]; do
        sleep 0.3
        port_wait=$((port_wait + 1))
    done

    mkdir -p "$DATA_DIR"
    : >"${AGENT_LOG_FILE}.warden"

    # Config must not be world-readable (agent enforces strict permissions)
    chmod 640 "$config_file"
    # The agent is never root: started as root it drops to 65534 before its
    # user namespace, so the config it reads and the directory it writes in
    # belong to that id, as they belong to the agent's user on a host.
    chown 65534:65534 "$config_file" 2>/dev/null || true
    chown -R 65534:65534 "$DATA_DIR" 2>/dev/null || true

    # ── Strategy 1: local binary with local eBPF programs ──
    if [ "${FORCE_DOCKER:-false}" != "true" ] && _has_local_ebpf; then
        EBPF_AGENT_VIA_DOCKER="false"
        export AGENT_BIN="${EBPFSENTINEL_AGENT_BIN}"
        export EBPF_PROGRAM_DIR="${EBPFSENTINEL_EBPF_DIR}"
        echo "  [strategy] Using local binary: $AGENT_BIN" >&2

        # eBPF loads EXCLUSIVELY through a BPF token (a user-namespace feature),
        # so the deployment is split: a privileged `warden` broker runs alongside
        # the agent, which self-unshares a user namespace, has the warden delegate
        # a bpffs, and loads its own eBPF - exactly as production (systemd / Docker
        # / K8s) does. Run the agent alone and it cannot reach a warden, so it
        # starts in API-only mode (no eBPF). The agent needs unprivileged user
        # namespaces; enable them in the (root, throwaway) VM.
        local warden="${EBPFSENTINEL_WARDEN_BIN}"
        sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true

        # Launch in a new session via setsid so the processes survive bats tearing
        # down the setup_file process group: a plain backgrounded job started in
        # setup_file() shares bats' process group and gets SIGTERM'd the instant
        # that phase ends, before any test runs. Detaching the session keeps them
        # alive for the whole file. stdin from /dev/null so they never see a
        # controlling-terminal EOF.
        if [ -x "$warden" ]; then
            echo "  [strategy] eBPF via warden broker: $warden" >&2
            # The state directory the agent writes captures in, handed to it
            # by the warden as the chart's init container does. A captures
            # directory another suite created as root is given back too.
            "$warden" prepare-state /var/lib/ebpfsentinel --uid 65534 \
                >>"${AGENT_LOG_FILE}.warden" 2>&1 || true
            [ ! -d /var/lib/ebpfsentinel/captures ] \
                || chown 65534:65534 /var/lib/ebpfsentinel/captures 2>/dev/null || true
            # The agent execs itself inside a child user namespace, where any path
            # component owned by an unmapped uid (e.g. the 0750 /home/<user> build
            # tree) is inaccessible - to both exec and read. Stage the agent binary
            # + eBPF objects under /tmp (world-traversable, root-owned) so the
            # userns agent can reach them. The config already lives under /tmp
            # ($DATA_DIR).
            local staged_agent="/tmp/ebpfsentinel-agent-staged"
            local staged_ebpf="/tmp/ebpfsentinel-ebpf-staged"
            local sock="/tmp/ebpfsentinel-warden-${EBPF_VETH_HOST:-local}.sock"
            install -m755 "$AGENT_BIN" "$staged_agent" 2>/dev/null
            # Emptied rather than topped up: the stage outlives the suite, and
            # `cp -u` kept whatever was there when an object got older or went
            # away, so a suite could pass on a copy of a program the build no
            # longer produces. That is the stale-binary trap, and a suite whose
            # job is to say the objects load has to read this build's objects.
            rm -rf "$staged_ebpf"
            mkdir -p "$staged_ebpf"
            find "$EBPF_PROGRAM_DIR" -maxdepth 1 -type f -exec cp {} "$staged_ebpf/" \; 2>/dev/null || true
            chmod 755 "$staged_ebpf"
            chmod a+r "$staged_ebpf"/* 2>/dev/null || true
            rm -f "$sock"
            # What the warden answers, written from the agent's configuration
            # by the agent binary, as root and before the agent runs, the way
            # the unit, the chart and the compose file do. A suite whose
            # configuration leaves a family off sees the warden refuse it.
            local policy="${sock%.sock}.policy.json"
            rm -f "$policy"
            if ! "$AGENT_BIN" --config "$config_file" warden-policy --output-file "$policy" \
                >>"${AGENT_LOG_FILE}.warden" 2>&1; then
                echo "  [warden] the agent binary could not write the policy" >&2
                return 1
            fi
            # The privileged warden broker (root, init netns). It serves its
            # default uid, 65534, the one the agent drops to.
            # The warden gets its own log: the agent's redirection below
            # truncates $AGENT_LOG_FILE, so anything the warden had already
            # written there would be lost before the first test runs.
            # WARDEN_PID_NS_HOST_PROC puts the broker in the posture the chart
            # and the compose file ship: its own pid namespace, so its /proc
            # holds one process, plus a bind mount of the node's procfs at the
            # named path and EBPFSENTINEL_HOST_PROC pointing there. Everything
            # the scan finds then came through that mount rather than through a
            # shared process list.
            if [ -n "${WARDEN_PID_NS_HOST_PROC:-}" ]; then
                mkdir -p "${WARDEN_PID_NS_HOST_PROC}"
                setsid unshare --pid --fork --mount --propagation private \
                    sh -c "mount --bind /proc '${WARDEN_PID_NS_HOST_PROC}' \
                        && mount -t proc proc /proc \
                        && exec env EBPFSENTINEL_HOST_PROC='${WARDEN_PID_NS_HOST_PROC}' \
                            '$warden' serve '$sock' --policy '$policy'" \
                    </dev/null >>"${AGENT_LOG_FILE}.warden" 2>&1 &
            else
                setsid "$warden" serve "$sock" --policy "$policy" \
                    </dev/null >>"${AGENT_LOG_FILE}.warden" 2>&1 &
            fi
            echo "$!" > "${AGENT_PID_FILE}.warden"
            local _i
            for _i in $(seq 1 100); do [ -S "$sock" ] && break; sleep 0.1; done
            # EBPF_AGENT_LSM_FILE names a file the agent reads in place of
            # /sys/kernel/security/lsm, bound over it in a mount namespace of
            # the agent's own, so a suite can present a host whose security
            # modules leave a given one out without rebooting it.
            #
            # Either way the agent starts in a mount namespace of its own with a
            # tmpfs on /sys/fs/bpf, the one the unit and the compose file give
            # it: the host's bpffs is root's, and the delegated one is mounted
            # on a directory the unprivileged agent creates there.
            if [ -n "${EBPF_AGENT_LSM_FILE:-}" ]; then
                setsid unshare --mount --propagation private sh -c \
                    'mount -t tmpfs -o mode=1777 tmpfs /sys/fs/bpf && mount --bind "$1" /sys/kernel/security/lsm && shift && exec "$@"' \
                    sh "$EBPF_AGENT_LSM_FILE" \
                    env EBPF_PROGRAM_DIR="$staged_ebpf" \
                    EBPFSENTINEL_BPFFS=/sys/fs/bpf/ebpfsentinel \
                    EBPFSENTINEL_WARDEN_SOCK="$sock" \
                    "$staged_agent" --config "$config_file" "$@" \
                    </dev/null >"$AGENT_LOG_FILE" 2>&1 &
            else
                setsid unshare --mount --propagation private sh -c \
                    'mount -t tmpfs -o mode=1777 tmpfs /sys/fs/bpf && exec "$@"' sh \
                    env EBPF_PROGRAM_DIR="$staged_ebpf" \
                    EBPFSENTINEL_BPFFS=/sys/fs/bpf/ebpfsentinel \
                    EBPFSENTINEL_WARDEN_SOCK="$sock" \
                    "$staged_agent" --config "$config_file" "$@" \
                    </dev/null >"$AGENT_LOG_FILE" 2>&1 &
            fi
        else
            setsid env EBPF_PROGRAM_DIR="${EBPF_PROGRAM_DIR}" \
                "$AGENT_BIN" --config "$config_file" "$@" \
                </dev/null >"$AGENT_LOG_FILE" 2>&1 &
        fi
        AGENT_PID=$!
        echo "$AGENT_PID" > "$AGENT_PID_FILE"

    # ── Strategy 2: docker run with --network host ──
    elif _has_docker_image; then
        EBPF_AGENT_VIA_DOCKER="true"
        echo "  [strategy] Using Docker container: $EBPF_DOCKER_IMAGE" >&2

        # Stop leftover container with same name
        docker rm -f "$EBPF_DOCKER_CONTAINER" >/dev/null 2>&1 || true

        docker run -d \
            --name "$EBPF_DOCKER_CONTAINER" \
            --network host \
            --privileged \
            -v "${config_file}:${config_file}:ro" \
            -v "${DATA_DIR}:${DATA_DIR}" \
            -v /sys/fs/bpf:/sys/fs/bpf \
            -v /sys/kernel/debug:/sys/kernel/debug:ro \
            "$EBPF_DOCKER_IMAGE" \
            --config "$config_file" "$@" >/dev/null

        # Write container PID for process checks
        sleep 0.5
        AGENT_PID="$(docker inspect --format '{{.State.Pid}}' "$EBPF_DOCKER_CONTAINER" 2>/dev/null)" || true
        echo "${AGENT_PID:-0}" > "$AGENT_PID_FILE"

        # Mirror Docker logs to AGENT_LOG_FILE for debug access
        docker logs -f "$EBPF_DOCKER_CONTAINER" >"$AGENT_LOG_FILE" 2>&1 &

    else
        echo "No local eBPF build and no Docker image - cannot start agent" >&2
        return 1
    fi

    # Wait for agent to be ready
    sleep 0.3
    wait_for_agent >/dev/null || {
        echo "Agent failed to start. Log:" >&2
        if [ "$EBPF_AGENT_VIA_DOCKER" = "true" ]; then
            docker logs "$EBPF_DOCKER_CONTAINER" 2>&1 | tail -20 >&2
        else
            tail -20 "$AGENT_LOG_FILE" >&2
        fi
        return 1
    }

    # No pid: this lane launches through setsid, and under the warden broker
    # the agent re-execs itself as a staged binary inside a user namespace, so
    # $! names neither of the processes that end up serving the API.
    assert_config_loaded "$config_file"
}

# stop_ebpf_agent - stop agent launched by start_ebpf_agent
stop_ebpf_agent() {
    if [ "${EBPF_AGENT_VIA_DOCKER}" = "true" ]; then
        docker rm -f "$EBPF_DOCKER_CONTAINER" >/dev/null 2>&1 || true
        rm -f "$AGENT_PID_FILE"
        EBPF_AGENT_VIA_DOCKER="false"
        # The container is gone, but the mirrored log stays on disk.
        archive_agent_log "docker"
    else
        if [ -n "${EBPFSENTINEL_AGENT_STOP_HOOK}" ] && [ -f "$AGENT_PID_FILE" ]; then
            "${EBPFSENTINEL_AGENT_STOP_HOOK}" "${BASE_URL}" >/dev/null 2>&1 || true
        fi
        stop_agent 2>/dev/null || true
        # Stop the warden broker started alongside the local-binary agent.
        if [ -f "${AGENT_PID_FILE}.warden" ]; then
            local wpid
            wpid="$(cat "${AGENT_PID_FILE}.warden")"
            # The whole session, not the one pid: under WARDEN_PID_NS_HOST_PROC
            # the broker is the init of a pid namespace whose parent is the
            # `unshare` this pid names, and an orphaned init keeps the namespace
            # - and the capabilities - alive for the rest of the run.
            # SIGTERM alone does not end that posture: `unshare --fork` hands
            # the signal to its child, and the kernel drops a signal sent from
            # an ancestor namespace to a namespace init that installed no
            # handler for it. Both then outlive the suite, the broker's private
            # mount namespace pins the test netns file so the next suite cannot
            # create it, and the inherited descriptors keep bats waiting. Give
            # the session a moment to leave on SIGTERM, then SIGKILL it.
            kill -- "-${wpid}" 2>/dev/null || kill "${wpid}" 2>/dev/null || true
            local _w
            for _w in $(seq 1 20); do
                kill -0 -- "-${wpid}" 2>/dev/null || break
                sleep 0.1
            done
            kill -KILL -- "-${wpid}" 2>/dev/null || true
            rm -f "${AGENT_PID_FILE}.warden"
        fi
    fi
}

# start_ebpf_agent_docker <config_file> [extra_args...]
# Forces Docker launch (skips _has_local_ebpf check).
# Convenience wrapper for performance tests that always test the Docker path.
start_ebpf_agent_docker() {
    FORCE_DOCKER=true start_ebpf_agent "$@"
}

# ── Config preparation ──────────────────────────────────────────────

# prepare_ebpf_config <fixture_file> [output_file]
# Substitutes __INTERFACE__, __DATA_DIR__, __EBPF_DIR__ placeholders.
# Returns path to prepared config.
prepare_ebpf_config() {
    local fixture="${1:?usage: prepare_ebpf_config <fixture_file>}"
    local output="${2:-/tmp/ebpfsentinel-test-ebpf-$$.yaml}"

    local data_dir="${DATA_DIR:-/tmp/ebpfsentinel-test-data-$$}"
    local ebpf_dir="${EBPF_PROGRAM_DIR:-${EBPFSENTINEL_EBPF_DIR}}"

    mkdir -p "$data_dir"

    local whitelist_subnet="${WHITELIST_SUBNET:-10.200.0.0/24}"

    local host_ip="${EBPF_HOST_IP:-10.200.0.1}"
    local ns_ip="${EBPF_NS_IP:-10.200.0.2}"

    sed -e "s|__INTERFACE__|${EBPF_VETH_HOST}|g" \
        -e "s|__DATA_DIR__|${data_dir}|g" \
        -e "s|__EBPF_DIR__|${ebpf_dir}|g" \
        -e "s|__WHITELIST_SUBNET__|${whitelist_subnet}|g" \
        -e "s|__HOST_IP__|${host_ip}|g" \
        -e "s|__NS_IP__|${ns_ip}|g" \
        "$fixture" > "$output"
    if [ -n "${EBPFSENTINEL_CONFIG_OVERLAY}" ]; then
        printf '\n' >> "$output"
        sed -e "s|__INTERFACE__|${EBPF_VETH_HOST}|g" \
            -e "s|__DATA_DIR__|${data_dir}|g" \
            -e "s|__EBPF_DIR__|${ebpf_dir}|g" \
            "${EBPFSENTINEL_CONFIG_OVERLAY}" >> "$output"
    fi

    # The agent rejects world-readable config files (they may carry secrets):
    # "config file ... is world-readable (mode 100644)". The default umask
    # leaves the sed output at 0644, so tighten it before the agent reads it.
    chmod 600 "$output"

    echo "$output"
}

# ── Polling helpers ─────────────────────────────────────────────────

# wait_for_alert <jq_filter> [max_attempts] [interval_secs]
# The alerts API returns {"alerts": [...], ...}. The filter is applied to
# the unwrapped .alerts array so callers can use `.[] | select(...)`.
wait_for_alert() {
    local filter="${1:?usage: wait_for_alert <jq_filter>}"
    local max="${2:-30}"
    local interval="${3:-1}"
    local attempt=0

    while [ "$attempt" -lt "$max" ]; do
        local body
        body="$(api_get /api/v1/alerts 2>/dev/null)" || true
        if [ -n "$body" ]; then
            local alerts
            alerts="$(echo "$body" | jq '.alerts // .' 2>/dev/null)" || alerts="$body"
            local match
            match="$(echo "$alerts" | jq -r "$filter" 2>/dev/null)" || true
            if [ -n "$match" ] && [ "$match" != "null" ]; then
                echo "$match"
                return 0
            fi
        fi
        sleep "$interval"
        attempt=$((attempt + 1))
    done
    return 1
}

# get_blacklist_count [max_attempts]
get_blacklist_count() {
    local max="${1:-5}"
    local attempt=0

    while [ "$attempt" -lt "$max" ]; do
        local body
        body="$(api_get /api/v1/ips/blacklist 2>/dev/null)" || true
        if [ -n "$body" ]; then
            local count
            count="$(echo "$body" | jq 'length' 2>/dev/null)" || true
            if [ -n "$count" ] && [ "$count" != "null" ]; then
                echo "$count"
                return 0
            fi
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    echo "0"
}

# get_metrics_value <metric_name> [label_filter]
# Reads from BASE_URL like every other API reading, so a suite that points its
# readings at the management address (because its attack gets the attacker
# blacklisted on the private one) reads its counters there too.
get_metrics_value() {
    local metric="${1:?usage: get_metrics_value <metric_name>}"
    local label_filter="${2:-}"

    local metrics_url="${BASE_URL}/metrics"
    local body
    body="$(scrape_metrics "$metrics_url" 2>/dev/null)" || return 1

    if [ -n "$label_filter" ]; then
        echo "$body" | grep "^${metric}${label_filter}" | awk '{print $2}' | head -1
    else
        echo "$body" | grep "^${metric}" | head -1 | awk '{print $2}'
    fi
}

# dump_ebpf_counters <MAP> - every packets_total line of one kernel metrics
# map, for a failure message to show what the datapath did count.
dump_ebpf_counters() {
    scrape_metrics 2>/dev/null \
        | grep "interface=\"$1\"" || echo "(no ${1} line on /metrics)"
}

# The agent copies the kernel counters to /metrics on a poll (every 10
# seconds, the first one a period after start), so a counter read right after
# start has no line yet and one read right after a flood still holds the value
# from before it. The two helpers below wait for the poll instead of guessing.

# ebpf_counter <MAP> <action> - one kernel counter, empty while it has no line.
ebpf_counter() {
    get_metrics_value ebpfsentinel_packets_total \
        "{interface=\"$1\",action=\"$2\"}" 2>/dev/null || true
}

# wait_for_ebpf_counters <MAP> [max_seconds] - wait for the map's first poll,
# so a test's "before" is the counter rather than a line not written yet.
wait_for_ebpf_counters() {
    local map="$1" max="${2:-25}" i
    for i in $(seq 1 "$max"); do
        scrape_metrics 2>/dev/null \
            | grep -q "interface=\"${map}\"" && return 0
        sleep 1
    done
    echo "no ${map} line on /metrics after ${max}s" >&2
    return 1
}

# ebpf_counter_above <MAP> <action> <before> [max_seconds] - wait until the
# counter passes <before>, print the last value read (0 when it has no line).
# Waits past one poll period, so a value still at <before> means the datapath
# did not count.
ebpf_counter_above() {
    local map="$1" action="$2" before="$3" max="${4:-25}" i value=""
    for i in $(seq 1 "$max"); do
        value="$(ebpf_counter "$map" "$action")"
        [ -n "$value" ] && [ "$value" -gt "$before" ] && break
        sleep 1
    done
    echo "${value:-0}"
}

# wait_for_metric <metric_name> [min_value] [max_attempts] [label_filter]
wait_for_metric() {
    local metric="${1:?usage: wait_for_metric <metric_name>}"
    local min_value="${2:-1}"
    local max="${3:-30}"
    local label_filter="${4:-}"
    local attempt=0

    while [ "$attempt" -lt "$max" ]; do
        local value
        value="$(get_metrics_value "$metric" "$label_filter")" || true
        if [ -n "$value" ] && [ "$(echo "$value >= $min_value" | bc -l 2>/dev/null)" = "1" ]; then
            echo "$value"
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

# wait_for_ebpf_loaded [max_attempts]
# Polls /readyz until ebpf_loaded is true.
wait_for_ebpf_loaded() {
    local max="${1:-30}"
    local attempt=0

    while [ "$attempt" -lt "$max" ]; do
        local body
        body="$(api_get /readyz 2>/dev/null)" || true
        local loaded
        loaded="$(echo "$body" | jq -r '.ebpf_loaded' 2>/dev/null)" || true
        # /readyz flips on the xdp-firewall alone, while the process table,
        # the LSM objects and the uprobe watcher come up after it: a suite
        # reading any of them waits for the line start-up ends on.
        if [ "$loaded" = "true" ] && {
            [ ! -f "${AGENT_LOG_FILE:-}" ] \
                || grep -q "agent ready, waiting for shutdown signal" "$AGENT_LOG_FILE"
        }; then
            return 0
        fi
        # /readyz reports {"status":"not_ready","ebpf_loaded":false} both while
        # the programs are still loading AND when the agent is genuinely
        # degraded - the status field is derived solely from ebpf_loaded, so the
        # two are indistinguishable over HTTP. We therefore keep polling on
        # false (startup takes ~2s to attach XDP) and only declare degraded once
        # the timeout elapses; failing fast on the first false reading skipped
        # suites before the programs had a chance to attach.
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

# wait_for_ebpf_program <artefact-name> [max_attempts]
# Polls /metrics until ebpf_program_status reports the named program loaded.
#
# /readyz flips on the xdp-firewall alone, and the programs load in order, so a
# suite that depends on a later one (tc-conntrack arms the per-source guard the
# firewall reads out of CT_CONFIG) is racing the rest of the sequence if it
# starts sending traffic the moment readiness answers true. The per-program
# gauge is written right after that program's maps are filled, so it is the
# signal that the datapath can actually judge what arrives.
wait_for_ebpf_program() {
    local program="${1:?usage: wait_for_ebpf_program <artefact-name>}"
    local max="${2:-30}"
    local attempt=0

    while [ "$attempt" -lt "$max" ]; do
        local value
        value="$(get_metrics_value ebpfsentinel_ebpf_program_status \
            "{program=\"${program}\"}")" || true
        if [ "$value" = "1" ]; then
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

# skip_if_not_3vm
# Skip a bats test when EBPF_3VM_MODE is not set. Defined here (always
# sourced) so suites can guard their setup before the heavier 3-VM
# helpers in vm_helpers.bash are loaded.
skip_if_not_3vm() {
    if [ "${EBPF_3VM_MODE:-false}" != "true" ]; then
        lane_skip transit-3vm "Test requires 3-VM transit topology (set EBPF_3VM_MODE=true)"
    fi
}

# attacker_ip
# Echoes the IP the agent will see as the attack source. In 2-VM mode this is
# the attacker VM's address; otherwise localhost. Defined here (always sourced)
# so both the MHDDoS and slowhttp suites share one definition.
attacker_ip() {
    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        echo "${ATTACKER_VM_IP:-192.168.56.20}"
    else
        echo "127.0.0.1"
    fi
}

# ── 2-VM / 3-VM mode override ─────────────────────────────────────────
# vm_helpers.bash carries both the 2-VM cross-network overrides and the
# 3-VM transit-topology helpers. Source it whenever either mode is active
# so the override functions (netns, agent lifecycle, packet generation,
# backend SSH, route_via_agent) are available.
if [ "${EBPF_2VM_MODE:-false}" = "true" ] || [ "${EBPF_3VM_MODE:-false}" = "true" ]; then
    source "${EBPF_HELPERS_DIR}/vm_helpers.bash"
fi
