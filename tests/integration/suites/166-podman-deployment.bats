#!/usr/bin/env bats
# 166-podman-deployment.bats - the agent and the warden themselves run as
# Podman containers, from the compose file a release publishes.
#
# The suite asserts:
#
#   * `podman compose` (rootful) brings up dist/compose.yaml unmodified: the
#     warden-policy job writes its answer and exits 0, the warden and the
#     agent keep running.
#   * The agent runs as 65534 with no effective capability, loads its eBPF
#     through the warden's delegated bpffs and attaches XDP to the inspected
#     link.
#   * A deny rule of its configuration refuses a TCP connection on the
#     inspected link while the neighbouring port still answers.
#   * An ICMP health check on a load-balancer backend is sent by the warden
#     for the agent, which cannot send an echo from its own user namespace:
#     the backend that answers stays healthy, the one that does not goes
#     unhealthy.
#   * `ebpfsentinel-agent uninstall` in the agent container, then
#     `podman compose down`, the order the enforcement-after-exit page
#     gives: every container is gone and the link carries no XDP program.
#     Without the uninstall the warden's pins keep enforcing past the down,
#     on purpose.
#
# The images are the ones `ebpfsentinel-devimg agent warden` builds, saved on
# the host into target/images/ebpfsentinel-images.tar:
#   docker save -o target/images/ebpfsentinel-images.tar \
#     ebpfsentinel:ci ebpfsentinel-warden:ci
# The runtimes VM receives that archive through its rsync of target/. The
# suite tags them with the names the published file carries, so the file
# runs as downloaded.
#
# Lane: ../vagrant-runtimes. Requires: root, kernel >= 6.18, podman with its
# rootful socket and podman-compose.

load '../lib/helpers'
load '../lib/ebpf_helpers'

AGENT_IMAGE="ghcr.io/ebpfsentinel/ebpfsentinel:0.0.0-dev"
WARDEN_IMAGE="ghcr.io/ebpfsentinel/ebpfsentinel-warden:0.0.0-dev"
DENIED_PORT=7777
OPEN_PORT=7778
# A documentation address nothing answers on.
SILENT_BACKEND="192.0.2.99"

# podman-compose, not docker-compose over Podman's Docker-compatible socket:
# Docker Compose sends a seccomp profile's content in the request, as the
# Docker API takes it, and Podman's compatible API reads that field as a path
# ("opening seccomp profile failed: ... file name too long").
_compose() {
    (cd "${COMPOSE_DIR}" && PODMAN_COMPOSE_PROVIDER=podman-compose podman compose "$@")
}

_xdp_on_link() {
    ip -details link show dev "${EBPF_VETH_HOST}" 2>/dev/null | grep -q 'prog/xdp'
}

# 0 when the namespace peer opens a TCP connection to the host on port $1.
_connect_from_ns() {
    ip netns exec "${EBPF_TEST_NS}" timeout 3 \
        bash -c "exec 3<>/dev/tcp/${EBPF_HOST_IP}/$1" 2>/dev/null
}

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool curl
    command -v podman >/dev/null 2>&1 ||
        env_skip "suite 166 runs the agent through Podman (runtimes lane only: ../vagrant-runtimes)"
    command -v podman-compose >/dev/null 2>&1 ||
        env_skip "podman-compose is not installed (the runtimes lane installs it)"

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"

    local archive="${PODMAN_IMAGE_ARCHIVE:-${PROJECT_ROOT}/target/images/ebpfsentinel-images.tar}"
    [ -f "${archive}" ] ||
        env_skip "no image archive at ${archive}: docker save -o target/images/ebpfsentinel-images.tar ebpfsentinel:ci ebpfsentinel-warden:ci"
    podman load -q -i "${archive}" >/dev/null
    podman tag localhost/ebpfsentinel:ci "${AGENT_IMAGE}"
    podman tag localhost/ebpfsentinel-warden:ci "${WARDEN_IMAGE}"

    stop_ebpf_agent 2>/dev/null || true
    create_test_netns

    # The directory a reader downloads: the compose file, the seccomp profile
    # beside it, and the configuration owned by the agent's uid, mode 0640.
    export COMPOSE_DIR="/tmp/ebpfsentinel-podman-deploy-$$"
    mkdir -p "${COMPOSE_DIR}"
    cp "${PROJECT_ROOT}/dist/compose.yaml" "${COMPOSE_DIR}/compose.yaml"
    cp "${PROJECT_ROOT}/dist/seccomp/ebpfsentinel-agent.json" "${COMPOSE_DIR}/ebpfsentinel-agent.json"
    sed -e "s|__INTERFACE__|${EBPF_VETH_HOST}|g" \
        -e "s|__DATA_DIR__|/var/lib/ebpfsentinel|g" \
        -e "s|__WHITELIST_SUBNET__|10.200.0.0/24|g" \
        -e "s|__HOST_IP__|${EBPF_HOST_IP}|g" \
        -e "s|__NS_IP__|${EBPF_NS_IP}|g" \
        "${FIXTURE_DIR}/config-ebpf-firewall.yaml" >"${COMPOSE_DIR}/ebpfsentinel.yaml"
    # Two services checked by ICMP, on documentation listen addresses so no
    # packet is steered: one backend is the namespace peer, which answers,
    # the other answers nothing. The warden-policy job reads both backends
    # off this file into its probe fence.
    cat >>"${COMPOSE_DIR}/ebpfsentinel.yaml" <<LB

loadbalancer:
  enabled: true
  services:
    - id: lb-icmp-answers
      name: backend that answers
      protocol: tcp
      listen_addr: "203.0.113.81"
      listen_port: 8081
      backends:
        - id: peer
          addr: "${EBPF_NS_IP}"
          port: 8081
      health_check:
        protocol: icmp
        interval_secs: 1
        timeout_secs: 1
        unhealthy_threshold: 2
        healthy_threshold: 1
    - id: lb-icmp-silent
      name: backend that answers nothing
      protocol: tcp
      listen_addr: "203.0.113.82"
      listen_port: 8082
      backends:
        - id: silent
          addr: "${SILENT_BACKEND}"
          port: 8082
      health_check:
        protocol: icmp
        interval_secs: 1
        timeout_secs: 1
        unhealthy_threshold: 2
        healthy_threshold: 1
LB
    chown 65534:65534 "${COMPOSE_DIR}/ebpfsentinel.yaml"
    chmod 0640 "${COMPOSE_DIR}/ebpfsentinel.yaml"

    for port in "${DENIED_PORT}" "${OPEN_PORT}"; do
        sh -c "while true; do nc -l -p ${port} -w 2 >/dev/null 2>&1 || sleep 0.2; done" &
    done
}

teardown_file() {
    [ -n "${COMPOSE_DIR:-}" ] && _compose down -v >/dev/null 2>&1 || true
    pkill -f "nc -l -p ${DENIED_PORT}" 2>/dev/null || true
    pkill -f "nc -l -p ${OPEN_PORT}" 2>/dev/null || true
    pkill -f "while true; do nc -l -p" 2>/dev/null || true
    destroy_test_netns 2>/dev/null || true
    podman rmi "${AGENT_IMAGE}" "${WARDEN_IMAGE}" >/dev/null 2>&1 || true
    rm -rf "${COMPOSE_DIR:-/nonexistent}"
}

@test "podman compose brings up the published file: policy written, warden and agent running" {
    run _compose up -d
    echo "$output" >&3
    [ "$status" -eq 0 ]

    local policy_exit
    policy_exit="$(podman inspect --format '{{.State.ExitCode}} {{.State.Status}}' ebpfsentinel-warden-policy)"
    [ "${policy_exit}" = "0 exited" ]

    [ "$(podman inspect --format '{{.State.Status}}' ebpfsentinel-warden)" = "running" ]
    [ "$(podman inspect --format '{{.State.Status}}' ebpfsentinel)" = "running" ]
}

@test "the agent runs unprivileged and loads its programs through the warden" {
    AGENT_LOG_FILE="" wait_for_ebpf_loaded 60 || {
        podman logs --tail 40 ebpfsentinel 2>&1 | sed 's/^/#   /' >&3
        podman logs --tail 20 ebpfsentinel-warden 2>&1 | sed 's/^/#   /' >&3
        return 1
    }

    [ "$(podman inspect --format '{{.Config.User}}' ebpfsentinel)" = "65534:65534" ]
    # Podman's view, not /proc: the agent unshares a user namespace of its
    # own, where it holds every capability over nothing of the host's.
    [ -z "$(podman inspect --format '{{join .EffectiveCaps ""}}' ebpfsentinel)" ]

    _xdp_on_link
}

@test "a deny rule refuses the connection on the inspected link, the next port answers" {
    _connect_from_ns "${OPEN_PORT}"
    run _connect_from_ns "${DENIED_PORT}"
    [ "$status" -ne 0 ]
}

_healthy_backends() {
    get_metrics_value ebpfsentinel_lb_backends_healthy "{service=\"$1\"}" || true
}

@test "the warden sends the load balancer's ICMP checks: the answering backend stays healthy, the silent one does not" {
    local i up down
    for i in $(seq 1 20); do
        up="$(_healthy_backends lb-icmp-answers)"
        down="$(_healthy_backends lb-icmp-silent)"
        [ "${up}" = "1" ] && [ "${down}" = "0" ] && break
        sleep 1
    done
    if [ "${up}" != "1" ] || [ "${down}" != "0" ]; then
        echo "healthy backends: answering='${up}' silent='${down}'" >&2
        podman logs --tail 60 ebpfsentinel 2>&1 | grep -i 'icmp' | sed 's/^/#   /' >&3
        return 1
    fi
    # Held over a few more rounds: a probe the warden refused would turn the
    # answering backend unhealthy as well.
    sleep 4
    [ "$(_healthy_backends lb-icmp-answers)" = "1" ]
    ! podman logs ebpfsentinel 2>&1 | grep -q 'load balancer ICMP probe failed'
}

@test "uninstall then podman compose down removes the containers and detaches XDP" {
    # As uid 0: crun's exec joins the user namespace the agent made for
    # itself, where 0 is the one id mapped (onto 65534 outside), and the
    # warden checks the caller is 65534.
    run podman exec --user 0:0 ebpfsentinel ebpfsentinel-agent uninstall
    echo "$output" >&3
    [ "$status" -eq 0 ]

    run _compose down -v
    [ "$status" -eq 0 ]
    [ -z "$(podman ps -a --filter name=ebpfsentinel --format '{{.Names}}')" ]

    local i
    for i in $(seq 1 10); do
        _xdp_on_link || return 0
        sleep 1
    done
    ! _xdp_on_link
}
