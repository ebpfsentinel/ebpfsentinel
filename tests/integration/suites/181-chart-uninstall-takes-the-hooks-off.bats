#!/usr/bin/env bats
# 181-chart-uninstall-takes-the-hooks-off.bats - `helm uninstall` runs the
# chart's pre-delete hook, which removes the link pins the agent left on every
# node, and `--no-hooks` is the one way past it.
#
# The node's /sys/fs/bpf is replaced by a tmpfs for the run: a bpffs only takes
# real BPF objects, and what is proved here is that the hook reaches the node's
# directory and empties it, not the kernel side of an unlink (suite 140 proves
# that on a host). The stand-in pins name an interface the agent does not
# attach to, so the agent itself leaves them alone.
# Requires: minikube, kubectl, helm, docker. VM-only, like 134: the minikube
# node is a container on the VM's kernel.

load '../lib/helpers'

NAMESPACE="ebpfsentinel-uninstall"
RELEASE="uninstall"
LINKS="/sys/fs/bpf/ebpfsentinel-links"
HELD="/sys/fs/bpf/ebpfsentinel-held"
AGENT_IMAGE="${AGENT_IMAGE:-ebpfsentinel:latest}"
WARDEN_IMAGE="${WARDEN_IMAGE:-ebpfsentinel-warden:latest}"

node() { docker exec minikube "$@"; }

seed_pins() {
    node mkdir -p "$LINKS" "$HELD"
    node touch "${LINKS}/xdp_eth9" "${LINKS}/tc_ingress_eth9" "${HELD}/process_exec"
}

# Waits for the agent to be ready: a warden still starting would make its
# directories after the hook ran, which no uninstall of a running agent meets.
install_release() {
    helm install "$RELEASE" "${PROJECT_ROOT}/charts/ebpfsentinel" \
        --namespace "$NAMESPACE" --create-namespace \
        --set "image.repository=${AGENT_IMAGE%:*},image.tag=${AGENT_IMAGE##*:},image.pullPolicy=IfNotPresent" \
        --set "wardenImage.repository=${WARDEN_IMAGE%:*},wardenImage.tag=${WARDEN_IMAGE##*:}" \
        --set 'agent.interfaces={eth0}' \
        --set daemonset.bpfToken.pinLinksOnNode=true \
        --set daemonset.state.ephemeral=true \
        --wait --timeout 5m
}

setup_file() {
    for tool in minikube kubectl helm docker; do
        command -v "$tool" &>/dev/null || soft_skip "${tool} not installed"
    done

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"

    TMPDIR="/var/tmp/ebpfsentinel-minikube-$(id -u)"
    export TMPDIR
    mkdir -p "$TMPDIR"
    chmod 700 "$TMPDIR"

    local mk_force=()
    if [ "$(id -u)" -eq 0 ]; then
        mk_force=(--force)
    fi
    docker image inspect "$AGENT_IMAGE" &>/dev/null \
        || env_skip "agent image not pushed - run scripts/push-docker-image.sh"
    docker image inspect "$WARDEN_IMAGE" &>/dev/null \
        || env_skip "warden image not pushed - run scripts/push-docker-image.sh"

    if ! minikube status --format='{{.Host}}' 2>/dev/null | grep -q "Running"; then
        reclaim_docker_residue
        if ! minikube start --driver=docker --cpus=2 --memory=2048 "${mk_force[@]}"; then
            minikube delete --all &>/dev/null || true
            minikube start --driver=docker --cpus=2 --memory=2048 "${mk_force[@]}" \
                || env_skip "minikube cluster could not start on this host"
        fi
    fi
    minikube image load "$AGENT_IMAGE"
    minikube image load "$WARDEN_IMAGE"

    node mount -t tmpfs -o mode=0755 ebpfsentinel-test /sys/fs/bpf \
        || env_skip "cannot mount a tmpfs over the minikube node's /sys/fs/bpf"
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --no-hooks &>/dev/null || true
    kubectl delete namespace "$NAMESPACE" --ignore-not-found --wait=true &>/dev/null || true
}

teardown_file() {
    if [ -n "${BATS_SUITE_TEST_NUMBER:-}" ] && command -v kubectl &>/dev/null; then
        kubectl -n "$NAMESPACE" get all >&3 2>&1 || true
    fi
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --no-hooks &>/dev/null || true
    kubectl delete namespace "$NAMESPACE" --ignore-not-found=true &>/dev/null || true
    # Only our own tmpfs comes off: the node's bpffs is back underneath.
    if node findmnt -n -o SOURCE /sys/fs/bpf 2>/dev/null | grep -q ebpfsentinel-test; then
        node umount /sys/fs/bpf || true
    fi
}

# ── Tests ──────────────────────────────────────────────────────────

@test "helm uninstall removes the pins the agent left on the node" {
    seed_pins
    install_release
    run helm uninstall "$RELEASE" --namespace "$NAMESPACE" --wait --timeout 5m
    echo "$output" >&3
    [ "$status" -eq 0 ]
    run node ls -A /sys/fs/bpf
    echo "left on the node: ${output:-nothing}" >&3
    [[ "$output" != *ebpfsentinel-links* ]]
    [[ "$output" != *ebpfsentinel-held* ]]
}

@test "the hook leaves nothing of its own behind" {
    # hook-delete-policy hook-succeeded: the DaemonSet, the Job and their
    # access are gone once the cleanup is done.
    run kubectl -n "$NAMESPACE" get daemonset,job,serviceaccount,role,rolebinding \
        -l "app.kubernetes.io/name=${RELEASE}-ebpfsentinel-uninstall" -o name
    echo "${output:-none}" >&3
    [ -z "$output" ]
}

@test "helm uninstall --no-hooks skips the cleanup and the pins stay" {
    seed_pins
    install_release
    run helm uninstall "$RELEASE" --namespace "$NAMESPACE" --no-hooks --wait --timeout 2m
    [ "$status" -eq 0 ]
    run node ls -A "$LINKS"
    echo "still pinned: ${output}" >&3
    assert_contains "$output" "xdp_eth9"
    node rm -rf "$LINKS" "$HELD"
}

@test "the hook is not rendered when the links stay in the pod" {
    run helm template "$RELEASE" "${PROJECT_ROOT}/charts/ebpfsentinel" \
        --namespace "$NAMESPACE" --set 'agent.interfaces={eth0}' \
        --set daemonset.bpfToken.pinLinksOnNode=false
    [ "$status" -eq 0 ]
    [[ "$output" != *"helm.sh/hook: pre-delete"* ]]
}
