#!/usr/bin/env bash
# push-docker-image.sh - Build the agent and warden images on host and push them to the agent VM
#
# Builds ebpfsentinel:integration-test and ebpfsentinel-warden:integration-test
# locally (where CPU, RAM and disk are plentiful), streams both to the agent VM
# via SSH + docker load, and tags them there as ebpfsentinel:latest and
# ebpfsentinel-warden:latest, the names the Kubernetes suites load into
# minikube. Those suites never build an image inside the VM: a Rust build there
# fills the VM's root filesystem before a cluster can start, so an image that
# has not been pushed is a skip naming this script.
#
# Usage:
#   ./push-docker-image.sh                    # build + push both images
#   ./push-docker-image.sh --no-cache         # build without Docker cache
#   ./push-docker-image.sh --skip-build       # push existing images only
#   ./push-docker-image.sh --image myimg:tag  # use a custom agent image name
#   ./push-docker-image.sh --warden-image w:t # use a custom warden image name

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
VAGRANT_DIR="${SCRIPT_DIR}/../vagrant"

IMAGE_NAME="ebpfsentinel:integration-test"
WARDEN_IMAGE_NAME="ebpfsentinel-warden:integration-test"
AGENT_VM_IP="${AGENT_VM_IP:-192.168.56.10}"
SSH_KEY="${AGENT_SSH_KEY:-${HOME}/.ssh/agent_key}"
SKIP_BUILD=false
DOCKER_BUILD_ARGS=()

# ── Parse args ──────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-cache)
            DOCKER_BUILD_ARGS+=(--no-cache)
            shift ;;
        --skip-build)
            SKIP_BUILD=true
            shift ;;
        --image)
            IMAGE_NAME="$2"
            shift 2 ;;
        --warden-image)
            WARDEN_IMAGE_NAME="$2"
            shift 2 ;;
        --help|-h)
            echo "Usage: $0 [--no-cache] [--skip-build] [--image name:tag] [--warden-image name:tag]"
            exit 0 ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1 ;;
    esac
done

# ── Resolve SSH key ──────────────────────────────────────────────
# Try Vagrant's insecure key if the custom key doesn't exist
if [ ! -f "$SSH_KEY" ]; then
    VAGRANT_KEY="$(cd "$VAGRANT_DIR" && vagrant ssh-config agent 2>/dev/null | grep IdentityFile | awk '{print $2}' | head -1)" || true
    if [ -n "$VAGRANT_KEY" ] && [ -f "$VAGRANT_KEY" ]; then
        SSH_KEY="$VAGRANT_KEY"
    else
        echo "ERROR: SSH key not found at $SSH_KEY" >&2
        echo "       Set AGENT_SSH_KEY or ensure 'vagrant ssh-config agent' works" >&2
        exit 1
    fi
fi

SSH_CMD="ssh -i ${SSH_KEY} -o StrictHostKeyChecking=no -o ConnectTimeout=10 vagrant@${AGENT_VM_IP}"

# ── Verify agent VM reachable ────────────────────────────────────
echo "==> Checking agent VM connectivity (${AGENT_VM_IP})..."
if ! $SSH_CMD true 2>/dev/null; then
    echo "ERROR: Cannot SSH to agent VM at ${AGENT_VM_IP}" >&2
    echo "       Ensure 'vagrant up agent' has been run" >&2
    exit 1
fi

# ── Build ────────────────────────────────────────────────────────
# Both images COPY ebpf-out/ (the agent its objects, the warden the loader
# signing key and the load guard), staged from the host's build by the same
# function the suites use, so the image and a host run load the same objects.
# shellcheck source=/dev/null
source <(sed -n '/^stage_ebpf_objects()/,/^}/p' "${SCRIPT_DIR}/../lib/helpers.bash")
exec 3>&2

if [ "$SKIP_BUILD" = false ]; then
    echo "==> Staging eBPF objects into ${PROJECT_ROOT}/ebpf-out..."
    stage_ebpf_objects "$PROJECT_ROOT"
    echo "==> Building '${IMAGE_NAME}' from ${PROJECT_ROOT}..."
    echo "    (this may take a while on first build)"
    docker build --network=host -f "$PROJECT_ROOT/Dockerfile.agent" "${DOCKER_BUILD_ARGS[@]}" -t "$IMAGE_NAME" "$PROJECT_ROOT"
    echo "==> Building '${WARDEN_IMAGE_NAME}' from ${PROJECT_ROOT}..."
    docker build --network=host -f "$PROJECT_ROOT/Dockerfile.warden" "${DOCKER_BUILD_ARGS[@]}" -t "$WARDEN_IMAGE_NAME" "$PROJECT_ROOT"
    echo "==> Build complete."
else
    for image in "$IMAGE_NAME" "$WARDEN_IMAGE_NAME"; do
        if ! docker image inspect "$image" &>/dev/null; then
            echo "ERROR: Image '${image}' not found locally. Run without --skip-build first." >&2
            exit 1
        fi
    done
    echo "==> Skipping build, using existing images '${IMAGE_NAME}' and '${WARDEN_IMAGE_NAME}'."
fi

# push_image <local name> <name on the VM>: stream, load, tag, and drop the copy
# an earlier minikube load kept, so the next suite loads the fresh image.
push_image() {
    local image="$1" tag="$2" size_mb

    echo "==> Streaming image '${image}' to agent VM (${AGENT_VM_IP})..."
    echo "    docker save | ssh docker load (no intermediate file)"
    size_mb=$(( $(docker image inspect "$image" --format='{{.Size}}' 2>/dev/null || echo 0) / 1048576 ))
    echo "    Image size: ~${size_mb} MB"

    docker save "$image" | gzip | $SSH_CMD 'gunzip | sudo docker load'
    echo "==> Image '${image}' loaded on agent VM."

    echo "==> Tagging '${image}' as ${tag} on agent VM..."
    $SSH_CMD "sudo docker tag '${image}' '${tag}'" || {
        echo "ERROR: could not tag the image as ${tag} on the agent VM" >&2
        exit 1
    }
    $SSH_CMD "command -v minikube >/dev/null 2>&1 && minikube image rm '${tag}'" \
        >/dev/null 2>&1 || true

    if $SSH_CMD "sudo docker image inspect '${tag}'" >/dev/null 2>&1; then
        echo "==> SUCCESS: ${tag} available on agent VM"
    else
        echo "ERROR: ${tag} is not in the agent VM's image store after the load" >&2
        exit 1
    fi
}

push_image "$IMAGE_NAME" ebpfsentinel:latest
push_image "$WARDEN_IMAGE_NAME" ebpfsentinel-warden:latest

# docker load replaces the previous tag and leaves its layers dangling; on a
# VM whose root filesystem the minikube node shares, that is room a cluster
# start needs.
$SSH_CMD 'sudo docker image prune -f' >/dev/null 2>&1 || true
