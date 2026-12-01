#!/usr/bin/env bats
# 160-clusterip-effect.bats - a connection to a Service cluster address lands
# on a backend because the agent resolved it, and only for the pods opted in.
#
# The Service is labelled `service.kubernetes.io/service-proxy-name`, which
# tells kube-proxy to leave it alone: no rule on the node rewrites its
# cluster address, so a connect to it lands on a backend only when the
# agent's connect hook chose one. The suite asserts:
#
#   * The chart alone, with `container.kubernetes.clusterIp` naming pods by
#     label, renders the selection into the agent's configuration.
#   * The opted-in client reaches the backend through the cluster address and
#     its Service port, which differs from the backend's port, and the agent
#     counts the translation.
#   * A bystander pod dialling the same address reaches nothing, and the
#     agent counts no translation for it.
#
# The cluster is a minikube node of its own profile on the bridge CNI, as in
# 159-networkpolicy-from-the-chart. Requires: minikube, kubectl, helm,
# docker, jq. VM-only: the node is a container on the VM's kernel.

load '../lib/helpers'

PROFILE="ebpfsentinel-clusterip"
NAMESPACE="ebpfsentinel-clusterip"
APPS="clusterip-apps"
RELEASE="clusterip"
SERVICE_PORT=80
BACKEND_PORT=8080
AGNHOST_IMAGE="registry.k8s.io/e2e-test-images/agnhost:2.53"
AGENT_IMAGE="${AGENT_IMAGE:-ebpfsentinel:latest}"
WARDEN_IMAGE="${WARDEN_IMAGE:-ebpfsentinel-warden:latest}"

k() {
    kubectl --context "$PROFILE" "$@"
}

agent_pod() {
    local want
    want="$(k -n "$NAMESPACE" get daemonset -l "app.kubernetes.io/instance=${RELEASE}" -o json \
        | jq -r '.items[0].spec.template.metadata.annotations["checksum/config"] // empty')"
    k -n "$NAMESPACE" get pods -l "app.kubernetes.io/instance=${RELEASE}" -o json \
        | jq -r --arg want "$want" '[.items[]
            | select(.metadata.deletionTimestamp == null
                and .status.phase == "Running"
                and .metadata.annotations["checksum/config"] == $want)][0].metadata.name // empty'
}

wait_for_agent() {
    local pod="" waited=0
    while [ "$waited" -lt 90 ]; do
        pod="$(agent_pod)"
        if [ -n "$pod" ] && k get --raw \
            "/api/v1/namespaces/${NAMESPACE}/pods/http:${pod}:9090/proxy/metrics" >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
        waited=$((waited + 1))
    done
    echo "no agent of the current configuration answered its metrics port" >&2
    k -n "$NAMESPACE" get pods -o wide >&2 || true
    k -n "$NAMESPACE" logs -l "app.kubernetes.io/instance=${RELEASE}" \
        --all-containers --tail=80 >&2 || true
    return 1
}

# translated - the agent's CLUSTERIP_METRICS translated counter, 0 until
# first counted.
translated() {
    local body value
    body="$(k get --raw \
        "/api/v1/namespaces/${NAMESPACE}/pods/http:$(agent_pod):9090/proxy/metrics")" || return 1
    value="$(grep '^ebpfsentinel_packets_total{' <<<"$body" \
        | grep 'interface="CLUSTERIP_METRICS"' | grep 'action="translated"' \
        | awk '{print $NF}' | head -1)"
    value="${value:-0}"
    echo "${value%.*}"
}

service_address() {
    echo "$(k -n "$APPS" get service backend -o jsonpath='{.spec.clusterIP}'):${SERVICE_PORT}"
}

reaches_service() {
    k -n "$APPS" exec "$1" -- /agnhost connect "$(service_address)" --timeout=3s
}

setup_file() {
    for tool in minikube kubectl helm docker jq; do
        command -v "$tool" &>/dev/null || soft_skip "${tool} not installed"
    done
    local gate
    gate="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
    [ "$gate" = "0" ] || lane_skip userns "kernel.apparmor_restrict_unprivileged_userns=1 on this host refuses the user namespace the agent loads its programs from"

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
    # Both images are built on the host and pushed by
    # scripts/push-docker-image.sh, never built here: a Rust build in the VM
    # fills the root filesystem minikube shares.
    docker image inspect "$AGENT_IMAGE" &>/dev/null \
        || env_skip "agent image not pushed - run scripts/push-docker-image.sh"
    docker image inspect "$WARDEN_IMAGE" &>/dev/null \
        || env_skip "warden image not pushed - run scripts/push-docker-image.sh"

    minikube delete -p "$PROFILE" &>/dev/null || true
    reclaim_docker_residue
    minikube start -p "$PROFILE" --driver=docker --cni=bridge \
        --cpus=2 --memory=2048 "${mk_force[@]}" \
        || env_skip "minikube cluster could not start on this host"

    docker image inspect "$AGNHOST_IMAGE" &>/dev/null || docker pull "$AGNHOST_IMAGE"
    minikube -p "$PROFILE" image load "$AGENT_IMAGE"
    minikube -p "$PROFILE" image load "$WARDEN_IMAGE"
    minikube -p "$PROFILE" image load "$AGNHOST_IMAGE"

    helm install "$RELEASE" "${PROJECT_ROOT}/charts/ebpfsentinel" \
        --kube-context "$PROFILE" \
        --namespace "$NAMESPACE" --create-namespace \
        --set "image.repository=${AGENT_IMAGE%:*},image.tag=${AGENT_IMAGE##*:},image.pullPolicy=IfNotPresent" \
        --set "wardenImage.repository=${WARDEN_IMAGE%:*},wardenImage.tag=${WARDEN_IMAGE##*:}" \
        --set 'agent.interfaces={eth0}' \
        --set daemonset.bpfToken.pinLinksOnNode=false \
        --set daemonset.state.ephemeral=true \
        --set container.kubernetes.enabled=true \
        --set container.kubernetes.clusterIp.enabled=true \
        --set-json 'container.kubernetes.clusterIp.workloads=[{"pods":{"matchLabels":{"app":"client"}}}]'
    wait_for_agent

    k create namespace "$APPS" --dry-run=client -o yaml | k apply -f - >/dev/null
    k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: server
  namespace: ${APPS}
  labels: {app: server}
spec:
  containers:
    - name: server
      image: ${AGNHOST_IMAGE}
      imagePullPolicy: IfNotPresent
      args: [netexec, --http-port=${BACKEND_PORT}]
      ports: [{containerPort: ${BACKEND_PORT}}]
---
apiVersion: v1
kind: Service
metadata:
  name: backend
  namespace: ${APPS}
  labels:
    service.kubernetes.io/service-proxy-name: ebpfsentinel-integration
spec:
  selector: {app: server}
  ports:
    - {port: ${SERVICE_PORT}, targetPort: ${BACKEND_PORT}, protocol: TCP}
---
apiVersion: v1
kind: Pod
metadata:
  name: client
  namespace: ${APPS}
  labels: {app: client}
spec:
  containers:
    - name: client
      image: ${AGNHOST_IMAGE}
      imagePullPolicy: IfNotPresent
      args: [pause]
---
apiVersion: v1
kind: Pod
metadata:
  name: bystander
  namespace: ${APPS}
  labels: {app: bystander}
spec:
  containers:
    - name: bystander
      image: ${AGNHOST_IMAGE}
      imagePullPolicy: IfNotPresent
      args: [pause]
YAML
    k -n "$APPS" wait --for=condition=Ready pod/server pod/client pod/bystander --timeout=180s
}

teardown_file() {
    if [ -n "${BATS_SUITE_TEST_NUMBER:-}" ] && command -v kubectl &>/dev/null; then
        k get pods -A -o wide >&3 2>&1 || true
        k -n "$NAMESPACE" logs -l "app.kubernetes.io/instance=${RELEASE}" \
            -c agent --tail=60 >&3 2>&1 || true
    fi
    helm uninstall "$RELEASE" --kube-context "$PROFILE" --namespace "$NAMESPACE" &>/dev/null || true
    minikube delete -p "$PROFILE" &>/dev/null || true
}

# ── Tests ──────────────────────────────────────────────────────────

@test "the chart alone renders the selection of the pods it resolves" {
    run k -n "$NAMESPACE" get configmap -l "app.kubernetes.io/instance=${RELEASE}" -o yaml
    assert_contains "$output" 'cluster_ip:'
    assert_contains "$output" 'match_labels'
}

@test "the opted-in client lands on the backend through the cluster address" {
    local before after streak=0
    before="$(translated)"
    # The agent follows the endpoint slices, so the first connects may come
    # before it read the Service; with kube-proxy out of the way those reach
    # nothing, and five in a row reaching the backend are the agent's.
    for _ in $(seq 1 60); do
        if reaches_service client >/dev/null 2>&1; then
            streak=$((streak + 1))
            [ "$streak" -ge 5 ] && break
        else
            streak=0
        fi
        sleep 1
    done
    [ "$streak" -ge 5 ]

    after="$before"
    for _ in $(seq 1 15); do
        after="$(translated)"
        [ "$after" -gt "$before" ] && break
        sleep 2
    done
    echo "translated ${before} -> ${after}" >&3
    [ "$after" -gt "$before" ]
}

@test "a pod that did not opt in reaches nothing at the same address" {
    local before after settled
    # Settled first, so the reading is not the opted-in client's late counts:
    # the counter is read off a poll, so wait until it holds this connect.
    settled="$(translated)"
    reaches_service client >/dev/null
    before="$settled"
    for _ in $(seq 1 15); do
        before="$(translated)"
        [ "$before" -gt "$settled" ] && break
        sleep 2
    done
    [ "$before" -gt "$settled" ]
    run reaches_service bystander
    [ "$status" -ne 0 ]
    run reaches_service bystander
    [ "$status" -ne 0 ]
    sleep 5
    after="$(translated)"
    echo "translated ${before} -> ${after}" >&3
    [ "$after" -eq "$before" ]
}
