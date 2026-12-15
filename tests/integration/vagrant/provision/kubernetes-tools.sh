#!/usr/bin/env bash
#
# kubectl, minikube and helm: the binaries the Kubernetes suites need.
# minikube runs with the docker driver (no nested VM), and conntrack is a
# minikube hard dependency. Shared by this repository's agent VM and the
# enterprise node, so both run the suites on the same pinned versions.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

# Pin the k8s tooling so the 10-kubernetes suite is reproducible and a
# moving "latest"/"stable" pointer can't shift behaviour between runs.
KUBECTL_VERSION="v1.31.4"
MINIKUBE_VERSION="v1.35.0"
ARCH="$(dpkg --print-architecture)"

if ! command -v kubectl &>/dev/null; then
  curl -fsSL --retry 3 --retry-delay 5 --speed-limit 10240 --speed-time 60 --max-time 1200 -o /usr/local/bin/kubectl \
    "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl"
  chmod +x /usr/local/bin/kubectl
  kubectl version --client >/dev/null
fi

if ! command -v minikube &>/dev/null; then
  curl -fsSL --retry 3 --retry-delay 5 --speed-limit 10240 --speed-time 60 --max-time 1200 -o /usr/local/bin/minikube \
    "https://storage.googleapis.com/minikube/releases/${MINIKUBE_VERSION}/minikube-linux-${ARCH}"
  chmod +x /usr/local/bin/minikube
  minikube version >/dev/null
fi

# helm installs the chart itself in the suites that test what it
# renders on a node. Same version as the chart job in CI.
HELM_VERSION="v4.0.3"
if ! command -v helm &>/dev/null; then
  HELM_TGZ="helm-${HELM_VERSION}-linux-${ARCH}.tar.gz"
  HELM_TMP="$(mktemp -d)"
  curl -fsSL --retry 3 --retry-delay 5 --speed-limit 10240 --speed-time 60 --max-time 1200 -o "${HELM_TMP}/${HELM_TGZ}" \
    "https://get.helm.sh/${HELM_TGZ}"
  curl -fsSL --retry 3 --retry-delay 5 --max-time 60 -o "${HELM_TMP}/${HELM_TGZ}.sha256sum" \
    "https://get.helm.sh/${HELM_TGZ}.sha256sum"
  (cd "${HELM_TMP}" && sha256sum -c "${HELM_TGZ}.sha256sum")
  tar -xzf "${HELM_TMP}/${HELM_TGZ}" -C "${HELM_TMP}" "linux-${ARCH}/helm"
  install -m 0755 "${HELM_TMP}/linux-${ARCH}/helm" /usr/local/bin/helm
  rm -rf "${HELM_TMP}"
  helm version >/dev/null
fi

# conntrack is a minikube hard dependency; ensure it is present.
command -v conntrack &>/dev/null || apt-get install -y --no-install-recommends conntrack
