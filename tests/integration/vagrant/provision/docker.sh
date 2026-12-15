#!/usr/bin/env bash
#
# Docker CE from Docker's repository, and the static busybox the bridge suites
# import as their image, so no registry is pulled from. Shared by this
# repository's agent VM and the enterprise node.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_SUSPEND=1

# A node already running Ubuntu's containerd with its CRI plugin on (the
# enterprise node, for tenant attribution) takes Ubuntu's docker.io, which runs
# on that containerd: Docker's containerd.io would replace it with a build
# whose shipped configuration turns CRI off.
if ! command -v docker &>/dev/null && dpkg-query -W -f='${Status}' containerd 2>/dev/null | grep -q "install ok installed"; then
  apt-get update
  apt-get install -y --no-install-recommends docker.io
  usermod -aG docker vagrant
  systemctl enable --now docker
fi
if ! command -v docker &>/dev/null; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | \
    gpg --batch --yes --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
    https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | \
    tee /etc/apt/sources.list.d/docker.list > /dev/null
  apt-get update
  apt-get install -y --no-install-recommends \
    docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
  usermod -aG docker vagrant
fi
# The image the bridge suites import is a static busybox from the
# host, so no registry is pulled from.
# Dockerfile.agent caches cargo through `RUN --mount`, which only BuildKit
# reads: Ubuntu's docker.io leaves the legacy builder as the default unless
# buildx is installed beside it.
if ! docker buildx version &>/dev/null; then
  apt-get update
  apt-get install -y --no-install-recommends docker-buildx
fi
apt-get install -y --no-install-recommends busybox-static
