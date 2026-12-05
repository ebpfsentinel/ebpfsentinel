#!/usr/bin/env bash
# Render the chart and compare it byte for byte with the renders committed
# under tests/chart/, so a template change that moves the default manifests is
# a diff somebody reads rather than a pod that changed underneath a cluster.
#
#   tests/chart/default.yaml           the chart with its shipped values
#   tests/chart/tailored-seccomp.yaml  the same with the tailored seccomp
#                                      profile turned on
#
# It also asserts that turning the profile on takes the agent's Unconfined
# seccomp off the list of what a stricter Pod Security Admission level forbids.
#
# Run with --update to rewrite the renders after a deliberate change, and read
# the diff before committing it. Needs helm and nothing else.
set -euo pipefail

CHART="${CHART:-charts/ebpfsentinel}"
RELEASE="${RELEASE:-ebpfsentinel}"
NAMESPACE="${NAMESPACE:-ebpfsentinel}"
GOLDEN="${GOLDEN:-tests/chart}"
TAILORED=(--set daemonset.tailoredSeccomp.enabled=true)
# The chart names no interface by default and refuses to render without one;
# the renders carry the one the README's quick start sets.
INTERFACES=(--set 'agent.interfaces={eth0}')

command -v helm >/dev/null || { echo "missing helm" >&2; exit 2; }
cd "$(dirname "$0")/.."

# Helm releases disagree on whether a blank line precedes each `---`
# separator, so those blank lines are dropped and only those: a blank line
# anywhere else may sit inside a block scalar.
render() {
  helm template "$RELEASE" "$CHART" --namespace "$NAMESPACE" "${INTERFACES[@]}" "$@" |
    awk '/^$/ { blank++; next }
         /^---$/ { blank = 0 }
         { while (blank > 0) { print ""; blank-- } print }
         END { while (blank > 0) { print ""; blank-- } }'
}

if [ "${1:-}" = "--update" ]; then
  render > "$GOLDEN/default.yaml"
  render "${TAILORED[@]}" > "$GOLDEN/tailored-seccomp.yaml"
  echo "rewrote $GOLDEN/default.yaml and $GOLDEN/tailored-seccomp.yaml"
  exit 0
fi

status=0
compare() {
  local golden="$1"
  shift
  if render "$@" | diff -u "$GOLDEN/$golden" -; then
    echo "ok   $golden"
  else
    echo "FAIL $golden differs from the render above" >&2
    status=1
  fi
}

compare default.yaml
compare tailored-seccomp.yaml "${TAILORED[@]}"

# A level that forbids Unconfined must not name the agent's profile once the
# tailored one replaces it. The render still fails at that level, for the
# warden and the hostPath volumes, which is what the message is read for.
if refusal="$(render "${TAILORED[@]}" --set daemonset.podSecurityAdmission=baseline 2>&1)"; then
  echo "FAIL a baseline render was expected to be refused" >&2
  status=1
elif grep -q "daemonset.securityContext.seccompProfile" <<<"$refusal"; then
  echo "FAIL the baseline refusal still names the agent's seccomp profile:" >&2
  echo "$refusal" >&2
  status=1
else
  echo "ok   baseline refusal leaves the agent's profile out"
fi

# NetworkPolicy and cluster address resolution run on the pods the agent
# watches. Either set without the pod watcher would vanish from the rendered
# configuration, so the render refuses it and names the value to turn on.
refused() {
  local name="$1"
  shift
  if out="$(render "$@" 2>&1)"; then
    echo "FAIL $name was expected to be refused" >&2
    status=1
  elif ! grep -q "needs container.kubernetes.enabled=true" <<<"$out"; then
    echo "FAIL $name refused for another reason:" >&2
    echo "$out" >&2
    status=1
  else
    echo "ok   $name refused without the pod watcher"
  fi
}
refused "networkPolicy.mode=enforce" --set container.kubernetes.networkPolicy.mode=enforce
refused "networkPolicy.mode=observe" --set container.kubernetes.networkPolicy.mode=observe
refused "clusterIp.enabled" --set container.kubernetes.clusterIp.enabled=true
if render --set container.kubernetes.enabled=true,container.kubernetes.networkPolicy.mode=enforce >/dev/null; then
  echo "ok   networkPolicy.mode=enforce renders with the pod watcher"
else
  echo "FAIL networkPolicy.mode=enforce with the pod watcher was refused" >&2
  status=1
fi

# TPM attestation: the device reaches the warden alone, as an extended
# resource, and the chart refuses the feature without one.
TPM=(--set attestation.tpm.enabled=true --set attestation.tpm.deviceResource=squat.ai/tpm)
if out="$(render --set attestation.tpm.enabled=true 2>&1)"; then
  echo "FAIL attestation.tpm.enabled without a deviceResource was expected to be refused" >&2
  status=1
elif ! grep -q "needs attestation.tpm.deviceResource" <<<"$out"; then
  echo "FAIL attestation.tpm.enabled refused for another reason:" >&2
  echo "$out" >&2
  status=1
else
  echo "ok   attestation.tpm.enabled refused without a deviceResource"
fi
if render "${TPM[@]}" --set attestation.tpm.pcr=11 >/dev/null 2>&1; then
  echo "FAIL attestation.tpm.pcr=11 was expected to be refused" >&2
  status=1
else
  echo "ok   attestation.tpm.pcr outside the allowed set refused"
fi

# One container of the pod template, from its `- name:` line to the next
# container or the next key of the pod spec.
container() {
  awk -v name="$1" '
    $0 == "        - name: " name { inside = 1; print; next }
    inside && (/^        - name: / || /^      [A-Za-z]/) { exit }
    inside { print }'
}
expect() {
  local what="$1" haystack="$2" needle="$3"
  if grep -qF -- "$needle" <<<"$haystack"; then
    echo "ok   $what"
  else
    echo "FAIL $what: no \`$needle\` in the render" >&2
    status=1
  fi
}
if tpm_render="$(render "${TPM[@]}" 2>&1)"; then
  warden="$(container warden <<<"$tpm_render")"
  agent="$(container agent <<<"$tpm_render")"
  expect "the warden requests the TPM resource" "$warden" "squat.ai/tpm: 1"
  expect "the warden writes its log where the node keeps it" "$warden" "- \"/run/ebpfsentinel-tpm\""
  expect "the warden mounts the measurement log directory" "$warden" "mountPath: /run/ebpfsentinel-tpm"
  expect "the warden reads systemd's measurement log" "$warden" "mountPath: /run/log/systemd"
  expect "systemd's log directory is a read-only Directory" "$(grep -A1 'path: /run/log/systemd$' <<<"$tpm_render")" "type: Directory"
  expect "the measurement log directory is created when missing" "$(grep -A1 'path: /run/ebpfsentinel-tpm$' <<<"$tpm_render")" "type: DirectoryOrCreate"
  expect "the agent configuration turns the TPM on" "$(grep -A3 '^    attestation:$' <<<"$tpm_render")" "pcr: 13"
  if [ -z "$agent" ] || grep -qiE "tpm|/run/log/systemd" <<<"$agent"; then
    echo "FAIL the agent container names the TPM or is missing from the render" >&2
    status=1
  else
    echo "ok   the agent container never sees the TPM"
  fi
  if [ "$(grep -c "squat.ai/tpm" <<<"$tpm_render")" != 1 ]; then
    echo "FAIL the TPM resource is requested by more than the warden" >&2
    status=1
  fi
else
  echo "FAIL attestation.tpm.enabled with a deviceResource was refused:" >&2
  echo "$tpm_render" >&2
  status=1
fi

exit "$status"
