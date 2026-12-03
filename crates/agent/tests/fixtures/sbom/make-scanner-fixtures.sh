#!/usr/bin/env bash
# Hands the bills of materials the agent writes to Trivy and Grype, and keeps
# what each found beside this script.
#
# The documents describe a Debian 12 container holding openssl
# 3.0.11-1~deb12u2, older than the Debian fix for KNOWN_CVE. Each scanner reads
# the CycloneDX and the SPDX document; the script fails unless every one of the
# four readings reports KNOWN_CVE on openssl, which shows the scanner accepted
# the document and matched its packages against the Debian feed through the
# `distro` qualifier rather than the upstream version.
#
# Writes, in this directory:
#   debian-12.cdx.json, debian-12.spdx.json   the documents handed over
#   trivy-cdx.json, trivy-spdx.json           what Trivy found, trimmed
#   grype-cdx.json, grype-spdx.json           what Grype found, trimmed
#
# The agent's unit test `the_documents_the_scanners_read_are_the_ones_written_today`
# reads them back: a change to the documents fails it until this script runs
# again. Needs cargo, docker, jq and network access for the scanners' feeds.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(cd "${HERE}/../../../../.." && pwd)"
TRIVY_IMAGE="${TRIVY_IMAGE:-docker.io/aquasec/trivy:latest}"
GRYPE_IMAGE="${GRYPE_IMAGE:-docker.io/anchore/grype:latest}"
# Fixed in Debian 12 by openssl 3.0.13-1~deb12u1.
KNOWN_CVE="${KNOWN_CVE:-CVE-2024-0727}"
OUT="$(mktemp -d)"
trap 'rm -rf "${OUT}"' EXIT

for tool in cargo docker jq; do
  command -v "${tool}" >/dev/null || { echo "${tool} is required" >&2; exit 1; }
done

(cd "${WORKSPACE}" && EBPFSENTINEL_WRITE_SBOM_DIR="${OUT}" \
  cargo test -p ebpfsentinel-agent --lib http::sbom::tests::writes_the_scanner_input -- --exact)
for doc in debian-12.cdx.json debian-12.spdx.json; do
  [ -s "${OUT}/${doc}" ] || { echo "the agent wrote no ${doc}" >&2; exit 1; }
done

trivy_version="$(docker run --rm "${TRIVY_IMAGE}" --version | head -n1)"
grype_version="$(docker run --rm "${GRYPE_IMAGE}" version | awk '/^Version:/ {print $2}')"

# trim <scanner> <version> <findings jq filter> <raw report>
trim() {
  jq -S --arg scanner "$1" --arg version "$2" --arg cve "${KNOWN_CVE}" \
    "{scanner: \$scanner, version: \$version, looked_for: \$cve,
      findings: ([$3] | unique_by([.id, .package]) | sort_by(.package, .id))}" "$4"
}

for kind in cdx spdx; do
  doc="debian-12.${kind}.json"
  docker run --rm -v "${OUT}:/in:ro" "${TRIVY_IMAGE}" \
    sbom --quiet --format json "/in/${doc}" >"${OUT}/trivy-${kind}.raw.json"
  trim trivy "${trivy_version}" \
    '.Results[]?.Vulnerabilities[]? | {id: .VulnerabilityID, package: .PkgName, version: .InstalledVersion}' \
    "${OUT}/trivy-${kind}.raw.json" >"${OUT}/trivy-${kind}.json"

  docker run --rm -v "${OUT}:/in:ro" "${GRYPE_IMAGE}" \
    "sbom:/in/${doc}" -o json -q >"${OUT}/grype-${kind}.raw.json"
  trim grype "${grype_version}" \
    '.matches[]? | {id: .vulnerability.id, package: .artifact.name, version: .artifact.version}' \
    "${OUT}/grype-${kind}.raw.json" >"${OUT}/grype-${kind}.json"
done

for report in trivy-cdx trivy-spdx grype-cdx grype-spdx; do
  if ! jq -e --arg cve "${KNOWN_CVE}" \
    '[.findings[] | select(.id == $cve and .package == "openssl")] | length > 0' \
    "${OUT}/${report}.json" >/dev/null; then
    echo "${report}: ${KNOWN_CVE} not reported on openssl; found:" >&2
    jq -c '.findings' "${OUT}/${report}.json" >&2
    exit 1
  fi
  printf '%s: %s findings, %s among them\n' "${report}" \
    "$(jq '.findings | length' "${OUT}/${report}.json")" "${KNOWN_CVE}"
done

cp "${OUT}"/debian-12.cdx.json "${OUT}"/debian-12.spdx.json "${HERE}/"
for report in trivy-cdx trivy-spdx grype-cdx grype-spdx; do
  cp "${OUT}/${report}.json" "${HERE}/${report}.json"
done
