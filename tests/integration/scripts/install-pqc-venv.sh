#!/usr/bin/env bash
# install-pqc-venv.sh - the ML-DSA-65 interpreter the token cosignature suite
# (169) signs with, at /opt/pqc-venv.
#
# The system cryptography has no ML-DSA, so the helper scripts run from a
# venv that sees the distribution's PyJWT and cryptography
# (--system-site-packages) and adds dilithium-py, a pure-Python FIPS 204
# implementation, at the version the agent VM pins
# (vagrant/provision/setup-agent.sh). Run as root; does nothing when the venv
# already imports all three.
set -euo pipefail

VENV="${PQC_VENV:-/opt/pqc-venv}"
DILITHIUM_PY_VERSION="1.5.1"

if "${VENV}/bin/python3" -c 'import jwt, cryptography, dilithium_py.ml_dsa' 2>/dev/null; then
    exit 0
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-jwt python3-cryptography python3-venv >/dev/null
python3 -m venv --system-site-packages "${VENV}"
"${VENV}/bin/pip" install --quiet "dilithium-py==${DILITHIUM_PY_VERSION}"
"${VENV}/bin/python3" -c 'import jwt, cryptography, dilithium_py.ml_dsa'
