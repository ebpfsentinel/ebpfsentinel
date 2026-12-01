#!/usr/bin/env bats
# 169-agent-token-cosignature.bats - a token without its post-quantum half
# is refused once the key set publishes an ML-DSA-65 key.
#
# Serves a JWKS holding an Ed25519 key and, under the same kid, an ML-DSA-65
# key in `AKP` form, as the dashboard publishes them. `auth.pq_tokens` is
# left at its default, `prefer`, which the published key turns into
# `require`: a token passes only with the ML-DSA-65 cosignature of the whole
# compact token in X-Ebpfsentinel-Token-Cosignature. Suite 36 holds the other
# side: a key set publishing no ML-DSA-65 key admits the classical signature
# alone.
#
# Local lane: the key set is served beside the agent. The ML-DSA half of the
# helpers runs from the venv the agent provisioner installs (dilithium-py).

load '../lib/helpers'

setup_file() {
    export PQC_PY="${EBPF_PQC_PY:-/opt/pqc-venv/bin/python3}"
    if [ ! -x "$PQC_PY" ]; then
        { echo "no ML-DSA venv at ${PQC_PY} (vagrant/provision/setup-agent.sh installs it)" >&2; return 1; }
    fi
    if ! "$PQC_PY" -c "import jwt, cryptography, dilithium_py.ml_dsa" &>/dev/null; then
        { echo "${PQC_PY} lacks PyJWT, cryptography or dilithium-py" >&2; return 1; }
    fi

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    export AGENT_BIN="${AGENT_BIN:-${PROJECT_ROOT}/target/release/ebpfsentinel-agent}"
    export DATA_DIR="/tmp/ebpfsentinel-cosign-test-$$"
    mkdir -p "$DATA_DIR"

    export JWKS_PORT="${JWKS_PORT:-8766}"
    export JWKS_DIR="${DATA_DIR}/jwks"
    mkdir -p "$JWKS_DIR/.well-known"

    # Ed25519 and ML-DSA-65 under one kid, as the dashboard publishes them.
    "$PQC_PY" "${BATS_TEST_DIRNAME}/../scripts/build_eddsa_jwks.py" \
        "$JWKS_DIR/.well-known/jwks.json" \
        "$JWKS_DIR/private.pem" \
        "kid-pq" \
        "$DATA_DIR/ml-dsa.key"

    python3 -m http.server "$JWKS_PORT" --directory "$JWKS_DIR" \
        >"$JWKS_DIR/server.log" 2>&1 3>&- &
    export JWKS_PID=$!
    sleep 1

    export PREPARED_CONFIG="/tmp/ebpfsentinel-cosign-config-$$.yaml"
    sed "s|__DATA_DIR__|${DATA_DIR}|g" "${FIXTURE_DIR}/config-minimal.yaml" \
        | awk '/^auth:/ { skip = 1; next } skip && /^[^ #]/ { skip = 0 } !skip' \
        > "$PREPARED_CONFIG"
    # No pq_tokens line: the default, prefer, is what the published key
    # turns into require.
    cat <<EOF >> "$PREPARED_CONFIG"
auth:
  enabled: true
  jwt:
    algorithm: EdDSA
    jwks_url: http://127.0.0.1:${JWKS_PORT}/.well-known/jwks.json
    jwks_cache_ttl_seconds: 3600
    issuer: dashboard-test
    audience: ebpfsentinel-agent
EOF
    chmod 640 "$PREPARED_CONFIG"

    start_agent "$PREPARED_CONFIG"
}

teardown_file() {
    stop_agent 2>/dev/null || true
    if [ -n "${JWKS_PID:-}" ]; then
        kill "$JWKS_PID" 2>/dev/null || true
    fi
    rm -rf "$DATA_DIR"
    rm -f "$PREPARED_CONFIG"
}

mint_token() {
    "$PQC_PY" "${BATS_TEST_DIRNAME}/../scripts/mint_eddsa_jwt.py" \
        "$JWKS_DIR/private.pem" "kid-pq" "soc-analyst" "dashboard-test" "ebpfsentinel-agent" "$@"
}

cosign() {
    "$PQC_PY" "${BATS_TEST_DIRNAME}/../scripts/cosign_token.py" "$DATA_DIR/ml-dsa.key" "$1"
}

# call <token> [<cosignature>] - prints the body, then the status on the last line.
call() {
    local token="$1" cosignature="${2:-}"
    local args=(-H "Authorization: Bearer ${token}")
    if [ -n "$cosignature" ]; then
        args+=(-H "X-Ebpfsentinel-Token-Cosignature: ${cosignature}")
    fi
    curl -s -w '\n%{http_code}' --max-time 3 "${args[@]}" "${BASE_URL}/api/v1/agent/identity"
}

@test "A token with its ML-DSA-65 cosignature passes" {
    local token cosignature body status
    token="$(mint_token)"
    cosignature="$(cosign "$token")"
    body="$(call "$token" "$cosignature")"
    status="${body##*$'\n'}"
    body="${body%$'\n'*}"
    [ "$status" = "200" ] || { echo "status ${status}: ${body}" >&2; return 1; }
    echo "$body" | jq -e '.version | type == "string"' >/dev/null
}

@test "A token stripped of its cosignature is refused, naming the missing half" {
    local token body status
    token="$(mint_token)"
    body="$(call "$token")"
    status="${body##*$'\n'}"
    body="${body%$'\n'*}"
    [ "$status" = "401" ] || { echo "status ${status}: ${body}" >&2; return 1; }
    assert_error_body "$body"
    echo "$body" | jq -e '.error.message | contains("post-quantum half of the token is missing")' >/dev/null || {
        echo "the refusal does not name the missing half: ${body}" >&2
        return 1
    }
}

@test "An altered cosignature is refused" {
    local token cosignature altered body status
    token="$(mint_token)"
    cosignature="$(cosign "$token")"
    # Change the first character to another of the base64url alphabet: the
    # value still decodes, and no longer verifies.
    if [ "${cosignature:0:1}" = "A" ]; then
        altered="B${cosignature:1}"
    else
        altered="A${cosignature:1}"
    fi
    body="$(call "$token" "$altered")"
    status="${body##*$'\n'}"
    body="${body%$'\n'*}"
    [ "$status" = "401" ] || { echo "status ${status}: ${body}" >&2; return 1; }
    echo "$body" | jq -e '.error.message | contains("post-quantum half of the token does not verify")' >/dev/null || {
        echo "the refusal does not say the cosignature does not verify: ${body}" >&2
        return 1
    }
}

@test "A cosignature made for another token is refused" {
    local first second body status
    first="$(mint_token)"
    second="$(mint_token admin)"
    body="$(call "$second" "$(cosign "$first")")"
    status="${body##*$'\n'}"
    body="${body%$'\n'*}"
    [ "$status" = "401" ] || { echo "status ${status}: ${body}" >&2; return 1; }
}

@test "The crypto posture says prefer is in force as require for this key set" {
    local token posture
    token="$(mint_token admin)"
    posture="$(api_get /api/v1/crypto/posture \
        -H "Authorization: Bearer ${token}" \
        -H "X-Ebpfsentinel-Token-Cosignature: $(cosign "$token")")"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || { echo "status ${HTTP_STATUS}: ${posture}" >&2; return 1; }
    echo "$posture" | jq -e '
        .tokens | length == 1
        and .[0].source == "jwt-jwks"
        and .[0].configured == "prefer"
        and .[0].effective == "require"
        and .[0].ml_dsa_key_published == true
        and (.[0].reason | contains("ML-DSA-65"))' >/dev/null || {
        echo "unexpected token posture: $(echo "$posture" | jq -c .tokens)" >&2
        return 1
    }
}
