#!/usr/bin/env bats
# 170-tpm-quote.bats - a node attests through a software TPM the kernel
# serves as /dev/tpmrmN, and what it hands out checks with tpm2-tools.
#
# The suite asserts:
#
#   * The `tpm_quote` capability is active once the warden reaches the TPM.
#   * A quote over a fresh nonce carries that nonce, covers PCRs 0 to 7, 9,
#     10 and 13, signs the digest of the PCR values it returns, and
#     `tpm2_checkquote` verifies its signature with the AK it returns.
#   * The warden's measurement log replays PCR 13 from zero; restarting the
#     agent on the same TPM resumes the log, which moves the PCR and still
#     replays it.
#   * A nonce of the wrong length is refused with 400 `API-050`.
#   * The enrolment names the AK by its public area, an EK of template L-1
#     or L-2, and a credential `tpm2_makecredential` seals to that EK and AK
#     name is activated back to its secret, by the API and by the CLI.
#   * `attestation quote` and `attestation enrolment` print their summaries,
#     and `--out` writes the quote document.
#   * The load guard the quote states is the one the log's last guard line
#     records, and a warden started without its guard object says absent in
#     both, with a reason.
#   * `ima_executables` is active exactly when the IMA list the quote pages
#     out holds the warden's executable with a SHA-256 digest, and a quote
#     asked from the list's end starts there.
#   * Under an IMA policy measuring executables, which the lane loads at
#     boot, the list holds the warden and `ima_executables` is active.
#
# The chip comes after boot: the firmware log is absent and IMA never
# extended into it, so PCRs 0 to 10 are whatever stayed at reset; what this
# suite proves is the warden's chain, the evidence format and the keys.
#
# Requires: root, kernel >= 6.18 with the tpm_vtpm_proxy module, swtpm,
# swtpm_setup, tpm2-tools, jq, python3. Local lane: the TPM is a device of
# the machine the warden runs on.

load '../lib/helpers'
load '../lib/ebpf_helpers'
load '../lib/tpm_helpers'

TPM_LOG_DIR="/run/ebpfsentinel-tpm"
QUOTED='[0,1,2,3,4,5,6,7,9,10,13]'

setup_file() {
    require_root
    require_kernel 6 18
    require_tool jq
    require_tool python3
    require_tool swtpm
    require_tool swtpm_setup
    require_tool tpm2_checkquote
    require_tool tpm2_makecredential

    export PROJECT_ROOT
    PROJECT_ROOT="$(find_project_root)"
    require_ebpf_env

    if [ "${EBPF_2VM_MODE:-false}" = "true" ]; then
        env_skip "suite 170 runs a software TPM beside the agent (local lane only)"
    fi

    vtpm_proxy_module ||
        soft_skip "the vTPM proxy module (tpm_vtpm_proxy) did not load"

    stop_ebpf_agent 2>/dev/null || true
    export VTPM_DIR="/tmp/ebpfsentinel-vtpm-$$"
    VTPM_DEVICE="$(start_vtpm_proxy "$VTPM_DIR")" ||
        soft_skip "the software TPM did not come up behind the vTPM proxy"
    export VTPM_DEVICE
    # The TPM is new and its PCR 13 at zero: a log an earlier run left in
    # this boot would be resumed onto it and replay to something else.
    rm -rf "$TPM_LOG_DIR"

    export DATA_DIR="/tmp/ebpfsentinel-test-data-tpm-$$"
    mkdir -p "$DATA_DIR"
    destroy_test_netns 2>/dev/null || true
    create_test_netns

    PREPARED_CONFIG="$(prepare_ebpf_config "${FIXTURE_DIR}/config-ebpf-tpm-attestation.yaml")"
    export PREPARED_CONFIG
    sed -i "s|device: /dev/tpmrm0|device: ${VTPM_DEVICE}|" "$PREPARED_CONFIG"
    grep -q "device: ${VTPM_DEVICE}$" "$PREPARED_CONFIG" || {
        echo "the TPM device was not set in ${PREPARED_CONFIG}" >&2
        return 1
    }

    export EBPFSENTINEL_HOST="127.0.0.1"
    export EBPFSENTINEL_PORT="${AGENT_HTTP_PORT}"
    start_attesting_agent
}

teardown_file() {
    unset EBPFSENTINEL_LOAD_GUARD_OBJECT
    stop_ebpf_agent 2>/dev/null || true
    [ -z "${VTPM_DIR:-}" ] || stop_vtpm_proxy "$VTPM_DIR"
    # The log measured a TPM that is gone.
    rm -rf "$TPM_LOG_DIR"
    destroy_test_netns 2>/dev/null || true
    rm -rf "${DATA_DIR:-}" "${VTPM_DIR:-}"
}

# start_attesting_agent - start the agent and its warden on the software TPM
# and wait until a quote answers.
start_attesting_agent() {
    start_ebpf_agent "$PREPARED_CONFIG"
    [ "${EBPF_AGENT_VIA_DOCKER}" = "false" ] ||
        soft_skip "suite 170 measures through the local warden, not the Docker fallback"
    wait_for_ebpf_loaded 30 || {
        stop_ebpf_agent 2>/dev/null || true
        echo "eBPF programs not loaded (degraded mode)" >&2
        return 1
    }
    local i
    for i in $(seq 1 30); do
        [ "$(api_status "/api/v1/attestation/quote?nonce=$(random_nonce)")" = "200" ] && return 0
        sleep 1
    done
    echo "no quote after 30s" >&2
    api_get "/api/v1/attestation/quote?nonce=$(random_nonce)" >&2 || true
    tail -n 40 "${AGENT_LOG_FILE}.warden" >&2 || true
    return 1
}

random_nonce() {
    python3 -I -c 'import secrets; print(secrets.token_hex(32))'
}

# quote <nonce> [ima_from] - the quote document, asserting a 200.
quote() {
    local body
    body="$(api_get "/api/v1/attestation/quote?nonce=${1}&ima_from=${2:-0}")"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ] || {
        echo "quote answered ${HTTP_STATUS}: ${body}" >&2
        return 1
    }
    printf '%s\n' "$body"
}

# log_lines <quote-json> - the measurement log, one JSON line each.
log_lines() {
    jq -r '.measurement_log' <<<"$1" | base64 -d
}

capability_active() {
    api_get /api/v1/ebpf/kernel-features \
        | jq -r --arg id "$1" '.capabilities[] | select(.id == $id) | .active'
}

@test "the tpm_quote capability is active once the warden reaches the TPM" {
    [ "$(capability_active tpm_quote)" = "true" ]
}

@test "a quote signs the nonce over the PCR values it returns and tpm2_checkquote verifies it" {
    local nonce q work="$BATS_TEST_TMPDIR"
    nonce="$(random_nonce)"
    q="$(quote "$nonce")"

    [ "$(tpm_attest_nonce "$(jq -r .attest <<<"$q")")" = "$nonce" ]
    [ "$(jq -r .pcr <<<"$q")" = "13" ]
    jq -e --argjson want "$QUOTED" '.pcr_values | keys | map(tonumber) | sort == $want' <<<"$q"
    [ "$(tpm_attest_pcr_digest "$(jq -r .attest <<<"$q")")" = "$(tpm_pcr_values_digest "$q")" ]

    jq -r .attest <<<"$q" | base64 -d >"${work}/attest.bin"
    jq -r .signature <<<"$q" | base64 -d >"${work}/sig.bin"
    jq -r .ak_public <<<"$q" | base64 -d >"${work}/ak.public"
    tpm2b_wrap "${work}/ak.public" "${work}/ak.tss"
    tpm2_checkquote -u "${work}/ak.tss" -m "${work}/attest.bin" -s "${work}/sig.bin" \
        -q "$nonce" -g sha256
}

@test "the measurement log replays PCR 13 from zero" {
    local q n
    q="$(quote "$(random_nonce)")"
    n="$(tpm_log_prefix "$(jq -r .measurement_log <<<"$q")" "$(jq -r '.pcr_values["13"]' <<<"$q")")"
    [ "$n" -gt 0 ]
    log_lines "$q" | jq -se '.[0].kind == "start" and .[0].pcr == 13'
    log_lines "$q" | jq -se '[.[] | select(.kind == "outcome" and .outcome == "loaded")] | length > 0'
}

@test "a restart on the same TPM resumes the log, moves PCR 13 and still replays it" {
    local before after q n resume
    q="$(quote "$(random_nonce)")"
    before="$(jq -r '.pcr_values["13"]' <<<"$q")"

    stop_ebpf_agent
    start_attesting_agent

    q="$(quote "$(random_nonce)")"
    after="$(jq -r '.pcr_values["13"]' <<<"$q")"
    [ "$after" != "$before" ]
    resume="$(log_lines "$q" | jq -s 'map(.kind) | index("resume")')"
    [ "$resume" != "null" ]
    log_lines "$q" | jq -se '[.[] | select(.kind == "start")] | length == 1'
    n="$(tpm_log_prefix "$(jq -r .measurement_log <<<"$q")" "$after")"
    [ "$n" -gt "$resume" ]
}

@test "a nonce of the wrong length is refused with API-050" {
    local body
    body="$(api_get "/api/v1/attestation/quote?nonce=00ff")"
    _load_http_status
    [ "$HTTP_STATUS" = "400" ]
    [ "$(jq -r .code <<<"$body")" = "API-050" ]
}

@test "a credential sealed to the enrolled EK and AK name is activated back to its secret" {
    local e work="$BATS_TEST_TMPDIR" name parts blob secret body
    e="$(api_get /api/v1/attestation/enrolment)"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    jq -e '.ek_template == "RsaL1" or .ek_template == "EccL2"' <<<"$e"

    # The AK name is the name algorithm, SHA-256, then the digest of the
    # public area.
    name="$(jq -r .ak_name <<<"$e" | base64 -d | od -An -v -tx1 | tr -d ' \n')"
    [ "$name" = "000b$(jq -r .ak_public <<<"$e" | base64 -d | sha256sum | cut -d' ' -f1)" ]

    jq -r .ek_public <<<"$e" | base64 -d >"${work}/ek.public"
    tpm2b_wrap "${work}/ek.public" "${work}/ek.tss"
    printf 'attestation-secret' >"${work}/secret"
    tpm2_makecredential -T none -u "${work}/ek.tss" -s "${work}/secret" -n "$name" \
        -o "${work}/credential"
    parts="$(tpm_credential_parts "${work}/credential")"
    blob="$(sed -n 1p <<<"$parts")"
    secret="$(sed -n 2p <<<"$parts")"

    body="$(api_post /api/v1/attestation/activate-credential \
        "{\"credential_blob\":\"${blob}\",\"encrypted_secret\":\"${secret}\"}")"
    _load_http_status
    [ "$HTTP_STATUS" = "200" ]
    [ "$(jq -r .secret <<<"$body")" = "$(base64 -w0 "${work}/secret")" ]

    run "$AGENT_BIN" attestation activate-credential --credential-blob "$blob" --encrypted-secret "$secret"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" = "$(base64 -w0 "${work}/secret")" ]
}

@test "the CLI prints the quote and enrolment summaries and writes the quote document" {
    local nonce work="$BATS_TEST_TMPDIR" ak_name
    nonce="$(random_nonce)"

    run "$AGENT_BIN" attestation quote --nonce "$nonce"
    [ "$status" -eq 0 ]
    [[ "$output" == *"TPM Quote"* ]]
    [[ "$output" == *"  Measurement:    PCR 13"* ]]
    [[ "$output" == *"  Load guard:     "* ]]

    run "$AGENT_BIN" attestation quote --nonce "$nonce" --out "${work}/quote.json"
    [ "$status" -eq 0 ]
    [ "$(tpm_attest_nonce "$(jq -r .attest "${work}/quote.json")")" = "$nonce" ]

    ak_name="$(api_get /api/v1/attestation/enrolment | jq -r .ak_name)"
    run "$AGENT_BIN" attestation enrolment
    [ "$status" -eq 0 ]
    [[ "$output" == *"TPM Enrolment"* ]]
    [[ "$output" == *"  AK name:          ${ak_name}"* ]]
    [[ "$output" == *"  EK certificate:   "* ]]
}

@test "the quote's load guard is the one the log's last guard line records" {
    local q stated logged
    q="$(quote "$(random_nonce)")"
    stated="$(jq -r 'if .guard == "Attached" then "enforced"
        elif (.guard | type) == "object" and (.guard | has("Absent")) then "absent"
        else "unknown" end' <<<"$q")"
    logged="$(log_lines "$q" | jq -rs '[.[] | select(.kind == "guard")] | last | .state')"
    [ "$stated" = "$logged" ]
}

# page_ima_list <file> - write the whole IMA list the quote pages out to
# <file>, and print the offset its end stands at.
page_ima_list() {
    local list="${1:?usage: page_ima_list <file>}" nonce from=0 q i
    nonce="$(random_nonce)"
    : >"$list"
    for i in $(seq 1 256); do
        q="$(quote "$nonce" "$from")"
        jq -r .ima_log.bytes <<<"$q" | base64 -d >>"$list"
        from="$(jq -r .ima_log.next <<<"$q")"
        [ "$(jq -r .ima_log.truncated <<<"$q")" = "true" ] || break
    done
    [ "$(jq -r .ima_log.truncated <<<"$q")" = "false" ]
    echo "$from"
}

@test "ima_executables is active exactly when the IMA list holds the warden's executable" {
    local from q list="$BATS_TEST_TMPDIR/ima.bin" digest active held=false
    from="$(page_ima_list "$list")"

    digest="$(sha256sum "$EBPFSENTINEL_WARDEN_BIN" | cut -d' ' -f1)"
    if ima_holds_sha256 "$list" "$digest"; then
        held=true
    fi
    active="$(capability_active ima_executables)"
    [ "$active" = "$held" ]

    q="$(quote "$(random_nonce)" "$from")"
    [ "$(jq -r .ima_log.from <<<"$q")" = "$from" ]
}

@test "under a policy measuring executables the list holds the warden and ima_executables is active" {
    local list="$BATS_TEST_TMPDIR/ima.bin" digest
    ima_measures_executables ||
        soft_skip "no IMA policy measuring executables is in force (the lane's ima-policy provisioner loads one at boot)"
    page_ima_list "$list" >/dev/null

    digest="$(sha256sum "$EBPFSENTINEL_WARDEN_BIN" | cut -d' ' -f1)"
    ima_holds_sha256 "$list" "$digest"
    [ "$(capability_active ima_executables)" = "true" ]
}

@test "a warden started without its guard object states the guard absent in the quote and the log" {
    local q logged
    export EBPFSENTINEL_LOAD_GUARD_OBJECT="${DATA_DIR}/no-guard-object"
    stop_ebpf_agent
    start_attesting_agent
    unset EBPFSENTINEL_LOAD_GUARD_OBJECT

    q="$(quote "$(random_nonce)")"
    jq -e '.guard.Absent.reason | type == "string" and length > 0' <<<"$q"
    logged="$(log_lines "$q" | jq -c '[inputs | select(.kind == "guard")] | last' -n)"
    [ "$(jq -r .state <<<"$logged")" = "absent" ]
    jq -e '.reason | type == "string" and length > 0' <<<"$logged"
    tpm_log_prefix "$(jq -r .measurement_log <<<"$q")" "$(jq -r '.pcr_values["13"]' <<<"$q")"
}
