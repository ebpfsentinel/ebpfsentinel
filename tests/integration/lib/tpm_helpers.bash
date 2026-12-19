#!/usr/bin/env bash
# tpm_helpers.bash - a software TPM the kernel serves as /dev/tpmrmN, and the
# readings a verifier makes of what the agent hands out.
#
# swtpm runs behind the kernel's vTPM proxy (`tpm_vtpm_proxy`): the kernel
# registers a TPM chip whose commands go to swtpm, sends it TPM2_Startup
# itself, and puts its resource manager in front, so the warden opens it the
# way it opens a hardware TPM. A TPM the host already had keeps its device
# number and is never opened here: the new device is the one that was not
# there before swtpm started. The chip comes after boot, so the firmware and
# IMA never measured into it.
#
# Load after helpers.

# _vtpm_setup <dir> - provision a TPM state in <dir>/state with an EK and,
# when swtpm's local CA can issue it, the EK's certificate. The CA lives in
# <dir>, never in the system's swtpm-localca directory.
_vtpm_setup() {
    local dir="${1:?usage: _vtpm_setup <dir>}"
    mkdir -p "${dir}/state" "${dir}/ca"
    cat >"${dir}/swtpm-localca.conf" <<EOF
statedir = ${dir}/ca
signingkey = ${dir}/ca/signkey.pem
issuercert = ${dir}/ca/issuercert.pem
certserial = ${dir}/ca/certserial
EOF
    cat >"${dir}/swtpm-localca.options" <<EOF
--platform-manufacturer bats
--platform-version 2.1
--platform-model swtpm
EOF
    cat >"${dir}/swtpm_setup.conf" <<EOF
create_certs_tool = $(command -v swtpm_localca || echo /usr/bin/swtpm_localca)
create_certs_tool_config = ${dir}/swtpm-localca.conf
create_certs_tool_options = ${dir}/swtpm-localca.options
EOF
    local setup=(swtpm_setup --tpm2 --tpmstate "${dir}/state" --createek
        --pcr-banks sha256 --overwrite --config "${dir}/swtpm_setup.conf")
    "${setup[@]}" --create-ek-cert >"${dir}/setup.log" 2>&1 \
        || "${setup[@]}" >>"${dir}/setup.log" 2>&1
}

# vtpm_proxy_module - load the vTPM proxy module. Fails when the kernel has
# none.
vtpm_proxy_module() {
    modprobe tpm_vtpm_proxy 2>/dev/null && [ -e /dev/vtpmx ]
}

# start_vtpm_proxy <dir> - provision a fresh TPM in <dir>, start swtpm behind
# the vTPM proxy and print the resource manager device the kernel made for
# it. Fails when swtpm does not come up or no new device appears in 10s.
start_vtpm_proxy() {
    local dir="${1:?usage: start_vtpm_proxy <dir>}"
    rm -rf "${dir}"
    mkdir -p "${dir}"
    _vtpm_setup "${dir}" || {
        cat "${dir}/setup.log" >&2
        return 1
    }
    local before
    before="$(ls /dev/tpmrm* 2>/dev/null | sort)"
    swtpm chardev --vtpm-proxy --tpm2 --tpmstate "dir=${dir}/state" \
        --flags not-need-init --pid "file=${dir}/swtpm.pid" \
        --log "file=${dir}/swtpm.log" --daemon >"${dir}/chardev.out" 2>&1 || {
        cat "${dir}/chardev.out" "${dir}/swtpm.log" >&2 2>/dev/null
        return 1
    }
    # The kernel registers the chip from a work queue after swtpm returns.
    local i dev
    for i in $(seq 1 100); do
        dev="$(comm -13 <(echo "${before}") <(ls /dev/tpmrm* 2>/dev/null | sort) | head -n1)"
        if [ -n "${dev}" ]; then
            echo "${dev}"
            return 0
        fi
        sleep 0.1
    done
    echo "no new /dev/tpmrm device after swtpm started" >&2
    cat "${dir}/chardev.out" "${dir}/swtpm.log" >&2 2>/dev/null
    return 1
}

# stop_vtpm_proxy <dir> - stop the swtpm start_vtpm_proxy started. The kernel
# removes the chip when swtpm closes the proxy.
stop_vtpm_proxy() {
    local dir="${1:?usage: stop_vtpm_proxy <dir>}"
    [ -f "${dir}/swtpm.pid" ] || return 0
    local pid i
    pid="$(cat "${dir}/swtpm.pid")"
    kill "${pid}" 2>/dev/null || return 0
    for i in $(seq 1 50); do
        kill -0 "${pid}" 2>/dev/null || return 0
        sleep 0.1
    done
    kill -KILL "${pid}" 2>/dev/null || true
}

# tpm_attest_nonce <attest-base64> - the extraData of a TPMS_ATTEST, in hex.
tpm_attest_nonce() {
    python3 -I -c '
import base64, struct, sys
b = base64.b64decode(sys.argv[1])
at = 6
size = struct.unpack_from(">H", b, at)[0]
at += 2 + size
size = struct.unpack_from(">H", b, at)[0]
print(b[at + 2:at + 2 + size].hex())
' "${1:?usage: tpm_attest_nonce <attest-base64>}"
}

# tpm_attest_pcr_digest <attest-base64> - the PCR digest a TPMS_ATTEST of a
# quote carries, in hex.
tpm_attest_pcr_digest() {
    python3 -I -c '
import base64, struct, sys
b = base64.b64decode(sys.argv[1])
at = 6
for _ in range(2):
    at += 2 + struct.unpack_from(">H", b, at)[0]
at += 17 + 8
count = struct.unpack_from(">I", b, at)[0]
at += 4
for _ in range(count):
    at += 3 + b[at + 2]
size = struct.unpack_from(">H", b, at)[0]
print(b[at + 2:at + 2 + size].hex())
' "${1:?usage: tpm_attest_pcr_digest <attest-base64>}"
}

# tpm_pcr_values_digest <quote-json> - SHA-256 of the quote's PCR values
# concatenated in ascending index, which is what the TPM signed.
tpm_pcr_values_digest() {
    jq -r '.pcr_values | to_entries | sort_by(.key | tonumber) | .[].value' <<<"${1:?usage: tpm_pcr_values_digest <quote-json>}" \
        | python3 -I -c '
import hashlib, sys
print(hashlib.sha256(b"".join(bytes.fromhex(l) for l in sys.stdin.read().split())).hexdigest())
'
}

# tpm2b_wrap <in> <out> - prefix a structure with its big-endian 16-bit size,
# the TPM2B form tpm2-tools reads a public area in.
tpm2b_wrap() {
    python3 -I -c '
import struct, sys
b = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(struct.pack(">H", len(b)) + b)
' "${1:?usage: tpm2b_wrap <in> <out>}" "${2:?usage: tpm2b_wrap <in> <out>}"
}

# tpm_log_prefix <log-base64> <pcr-hex> - how many lines of the measurement
# log, extended in order from zero, give the PCR value. Fails when no prefix
# does. A log read after the quote may hold lines the quote does not cover.
tpm_log_prefix() {
    python3 -I -c '
import base64, hashlib, sys
lines = base64.b64decode(sys.argv[1]).splitlines()
target = bytes.fromhex(sys.argv[2])
value = bytes(32)
if value == target:
    print(0); sys.exit(0)
for n, line in enumerate(lines, 1):
    value = hashlib.sha256(value + hashlib.sha256(line).digest()).digest()
    if value == target:
        print(n); sys.exit(0)
sys.exit("no prefix of the %d lines replays the PCR" % len(lines))
' "${1:?usage: tpm_log_prefix <log-base64> <pcr-hex>}" "${2:?usage: tpm_log_prefix <log-base64> <pcr-hex>}"
}

# ima_holds_sha256 <list-file> <sha256-hex> - does an ima-ng entry of the
# binary measurement list carry that file digest?
ima_holds_sha256() {
    python3 -I -c '
import struct, sys
b = open(sys.argv[1], "rb").read()
want = b"sha256:\0" + bytes.fromhex(sys.argv[2])
at = 0
while at < len(b):
    at += 24
    name_len = struct.unpack_from("<I", b, at)[0]
    name = b[at + 4:at + 4 + name_len]
    at += 4 + name_len
    data_len = struct.unpack_from("<I", b, at)[0]
    data = b[at + 4:at + 4 + data_len]
    at += 4 + data_len
    if name == b"ima-ng":
        field_len = struct.unpack_from("<I", data, 0)[0]
        if data[4:4 + field_len] == want:
            sys.exit(0)
sys.exit(1)
' "${1:?usage: ima_holds_sha256 <list-file> <sha256-hex>}" "${2:?usage: ima_holds_sha256 <list-file> <sha256-hex>}"
}

# ima_measures_executables - is an IMA policy measuring executed files in
# force? The policy itself is unreadable on a kernel built without
# CONFIG_IMA_READ_POLICY, so the answer is read off what it does: a file no
# boot has seen, executed once, shows in the list with its digest.
ima_measures_executables() {
    local dir probe digest list=/sys/kernel/security/ima/binary_runtime_measurements
    [ -r "$list" ] || return 1
    dir="$(mktemp -d /var/tmp/ebpfsentinel-ima-probe.XXXXXX)"
    probe="${dir}/probe"
    printf '#!/bin/sh\n# %s\nexit 0\n' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$probe"
    chmod 0755 "$probe"
    "$probe"
    digest="$(sha256sum "$probe" | cut -d' ' -f1)"
    cat "$list" >"${dir}/list"
    if ima_holds_sha256 "${dir}/list" "$digest"; then
        rm -rf "$dir"
        return 0
    fi
    rm -rf "$dir"
    return 1
}

# tpm_credential_parts <makecredential-output> - the credential blob and the
# encrypted secret `tpm2_makecredential -o` wrote, each base64 without its
# size prefix, on two lines. The file is a magic, a version, then the two
# size-prefixed structures.
tpm_credential_parts() {
    python3 -I -c '
import base64, struct, sys
b = open(sys.argv[1], "rb").read()
if struct.unpack_from(">I", b, 0)[0] != 0xBADCC0DE:
    sys.exit("not a tpm2_makecredential output")
at = 8
for _ in range(2):
    size = struct.unpack_from(">H", b, at)[0]
    print(base64.b64encode(b[at + 2:at + 2 + size]).decode())
    at += 2 + size
' "${1:?usage: tpm_credential_parts <makecredential-output>}"
}
