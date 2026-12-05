#!/usr/bin/env bash
# Writes the evidence `tests/fixtures.rs` reads, from a software TPM this
# script starts and stops itself: a quote over a fixed nonce, its signature,
# the attestation and endorsement keys, and the four logs whose digests were
# extended into that TPM before the quote. Every tool is pointed at the
# swtpm socket; no hardware TPM is ever opened.
#
# Usage: generate.sh [output-dir]   (default: the directory of this script)
#
# Confirmed with swtpm 0.10.1 (libtpms 0.10.1) and tpm2-tools 5.7. Needs
# swtpm, swtpm_setup, tpm2-tools and python3; systemd-pcrextend is used when
# present.
#
# Files written:
#   quote.attest        TPMS_ATTEST, as `tpm2_quote -m` writes it
#   quote.sig           TPMT_SIGNATURE, as `tpm2_quote -s` writes it
#   ak.pub, ak.name     the AK as `tpm2_readpublic -o` (TPM2B_PUBLIC) and `-n`
#   ek-rsa.pub          EK template L-1, as `tpm2_createek -u` writes it
#   ek-ecc.pub          EK template L-2, the same way
#   ek-rsa.crt          the EK certificate swtpm_setup provisioned (DER), when
#                       its local CA could issue one
#   uefi.log            crypto-agile firmware log into PCRs 0 to 7
#   ima.log             ima-ng binary measurement list into PCR 10
#   systemd.log         tpm2-measure.log (JSON-SEQ) into PCR 11
#   measurements.jsonl  the warden's measurement log into PCR 13
#   expected.json       nonce, PCR values, digest, reset count, AK name, and
#                       which of the logs a real writer produced
#
# The firmware log and the IMA list are built here byte by byte (no firmware
# and no kernel IMA run against a software TPM on a socket); the firmware log
# is read back by `tpm2_eventlog`, and every PCR this script extends is read
# back from the TPM and compared with a replay before the quote is taken.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

NONCE=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
PCR=13
QUOTED=0,1,2,3,4,5,6,7,9,10,13
SYSTEMD_PCR=11
SYSTEMD_WORD=fixture-phase

for tool in swtpm swtpm_setup tpm2_createprimary tpm2_quote tpm2_checkquote \
    tpm2_createek tpm2_pcrextend tpm2_pcrread tpm2_readclock tpm2_eventlog python3; do
    command -v "$tool" >/dev/null || { echo "generate.sh: $tool not installed" >&2; exit 1; }
done

TMP="$(mktemp -d)"
SWTPM_PID=""
cleanup() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

# ── The TPM: provisioned with an EK certificate, served on loopback ──
mkdir -p "$TMP/state" "$TMP/ca"
cat >"$TMP/swtpm-localca.conf" <<EOF
statedir = $TMP/ca
signingkey = $TMP/ca/signkey.pem
issuercert = $TMP/ca/issuercert.pem
certserial = $TMP/ca/certserial
EOF
cat >"$TMP/swtpm-localca.options" <<EOF
--platform-manufacturer fixture
--platform-version 2.1
--platform-model swtpm
EOF
cat >"$TMP/swtpm_setup.conf" <<EOF
create_certs_tool = $(command -v swtpm_localca || echo swtpm_localca)
create_certs_tool_config = $TMP/swtpm-localca.conf
create_certs_tool_options = $TMP/swtpm-localca.options
EOF

setup=(swtpm_setup --tpm2 --tpmstate "$TMP/state" --createek --pcr-banks sha256
    --overwrite --config "$TMP/swtpm_setup.conf")
if "${setup[@]}" --create-ek-cert >"$TMP/setup.log" 2>&1; then
    EK_CERT_PROVISIONED=1
else
    echo "generate.sh: no EK certificate (swtpm_localca refused), provisioning without one" >&2
    "${setup[@]}" >>"$TMP/setup.log" 2>&1 || { cat "$TMP/setup.log" >&2; exit 1; }
    EK_CERT_PROVISIONED=0
fi

PORT="$(python3 -I -c 'import socket
for _ in range(64):
    a = socket.socket(); a.bind(("127.0.0.1", 0)); p = a.getsockname()[1]
    b = socket.socket()
    try:
        b.bind(("127.0.0.1", p + 1)); print(p); break
    except OSError:
        pass
    finally:
        a.close(); b.close()')"
swtpm socket --tpm2 --tpmstate "dir=$TMP/state" \
    --server "type=tcp,port=$PORT,bindaddr=127.0.0.1" \
    --ctrl "type=tcp,port=$((PORT + 1)),bindaddr=127.0.0.1" \
    --flags not-need-init,startup-clear \
    --pid "file=$TMP/swtpm.pid" --log "file=$TMP/swtpm.log" --daemon
for _ in $(seq 50); do
    [[ -s "$TMP/swtpm.pid" ]] && break
    sleep 0.1
done
SWTPM_PID="$(cat "$TMP/swtpm.pid")"
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$PORT"

# No resource manager sits in front of the socket: every transient object
# and session a tool leaves loaded is flushed before the next one.
flush() {
    tpm2_flushcontext -t >/dev/null
    tpm2_flushcontext -s >/dev/null
}

# ── Keys ──
tpm2_createprimary -C e -g sha256 -G ecc256:ecdsa-sha256:null \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign' \
    -c "$TMP/ak.ctx" >/dev/null
tpm2_readpublic -c "$TMP/ak.ctx" -o "$OUT/ak.pub" -n "$OUT/ak.name" >/dev/null
flush
tpm2_createek -G rsa -c "$TMP/ek-rsa.ctx" -u "$OUT/ek-rsa.pub" >/dev/null
flush
tpm2_createek -G ecc -c "$TMP/ek-ecc.ctx" -u "$OUT/ek-ecc.pub" >/dev/null
flush
rm -f "$OUT/ek-rsa.crt"
EK_CERT=false
if [[ "$EK_CERT_PROVISIONED" == 1 ]] && tpm2_nvread 0x01c00002 -o "$OUT/ek-rsa.crt" >/dev/null 2>&1; then
    EK_CERT=true
else
    rm -f "$OUT/ek-rsa.crt"
fi

RESET_COUNT="$(tpm2_readclock | sed -n 's/^ *reset_count: *\([0-9]*\).*/\1/p')"

# ── Logs, each digest extended as it is written ──
SYSTEMD_SOURCE=systemd-pcrextend
PCREXTEND="$(command -v systemd-pcrextend || echo /usr/lib/systemd/systemd-pcrextend)"
rm -f "$OUT/systemd.log"
if [[ -x "$PCREXTEND" ]] && SYSTEMD_MEASURE_LOG_USERSPACE="$OUT/systemd.log" \
    "$PCREXTEND" --tpm2-device="$TPM2TOOLS_TCTI" --pcr="$SYSTEMD_PCR" --bank=sha256 \
    "$SYSTEMD_WORD" >"$TMP/pcrextend.log" 2>&1 && [[ -s "$OUT/systemd.log" ]]; then
    :
else
    if tpm2_pcrread "sha256:$SYSTEMD_PCR" | grep -q '0x[0-9A-F]*[1-9A-F]'; then
        echo "generate.sh: systemd-pcrextend failed after extending PCR $SYSTEMD_PCR" >&2
        cat "$TMP/pcrextend.log" >&2
        exit 1
    fi
    SYSTEMD_SOURCE=synthesized
    rm -f "$OUT/systemd.log"
fi
flush

python3 -I - "$OUT" "$TMP/extends" "$SYSTEMD_SOURCE" "$SYSTEMD_PCR" "$SYSTEMD_WORD" \
    "$PCR" "$RESET_COUNT" <<'PY'
import hashlib, json, struct, sys

out, extends, systemd_source, systemd_pcr, systemd_word, pcr, reset_count = sys.argv[1:]
systemd_pcr, pcr, reset_count = int(systemd_pcr), int(pcr), int(reset_count)
sha256 = lambda b: hashlib.sha256(b).digest()
plan = []  # (pcr, digest) in extend order, written for the shell to extend

# Firmware log: Spec ID Event03 header (SHA-1 format), then TCG_PCR_EVENT2s.
EV_POST_CODE, EV_NO_ACTION, EV_SEPARATOR, EV_S_CRTM_VERSION = 0x1, 0x3, 0x4, 0x8
EV_EFI_ACTION = 0x80000007
spec = b"Spec ID Event03\0" + struct.pack("<IBBBBIHHB", 0, 0, 2, 0, 2, 1, 0x000B, 32, 0)
uefi = struct.pack("<II", 0, EV_NO_ACTION) + b"\0" * 20 + struct.pack("<I", len(spec)) + spec
def event(index, kind, data):
    global uefi
    digest = sha256(data)
    uefi += struct.pack("<IIIH", index, kind, 1, 0x000B) + digest + struct.pack("<I", len(data)) + data
    plan.append((index, digest))
event(0, EV_S_CRTM_VERSION, "1.0\0".encode("utf-16-le"))
event(0, EV_POST_CODE, b"fixture firmware volume")
event(4, EV_EFI_ACTION, b"Calling EFI Application from Boot Option")
for index in range(8):
    event(index, EV_SEPARATOR, b"\0\0\0\0")
open(f"{out}/uefi.log", "wb").write(uefi)

def replay(index):
    value = b"\0" * 32
    for p, d in plan:
        if p == index:
            value = sha256(value + d)
    return value

# IMA list, ima-ng: boot_aggregate over PCRs 0 to 9, one file, one violation.
def ima_entry(file_digest, path, violation=False):
    data = b""
    for field in (b"sha256:\0" + file_digest, path.encode() + b"\0"):
        data += struct.pack("<I", len(field)) + field
    sha1 = b"\0" * 20 if violation else hashlib.sha1(data).digest()
    plan.append((10, b"\xff" * 32 if violation else sha256(data)))
    return struct.pack("<I", 10) + sha1 + struct.pack("<I", 6) + b"ima-ng" + struct.pack("<I", len(data)) + data
ima = ima_entry(sha256(b"".join(replay(i) for i in range(10))), "boot_aggregate")
ima += ima_entry(sha256(b"fixture warden"), "/usr/local/bin/ebpfsentinel-warden")
ima += ima_entry(b"\0" * 32, "/var/log/fixture", violation=True)
open(f"{out}/ima.log", "wb").write(ima)

# systemd: a record systemd-pcrextend wrote (its extend already done), or
# one in its format, extended here.
if systemd_source == "synthesized":
    digest = sha256(systemd_word.encode())
    record = {"pcr": systemd_pcr, "digests": [{"hashAlg": "sha256", "digest": digest.hex()}],
              "content_type": "systemd", "content": {"string": systemd_word}}
    open(f"{out}/systemd.log", "wb").write(b"\x1e" + json.dumps(record).encode() + b"\n")
    plan.append((systemd_pcr, digest))

# The warden's measurement log, serialised as serde_json writes it.
def line(seq, entry):
    return json.dumps({"v": 1, "seq": seq, "time": "2026-01-01T00:00:00Z", **entry},
                      separators=(",", ":")).encode()
lines = [
    line(0, {"kind": "start", "boot_id": "6d3f0c1e-2a4b-4c5d-8e9f-0a1b2c3d4e5f",
             "tpm_reset_count": reset_count, "pcr": pcr, "warden_version": "0.0.0-dev"}),
    line(1, {"kind": "guard", "state": "enforced"}),
    line(2, {"kind": "load", "object": "xdp-firewall",
             "object_sha256": sha256(b"fixture object").hex(),
             "program": "xdp_firewall", "signed": True}),
    line(3, {"kind": "outcome", "of_seq": 2, "outcome": "loaded"}),
]
open(f"{out}/measurements.jsonl", "wb").write(b"".join(l + b"\n" for l in lines))
plan.extend((pcr, sha256(l)) for l in lines)

with open(extends, "w") as f:
    for p, d in plan:
        if not (systemd_source != "synthesized" and p == systemd_pcr):
            f.write(f"{p} {d.hex()}\n")
PY

while read -r index digest; do
    tpm2_pcrextend "$index:sha256=$digest"
done <"$TMP/extends"

# ── Read back: the TPM, the replay and tpm2_eventlog agree, or nothing is quoted ──
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13 -o "$TMP/pcrs.bin" >/dev/null
tpm2_eventlog "$OUT/uefi.log" >"$TMP/eventlog.yaml"

# ── The quote ──
tpm2_quote -c "$TMP/ak.ctx" -g sha256 -l "sha256:$QUOTED" -q "$NONCE" \
    -m "$OUT/quote.attest" -s "$OUT/quote.sig" >/dev/null
flush
tpm2_checkquote -u "$OUT/ak.pub" -m "$OUT/quote.attest" -s "$OUT/quote.sig" \
    -q "$NONCE" -g sha256 >/dev/null

SWTPM_VERSION="$(swtpm --version 2>&1 | head -n1)"
TPM2_TOOLS_VERSION="$(tpm2_quote --version 2>&1 | head -n1)"

python3 -I - "$OUT" "$TMP" "$NONCE" "$PCR" "$QUOTED" "$RESET_COUNT" "$EK_CERT" \
    "$SYSTEMD_PCR" "$SYSTEMD_SOURCE" "$SWTPM_VERSION" "$TPM2_TOOLS_VERSION" <<'PY'
import hashlib, json, re, struct, sys

(out, tmp, nonce, pcr, quoted, reset_count, ek_cert, systemd_pcr, systemd_source,
 swtpm_version, tpm2_tools_version) = sys.argv[1:]
pcr, reset_count, systemd_pcr = int(pcr), int(reset_count), int(systemd_pcr)
quoted = [int(i) for i in quoted.split(",")]
sha256 = lambda b: hashlib.sha256(b).digest()

raw = open(f"{tmp}/pcrs.bin", "rb").read()
values = {i: raw[32 * i:32 * (i + 1)] for i in range(14)}

# Replay what was extended, from every log, and hold the TPM to it.
replayed = {i: b"\0" * 32 for i in range(14)}
def extend(i, d):
    replayed[i] = sha256(replayed[i] + d)
uefi = open(f"{out}/uefi.log", "rb").read()
at = 32 + struct.unpack_from("<I", uefi, 28)[0]
while at < len(uefi):
    index, kind, count, alg = struct.unpack_from("<IIIH", uefi, at)
    digest = uefi[at + 14:at + 46]
    size = struct.unpack_from("<I", uefi, at + 46)[0]
    extend(index, digest)
    at += 50 + size
ima = open(f"{out}/ima.log", "rb").read()
at = 0
while at < len(ima):
    index = struct.unpack_from("<I", ima, at)[0]
    sha1 = ima[at + 4:at + 24]
    name_len = struct.unpack_from("<I", ima, at + 24)[0]
    at += 28 + name_len
    data_len = struct.unpack_from("<I", ima, at)[0]
    data = ima[at + 4:at + 4 + data_len]
    at += 4 + data_len
    extend(index, b"\xff" * 32 if sha1 == b"\0" * 20 else sha256(data))
for record in open(f"{out}/systemd.log", "rb").read().split(b"\x1e")[1:]:
    parsed = json.loads(record)
    for d in parsed["digests"]:
        if d["hashAlg"] == "sha256":
            extend(parsed["pcr"], bytes.fromhex(d["digest"]))
for l in open(f"{out}/measurements.jsonl", "rb").read().splitlines():
    extend(pcr, sha256(l))
for i in range(14):
    if replayed[i] != values[i]:
        sys.exit(f"generate.sh: PCR {i} reads {values[i].hex()}, the logs replay {replayed[i].hex()}")

# tpm2_eventlog's own replay of the firmware log.
text = open(f"{tmp}/eventlog.yaml").read()
bank = text[text.rindex("sha256:"):]
seen = set()
for index, value in re.findall(r"^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]{64})", bank, re.M):
    if bytes.fromhex(value) != values[int(index)]:
        sys.exit(f"generate.sh: tpm2_eventlog replays PCR {index} to {value.lower()}")
    seen.add(int(index))
if not set(range(8)) <= seen:
    sys.exit(f"generate.sh: tpm2_eventlog replayed PCRs {sorted(seen)}, not 0 to 7")

expected = {
    "nonce": nonce,
    "pcr": pcr,
    "quoted_pcrs": quoted,
    "pcr_values": {str(i): values[i].hex() for i in range(14)},
    "pcr_digest": sha256(b"".join(values[i] for i in quoted)).hex(),
    "reset_count": reset_count,
    "ak_name": open(f"{out}/ak.name", "rb").read().hex(),
    "ek_certificate": ek_cert == "true",
    "systemd_pcr": systemd_pcr,
    "systemd_log_source": systemd_source,
    "uefi_log_source": "synthesized",
    "ima_log_source": "synthesized",
    "swtpm": swtpm_version,
    "tpm2_tools": tpm2_tools_version,
}
with open(f"{out}/expected.json", "w") as f:
    json.dump(expected, f, indent=2)
    f.write("\n")
PY

echo "generate.sh: fixtures written to $OUT"
