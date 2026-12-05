//! The parsers against what real tools wrote: a quote, its signature and the
//! keys from swtpm through tpm2-tools, and the logs whose every digest was
//! extended into that TPM before the quote was taken. `fixtures/generate.sh`
//! writes them and states which tool wrote each; `TPM_FIXTURE_DIR` points
//! the test at another set, the one the CI lane generates fresh.

#![allow(clippy::panic, clippy::expect_used)]

use std::fmt::Write as _;
use std::path::PathBuf;

use ebpfsentinel_tpm::attest::TpmsAttest;
use ebpfsentinel_tpm::eventlog::EventLog;
use ebpfsentinel_tpm::marshal::PcrSelection;
use ebpfsentinel_tpm::measurement_log::{self, Entry};
use ebpfsentinel_tpm::public::{
    self, AK_ATTRIBUTES, ECC_NIST_P256, EK_ATTRIBUTES, EK_POLICY_A_SHA256, PublicKey, SymDef,
    TpmtPublic,
};
use ebpfsentinel_tpm::signature::TpmtSignature;
use ebpfsentinel_tpm::{alg, ima, quoted_pcrs, replay, systemd_log};
use serde_json::Value;

fn dir() -> PathBuf {
    std::env::var_os("TPM_FIXTURE_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        PathBuf::from,
    )
}

fn read(name: &str) -> Vec<u8> {
    let path = dir().join(name);
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; tests/fixtures/generate.sh writes it",
            path.display()
        )
    })
}

fn expected() -> Value {
    serde_json::from_slice(&read("expected.json")).expect("expected.json is JSON")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn number(expected: &Value, key: &str) -> u64 {
    expected[key]
        .as_u64()
        .unwrap_or_else(|| panic!("expected.json: {key} is not a number"))
}

fn text<'a>(expected: &'a Value, key: &str) -> &'a str {
    expected[key]
        .as_str()
        .unwrap_or_else(|| panic!("expected.json: {key} is not a string"))
}

/// The value the TPM held in `pcr` when the quote was taken.
fn pcr_value(expected: &Value, pcr: u32) -> [u8; 32] {
    let digits = expected["pcr_values"][pcr.to_string()]
        .as_str()
        .unwrap_or_else(|| panic!("expected.json: no value for PCR {pcr}"));
    let bytes: Vec<u8> = (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("PCR value is hex"))
        .collect();
    bytes.try_into().expect("PCR value is 32 bytes")
}

fn warden_pcr(expected: &Value) -> u8 {
    u8::try_from(number(expected, "pcr")).expect("the PCR fits a byte")
}

#[test]
fn the_quote_signs_the_nonce_over_the_pcrs_the_logs_replay() {
    let expected = expected();
    let attest = TpmsAttest::parse(&read("quote.attest")).expect("quote.attest parses");
    assert_eq!(hex(&attest.extra_data), text(&expected, "nonce"));

    let pcrs = quoted_pcrs(warden_pcr(&expected));
    assert_eq!(
        attest.pcr_select,
        vec![PcrSelection::new(alg::SHA256, &pcrs)]
    );
    let values: Vec<(u8, [u8; 32])> = pcrs
        .iter()
        .map(|pcr| (*pcr, pcr_value(&expected, u32::from(*pcr))))
        .collect();
    let digest = replay::pcr_digest(&attest.pcr_select, &values).expect("digest of the values");
    assert_eq!(attest.pcr_digest, digest);
    assert_eq!(hex(&digest), text(&expected, "pcr_digest"));
    assert_eq!(
        u64::from(attest.clock_info.reset_count),
        number(&expected, "reset_count")
    );
}

#[test]
fn the_signature_is_ecdsa_over_sha256() {
    let signature = TpmtSignature::parse(&read("quote.sig")).expect("quote.sig parses");
    let TpmtSignature::Ecdsa { hash, r, s } = signature else {
        panic!("an AK made from the AK template signs with ECDSA");
    };
    assert_eq!(hash, alg::SHA256);
    assert!(!r.is_empty() && r.len() <= 32, "r is {} bytes", r.len());
    assert!(!s.is_empty() && s.len() <= 32, "s is {} bytes", s.len());
}

#[test]
fn the_ak_tpm2_tools_made_is_the_ak_template_and_its_name_matches() {
    let expected = expected();
    let ak = TpmtPublic::parse_sized(&read("ak.pub")).expect("ak.pub parses");
    assert_eq!(ak.attributes, AK_ATTRIBUTES);
    let name = ak.name().expect("a SHA-256 name");
    assert_eq!(name, read("ak.name"));
    assert_eq!(hex(&name), text(&expected, "ak_name"));

    // Everything but the unique field, whose two empty sizes close the
    // template and whose point closes the key.
    let template = public::ak_template();
    let shared = template.len() - 4;
    assert_eq!(ak.as_bytes()[..shared], template[..shared]);
    let (x, y) = ak.ec_point().expect("an ECC key");
    assert_eq!((x.len(), y.len()), (32, 32));
}

#[test]
fn both_endorsement_keys_are_the_low_range_templates() {
    let aes = Some(SymDef {
        alg: alg::AES,
        key_bits: 128,
        mode: alg::CFB,
    });
    let rsa = TpmtPublic::parse_sized(&read("ek-rsa.pub")).expect("ek-rsa.pub parses");
    assert_eq!(rsa.attributes, EK_ATTRIBUTES);
    assert_eq!(rsa.auth_policy, EK_POLICY_A_SHA256);
    let PublicKey::Rsa {
        symmetric,
        key_bits,
        ..
    } = &rsa.key
    else {
        panic!("template L-1 is an RSA key");
    };
    assert_eq!((*symmetric, *key_bits), (aes, 2048));

    let ecc = TpmtPublic::parse_sized(&read("ek-ecc.pub")).expect("ek-ecc.pub parses");
    assert_eq!(ecc.attributes, EK_ATTRIBUTES);
    assert_eq!(ecc.auth_policy, EK_POLICY_A_SHA256);
    let PublicKey::Ecc {
        symmetric, curve, ..
    } = &ecc.key
    else {
        panic!("template L-2 is an ECC key");
    };
    assert_eq!((*symmetric, *curve), (aes, ECC_NIST_P256));
}

#[test]
fn the_ek_certificate_certifies_the_rsa_ek() {
    let expected = expected();
    if expected["ek_certificate"] != Value::Bool(true) {
        // generate.sh records whether swtpm_setup's local CA issued one.
        return;
    }
    let rsa = TpmtPublic::parse_sized(&read("ek-rsa.pub")).expect("ek-rsa.pub parses");
    let (modulus, _) = rsa.rsa_modulus().expect("an RSA key");
    let certificate = read("ek-rsa.crt");
    assert!(
        certificate
            .windows(modulus.len())
            .any(|window| window == modulus),
        "the certificate does not carry the EK's modulus"
    );
}

#[test]
fn the_firmware_log_replays_pcrs_0_to_7() {
    let expected = expected();
    let log = EventLog::parse(&read("uefi.log")).expect("uefi.log parses");
    assert_eq!(log.algorithms, vec![(alg::SHA256, 32)]);
    for pcr in 0..8 {
        assert_eq!(
            log.replay(pcr).expect("SHA-256 digests"),
            pcr_value(&expected, pcr),
            "PCR {pcr}"
        );
    }
}

#[test]
fn the_ima_list_replays_pcr_10() {
    let expected = expected();
    let entries = ima::parse(&read("ima.log")).expect("ima.log parses");
    assert_eq!(ima::replay(&entries, 10), pcr_value(&expected, 10));
    assert_eq!(entries[0].path.as_deref(), Some("boot_aggregate"));
    assert_eq!(entries.iter().filter(|e| e.is_violation()).count(), 1);
}

#[test]
fn the_systemd_log_replays_its_pcr() {
    let expected = expected();
    let pcr = u32::try_from(number(&expected, "systemd_pcr")).expect("a PCR index");
    let records = systemd_log::parse(&read("systemd.log")).expect("systemd.log parses");
    let digests = systemd_log::sha256_digests(&records, pcr).expect("SHA-256 digests");
    assert!(!digests.is_empty());
    assert_eq!(replay::replay(pcr, digests), pcr_value(&expected, pcr));
}

#[test]
fn the_measurement_log_replays_the_warden_pcr_and_reads_back_byte_for_byte() {
    let expected = expected();
    let pcr = warden_pcr(&expected);
    let bytes = read("measurements.jsonl");
    let lines = measurement_log::parse(&bytes).expect("measurements.jsonl parses");

    let replayed = replay::replay(u32::from(pcr), lines.iter().map(|l| l.digest));
    assert_eq!(replayed, pcr_value(&expected, u32::from(pcr)));

    let mut written = Vec::new();
    for read_line in &lines {
        written.extend(read_line.line.to_bytes().expect("a line serialises"));
        written.push(b'\n');
    }
    assert_eq!(written, bytes, "the warden would not write these lines");

    let Entry::Start {
        tpm_reset_count,
        pcr: started_on,
        ..
    } = &lines[0].line.entry
    else {
        panic!("the log opens with a start line");
    };
    assert_eq!(
        u64::from(*tpm_reset_count),
        number(&expected, "reset_count")
    );
    assert_eq!(*started_on, pcr);
}
