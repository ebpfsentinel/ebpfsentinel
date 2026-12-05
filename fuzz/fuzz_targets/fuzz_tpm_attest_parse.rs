#![no_main]

use libfuzzer_sys::fuzz_target;

use ebpfsentinel_tpm::attest::TpmsAttest;
use ebpfsentinel_tpm::eventlog::EventLog;
use ebpfsentinel_tpm::public::TpmtPublic;
use ebpfsentinel_tpm::signature::TpmtSignature;
use ebpfsentinel_tpm::{ima, measurement_log, replay, systemd_log};

// Every reader of TPM evidence a verifier hands bytes it did not write:
// the quote's attestation, signature and key, the firmware event log, the
// IMA list, systemd's log and the warden's measurement log. The first byte
// picks the reader; none may panic, and what parses replays without one.
fuzz_target!(|data: &[u8]| {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 8 {
        0 => {
            if let Ok(attest) = TpmsAttest::parse(bytes) {
                let values: Vec<(u8, [u8; 32])> = attest
                    .pcr_select
                    .iter()
                    .flat_map(|s| s.pcrs.iter().map(|p| (*p, [0u8; 32])))
                    .collect();
                let _ = replay::pcr_digest(&attest.pcr_select, &values);
            }
        }
        1 => {
            let _ = TpmtSignature::parse(bytes);
        }
        2 => {
            if let Ok(public) = TpmtPublic::parse(bytes) {
                let _ = public.name();
            }
            let _ = TpmtPublic::parse_sized(bytes);
        }
        3 => {
            if let Ok(log) = EventLog::parse(bytes) {
                for pcr in 0..24 {
                    let _ = log.replay(pcr);
                }
            }
        }
        4 => {
            if let Ok(entries) = ima::parse(bytes) {
                let _ = ima::replay(&entries, 10);
            }
            let _ = ima::parse_page(bytes);
        }
        5 => {
            if let Ok(records) = systemd_log::parse(bytes) {
                let _ = systemd_log::sha256_digests(&records, 15);
            }
        }
        6 => {
            let _ = measurement_log::parse(bytes);
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let _ = measurement_log::continuation(bytes, text);
            }
        }
    }
});
