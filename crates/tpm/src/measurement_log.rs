//! The warden's measurement log: one JSON line per event, each line's digest
//! extended into the chosen PCR.
//!
//! The value extended is SHA-256 of the line's exact bytes without the
//! trailing newline ([`line_digest`]): nothing is canonicalised, the reader
//! hashes what it reads. Every line carries `v` (always 1), `seq` (from 0 in
//! each boot), `time` (RFC 3339 UTC) and `kind`, then the fields of its kind.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::marshal::{Error, Result};

/// The format version every line carries.
pub const VERSION: u32 = 1;

/// The file's name inside the log directory.
pub const FILE_NAME: &str = "measurements.jsonl";

/// Largest log, in bytes. Past it a `full` line is written and nothing else
/// in that boot.
pub const CAP_BYTES: u64 = 16 << 20;

/// Bytes kept free below [`CAP_BYTES`] so the `full` line always fits.
pub const FULL_RESERVE: u64 = 256;

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    /// Format version, [`VERSION`].
    pub v: u32,
    /// Position in this boot's log, from 0.
    pub seq: u64,
    /// When the line was written, RFC 3339 UTC to the second.
    pub time: String,
    /// What the line records.
    #[serde(flatten)]
    pub entry: Entry,
}

/// What a line records, tagged by `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    /// The warden's first start in this boot: the file was truncated.
    Start {
        /// `/proc/sys/kernel/random/boot_id`.
        boot_id: String,
        /// The TPM's reset count, as the quote's clock info will carry it.
        tpm_reset_count: u32,
        /// The PCR every line is extended into.
        pcr: u8,
        /// The warden's version.
        warden_version: String,
    },
    /// The warden restarted in the same boot.
    Resume {
        /// `/proc/sys/kernel/random/boot_id`.
        boot_id: String,
        /// The warden's version.
        warden_version: String,
    },
    /// The load guard was attached, or reported absent.
    Guard {
        /// Attached or not.
        state: GuardState,
        /// Why it is absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// A program about to be loaded, written before the loader runs.
    Load {
        /// The release name stem of the object (`xdp-firewall`).
        object: String,
        /// SHA-256 of the object file as read from disk, lowercase hex.
        #[serde(with = "hex32")]
        object_sha256: [u8; 32],
        /// The program's name inside the object.
        program: String,
        /// Whether it went through the signed loader.
        signed: bool,
    },
    /// What became of the load at `of_seq`.
    Outcome {
        /// The `seq` of the `load` line.
        of_seq: u64,
        /// The result.
        outcome: Outcome,
        /// The kernel's error number, when the load failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
    },
    /// The cap was reached: no line follows in this boot.
    Full {
        /// The cap, in bytes.
        cap_bytes: u64,
    },
}

/// The load guard's state on a `guard` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardState {
    /// Attached: loads without a token are refused.
    Enforced,
    /// Not attached.
    Absent,
}

/// The result of a load on an `outcome` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The kernel accepted the program.
    Loaded,
    /// The signed loader refused it before the kernel saw it.
    Refused,
    /// The kernel refused it.
    Failed,
}

impl Line {
    /// A line stamped with the current time.
    #[must_use]
    pub fn now(seq: u64, entry: Entry) -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            v: VERSION,
            seq,
            time: rfc3339_utc(secs),
            entry,
        }
    }

    /// The line's bytes, without the newline: what is written, then hashed.
    ///
    /// # Errors
    ///
    /// Serialisation failed, which a line of these types never does.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| Error::malformed(format!("measurement line: {e}")))
    }
}

/// The digest a line extends: SHA-256 of its bytes without the trailing
/// newline.
#[must_use]
pub fn line_digest(line: &[u8]) -> [u8; 32] {
    crate::sha256(line.strip_suffix(b"\n").unwrap_or(line))
}

/// A line as read back: parsed, with the digest of its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadLine {
    /// The parsed line.
    pub line: Line,
    /// SHA-256 of the bytes read, newline excluded.
    pub digest: [u8; 32],
}

/// Parse a whole log. Every line ends with a newline; a last line without
/// one was cut mid-write.
///
/// # Errors
///
/// A line is cut, empty, not JSON, or not a known kind.
pub fn parse(bytes: &[u8]) -> Result<Vec<ReadLine>> {
    let mut lines = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .ok_or_else(|| Error::malformed(format!("measurement line {} is cut", lines.len())))?;
        let raw = &rest[..end];
        let line: Line = serde_json::from_slice(raw)
            .map_err(|e| Error::malformed(format!("measurement line {}: {e}", lines.len())))?;
        lines.push(ReadLine {
            line,
            digest: line_digest(raw),
        });
        rest = &rest[end + 1..];
    }
    Ok(lines)
}

/// How a warden starting goes on with the log it finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Continuation {
    /// No log of this boot: truncate and write `start` at `seq` 0.
    Start,
    /// A log of this boot: append, from `next_seq`.
    Resume {
        /// The `seq` the next line takes.
        next_seq: u64,
        /// The log ends with `full`: nothing more is written.
        full: bool,
    },
}

/// What to do with the log `existing` when the boot is `boot_id`.
///
/// # Errors
///
/// The log is not readable: it is neither rewritten nor appended to, and the
/// warden reports the TPM unavailable.
pub fn continuation(existing: &[u8], boot_id: &str) -> Result<Continuation> {
    let lines = parse(existing)?;
    let Some(first) = lines.first() else {
        return Ok(Continuation::Start);
    };
    let same_boot = matches!(&first.line.entry, Entry::Start { boot_id: b, .. } if b == boot_id);
    if !same_boot {
        if matches!(first.line.entry, Entry::Start { .. }) {
            return Ok(Continuation::Start);
        }
        return Err(Error::malformed(
            "the measurement log does not open with a start line",
        ));
    }
    let last = lines.last().map_or(&first.line, |l| &l.line);
    Ok(Continuation::Resume {
        next_seq: last.seq + 1,
        full: matches!(last.entry, Entry::Full { .. }),
    })
}

/// Whether a line of `line_len` bytes (newline excluded) fits in a log of
/// `log_len` bytes, keeping room for the `full` line.
#[must_use]
pub fn fits(log_len: u64, line_len: usize) -> bool {
    log_len + line_len as u64 + 1 + FULL_RESERVE <= CAP_BYTES
}

/// `secs` since the Unix epoch as RFC 3339 UTC, to the second.
#[must_use]
pub fn rfc3339_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Proleptic Gregorian date of a day count since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`, for days on or after the epoch).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        crate::hex::decode32(&text)
            .ok_or_else(|| serde::de::Error::custom("a SHA-256 digest is 64 hex digits"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seq: u64, entry: Entry) -> Line {
        Line {
            v: VERSION,
            seq,
            time: "2026-12-05T09:12:03Z".to_owned(),
            entry,
        }
    }

    fn start(boot_id: &str) -> Entry {
        Entry::Start {
            boot_id: boot_id.to_owned(),
            tpm_reset_count: 4,
            pcr: 13,
            warden_version: "0.0.0-dev".to_owned(),
        }
    }

    fn log(lines: &[Line]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            out.extend(line.to_bytes().unwrap());
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn a_load_line_is_written_as_the_contract_shows() {
        let line = at(
            4,
            Entry::Load {
                object: "xdp-firewall".to_owned(),
                object_sha256: [0x9f; 32],
                program: "xdp_firewall".to_owned(),
                signed: true,
            },
        );
        let expected = format!(
            "{{\"v\":1,\"seq\":4,\"time\":\"2026-12-05T09:12:03Z\",\"kind\":\"load\",\
             \"object\":\"xdp-firewall\",\"object_sha256\":\"{}\",\"program\":\"xdp_firewall\",\
             \"signed\":true}}",
            "9f".repeat(32)
        );
        assert_eq!(
            String::from_utf8(line.to_bytes().unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn optional_fields_are_left_out_when_absent() {
        let outcome = at(
            5,
            Entry::Outcome {
                of_seq: 4,
                outcome: Outcome::Loaded,
                errno: None,
            },
        );
        let text = String::from_utf8(outcome.to_bytes().unwrap()).unwrap();
        assert!(text.ends_with("\"kind\":\"outcome\",\"of_seq\":4,\"outcome\":\"loaded\"}"));
        let failed = at(
            5,
            Entry::Outcome {
                of_seq: 4,
                outcome: Outcome::Failed,
                errno: Some(-13),
            },
        );
        assert!(
            String::from_utf8(failed.to_bytes().unwrap())
                .unwrap()
                .ends_with("\"errno\":-13}")
        );
        let guard = at(
            1,
            Entry::Guard {
                state: GuardState::Enforced,
                reason: None,
            },
        );
        assert!(
            String::from_utf8(guard.to_bytes().unwrap())
                .unwrap()
                .ends_with("\"kind\":\"guard\",\"state\":\"enforced\"}")
        );
    }

    #[test]
    fn every_kind_round_trips_and_its_digest_is_of_the_bytes_read() {
        let lines = [
            at(0, start("b1")),
            at(
                1,
                Entry::Guard {
                    state: GuardState::Absent,
                    reason: Some("no BPF LSM".to_owned()),
                },
            ),
            at(
                2,
                Entry::Resume {
                    boot_id: "b1".to_owned(),
                    warden_version: "0.0.0-dev".to_owned(),
                },
            ),
            at(
                3,
                Entry::Load {
                    object: "tc-ids".to_owned(),
                    object_sha256: [1; 32],
                    program: "tc_ids".to_owned(),
                    signed: false,
                },
            ),
            at(
                4,
                Entry::Outcome {
                    of_seq: 3,
                    outcome: Outcome::Refused,
                    errno: None,
                },
            ),
            at(
                5,
                Entry::Full {
                    cap_bytes: CAP_BYTES,
                },
            ),
        ];
        let bytes = log(&lines);
        let read = parse(&bytes).unwrap();
        assert_eq!(
            read.iter().map(|r| r.line.clone()).collect::<Vec<_>>(),
            lines
        );
        let first_end = bytes.iter().position(|b| *b == b'\n').unwrap();
        assert_eq!(read[0].digest, crate::sha256(&bytes[..first_end]));
        assert_eq!(line_digest(&bytes[..=first_end]), read[0].digest);
    }

    #[test]
    fn a_cut_or_foreign_line_is_refused() {
        let bytes = log(&[at(0, start("b1"))]);
        assert!(
            parse(&bytes[..bytes.len() - 1])
                .unwrap_err()
                .to_string()
                .contains("cut")
        );
        assert!(parse(b"{\"v\":1,\"seq\":0,\"time\":\"t\",\"kind\":\"reboot\"}\n").is_err());
        let bad_digest = format!(
            "{{\"v\":1,\"seq\":0,\"time\":\"t\",\"kind\":\"load\",\"object\":\"o\",\
             \"object_sha256\":\"{}\",\"program\":\"p\",\"signed\":true}}\n",
            "ab".repeat(31)
        );
        assert!(parse(bad_digest.as_bytes()).is_err());
    }

    #[test]
    fn a_log_of_this_boot_resumes_and_any_other_starts_over() {
        assert_eq!(continuation(b"", "b1").unwrap(), Continuation::Start);
        let this_boot = log(&[
            at(0, start("b1")),
            at(
                1,
                Entry::Guard {
                    state: GuardState::Enforced,
                    reason: None,
                },
            ),
        ]);
        assert_eq!(
            continuation(&this_boot, "b1").unwrap(),
            Continuation::Resume {
                next_seq: 2,
                full: false
            }
        );
        assert_eq!(continuation(&this_boot, "b2").unwrap(), Continuation::Start);
        let full = log(&[
            at(0, start("b1")),
            at(
                1,
                Entry::Full {
                    cap_bytes: CAP_BYTES,
                },
            ),
        ]);
        assert_eq!(
            continuation(&full, "b1").unwrap(),
            Continuation::Resume {
                next_seq: 2,
                full: true
            }
        );
        let headless = log(&[at(
            0,
            Entry::Full {
                cap_bytes: CAP_BYTES,
            },
        )]);
        assert!(continuation(&headless, "b1").is_err());
        assert!(continuation(b"garbage\n", "b1").is_err());
    }

    #[test]
    fn the_cap_keeps_room_for_the_full_line() {
        assert!(fits(0, 200));
        assert!(fits(CAP_BYTES - FULL_RESERVE - 101, 100));
        assert!(!fits(CAP_BYTES - FULL_RESERVE - 100, 100));
        let full = at(
            u64::MAX,
            Entry::Full {
                cap_bytes: CAP_BYTES,
            },
        );
        assert!((full.to_bytes().unwrap().len() as u64) < FULL_RESERVE);
    }

    #[test]
    fn times_are_rfc3339_utc() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_796_462_323), "2026-12-05T09:18:43Z");
        assert_eq!(Line::now(0, start("b")).time.len(), 20);
    }
}
