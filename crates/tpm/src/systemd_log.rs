//! systemd's `tpm2-measure.log`: what `systemd-pcrextend`, `systemd-pcrphase`
//! and the other systemd measurers extended after boot, at
//! `/run/log/systemd/tpm2-measure.log`.
//!
//! The file is JSON-SEQ (RFC 7464): every record starts with the record
//! separator `0x1E` and ends with a line feed. A record names its PCR, one
//! digest per bank (`hashAlg` and lowercase hex `digest`), and what was
//! measured (`content_type`, `content`), which the replay does not need.

use serde::Deserialize;

use crate::marshal::{Error, Result};

const RECORD_SEPARATOR: u8 = 0x1e;

/// One record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The PCR it was extended into.
    pub pcr: u32,
    /// The SHA-256 digest extended, when the record carries that bank.
    pub sha256: Option<[u8; 32]>,
    /// What kind of thing was measured (`systemd`), when said.
    pub content_type: Option<String>,
    /// What was measured, as written.
    pub content: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Wire {
    pcr: u32,
    digests: Vec<WireDigest>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    content: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDigest {
    hash_alg: String,
    digest: String,
}

/// Parse the whole log. A record cut short at the end of the file (a writer
/// interrupted mid-record) is refused like any other malformed record: the
/// replay would not match anyway, and the reason says where.
///
/// # Errors
///
/// A record does not start with the separator, is not JSON, or carries a
/// digest that is not hex of the bank's size.
pub fn parse(bytes: &[u8]) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    if bytes.is_empty() {
        return Ok(records);
    }
    if bytes[0] != RECORD_SEPARATOR {
        return Err(Error::malformed(
            "tpm2-measure.log: the file does not start with a record separator",
        ));
    }
    for (index, raw) in bytes[1..].split(|b| *b == RECORD_SEPARATOR).enumerate() {
        let text = raw.strip_suffix(b"\n").ok_or_else(|| {
            Error::malformed(format!(
                "tpm2-measure.log: record {index} does not end a line"
            ))
        })?;
        let wire: Wire = serde_json::from_slice(text)
            .map_err(|e| Error::malformed(format!("tpm2-measure.log: record {index}: {e}")))?;
        let mut sha256 = None;
        for digest in &wire.digests {
            if digest.hash_alg == "sha256" {
                sha256 = Some(crate::hex::decode32(&digest.digest).ok_or_else(|| {
                    Error::malformed(format!(
                        "tpm2-measure.log: record {index}: a sha256 digest that is not 64 hex digits"
                    ))
                })?);
            }
        }
        records.push(Record {
            pcr: wire.pcr,
            sha256,
            content_type: wire.content_type,
            content: wire.content,
        });
    }
    Ok(records)
}

/// The SHA-256 digests extended into `pcr`, in log order.
///
/// # Errors
///
/// A record into `pcr` carries no SHA-256 digest.
pub fn sha256_digests(records: &[Record], pcr: u32) -> Result<Vec<[u8; 32]>> {
    records
        .iter()
        .filter(|r| r.pcr == pcr)
        .map(|r| {
            r.sha256.ok_or_else(|| {
                Error::malformed(format!(
                    "tpm2-measure.log: a record into PCR {pcr} has no sha256 digest"
                ))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pcr: u32, sha256: &str) -> Vec<u8> {
        let mut out = vec![RECORD_SEPARATOR];
        out.extend_from_slice(
            format!(
                "{{\"pcr\":{pcr},\"digests\":[{{\"hashAlg\":\"sha1\",\"digest\":\"{}\"}},\
                 {{\"hashAlg\":\"sha256\",\"digest\":\"{sha256}\"}}],\
                 \"content_type\":\"systemd\",\"content\":{{\"string\":\"enter-initrd\"}}}}\n",
                "ab".repeat(20)
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn records_give_their_pcr_digest_and_content() {
        let mut bytes = record(11, &"0a".repeat(32));
        bytes.extend(record(15, &"0F".repeat(32)));
        let records = parse(&bytes).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].pcr, 11);
        assert_eq!(records[0].sha256, Some([0x0a; 32]));
        assert_eq!(records[1].sha256, Some([0x0f; 32]));
        assert_eq!(records[0].content_type.as_deref(), Some("systemd"));
        assert_eq!(
            records[0]
                .content
                .as_ref()
                .and_then(|c| c.get("string"))
                .and_then(|s| s.as_str()),
            Some("enter-initrd")
        );
        assert_eq!(sha256_digests(&records, 15).unwrap(), vec![[0x0f; 32]]);
        assert!(sha256_digests(&records, 13).unwrap().is_empty());
        assert!(parse(b"").unwrap().is_empty());
    }

    #[test]
    fn a_cut_or_malformed_record_is_refused() {
        let bytes = record(11, &"0a".repeat(32));
        assert!(parse(&bytes[..bytes.len() - 1]).is_err());
        assert!(parse(&bytes[1..]).is_err());
        assert!(parse(&record(11, &"0a".repeat(31))).is_err());
        assert!(parse(b"\x1enot json\n").is_err());
    }
}
