//! The IMA measurement list, binary format, as the kernel exposes it at
//! `/sys/kernel/security/ima/binary_runtime_measurements`.
//!
//! Each entry is the PCR, the SHA-1 template digest, the template name and,
//! for every template but the legacy `ima` one, the length-prefixed template
//! data. The digest extended into the SHA-256 bank is SHA-256 of the template
//! data; a violation (an entry whose SHA-1 digest is zero) extends `0xff`
//! bytes instead. The file path and the file digest are read from `ima-ng`
//! entries; the legacy `ima` template is refused. The list is written in the
//! host's byte order, little-endian on every architecture the agent ships.

use crate::marshal::{Error, Reader, Result};

/// Longest template name read; the kernel caps them far below.
const TEMPLATE_NAME_MAX: usize = 255;

/// One measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaEntry {
    /// The PCR it was extended into (10 unless the policy says otherwise).
    pub pcr: u32,
    /// The SHA-1 template digest the list carries; zero for a violation.
    pub template_sha1: [u8; 20],
    /// The template name (`ima-ng`).
    pub template: String,
    /// The template data, length prefixes of its fields included.
    pub template_data: Vec<u8>,
    /// For `ima-ng`: the file digest's algorithm (`sha256`) and bytes.
    pub file_digest: Option<(String, Vec<u8>)>,
    /// For `ima-ng`: the measured path.
    pub path: Option<String>,
}

impl ImaEntry {
    /// Whether the entry records a violation (a file measured while open for
    /// write, or written while open for measurement).
    #[must_use]
    pub fn is_violation(&self) -> bool {
        self.template_sha1 == [0; 20]
    }

    /// The digest this entry extended into the SHA-256 bank.
    #[must_use]
    pub fn sha256_extend(&self) -> [u8; 32] {
        if self.is_violation() {
            [0xff; 32]
        } else {
            crate::sha256(&self.template_data)
        }
    }
}

/// Parse a whole measurement list.
///
/// # Errors
///
/// An entry is cut short, malformed, or of the legacy `ima` template.
pub fn parse(bytes: &[u8]) -> Result<Vec<ImaEntry>> {
    let (entries, consumed) = parse_page(bytes)?;
    if consumed != bytes.len() {
        return Err(Error::Truncated {
            needed: 1,
            at: bytes.len(),
        });
    }
    Ok(entries)
}

/// Parse the whole entries at the start of `bytes` and say how many bytes
/// they span: a page of the list read from an offset ends where an entry was
/// cut, and the next page starts there.
///
/// # Errors
///
/// An entry is malformed or of the legacy `ima` template.
pub fn parse_page(bytes: &[u8]) -> Result<(Vec<ImaEntry>, usize)> {
    let mut entries = Vec::new();
    let mut r = Reader::new(bytes);
    let mut consumed = 0;
    while r.remaining() > 0 {
        match read_entry(&mut r) {
            Ok(entry) => {
                entries.push(entry);
                consumed = r.position();
            }
            Err(Error::Truncated { .. }) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((entries, consumed))
}

/// The SHA-256 value the entries into `pcr` extend it to, from zero.
#[must_use]
pub fn replay(entries: &[ImaEntry], pcr: u32) -> [u8; 32] {
    crate::replay::replay(
        pcr,
        entries
            .iter()
            .filter(|e| e.pcr == pcr)
            .map(ImaEntry::sha256_extend),
    )
}

fn read_entry(r: &mut Reader<'_>) -> Result<ImaEntry> {
    let pcr = r.u32_le()?;
    let template_sha1 = r.array::<20>()?;
    let name_len = r.u32_le()? as usize;
    if name_len == 0 || name_len > TEMPLATE_NAME_MAX {
        return Err(Error::malformed(format!(
            "a template name of {name_len} bytes"
        )));
    }
    let template = String::from_utf8(r.take(name_len)?.to_vec())
        .map_err(|_| Error::malformed("a template name that is not UTF-8"))?;
    if template == "ima" {
        return Err(Error::malformed(
            "the legacy ima template: only ima-ng lists are read",
        ));
    }
    let data_len = r.u32_le()? as usize;
    let template_data = r.take(data_len)?.to_vec();
    let (file_digest, path) = if template == "ima-ng" {
        let (digest, path) = read_ima_ng(&template_data)?;
        (Some(digest), Some(path))
    } else {
        (None, None)
    };
    Ok(ImaEntry {
        pcr,
        template_sha1,
        template,
        template_data,
        file_digest,
        path,
    })
}

/// The `d-ng` and `n-ng` fields of an `ima-ng` template: `<alg>:\0<digest>`
/// and a NUL-terminated path.
fn read_ima_ng(data: &[u8]) -> Result<((String, Vec<u8>), String)> {
    // A field cut short inside the data is a malformed entry, never the end
    // of a page.
    let malformed = |what: &str| Error::malformed(format!("ima-ng template data: {what}"));
    let mut r = Reader::new(data);
    let field = |r: &mut Reader<'_>| -> Result<Vec<u8>> {
        let len = r.u32_le().map_err(|_| malformed("a field length is cut"))? as usize;
        Ok(r.take(len)
            .map_err(|_| malformed("a field is cut"))?
            .to_vec())
    };
    let digest_field = field(&mut r)?;
    let name_field = field(&mut r)?;
    if r.remaining() != 0 {
        return Err(malformed("bytes after the path"));
    }
    let colon = digest_field
        .windows(2)
        .position(|w| w == b":\0")
        .ok_or_else(|| malformed("the digest names no algorithm"))?;
    let algorithm = String::from_utf8(digest_field[..colon].to_vec())
        .map_err(|_| malformed("an algorithm name that is not UTF-8"))?;
    let digest = digest_field[colon + 2..].to_vec();
    let path_bytes = name_field.strip_suffix(&[0]).unwrap_or(&name_field);
    let path = String::from_utf8_lossy(path_bytes).into_owned();
    Ok(((algorithm, digest), path))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An `ima-ng` entry as the kernel writes it in the binary list.
    pub(crate) fn ima_ng(pcr: u32, path: &str, file_sha256: [u8; 32], violation: bool) -> Vec<u8> {
        let mut digest_field = b"sha256:\0".to_vec();
        digest_field.extend_from_slice(&file_sha256);
        let mut name_field = path.as_bytes().to_vec();
        name_field.push(0);
        let mut data = Vec::new();
        data.extend_from_slice(&(digest_field.len() as u32).to_le_bytes());
        data.extend_from_slice(&digest_field);
        data.extend_from_slice(&(name_field.len() as u32).to_le_bytes());
        data.extend_from_slice(&name_field);
        let mut out = Vec::new();
        out.extend_from_slice(&pcr.to_le_bytes());
        out.extend_from_slice(&if violation { [0; 20] } else { [0x5e; 20] });
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(b"ima-ng");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn an_ima_ng_entry_gives_its_path_digest_and_extend_value() {
        let bytes = ima_ng(10, "/usr/bin/warden", [0xab; 32], false);
        let entries = parse(&bytes).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.pcr, 10);
        assert_eq!(e.path.as_deref(), Some("/usr/bin/warden"));
        assert_eq!(e.file_digest, Some(("sha256".to_owned(), vec![0xab; 32])));
        // The template data is everything after its own length prefix.
        let data_start = 4 + 20 + 4 + 6 + 4;
        assert_eq!(e.sha256_extend(), crate::sha256(&bytes[data_start..]));
        assert!(!e.is_violation());
    }

    #[test]
    fn a_violation_extends_all_ones() {
        let bytes = ima_ng(10, "/etc/shadow", [0; 32], true);
        let e = &parse(&bytes).unwrap()[0];
        assert!(e.is_violation());
        assert_eq!(e.sha256_extend(), [0xff; 32]);
        assert_eq!(
            replay(std::slice::from_ref(e), 10),
            crate::replay::extend(&[0; 32], &[0xff; 32])
        );
    }

    #[test]
    fn a_page_ends_where_an_entry_was_cut() {
        let mut bytes = ima_ng(10, "/a", [1; 32], false);
        let first = bytes.len();
        bytes.extend(ima_ng(10, "/b", [2; 32], false));
        let (entries, consumed) = parse_page(&bytes[..bytes.len() - 3]).unwrap();
        assert_eq!((entries.len(), consumed), (1, first));
        let (entries, consumed) = parse_page(&bytes).unwrap();
        assert_eq!((entries.len(), consumed), (2, bytes.len()));
        assert!(parse(&bytes[..bytes.len() - 3]).is_err());
        // A page from the second entry on reads it alone.
        let (entries, _) = parse_page(&bytes[first..]).unwrap();
        assert_eq!(entries[0].path.as_deref(), Some("/b"));
    }

    #[test]
    fn the_legacy_template_is_refused() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&10u32.to_le_bytes());
        bytes.extend_from_slice(&[1; 20]);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(b"ima");
        bytes.extend_from_slice(&[0; 40]);
        assert!(
            parse_page(&bytes)
                .unwrap_err()
                .to_string()
                .contains("legacy")
        );
    }

    #[test]
    fn other_templates_are_kept_without_being_read() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&10u32.to_le_bytes());
        bytes.extend_from_slice(&[1; 20]);
        bytes.extend_from_slice(&7u32.to_le_bytes());
        bytes.extend_from_slice(b"ima-buf");
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&[9, 9, 9]);
        let e = &parse(&bytes).unwrap()[0];
        assert_eq!(e.template, "ima-buf");
        assert_eq!(e.path, None);
        assert_eq!(e.sha256_extend(), crate::sha256(&[9, 9, 9]));
    }
}
