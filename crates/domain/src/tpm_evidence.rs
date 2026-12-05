//! The evidence a TPM gives a remote verifier about this node: a quote over
//! the boot PCRs and the one program loads are measured into, the logs
//! those PCRs replay from, and the keys a verifier enrols the node with.
//!
//! The agent never opens the TPM; the warden does, and these are its answers
//! as the agent hands them on. Nothing here is judged: whether a quote is
//! good is the verifier's call.

/// How many bytes a quote nonce carries.
pub const NONCE_LEN: usize = 32;

/// A page of the kernel's IMA measurement list, in its binary form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaPage {
    /// The byte offset the page starts at.
    pub from: u64,
    /// The offset to ask from next time.
    pub next: u64,
    /// The list held more than one page carries.
    pub truncated: bool,
    /// The list's bytes from `from` to `next`.
    pub bytes: Vec<u8>,
}

/// Whether the warden's guard on program loads was attached when the quote
/// was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadGuardState {
    /// Every program load goes past the guard.
    Attached,
    /// The guard is not attached, and why.
    Absent { reason: String },
}

/// A quote and everything a verifier replays it from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmQuote {
    /// The `TPMS_ATTEST` structure the TPM signed.
    pub attest: Vec<u8>,
    /// The attestation key's signature over `attest`.
    pub signature: Vec<u8>,
    /// The attestation key's public area.
    pub ak_public: Vec<u8>,
    /// The PCR program loads are measured into.
    pub pcr: u8,
    /// Every quoted PCR with its SHA-256 value.
    pub pcr_values: Vec<(u8, [u8; 32])>,
    /// The warden's measurement log, which replays `pcr`.
    pub measurement_log: Vec<u8>,
    /// The firmware's event log, where the kernel exposes it.
    pub uefi_log: Option<Vec<u8>>,
    /// systemd's measurement log, where the host keeps one.
    pub systemd_log: Option<Vec<u8>>,
    /// The page of the IMA list asked for.
    pub ima_log: ImaPage,
    /// The load guard when the quote was taken.
    pub guard: LoadGuardState,
    /// The kernel's boot identifier, which tells one boot from the next.
    pub boot_id: String,
}

/// The template the endorsement key was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkTemplate {
    /// RSA 2048, the TCG low range template L-1.
    RsaL1,
    /// ECC NIST P-256, the TCG low range template L-2.
    EccL2,
}

/// The keys a verifier enrols this node with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmEnrolment {
    /// The attestation key's public area.
    pub ak_public: Vec<u8>,
    /// The attestation key's name, which a credential is sealed to.
    pub ak_name: Vec<u8>,
    /// The endorsement key's public area.
    pub ek_public: Vec<u8>,
    /// The endorsement key's certificate, where the TPM holds one.
    pub ek_certificate: Option<Vec<u8>>,
    /// The template the endorsement key was made from.
    pub ek_template: EkTemplate,
}

/// Why the TPM gave no evidence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TpmEvidenceError {
    /// The node does not attest: attestation is off, the TPM is unavailable,
    /// or the measurement log is full. The text says which.
    #[error("{0}")]
    NotReady(String),
    /// The TPM or the warden refused the request, or could not be reached.
    #[error("{0}")]
    Failed(String),
}

/// Reads a nonce written as hexadecimal, either case, into its bytes.
///
/// # Errors
///
/// The text is not [`NONCE_LEN`] bytes of hexadecimal; the message says why.
pub fn parse_nonce(text: &str) -> Result<[u8; NONCE_LEN], String> {
    if text.len() != NONCE_LEN * 2 {
        return Err(format!(
            "a nonce is {} hexadecimal characters, this one is {}",
            NONCE_LEN * 2,
            text.len()
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, [high, low]) in nonce.iter_mut().zip(pairs) {
        match (hex_value(*high), hex_value(*low)) {
            (Some(high), Some(low)) => *slot = (high << 4) | low,
            _ => return Err("the nonce holds a character that is not hexadecimal".to_string()),
        }
    }
    Ok(nonce)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Writes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonce_reads_in_either_case_and_writes_back_lowercase() {
        let text = "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff";
        let nonce = parse_nonce(text).expect("a valid nonce");
        assert_eq!(nonce[0], 0x00);
        assert_eq!(nonce[10], 0xaa);
        assert_eq!(to_hex(&nonce), text.to_ascii_lowercase());
    }

    #[test]
    fn a_nonce_of_the_wrong_length_or_alphabet_is_refused() {
        assert!(parse_nonce("").is_err());
        assert!(parse_nonce(&"ab".repeat(31)).is_err());
        assert!(parse_nonce(&"ab".repeat(33)).is_err());
        assert!(parse_nonce(&format!("zz{}", "ab".repeat(31))).is_err());
    }
}
