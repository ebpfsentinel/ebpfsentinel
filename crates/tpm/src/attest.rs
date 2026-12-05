//! `TPMS_ATTEST` of a quote: what the TPM signed.

use crate::marshal::{Error, PcrSelection, Reader, Result};

/// `TPM_GENERATED_VALUE`: every structure the TPM signs starts with it, so a
/// digest a caller asked to have signed can never pass for one.
pub const TPM_GENERATED: u32 = 0xff54_4347;

/// `TPM_ST_ATTEST_QUOTE`.
pub const ST_ATTEST_QUOTE: u16 = 0x8018;

/// `TPMS_CLOCK_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockInfo {
    /// Milliseconds the TPM has been powered, across resets.
    pub clock: u64,
    /// Count of TPM resets: one per boot of the node.
    pub reset_count: u32,
    /// Count of TPM restarts (resume from hibernation) since the last reset.
    pub restart_count: u32,
    /// Whether `clock` is known never to have gone backwards.
    pub safe: bool,
}

/// A parsed quote attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmsAttest {
    /// Name of the key that signed, qualified by its hierarchy.
    pub qualified_signer: Vec<u8>,
    /// The caller's qualifying data: the reader's nonce.
    pub extra_data: Vec<u8>,
    /// The TPM's clock and boot counters.
    pub clock_info: ClockInfo,
    /// Vendor firmware version.
    pub firmware_version: u64,
    /// The PCRs the digest covers.
    pub pcr_select: Vec<PcrSelection>,
    /// Digest of the selected PCR values, concatenated in selection order.
    pub pcr_digest: Vec<u8>,
}

impl TpmsAttest {
    /// Parse a quote's `TPMS_ATTEST` (the contents of its `TPM2B_ATTEST`),
    /// every byte of it. Any other attestation type is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let magic = r.u32()?;
        if magic != TPM_GENERATED {
            return Err(Error::malformed(format!(
                "magic 0x{magic:08x}: not a structure the TPM generated"
            )));
        }
        let kind = r.u16()?;
        if kind != ST_ATTEST_QUOTE {
            return Err(Error::malformed(format!(
                "attestation type 0x{kind:04x}: not a quote"
            )));
        }
        let qualified_signer = r.tpm2b()?.to_vec();
        let extra_data = r.tpm2b()?.to_vec();
        let clock_info = ClockInfo {
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: match r.u8()? {
                0 => false,
                1 => true,
                other => {
                    return Err(Error::malformed(format!("clock safe flag {other}")));
                }
            },
        };
        let firmware_version = r.u64()?;
        let pcr_select = r.pcr_selections()?;
        let pcr_digest = r.tpm2b()?.to_vec();
        r.finish()?;
        Ok(Self {
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
            pcr_select,
            pcr_digest,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::alg;
    use crate::marshal::Writer;

    /// A quote attestation as Part 2 of the TPM 2.0 library lays it out.
    pub(crate) fn quote_bytes(nonce: &[u8], reset_count: u32, digest: &[u8; 32]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(TPM_GENERATED).u16(ST_ATTEST_QUOTE);
        let mut signer = vec![0x00, 0x0b];
        signer.extend_from_slice(&[0x11; 32]);
        w.tpm2b(&signer).unwrap();
        w.tpm2b(nonce).unwrap();
        w.u64(123_456).u32(reset_count).u32(2).u8(1);
        w.u64(0x2000_0003_0016_0000);
        w.pcr_selections(&[PcrSelection::new(alg::SHA256, &crate::quoted_pcrs(13))]);
        w.tpm2b(digest).unwrap();
        w.into_inner()
    }

    #[test]
    fn a_quote_attestation_gives_its_nonce_counters_selection_and_digest() {
        let nonce = [0x5a; 32];
        let attest = TpmsAttest::parse(&quote_bytes(&nonce, 7, &[0xd1; 32])).unwrap();
        assert_eq!(attest.extra_data, nonce);
        assert_eq!(
            attest.clock_info,
            ClockInfo {
                clock: 123_456,
                reset_count: 7,
                restart_count: 2,
                safe: true
            }
        );
        assert_eq!(attest.firmware_version, 0x2000_0003_0016_0000);
        assert_eq!(attest.pcr_select[0].pcrs, crate::quoted_pcrs(13));
        assert_eq!(attest.pcr_digest, [0xd1; 32]);
        assert_eq!(attest.qualified_signer.len(), 34);
    }

    #[test]
    fn what_the_tpm_did_not_generate_or_is_not_a_quote_is_refused() {
        let mut bytes = quote_bytes(&[1; 32], 1, &[0; 32]);
        bytes[0] = 0;
        assert!(
            TpmsAttest::parse(&bytes)
                .unwrap_err()
                .to_string()
                .contains("magic")
        );
        let mut bytes = quote_bytes(&[1; 32], 1, &[0; 32]);
        // TPM_ST_ATTEST_CERTIFY.
        bytes[4..6].copy_from_slice(&0x8017u16.to_be_bytes());
        assert!(
            TpmsAttest::parse(&bytes)
                .unwrap_err()
                .to_string()
                .contains("not a quote")
        );
        let bytes = quote_bytes(&[1; 32], 1, &[0; 32]);
        assert!(TpmsAttest::parse(&bytes[..bytes.len() - 1]).is_err());
    }
}
