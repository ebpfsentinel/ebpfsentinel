//! `TPMT_SIGNATURE`: the signature over a quote, as the TPM wrote it. The
//! reader checks it with its own crypto library.

use crate::alg;
use crate::marshal::{Error, Reader, Result};

/// A parsed signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmtSignature {
    /// ECDSA: the hash it was made over and the two integers, big-endian.
    Ecdsa {
        /// The hash algorithm.
        hash: u16,
        /// `r`, big-endian.
        r: Vec<u8>,
        /// `s`, big-endian.
        s: Vec<u8>,
    },
    /// RSASSA PKCS #1 v1.5.
    RsaSsa {
        /// The hash algorithm.
        hash: u16,
        /// The signature bytes.
        sig: Vec<u8>,
    },
    /// RSASSA-PSS.
    RsaPss {
        /// The hash algorithm.
        hash: u16,
        /// The signature bytes.
        sig: Vec<u8>,
    },
}

impl TpmtSignature {
    /// Parse a `TPMT_SIGNATURE`, every byte of it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let sig_alg = r.u16()?;
        let parsed = match sig_alg {
            alg::ECDSA => Self::Ecdsa {
                hash: r.u16()?,
                r: r.tpm2b()?.to_vec(),
                s: r.tpm2b()?.to_vec(),
            },
            alg::RSASSA => Self::RsaSsa {
                hash: r.u16()?,
                sig: r.tpm2b()?.to_vec(),
            },
            alg::RSAPSS => Self::RsaPss {
                hash: r.u16()?,
                sig: r.tpm2b()?.to_vec(),
            },
            other => {
                return Err(Error::malformed(format!(
                    "signature algorithm 0x{other:04x}: only ECDSA, RSASSA and RSAPSS are read"
                )));
            }
        };
        r.finish()?;
        Ok(parsed)
    }

    /// The hash algorithm the signature was made over.
    #[must_use]
    pub fn hash(&self) -> u16 {
        match self {
            Self::Ecdsa { hash, .. } | Self::RsaSsa { hash, .. } | Self::RsaPss { hash, .. } => {
                *hash
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::Writer;

    #[test]
    fn an_ecdsa_signature_gives_its_hash_and_both_integers() {
        let mut w = Writer::new();
        w.u16(alg::ECDSA).u16(alg::SHA256);
        w.tpm2b(&[0x01; 32]).unwrap().tpm2b(&[0x02; 32]).unwrap();
        let sig = TpmtSignature::parse(w.as_slice()).unwrap();
        assert_eq!(sig.hash(), alg::SHA256);
        assert_eq!(
            sig,
            TpmtSignature::Ecdsa {
                hash: alg::SHA256,
                r: vec![1; 32],
                s: vec![2; 32]
            }
        );
    }

    #[test]
    fn an_rsassa_signature_gives_its_bytes() {
        let mut w = Writer::new();
        w.u16(alg::RSASSA)
            .u16(alg::SHA256)
            .tpm2b(&[0x7f; 256])
            .unwrap();
        let sig = TpmtSignature::parse(w.as_slice()).unwrap();
        assert_eq!(
            sig,
            TpmtSignature::RsaSsa {
                hash: alg::SHA256,
                sig: vec![0x7f; 256]
            }
        );
    }

    #[test]
    fn an_unknown_algorithm_or_trailing_bytes_are_refused() {
        assert!(TpmtSignature::parse(&[0x00, 0x10]).is_err());
        let mut w = Writer::new();
        w.u16(alg::RSASSA)
            .u16(alg::SHA256)
            .tpm2b(&[1])
            .unwrap()
            .u8(0);
        assert!(matches!(
            TpmtSignature::parse(w.as_slice()),
            Err(Error::Trailing(1))
        ));
    }
}
