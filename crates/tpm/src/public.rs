//! `TPMT_PUBLIC`: the public area of a key, the templates the warden asks the
//! TPM to derive its attestation and endorsement keys from, and the name a
//! key is known by.

use crate::alg;
use crate::marshal::{Error, Reader, Result, Writer};

/// `TPMA_OBJECT` bits.
pub mod attr {
    /// `fixedTPM`.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// `fixedParent`.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// `sensitiveDataOrigin`.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// `userWithAuth`.
    pub const USER_WITH_AUTH: u32 = 1 << 6;
    /// `adminWithPolicy`.
    pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
    /// `restricted`.
    pub const RESTRICTED: u32 = 1 << 16;
    /// `decrypt`.
    pub const DECRYPT: u32 = 1 << 17;
    /// `sign`.
    pub const SIGN: u32 = 1 << 18;
}

/// `TPM_ECC_NIST_P256`.
pub const ECC_NIST_P256: u16 = 0x0003;

/// The attributes of the attestation key: a restricted signing key bound to
/// this TPM, usable with an empty password.
pub const AK_ATTRIBUTES: u32 = attr::FIXED_TPM
    | attr::FIXED_PARENT
    | attr::SENSITIVE_DATA_ORIGIN
    | attr::USER_WITH_AUTH
    | attr::RESTRICTED
    | attr::SIGN;

/// The attributes of a low-range endorsement key (TCG EK Credential Profile,
/// templates L-1 and L-2).
pub const EK_ATTRIBUTES: u32 = attr::FIXED_TPM
    | attr::FIXED_PARENT
    | attr::SENSITIVE_DATA_ORIGIN
    | attr::ADMIN_WITH_POLICY
    | attr::RESTRICTED
    | attr::DECRYPT;

/// Policy A of the EK Credential Profile: `PolicySecret` on the endorsement
/// hierarchy, as a SHA-256 policy digest.
pub const EK_POLICY_A_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// The attestation key template: ECC NIST P-256, ECDSA with SHA-256, name
/// algorithm SHA-256, [`AK_ATTRIBUTES`], empty policy, empty unique. A primary
/// derived from the endorsement seed with it is the same key at every start.
#[must_use]
pub fn ak_template() -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(alg::ECC).u16(alg::SHA256).u32(AK_ATTRIBUTES);
    w.u16(0); // authPolicy
    w.u16(alg::NULL); // symmetric
    w.u16(alg::ECDSA).u16(alg::SHA256); // scheme
    w.u16(ECC_NIST_P256);
    w.u16(alg::NULL); // kdf
    w.u16(0).u16(0); // unique x, y
    w.into_inner()
}

/// The EK template L-1: RSA 2048, AES-128-CFB, policy A, a 256-byte zero
/// unique.
#[must_use]
pub fn ek_rsa_template() -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(alg::RSA).u16(alg::SHA256).u32(EK_ATTRIBUTES);
    w.u16(32).bytes(&EK_POLICY_A_SHA256);
    w.u16(alg::AES).u16(128).u16(alg::CFB); // symmetric
    w.u16(alg::NULL); // scheme
    w.u16(2048).u32(0); // keyBits, exponent (0: 65537)
    w.u16(256).bytes(&[0u8; 256]);
    w.into_inner()
}

/// The EK template L-2: ECC NIST P-256, AES-128-CFB, policy A, 32-byte zero
/// coordinates.
#[must_use]
pub fn ek_ecc_template() -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(alg::ECC).u16(alg::SHA256).u32(EK_ATTRIBUTES);
    w.u16(32).bytes(&EK_POLICY_A_SHA256);
    w.u16(alg::AES).u16(128).u16(alg::CFB); // symmetric
    w.u16(alg::NULL); // scheme
    w.u16(ECC_NIST_P256);
    w.u16(alg::NULL); // kdf
    w.u16(32).bytes(&[0u8; 32]);
    w.u16(32).bytes(&[0u8; 32]);
    w.into_inner()
}

/// A symmetric algorithm a storage or endorsement key carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymDef {
    /// The algorithm (`TPM_ALG_AES`).
    pub alg: u16,
    /// Key size in bits.
    pub key_bits: u16,
    /// Block mode (`TPM_ALG_CFB`).
    pub mode: u16,
}

/// The key a public area describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An RSA key.
    Rsa {
        /// Symmetric algorithm of a storage key, `None` for `TPM_ALG_NULL`.
        symmetric: Option<SymDef>,
        /// Signing scheme, `TPM_ALG_NULL` when none is fixed.
        scheme: u16,
        /// The scheme's hash, when it has one.
        scheme_hash: Option<u16>,
        /// Modulus size in bits.
        key_bits: u16,
        /// Public exponent; `0` means 65537.
        exponent: u32,
        /// The modulus, big-endian.
        modulus: Vec<u8>,
    },
    /// An ECC key.
    Ecc {
        /// Symmetric algorithm of a storage key, `None` for `TPM_ALG_NULL`.
        symmetric: Option<SymDef>,
        /// Signing scheme, `TPM_ALG_NULL` when none is fixed.
        scheme: u16,
        /// The scheme's hash, when it has one.
        scheme_hash: Option<u16>,
        /// The curve (`TPM_ECC_NIST_P256`).
        curve: u16,
        /// The point's x coordinate, big-endian.
        x: Vec<u8>,
        /// The point's y coordinate, big-endian.
        y: Vec<u8>,
    },
}

/// A parsed `TPMT_PUBLIC`, keeping the bytes it was read from: the name is a
/// digest of those exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmtPublic {
    /// The name algorithm (`TPM_ALG_SHA256`).
    pub name_alg: u16,
    /// `TPMA_OBJECT`.
    pub attributes: u32,
    /// The policy digest that authorizes the key's use, empty for none.
    pub auth_policy: Vec<u8>,
    /// The key.
    pub key: PublicKey,
    raw: Vec<u8>,
}

impl TpmtPublic {
    /// Parse a `TPMT_PUBLIC` (the contents of a `TPM2B_PUBLIC`), every byte of
    /// it. RSA and ECC keys only.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let public = Self::read(&mut r)?;
        r.finish()?;
        Ok(public)
    }

    /// Parse a `TPM2B_PUBLIC`: the size, then the area.
    pub fn parse_sized(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let inner = r.tpm2b()?;
        r.finish()?;
        Self::parse(inner)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let start = r.position();
        let kind = r.u16()?;
        let name_alg = r.u16()?;
        let attributes = r.u32()?;
        let auth_policy = r.tpm2b()?.to_vec();
        let key = match kind {
            alg::RSA => {
                let symmetric = read_symmetric(r)?;
                let (scheme, scheme_hash) = read_scheme(r)?;
                let key_bits = r.u16()?;
                let exponent = r.u32()?;
                let modulus = r.tpm2b()?.to_vec();
                PublicKey::Rsa {
                    symmetric,
                    scheme,
                    scheme_hash,
                    key_bits,
                    exponent,
                    modulus,
                }
            }
            alg::ECC => {
                let symmetric = read_symmetric(r)?;
                let (scheme, scheme_hash) = read_scheme(r)?;
                let curve = r.u16()?;
                // The KDF scheme: an algorithm and, unless null, its hash.
                if r.u16()? != alg::NULL {
                    r.u16()?;
                }
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                PublicKey::Ecc {
                    symmetric,
                    scheme,
                    scheme_hash,
                    curve,
                    x,
                    y,
                }
            }
            other => {
                return Err(Error::malformed(format!(
                    "public area of type 0x{other:04x}: only RSA and ECC keys are read"
                )));
            }
        };
        Ok(Self {
            name_alg,
            attributes,
            auth_policy,
            key,
            raw: r.since(start).to_vec(),
        })
    }

    /// The bytes the area was read from.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The key's name: its name algorithm, then the digest of the public
    /// area with it. SHA-256 only.
    pub fn name(&self) -> Result<Vec<u8>> {
        if self.name_alg != alg::SHA256 {
            return Err(Error::malformed(format!(
                "name algorithm 0x{:04x}: only SHA-256 names are computed",
                self.name_alg
            )));
        }
        let mut name = self.name_alg.to_be_bytes().to_vec();
        name.extend_from_slice(&crate::sha256(&self.raw));
        Ok(name)
    }

    /// The EC point `(x, y)`, for an ECC key.
    #[must_use]
    pub fn ec_point(&self) -> Option<(&[u8], &[u8])> {
        match &self.key {
            PublicKey::Ecc { x, y, .. } => Some((x, y)),
            PublicKey::Rsa { .. } => None,
        }
    }

    /// The modulus and the public exponent (65537 where the area says 0),
    /// for an RSA key.
    #[must_use]
    pub fn rsa_modulus(&self) -> Option<(&[u8], u32)> {
        match &self.key {
            PublicKey::Rsa {
                modulus, exponent, ..
            } => Some((modulus, if *exponent == 0 { 65_537 } else { *exponent })),
            PublicKey::Ecc { .. } => None,
        }
    }
}

fn read_symmetric(r: &mut Reader<'_>) -> Result<Option<SymDef>> {
    let algorithm = r.u16()?;
    if algorithm == alg::NULL {
        return Ok(None);
    }
    let key_bits = r.u16()?;
    let mode = r.u16()?;
    Ok(Some(SymDef {
        alg: algorithm,
        key_bits,
        mode,
    }))
}

fn read_scheme(r: &mut Reader<'_>) -> Result<(u16, Option<u16>)> {
    let scheme = r.u16()?;
    match scheme {
        alg::NULL => Ok((scheme, None)),
        // ECDAA carries a commit count after its hash.
        alg::ECDAA => {
            let hash = r.u16()?;
            r.u16()?;
            Ok((scheme, Some(hash)))
        }
        _ => Ok((scheme, Some(r.u16()?))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ak_template_is_a_restricted_p256_ecdsa_signing_key() {
        let ak = TpmtPublic::parse(&ak_template()).unwrap();
        assert_eq!(ak.name_alg, alg::SHA256);
        // fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth |
        // restricted | sign, as tpm2_createak writes it.
        assert_eq!(ak.attributes, 0x0005_0072);
        assert!(ak.auth_policy.is_empty());
        assert_eq!(
            ak.key,
            PublicKey::Ecc {
                symmetric: None,
                scheme: alg::ECDSA,
                scheme_hash: Some(alg::SHA256),
                curve: ECC_NIST_P256,
                x: vec![],
                y: vec![],
            }
        );
        assert_eq!(ak.as_bytes(), ak_template().as_slice());
    }

    #[test]
    fn the_ek_templates_are_the_low_range_profile_ones() {
        let rsa = TpmtPublic::parse(&ek_rsa_template()).unwrap();
        // fixedTPM | fixedParent | sensitiveDataOrigin | adminWithPolicy |
        // restricted | decrypt.
        assert_eq!(rsa.attributes, 0x0003_00b2);
        assert_eq!(rsa.auth_policy, EK_POLICY_A_SHA256);
        let (modulus, exponent) = rsa.rsa_modulus().unwrap();
        assert_eq!((modulus.len(), exponent), (256, 65_537));
        assert!(matches!(
            rsa.key,
            PublicKey::Rsa {
                symmetric: Some(SymDef {
                    alg: alg::AES,
                    key_bits: 128,
                    mode: alg::CFB
                }),
                key_bits: 2048,
                ..
            }
        ));
        let ecc = TpmtPublic::parse(&ek_ecc_template()).unwrap();
        let (x, y) = ecc.ec_point().unwrap();
        assert_eq!((x.len(), y.len()), (32, 32));
        assert!(ecc.rsa_modulus().is_none());
    }

    #[test]
    fn a_name_is_the_name_algorithm_then_the_digest_of_the_area() {
        let area = ak_template();
        let name = TpmtPublic::parse(&area).unwrap().name().unwrap();
        assert_eq!(&name[..2], &[0x00, 0x0b]);
        assert_eq!(&name[2..], crate::sha256(&area));
    }

    #[test]
    fn a_sized_area_is_read_through_its_size_and_nothing_trails() {
        let area = ak_template();
        let mut sized = (area.len() as u16).to_be_bytes().to_vec();
        sized.extend_from_slice(&area);
        assert_eq!(TpmtPublic::parse_sized(&sized).unwrap().as_bytes(), area);
        let mut trailing = area.clone();
        trailing.push(0);
        assert!(matches!(
            TpmtPublic::parse(&trailing),
            Err(Error::Trailing(1))
        ));
        assert!(TpmtPublic::parse(&area[..area.len() - 1]).is_err());
    }

    #[test]
    fn a_keyed_hash_area_is_refused_by_name() {
        let mut w = Writer::new();
        w.u16(alg::KEYEDHASH).u16(alg::SHA256).u32(0).u16(0);
        let err = TpmtPublic::parse(w.as_slice()).unwrap_err();
        assert!(err.to_string().contains("only RSA and ECC"), "{err}");
    }
}
