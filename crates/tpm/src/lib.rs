//! TPM 2.0 evidence, spoken and read in pure Rust.
//!
//! The warden proves a node's boot and the programs it loaded with the node's
//! TPM: it extends one PCR with a digest of every line of its measurement log
//! and answers a quote signed by an attestation key that never leaves the
//! chip. This crate holds both halves of that conversation.
//!
//! - Speaking: [`commands`] marshals the eleven commands the warden sends
//!   (`CreatePrimary`, `ReadPublic`, `FlushContext`, `PCR_Extend`, `PCR_Read`,
//!   `Quote`, `NV_ReadPublic`, `NV_Read`, `StartAuthSession`, `PolicySecret`,
//!   `ActivateCredential`) and reads their answers, over any byte stream
//!   ([`commands::Transport`]): the kernel resource manager `/dev/tpmrm0`, or
//!   a swtpm socket in tests. Nothing else is ever sent: no persistent handle
//!   is made or evicted, no NV index defined or written, no hierarchy changed.
//! - Reading: [`attest`], [`signature`] and [`public`] parse what a quote is
//!   made of; [`eventlog`], [`ima`], [`systemd_log`] and [`measurement_log`]
//!   parse the logs whose digests were extended; [`replay`] folds those digests
//!   back into PCR values and the digest a quote signs.
//!
//! No signature is checked here and no crypto backend is linked: SHA-256 is
//! the only computation. The reader of the evidence verifies the signature
//! with its own library, over the bytes these parsers hand it.

#![forbid(unsafe_code)]

pub mod attest;
pub mod commands;
pub mod eventlog;
mod hex;
pub mod ima;
pub mod marshal;
pub mod measurement_log;
pub mod public;
pub mod replay;
pub mod signature;
pub mod systemd_log;

pub use marshal::{Error, ResponseCode};

/// Hash algorithm identifiers (`TPM_ALG_ID`) the parsers name.
pub mod alg {
    /// `TPM_ALG_RSA`.
    pub const RSA: u16 = 0x0001;
    /// `TPM_ALG_SHA1`.
    pub const SHA1: u16 = 0x0004;
    /// `TPM_ALG_AES`.
    pub const AES: u16 = 0x0006;
    /// `TPM_ALG_KEYEDHASH`.
    pub const KEYEDHASH: u16 = 0x0008;
    /// `TPM_ALG_SHA256`.
    pub const SHA256: u16 = 0x000B;
    /// `TPM_ALG_SHA384`.
    pub const SHA384: u16 = 0x000C;
    /// `TPM_ALG_SHA512`.
    pub const SHA512: u16 = 0x000D;
    /// `TPM_ALG_NULL`.
    pub const NULL: u16 = 0x0010;
    /// `TPM_ALG_SM3_256`.
    pub const SM3_256: u16 = 0x0012;
    /// `TPM_ALG_RSASSA`.
    pub const RSASSA: u16 = 0x0014;
    /// `TPM_ALG_RSAPSS`.
    pub const RSAPSS: u16 = 0x0016;
    /// `TPM_ALG_ECDSA`.
    pub const ECDSA: u16 = 0x0018;
    /// `TPM_ALG_ECDAA`.
    pub const ECDAA: u16 = 0x001A;
    /// `TPM_ALG_ECC`.
    pub const ECC: u16 = 0x0023;
    /// `TPM_ALG_SYMCIPHER`.
    pub const SYMCIPHER: u16 = 0x0025;
    /// `TPM_ALG_CFB`.
    pub const CFB: u16 = 0x0043;

    /// The digest size of a hash algorithm, or `None` for one this crate does
    /// not know.
    #[must_use]
    pub fn digest_size(alg: u16) -> Option<usize> {
        match alg {
            SHA1 => Some(20),
            SHA256 | SM3_256 => Some(32),
            SHA384 => Some(48),
            SHA512 => Some(64),
            _ => None,
        }
    }
}

/// SHA-256 of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The PCRs every quote covers besides the one the warden extends: the
/// firmware and boot loader (0 to 7), the kernel and initrd as the boot loader
/// measured them (9), and IMA (10). The reader cannot narrow the set: a quote
/// over fewer PCRs is a weaker claim.
pub const QUOTED_PCRS: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 9, 10];

/// The PCRs the warden may extend: never one the firmware, the boot loader,
/// IMA or the system extensions write, and never one locality 0 can reset or
/// cannot extend.
pub const ALLOWED_PCRS: [u8; 6] = [8, 9, 12, 13, 14, 15];

/// The PCR the warden extends unless configured otherwise.
pub const DEFAULT_PCR: u8 = 13;

/// The PCRs a quote with the warden extending `pcr` covers, ascending.
#[must_use]
pub fn quoted_pcrs(pcr: u8) -> Vec<u8> {
    let mut pcrs = QUOTED_PCRS.to_vec();
    if !pcrs.contains(&pcr) {
        pcrs.push(pcr);
    }
    pcrs.sort_unstable();
    pcrs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quoted_set_always_holds_the_boot_chain_ima_and_the_chosen_pcr() {
        assert_eq!(quoted_pcrs(13), vec![0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 13]);
        // PCR 9 is already in the set: it is not quoted twice.
        assert_eq!(quoted_pcrs(9), vec![0, 1, 2, 3, 4, 5, 6, 7, 9, 10]);
        assert_eq!(quoted_pcrs(8), vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn the_default_pcr_is_one_the_warden_may_extend() {
        assert!(ALLOWED_PCRS.contains(&DEFAULT_PCR));
        for refused in [0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 16, 17, 22, 23] {
            assert!(!ALLOWED_PCRS.contains(&refused), "{refused}");
        }
    }

    #[test]
    fn sha256_of_abc_is_the_fips_vector() {
        assert_eq!(
            hex::encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
