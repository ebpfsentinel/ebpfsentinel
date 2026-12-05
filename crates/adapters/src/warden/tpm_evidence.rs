//! The TPM evidence a remote verifier reads, asked of the warden.
//!
//! The agent never opens the TPM: the warden holds it and answers the quote,
//! enrolment and credential activation calls over its socket. A warden that
//! answers its TPM is not ready is told apart from one that refused, so the
//! API can say the node does not attest rather than that something broke.

use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use domain::tpm_evidence::{
    EkTemplate, ImaPage, LoadGuardState, NONCE_LEN, TpmEnrolment, TpmEvidenceError, TpmQuote,
};
use ebpfsentinel_warden_client::{
    EkTemplate as WireEkTemplate, ReconnectingClient, TpmEnrolmentReply, TpmNotReady, TpmQuoteReply,
};
use ebpfsentinel_warden_proto::LoadGuard;
use ports::secondary::tpm_evidence_port::TpmEvidenceSource;

/// How long one TPM call may take. Making an endorsement key on first
/// enrolment can take a TPM several seconds, past the warden client's
/// default.
const TPM_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The three calls the evidence source makes, over the warden's socket in
/// production.
pub trait EvidenceLink: Send {
    fn quote(&mut self, nonce: &[u8], ima_from: u64) -> io::Result<TpmQuoteReply>;
    fn enrolment(&mut self) -> io::Result<TpmEnrolmentReply>;
    fn activate(&mut self, credential_blob: &[u8], encrypted_secret: &[u8]) -> io::Result<Vec<u8>>;
}

impl EvidenceLink for ReconnectingClient {
    fn quote(&mut self, nonce: &[u8], ima_from: u64) -> io::Result<TpmQuoteReply> {
        self.tpm_quote(nonce, ima_from)
    }

    fn enrolment(&mut self) -> io::Result<TpmEnrolmentReply> {
        self.tpm_enrolment()
    }

    fn activate(&mut self, credential_blob: &[u8], encrypted_secret: &[u8]) -> io::Result<Vec<u8>> {
        self.tpm_activate_credential(credential_blob, encrypted_secret)
    }
}

/// Asks the warden for TPM evidence, one call at a time.
pub struct WardenTpmEvidence<L: EvidenceLink = ReconnectingClient> {
    link: Mutex<L>,
}

impl WardenTpmEvidence<ReconnectingClient> {
    /// The source over the warden at `socket`. Nothing is asked until a
    /// verifier asks.
    #[must_use]
    pub fn connect(socket: &Path) -> Self {
        Self::over(ReconnectingClient::with_timeout(socket, TPM_CALL_TIMEOUT))
    }
}

impl<L: EvidenceLink> WardenTpmEvidence<L> {
    /// The source over `link`.
    pub fn over(link: L) -> Self {
        Self {
            link: Mutex::new(link),
        }
    }

    fn with_link<T>(
        &self,
        call: impl FnOnce(&mut L) -> io::Result<T>,
    ) -> Result<T, TpmEvidenceError> {
        // A call that failed half way leaves nothing behind in the link the
        // next call depends on, so a poisoned lock is taken as it stands.
        let mut link = self.link.lock().unwrap_or_else(PoisonError::into_inner);
        call(&mut link).map_err(|e| to_domain_error(&e))
    }
}

/// The warden's answer as the domain reads it: its TPM not ready, or any
/// other failure.
fn to_domain_error(error: &io::Error) -> TpmEvidenceError {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TpmNotReady>())
    {
        Some(not_ready) => TpmEvidenceError::NotReady(not_ready.to_string()),
        None => TpmEvidenceError::Failed(error.to_string()),
    }
}

fn quote_to_domain(reply: TpmQuoteReply) -> TpmQuote {
    TpmQuote {
        attest: reply.attest,
        signature: reply.signature,
        ak_public: reply.ak_public,
        pcr: reply.pcr,
        pcr_values: reply.pcr_values,
        measurement_log: reply.measurement_log,
        uefi_log: reply.uefi_log,
        systemd_log: reply.systemd_log,
        ima_log: ImaPage {
            from: reply.ima_log.from,
            next: reply.ima_log.next,
            truncated: reply.ima_log.truncated,
            bytes: reply.ima_log.bytes,
        },
        guard: match reply.guard {
            LoadGuard::Attached => LoadGuardState::Attached,
            LoadGuard::Absent { reason } => LoadGuardState::Absent { reason },
        },
        boot_id: reply.boot_id,
    }
}

fn enrolment_to_domain(reply: TpmEnrolmentReply) -> TpmEnrolment {
    TpmEnrolment {
        ak_public: reply.ak_public,
        ak_name: reply.ak_name,
        ek_public: reply.ek_public,
        ek_certificate: reply.ek_certificate,
        ek_template: match reply.ek_template {
            WireEkTemplate::RsaL1 => EkTemplate::RsaL1,
            WireEkTemplate::EccL2 => EkTemplate::EccL2,
        },
    }
}

impl<L: EvidenceLink> TpmEvidenceSource for WardenTpmEvidence<L> {
    fn quote(&self, nonce: [u8; NONCE_LEN], ima_from: u64) -> Result<TpmQuote, TpmEvidenceError> {
        self.with_link(|link| link.quote(&nonce, ima_from))
            .map(quote_to_domain)
    }

    fn enrolment(&self) -> Result<TpmEnrolment, TpmEvidenceError> {
        self.with_link(EvidenceLink::enrolment)
            .map(enrolment_to_domain)
    }

    fn activate_credential(
        &self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, TpmEvidenceError> {
        self.with_link(|link| link.activate(credential_blob, encrypted_secret))
    }
}

/// The source for an agent asked to attest with no warden: the warden holds
/// the TPM and the agent never opens it, so every call answers not ready.
pub struct NoWarden;

/// Why an agent with no warden gives no TPM evidence.
pub const NO_WARDEN: &str =
    "no warden runs, and the agent never opens the TPM itself: the warden holds it";

impl TpmEvidenceSource for NoWarden {
    fn quote(&self, _nonce: [u8; NONCE_LEN], _ima_from: u64) -> Result<TpmQuote, TpmEvidenceError> {
        Err(TpmEvidenceError::NotReady(NO_WARDEN.to_owned()))
    }

    fn enrolment(&self) -> Result<TpmEnrolment, TpmEvidenceError> {
        Err(TpmEvidenceError::NotReady(NO_WARDEN.to_owned()))
    }

    fn activate_credential(
        &self,
        _credential_blob: &[u8],
        _encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, TpmEvidenceError> {
        Err(TpmEvidenceError::NotReady(NO_WARDEN.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ebpfsentinel_warden_client::{ImaPage as WireImaPage, TpmStatus};

    /// Answers the way a warden would, recording the nonce it was handed.
    struct FakeWarden {
        ready: bool,
        nonces: Vec<Vec<u8>>,
    }

    fn not_ready() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, TpmNotReady(TpmStatus::Disabled))
    }

    impl EvidenceLink for FakeWarden {
        fn quote(&mut self, nonce: &[u8], ima_from: u64) -> io::Result<TpmQuoteReply> {
            if !self.ready {
                return Err(not_ready());
            }
            self.nonces.push(nonce.to_vec());
            Ok(TpmQuoteReply {
                attest: vec![1],
                signature: vec![2],
                ak_public: vec![3],
                pcr: 13,
                pcr_values: vec![(0, [0xaa; 32]), (13, [0xbb; 32])],
                measurement_log: b"{}\n".to_vec(),
                uefi_log: None,
                systemd_log: Some(vec![4]),
                ima_log: WireImaPage {
                    from: ima_from,
                    next: ima_from + 1,
                    truncated: false,
                    bytes: vec![5],
                },
                guard: LoadGuard::Absent {
                    reason: "no BPF LSM".into(),
                },
                boot_id: "boot".into(),
            })
        }

        fn enrolment(&mut self) -> io::Result<TpmEnrolmentReply> {
            Ok(TpmEnrolmentReply {
                ak_public: vec![1],
                ak_name: vec![2],
                ek_public: vec![3],
                ek_certificate: None,
                ek_template: WireEkTemplate::EccL2,
            })
        }

        fn activate(
            &mut self,
            _credential_blob: &[u8],
            _encrypted_secret: &[u8],
        ) -> io::Result<Vec<u8>> {
            Err(io::Error::other("TpmActivateCredential: TPM_RC_INTEGRITY"))
        }
    }

    #[test]
    fn a_quote_carries_every_field_the_warden_gave() {
        let source = WardenTpmEvidence::over(FakeWarden {
            ready: true,
            nonces: Vec::new(),
        });
        let quote = source.quote([7; NONCE_LEN], 40).expect("a quote");
        assert_eq!(quote.pcr, 13);
        assert_eq!(quote.pcr_values.len(), 2);
        assert_eq!(quote.ima_log.from, 40);
        assert_eq!(quote.ima_log.next, 41);
        assert_eq!(quote.systemd_log, Some(vec![4]));
        assert_eq!(
            quote.guard,
            LoadGuardState::Absent {
                reason: "no BPF LSM".into()
            }
        );
        let nonces = &source.link.lock().expect("unpoisoned").nonces;
        assert_eq!(nonces.as_slice(), &[vec![7; NONCE_LEN]]);
    }

    #[test]
    fn a_tpm_not_ready_is_told_apart_from_a_refusal() {
        let source = WardenTpmEvidence::over(FakeWarden {
            ready: false,
            nonces: Vec::new(),
        });
        assert_eq!(
            source.quote([0; NONCE_LEN], 0),
            Err(TpmEvidenceError::NotReady(TpmStatus::Disabled.to_string()))
        );
        assert!(matches!(
            source.activate_credential(&[1], &[2]),
            Err(TpmEvidenceError::Failed(reason)) if reason.contains("TPM_RC_INTEGRITY")
        ));
    }

    #[test]
    fn an_enrolment_names_its_template() {
        let source = WardenTpmEvidence::over(FakeWarden {
            ready: true,
            nonces: Vec::new(),
        });
        let enrolment = source.enrolment().expect("an enrolment");
        assert_eq!(enrolment.ek_template, EkTemplate::EccL2);
        assert_eq!(enrolment.ak_name, vec![2]);
    }

    #[test]
    fn with_no_warden_every_call_is_not_ready() {
        let source = NoWarden;
        let refused = |result: Result<(), TpmEvidenceError>| {
            assert!(
                matches!(result, Err(TpmEvidenceError::NotReady(ref why)) if why == NO_WARDEN),
                "{result:?}"
            );
        };
        refused(source.quote([0; NONCE_LEN], 0).map(drop));
        refused(source.enrolment().map(drop));
        refused(source.activate_credential(b"blob", b"secret").map(drop));
    }
}
