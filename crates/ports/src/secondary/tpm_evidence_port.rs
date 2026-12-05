use domain::tpm_evidence::{NONCE_LEN, TpmEnrolment, TpmEvidenceError, TpmQuote};

/// Asks the node's TPM for the evidence a remote verifier reads. Each call
/// blocks until the TPM answers.
pub trait TpmEvidenceSource: Send + Sync {
    /// A quote signed over `nonce`, with the logs its PCRs replay from and
    /// the IMA list from byte `ima_from`.
    ///
    /// # Errors
    ///
    /// [`TpmEvidenceError::NotReady`] when the node does not attest,
    /// [`TpmEvidenceError::Failed`] when the TPM or the warden refused.
    fn quote(&self, nonce: [u8; NONCE_LEN], ima_from: u64) -> Result<TpmQuote, TpmEvidenceError>;

    /// The attestation and endorsement keys a verifier enrols the node with.
    ///
    /// # Errors
    ///
    /// As [`TpmEvidenceSource::quote`].
    fn enrolment(&self) -> Result<TpmEnrolment, TpmEvidenceError>;

    /// The secret a verifier sealed to this node's endorsement key and
    /// attestation key name, recovered by the TPM that holds both.
    ///
    /// # Errors
    ///
    /// As [`TpmEvidenceSource::quote`], and when the TPM refused the
    /// credential.
    fn activate_credential(
        &self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, TpmEvidenceError>;
}
