use super::error::AuthError;

/// What the agent asks of the second signature, as configured
/// (`auth.pq_tokens`).
///
/// The policy a token is held to is [`CosignaturePolicy::effective`]: a
/// configured `prefer` becomes `require` as soon as the trusted key set
/// publishes an ML-DSA-65 key, because a key set that publishes one belongs
/// to an issuer that cosigns every token, and a token arriving without the
/// cosignature is then a classical signature standing alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CosignaturePolicy {
    /// Required where the trusted key set publishes an ML-DSA-65 key;
    /// elsewhere checked when present, a token without one accepted.
    #[default]
    Prefer,
    /// A token without a cosignature that verifies is refused.
    Require,
    /// Never read.
    Disable,
}

impl CosignaturePolicy {
    /// The policy a token is held to, given whether the trusted key set
    /// publishes an ML-DSA-65 key. Only `prefer` moves: an explicit
    /// `require` or `disable` is what the operator wrote.
    #[must_use]
    pub fn effective(self, ml_dsa_key_published: bool) -> Self {
        match (self, ml_dsa_key_published) {
            (Self::Prefer, true) => Self::Require,
            (policy, _) => policy,
        }
    }

    /// The configuration spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::Disable => "disable",
        }
    }
}

/// Where a token verifier stands on the post-quantum half, as
/// `/api/v1/crypto/posture` reports it and start-up logs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CosignaturePosture {
    /// The key source tokens are verified against: `jwt-pem`, `jwt-jwks`
    /// or `oidc`.
    pub source: &'static str,
    /// `auth.pq_tokens` as written.
    pub configured: CosignaturePolicy,
    /// Whether the trusted key set publishes an ML-DSA-65 key now.
    pub ml_dsa_key_published: bool,
}

impl CosignaturePosture {
    /// The policy tokens are held to now.
    #[must_use]
    pub fn effective(&self) -> CosignaturePolicy {
        self.configured.effective(self.ml_dsa_key_published)
    }

    /// The posture in one sentence.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match (self.configured, self.effective()) {
            (CosignaturePolicy::Disable, _) => {
                "the cosignature is never read: auth.pq_tokens is disable"
            }
            (CosignaturePolicy::Require, _) if !self.ml_dsa_key_published => {
                "required by auth.pq_tokens, and no ML-DSA-65 key is published: every token is refused"
            }
            (CosignaturePolicy::Require, _) => {
                "required by auth.pq_tokens: a token without a cosignature that verifies is refused"
            }
            (_, CosignaturePolicy::Require) => {
                "required because the key set publishes an ML-DSA-65 key: a token without a cosignature that verifies is refused"
            }
            _ => {
                "no ML-DSA-65 key is published, so tokens carry their classical signature alone; a cosignature sent is checked"
            }
        }
    }
}

/// What the verifier found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cosignature {
    /// None was sent.
    Absent,
    /// One was sent and no ML-DSA key is published under the token's key id.
    NoKey,
    /// One was sent and it verifies against the key under the token's key id.
    Verified,
    /// One was sent and it does not verify.
    Invalid,
}

/// Why a token was refused for its second signature. Kept apart from the
/// reasons a classical token is refused, so the log says which half failed.
pub const COSIGNATURE_REQUIRED: &str = "the post-quantum half of the token is missing: \
     an ML-DSA-65 cosignature is required in x-ebpfsentinel-token-cosignature";
pub const COSIGNATURE_INVALID: &str = "the post-quantum half of the token does not verify: the ML-DSA-65 cosignature is not this token's";

/// Whether `err` refused a token for its post-quantum half, so a caller that
/// otherwise keeps refusals generic may still say which half failed: the
/// classical signature already held when this is the reason.
#[must_use]
pub fn is_cosignature_refusal(err: &AuthError) -> bool {
    matches!(
        err,
        AuthError::TokenInvalid(msg) if msg == COSIGNATURE_REQUIRED || msg == COSIGNATURE_INVALID
    )
}

/// Whether a token whose classical signature already holds is admitted
/// under the effective `policy`.
///
/// A cosignature that does not verify is refused under every policy that
/// reads it: it is a forgery or a substitution, never a downgrade to
/// tolerate. An absent one, or one the agent has no key for, is refused only
/// under `require`.
pub fn admit(policy: CosignaturePolicy, found: Cosignature) -> Result<(), AuthError> {
    match (policy, found) {
        (CosignaturePolicy::Require, Cosignature::Absent | Cosignature::NoKey) => {
            Err(AuthError::TokenInvalid(COSIGNATURE_REQUIRED.to_string()))
        }
        (CosignaturePolicy::Prefer | CosignaturePolicy::Require, Cosignature::Invalid) => {
            Err(AuthError::TokenInvalid(COSIGNATURE_INVALID.to_string()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verified_cosignature_is_admitted_under_every_policy() {
        for policy in [
            CosignaturePolicy::Prefer,
            CosignaturePolicy::Require,
            CosignaturePolicy::Disable,
        ] {
            assert!(admit(policy, Cosignature::Verified).is_ok());
        }
    }

    #[test]
    fn a_cosignature_that_does_not_verify_is_never_tolerated() {
        assert!(admit(CosignaturePolicy::Prefer, Cosignature::Invalid).is_err());
        assert!(admit(CosignaturePolicy::Require, Cosignature::Invalid).is_err());
        assert!(admit(CosignaturePolicy::Disable, Cosignature::Invalid).is_ok());
    }

    #[test]
    fn a_classical_only_token_is_refused_only_under_require() {
        assert!(admit(CosignaturePolicy::Prefer, Cosignature::Absent).is_ok());
        assert!(admit(CosignaturePolicy::Prefer, Cosignature::NoKey).is_ok());
        let refused = admit(CosignaturePolicy::Require, Cosignature::Absent)
            .expect_err("require refuses a classical-only token");
        assert!(
            refused
                .to_string()
                .contains("post-quantum half of the token is missing")
        );
        assert!(is_cosignature_refusal(&refused));
        assert!(admit(CosignaturePolicy::Require, Cosignature::NoKey).is_err());
    }

    #[test]
    fn prefer_becomes_require_once_an_ml_dsa_key_is_published() {
        assert_eq!(
            CosignaturePolicy::Prefer.effective(true),
            CosignaturePolicy::Require
        );
        assert_eq!(
            CosignaturePolicy::Prefer.effective(false),
            CosignaturePolicy::Prefer
        );
    }

    #[test]
    fn an_explicit_policy_holds_whatever_the_key_set_publishes() {
        for published in [true, false] {
            assert_eq!(
                CosignaturePolicy::Require.effective(published),
                CosignaturePolicy::Require
            );
            assert_eq!(
                CosignaturePolicy::Disable.effective(published),
                CosignaturePolicy::Disable
            );
        }
    }

    #[test]
    fn a_key_set_rotation_moves_the_effective_policy_both_ways() {
        let mut posture = CosignaturePosture {
            source: "jwt-jwks",
            configured: CosignaturePolicy::Prefer,
            ml_dsa_key_published: false,
        };
        assert_eq!(posture.effective(), CosignaturePolicy::Prefer);
        assert!(
            admit(posture.effective(), Cosignature::Absent).is_ok(),
            "an issuer that publishes no ML-DSA key is not held to one"
        );
        posture.ml_dsa_key_published = true;
        assert_eq!(posture.effective(), CosignaturePolicy::Require);
        assert!(admit(posture.effective(), Cosignature::Absent).is_err());
        assert!(posture.reason().contains("publishes an ML-DSA-65 key"));
        posture.ml_dsa_key_published = false;
        assert_eq!(posture.effective(), CosignaturePolicy::Prefer);
    }

    #[test]
    fn each_posture_says_why_in_its_reason() {
        let posture = |configured, ml_dsa_key_published| CosignaturePosture {
            source: "jwt-pem",
            configured,
            ml_dsa_key_published,
        };
        assert!(
            posture(CosignaturePolicy::Disable, true)
                .reason()
                .contains("never read")
        );
        assert!(
            posture(CosignaturePolicy::Require, false)
                .reason()
                .contains("every token is refused")
        );
        assert!(
            posture(CosignaturePolicy::Require, true)
                .reason()
                .contains("required by auth.pq_tokens")
        );
        assert!(
            posture(CosignaturePolicy::Prefer, false)
                .reason()
                .contains("classical signature alone")
        );
    }

    #[test]
    fn only_a_refusal_for_the_post_quantum_half_is_named_as_one() {
        let invalid = admit(CosignaturePolicy::Prefer, Cosignature::Invalid).expect_err("refused");
        assert!(is_cosignature_refusal(&invalid));
        assert!(!is_cosignature_refusal(&AuthError::TokenInvalid(
            "invalid token".to_string()
        )));
        assert!(!is_cosignature_refusal(&AuthError::TokenExpired));
    }
}
