use std::sync::Arc;

use async_trait::async_trait;
use domain::auth::cosignature::{CosignaturePosture, is_cosignature_refusal};
use domain::auth::entity::JwtClaims;
use domain::auth::error::AuthError;
use ports::secondary::auth_provider::AuthProvider;

/// Composite authentication provider that tries multiple providers in order.
///
/// Used when both a token-based provider (JWT/OIDC) and API keys are configured.
/// The first provider to succeed wins; if all fail, a generic error is returned
/// to avoid leaking which provider was tried last.
pub struct CompositeAuthProvider {
    providers: Vec<Arc<dyn AuthProvider>>,
}

impl std::fmt::Debug for CompositeAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeAuthProvider")
            .field("provider_count", &self.providers.len())
            .finish_non_exhaustive()
    }
}

impl CompositeAuthProvider {
    pub fn new(providers: Vec<Arc<dyn AuthProvider>>) -> Self {
        Self { providers }
    }
}

#[async_trait]
impl AuthProvider for CompositeAuthProvider {
    async fn validate_token(&self, token: &str) -> Result<JwtClaims, AuthError> {
        self.validate_cosigned(token, None).await
    }

    async fn validate_cosigned(
        &self,
        token: &str,
        cosignature: Option<&str>,
    ) -> Result<JwtClaims, AuthError> {
        let mut post_quantum_refusal = None;
        for provider in &self.providers {
            match provider.validate_cosigned(token, cosignature).await {
                Ok(claims) => return Ok(claims),
                Err(e) if is_cosignature_refusal(&e) => post_quantum_refusal = Some(e),
                Err(_) => {}
            }
        }
        // A refusal for the post-quantum half comes after the classical
        // signature held, so naming it tells the caller nothing it did not
        // hold already; every other refusal stays generic to avoid leaking
        // which provider was tried last.
        Err(post_quantum_refusal
            .unwrap_or_else(|| AuthError::TokenInvalid("authentication failed".to_string())))
    }

    fn cosignature_posture(&self) -> Option<CosignaturePosture> {
        self.providers
            .iter()
            .find_map(|provider| provider.cosignature_posture())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OkProvider {
        sub: &'static str,
    }
    #[async_trait]
    impl AuthProvider for OkProvider {
        async fn validate_token(&self, _token: &str) -> Result<JwtClaims, AuthError> {
            Ok(JwtClaims {
                sub: self.sub.to_string(),
                exp: u64::MAX,
                iat: 0,
                iss: None,
                aud: None,
                role: Some("admin".to_string()),
                namespaces: None,
                tenant_id: None,
                roles: None,
            })
        }
    }

    struct FailProvider;
    #[async_trait]
    impl AuthProvider for FailProvider {
        async fn validate_token(&self, _token: &str) -> Result<JwtClaims, AuthError> {
            Err(AuthError::TokenInvalid("nope".to_string()))
        }
    }

    #[tokio::test]
    async fn first_provider_wins() {
        let composite = CompositeAuthProvider::new(vec![
            Arc::new(OkProvider { sub: "first" }),
            Arc::new(OkProvider { sub: "second" }),
        ]);
        let claims = composite.validate_token("any").await.unwrap();
        assert_eq!(claims.sub, "first");
    }

    #[tokio::test]
    async fn falls_through_to_second_provider() {
        let composite = CompositeAuthProvider::new(vec![
            Arc::new(FailProvider) as Arc<dyn AuthProvider>,
            Arc::new(OkProvider { sub: "second" }),
        ]);
        let claims = composite.validate_token("any").await.unwrap();
        assert_eq!(claims.sub, "second");
    }

    #[tokio::test]
    async fn all_fail_returns_generic_error() {
        let composite = CompositeAuthProvider::new(vec![
            Arc::new(FailProvider) as Arc<dyn AuthProvider>,
            Arc::new(FailProvider),
        ]);
        let err = composite.validate_token("any").await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)));
        assert_eq!(err.to_string(), "invalid token: authentication failed");
    }

    struct PostQuantumRefusal;
    #[async_trait]
    impl AuthProvider for PostQuantumRefusal {
        async fn validate_token(&self, _token: &str) -> Result<JwtClaims, AuthError> {
            Err(AuthError::TokenInvalid(
                domain::auth::cosignature::COSIGNATURE_REQUIRED.to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn a_refusal_for_the_post_quantum_half_is_named() {
        let composite = CompositeAuthProvider::new(vec![
            Arc::new(PostQuantumRefusal) as Arc<dyn AuthProvider>,
            Arc::new(FailProvider),
        ]);
        let err = composite.validate_token("any").await.unwrap_err();
        assert!(is_cosignature_refusal(&err), "got: {err}");
        assert!(err.to_string().contains("post-quantum half"));
    }
}
