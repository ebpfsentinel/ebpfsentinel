use std::sync::RwLock;

use async_trait::async_trait;
use base64::Engine as _;
use domain::auth::cosignature::{self, CosignaturePolicy, CosignaturePosture};
use domain::auth::entity::JwtClaims;
use domain::auth::error::AuthError;
use jsonwebtoken::{Algorithm, DecodingKey, TokenData, Validation};
use ports::secondary::auth_provider::AuthProvider;

use super::cosign::{self, MlDsaKey};

/// JWT authentication provider using a static PEM public key.
///
/// Two algorithms are supported:
///
/// - `RS256` - RSA-2048+ (legacy default).
/// - ``EdDSA`` - Ed25519 (used by the dashboard's short-lived per-tenant
///   tokens; rotation is handled by the JWKS-based provider, not this one).
///
/// The decoding key is held behind a `std::sync::RwLock` for concurrent
/// reads and rare writes (key rotation via config reload).
pub struct JwtAuthProvider {
    decoding_key: RwLock<DecodingKey>,
    validation: Validation,
    algorithm: Algorithm,
    /// The ML-DSA-65 key a token's cosignature is checked against, read from
    /// `auth.jwt.ml_dsa_public_key_path`.
    ml_dsa: RwLock<Option<MlDsaKey>>,
    cosignature: CosignaturePolicy,
}

impl std::fmt::Debug for JwtAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtAuthProvider")
            .field("algorithm", &format!("{:?}", self.algorithm))
            .finish_non_exhaustive()
    }
}

/// Minimum RSA key size in bits. Keys smaller than 2048 bits are
/// considered insecure and rejected at construction time.
const MIN_RSA_KEY_BITS: usize = 2048;

/// Validate that a PEM-encoded RSA public key is at least `MIN_RSA_KEY_BITS`.
///
/// Parses the PEM/DER `SubjectPublicKeyInfo` to extract the RSA modulus length.
fn validate_rsa_key_size(pem_bytes: &[u8]) -> Result<(), AuthError> {
    let pem_str = std::str::from_utf8(pem_bytes)
        .map_err(|_| AuthError::KeyLoadFailed("PEM is not valid UTF-8".to_string()))?;

    // Strip PEM header/footer and decode base64
    let b64: String = pem_str
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| AuthError::KeyLoadFailed(format!("PEM base64 decode failed: {e}")))?;

    // Parse SubjectPublicKeyInfo → BIT STRING → SEQUENCE { INTEGER(n), INTEGER(e) }
    let modulus_bytes = extract_rsa_modulus_len(&der).ok_or_else(|| {
        AuthError::KeyLoadFailed("failed to parse RSA public key DER".to_string())
    })?;
    let key_bits = modulus_bytes * 8;

    if key_bits < MIN_RSA_KEY_BITS {
        return Err(AuthError::KeyLoadFailed(format!(
            "RSA key too small: {key_bits} bits (minimum {MIN_RSA_KEY_BITS})"
        )));
    }
    Ok(())
}

/// Extract RSA modulus byte-length from a DER-encoded `SubjectPublicKeyInfo`.
fn extract_rsa_modulus_len(der: &[u8]) -> Option<usize> {
    // SEQUENCE (SubjectPublicKeyInfo)
    let (spki_content, _) = parse_der_seq(der)?;
    // Skip AlgorithmIdentifier SEQUENCE
    let (_, rest) = parse_der_seq(spki_content)?;
    // BIT STRING containing RSA public key
    let bs_content = parse_der_bitstring(rest)?;
    // SEQUENCE { INTEGER(n), INTEGER(e) }
    let (rsa_seq, _) = parse_der_seq(bs_content)?;
    // First INTEGER is the modulus
    let (_, n_len) = parse_der_integer(rsa_seq)?;
    Some(n_len)
}

/// Parse a DER SEQUENCE tag, return (content, rest).
fn parse_der_seq(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.first()? != &0x30 {
        return None;
    }
    let (len, offset) = parse_der_len(&data[1..])?;
    let content = data.get(1 + offset..1 + offset + len)?;
    let rest = data.get(1 + offset + len..)?;
    Some((content, rest))
}

/// Parse a DER BIT STRING tag, return inner content (skip unused-bits byte).
fn parse_der_bitstring(data: &[u8]) -> Option<&[u8]> {
    if data.first()? != &0x03 {
        return None;
    }
    let (len, offset) = parse_der_len(&data[1..])?;
    // First byte of BIT STRING content is unused-bits count (should be 0)
    data.get(1 + offset + 1..1 + offset + len)
}

/// Parse a DER INTEGER tag, return (rest, byte length without leading zero).
fn parse_der_integer(data: &[u8]) -> Option<(&[u8], usize)> {
    if data.first()? != &0x02 {
        return None;
    }
    let (len, offset) = parse_der_len(&data[1..])?;
    let int_bytes = data.get(1 + offset..1 + offset + len)?;
    let rest = data.get(1 + offset + len..)?;
    // Strip leading zero (sign byte for positive integers)
    let stripped_len = if !int_bytes.is_empty() && int_bytes[0] == 0 {
        len - 1
    } else {
        len
    };
    Some((rest, stripped_len))
}

/// Parse DER length encoding, return (length, bytes consumed).
fn parse_der_len(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        Some((first as usize, 1))
    } else {
        let num_bytes = (first & 0x7F) as usize;
        let mut len = 0usize;
        for i in 0..num_bytes {
            len = (len << 8) | (*data.get(1 + i)?) as usize;
        }
        Some((len, 1 + num_bytes))
    }
}

impl JwtAuthProvider {
    /// Create a new provider from PEM-encoded RSA public key bytes.
    ///
    /// Rejects keys smaller than 2048 bits.
    pub fn new(
        pem_bytes: &[u8],
        issuer: Option<&str>,
        audience: Option<&str>,
    ) -> Result<Self, AuthError> {
        validate_rsa_key_size(pem_bytes)?;

        let decoding_key = DecodingKey::from_rsa_pem(pem_bytes)
            .map_err(|e| AuthError::KeyLoadFailed(e.to_string()))?;

        Ok(Self {
            decoding_key: RwLock::new(decoding_key),
            validation: build_validation(Algorithm::RS256, issuer, audience),
            algorithm: Algorithm::RS256,
            ml_dsa: RwLock::new(None),
            cosignature: CosignaturePolicy::Disable,
        })
    }

    /// Create a new provider from PEM-encoded Ed25519 public key bytes.
    ///
    /// `EdDSA` is enabled when `auth.jwt.algorithm: EdDSA` is set in the
    /// agent config and pairs with a static `public_key_path`. JWKS-based
    /// `EdDSA` flows go through the JWKS provider instead.
    pub fn new_eddsa(
        pem_bytes: &[u8],
        issuer: Option<&str>,
        audience: Option<&str>,
    ) -> Result<Self, AuthError> {
        let decoding_key = DecodingKey::from_ed_pem(pem_bytes)
            .map_err(|e| AuthError::KeyLoadFailed(format!("invalid Ed25519 PEM: {e}")))?;

        Ok(Self {
            decoding_key: RwLock::new(decoding_key),
            validation: build_validation(Algorithm::EdDSA, issuer, audience),
            algorithm: Algorithm::EdDSA,
            ml_dsa: RwLock::new(None),
            cosignature: CosignaturePolicy::Disable,
        })
    }

    /// Atomically replace the decoding key (for config-reload key rotation).
    ///
    /// Rejects keys smaller than 2048 bits when the provider is RSA;
    /// rejects malformed Ed25519 PEMs when the provider is `EdDSA`.
    pub fn rotate_key(&self, pem_bytes: &[u8]) -> Result<(), AuthError> {
        let new_key = match self.algorithm {
            Algorithm::RS256 => {
                validate_rsa_key_size(pem_bytes)?;
                DecodingKey::from_rsa_pem(pem_bytes)
                    .map_err(|e| AuthError::KeyLoadFailed(e.to_string()))?
            }
            Algorithm::EdDSA => DecodingKey::from_ed_pem(pem_bytes)
                .map_err(|e| AuthError::KeyLoadFailed(format!("invalid Ed25519 PEM: {e}")))?,
            other => {
                return Err(AuthError::KeyLoadFailed(format!(
                    "unsupported JWT algorithm for rotation: {other:?}"
                )));
            }
        };
        let mut key = self.decoding_key.write().map_err(|e| {
            tracing::error!("JWT decoding key RwLock poisoned: {e}");
            AuthError::KeyLoadFailed("internal auth state corrupted".to_string())
        })?;
        *key = new_key;
        Ok(())
    }

    /// Hold tokens to `policy` for their ML-DSA-65 cosignature, checked
    /// against `key`. `prefer` is held as `require` while a key is set.
    #[must_use]
    pub fn with_cosignature(mut self, policy: CosignaturePolicy, key: Option<MlDsaKey>) -> Self {
        self.cosignature = policy;
        self.ml_dsa = RwLock::new(key);
        self
    }

    /// Replace the ML-DSA-65 key (config reload), keeping the policy.
    pub fn rotate_ml_dsa_key(&self, key: MlDsaKey) -> Result<(), AuthError> {
        let mut slot = self.ml_dsa.write().map_err(|e| {
            tracing::error!("ML-DSA key RwLock poisoned: {e}");
            AuthError::KeyLoadFailed("internal auth state corrupted".to_string())
        })?;
        *slot = Some(key);
        Ok(())
    }

    /// Algorithm advertised by this provider - exposed for diagnostics.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

/// Build the shared `Validation` policy for both RS256 and `EdDSA` paths.
fn build_validation(
    algorithm: Algorithm,
    issuer: Option<&str>,
    audience: Option<&str>,
) -> Validation {
    let mut validation = Validation::new(algorithm);
    validation.leeway = 0; // explicit: reject expired tokens with zero tolerance

    // A configured issuer or audience is a claim the token must carry:
    // jsonwebtoken checks one only when it is present, so a token
    // without `aud` would otherwise pass an audience check.
    let mut required = vec!["sub", "exp"];
    if let Some(iss) = issuer {
        validation.set_issuer(&[iss]);
        required.push("iss");
    }
    if let Some(aud) = audience {
        validation.set_audience(&[aud]);
        required.push("aud");
    }
    validation.set_required_spec_claims(&required);
    validation
}

#[async_trait]
impl AuthProvider for JwtAuthProvider {
    async fn validate_token(&self, token: &str) -> Result<JwtClaims, AuthError> {
        self.validate_cosigned(token, None).await
    }

    fn cosignature_posture(&self) -> Option<CosignaturePosture> {
        Some(CosignaturePosture {
            source: "jwt-pem",
            configured: self.cosignature,
            ml_dsa_key_published: self.ml_dsa.read().is_ok_and(|key| key.is_some()),
        })
    }

    async fn validate_cosigned(
        &self,
        token: &str,
        cosignature: Option<&str>,
    ) -> Result<JwtClaims, AuthError> {
        if token.is_empty() {
            return Err(AuthError::TokenMissing);
        }

        let key = self.decoding_key.read().map_err(|e| {
            tracing::error!("JWT decoding key RwLock poisoned: {e}");
            AuthError::TokenInvalid("internal auth error".to_string())
        })?;

        let token_data: TokenData<JwtClaims> = jsonwebtoken::decode(token, &key, &self.validation)
            .map_err(|e| {
                if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature) {
                    AuthError::TokenExpired
                } else {
                    tracing::debug!(error = %e, "JWT token validation failed");
                    AuthError::TokenInvalid("invalid token".to_string())
                }
            })?;
        drop(key);

        let ml_dsa = self.ml_dsa.read().map_err(|e| {
            tracing::error!("ML-DSA key RwLock poisoned: {e}");
            AuthError::TokenInvalid("internal auth error".to_string())
        })?;
        let policy = self.cosignature.effective(ml_dsa.is_some());
        let found = cosign::inspect(policy, ml_dsa.as_ref(), token, cosignature);
        cosignature::admit(policy, found).inspect_err(|e| {
            tracing::debug!(error = %e, "token refused for its post-quantum cosignature");
        })?;

        Ok(token_data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        exp: u64,
        iat: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        iss: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        aud: Option<String>,
    }

    // Test RSA keypair (2048-bit, generated for tests only - NOT a real secret)
    const TEST_RSA_PRIVATE_KEY: &[u8] = include_bytes!("../../tests/fixtures/jwt_test_key.pem");
    const TEST_RSA_PUBLIC_KEY: &[u8] = include_bytes!("../../tests/fixtures/jwt_test_key.pub.pem");

    fn sign_token(claims: &TestClaims, private_key: &[u8]) -> String {
        let key = EncodingKey::from_rsa_pem(private_key).unwrap();
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), claims, &key).unwrap()
    }

    fn future_exp() -> u64 {
        // 1 hour from now (roughly)
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600
    }

    fn past_exp() -> u64 {
        // 1 hour ago
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 3600
    }

    #[tokio::test]
    async fn valid_token_accepted() {
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 1_000_000,
            iss: None,
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let result = provider.validate_token(&token).await.unwrap();
        assert_eq!(result.sub, "user-1");
    }

    #[tokio::test]
    async fn expired_token_rejected() {
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: past_exp(),
            iat: 1_000_000,
            iss: None,
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenExpired), "got: {err}");
    }

    #[tokio::test]
    async fn wrong_key_rejected() {
        // Use the private key as "public key" - will fail to parse or validate
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();
        // Sign with a different key pair (we just use a tampered token)
        let token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0IiwiZXhwIjo5OTk5OTk5OTk5fQ.invalid-signature";
        let err = provider.validate_token(token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn empty_token_rejected() {
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();
        let err = provider.validate_token("").await.unwrap_err();
        assert!(matches!(err, AuthError::TokenMissing), "got: {err}");
    }

    #[tokio::test]
    async fn issuer_validated() {
        let provider =
            JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, Some("https://idp.example.com"), None)
                .unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: Some("https://wrong-idp.example.com".to_string()),
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn audience_validated() {
        let provider =
            JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, Some("ebpfsentinel")).unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: Some("wrong-audience".to_string()),
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn a_configured_audience_refuses_a_token_without_one() {
        let provider =
            JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, Some("ebpfsentinel")).unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn a_configured_issuer_refuses_a_token_without_one() {
        let provider =
            JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, Some("https://idp.example.com"), None)
                .unwrap();
        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn key_rotation_works() {
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();

        let claims = TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        };
        let token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);

        // Validate with original key
        provider.validate_token(&token).await.unwrap();

        // Rotate key to same key (simulates reload)
        provider.rotate_key(TEST_RSA_PUBLIC_KEY).unwrap();

        // Still validates
        let result = provider.validate_token(&token).await.unwrap();
        assert_eq!(result.sub, "user-1");
    }

    #[tokio::test]
    async fn invalid_pem_fails_construction() {
        let err = JwtAuthProvider::new(b"not a PEM", None, None).unwrap_err();
        assert!(matches!(err, AuthError::KeyLoadFailed(_)), "got: {err}");
    }

    #[tokio::test]
    async fn rsa_key_size_validation_accepts_2048() {
        // The test fixture is a 2048-bit key
        assert!(validate_rsa_key_size(TEST_RSA_PUBLIC_KEY).is_ok());
    }

    #[tokio::test]
    async fn rsa_key_size_validation_reports_bits() {
        let key_bits = {
            let pem_str = std::str::from_utf8(TEST_RSA_PUBLIC_KEY).unwrap();
            let b64: String = pem_str
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .unwrap();
            extract_rsa_modulus_len(&der).unwrap() * 8
        };
        assert_eq!(key_bits, 2048);
    }

    // ── `EdDSA` / Ed25519 ────────────────────────────────────────────

    const TEST_ED25519_PRIVATE_KEY: &[u8] =
        include_bytes!("../../tests/fixtures/jwt_test_ed25519.pem");
    const TEST_ED25519_PUBLIC_KEY: &[u8] =
        include_bytes!("../../tests/fixtures/jwt_test_ed25519.pub.pem");

    fn sign_eddsa(claims: &TestClaims) -> String {
        let key = EncodingKey::from_ed_pem(TEST_ED25519_PRIVATE_KEY).unwrap();
        jsonwebtoken::encode(&Header::new(Algorithm::EdDSA), claims, &key).unwrap()
    }

    #[tokio::test]
    async fn eddsa_valid_token_accepted() {
        let provider = JwtAuthProvider::new_eddsa(TEST_ED25519_PUBLIC_KEY, None, None).unwrap();
        let token = sign_eddsa(&TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        });
        let claims = provider.validate_token(&token).await.unwrap();
        assert_eq!(claims.sub, "user-1");
        assert_eq!(provider.algorithm(), Algorithm::EdDSA);
    }

    #[tokio::test]
    async fn eddsa_expired_token_rejected() {
        let provider = JwtAuthProvider::new_eddsa(TEST_ED25519_PUBLIC_KEY, None, None).unwrap();
        let token = sign_eddsa(&TestClaims {
            sub: "user-1".to_string(),
            exp: past_exp(),
            iat: 0,
            iss: None,
            aud: None,
        });
        let err = provider.validate_token(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenExpired), "got: {err}");
    }

    #[tokio::test]
    async fn eddsa_rejects_rs256_signed_token() {
        // A token signed with the RSA fixture must not validate against
        // an `EdDSA`-mode provider.
        let provider = JwtAuthProvider::new_eddsa(TEST_ED25519_PUBLIC_KEY, None, None).unwrap();
        let claims = TestClaims {
            sub: "x".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        };
        let rsa_token = sign_token(&claims, TEST_RSA_PRIVATE_KEY);
        let err = provider.validate_token(&rsa_token).await.unwrap_err();
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn eddsa_rotation_keeps_validating() {
        let provider = JwtAuthProvider::new_eddsa(TEST_ED25519_PUBLIC_KEY, None, None).unwrap();
        let token = sign_eddsa(&TestClaims {
            sub: "user-1".to_string(),
            exp: future_exp(),
            iat: 0,
            iss: None,
            aud: None,
        });
        provider.validate_token(&token).await.unwrap();
        provider.rotate_key(TEST_ED25519_PUBLIC_KEY).unwrap();
        let claims = provider.validate_token(&token).await.unwrap();
        assert_eq!(claims.sub, "user-1");
    }

    #[tokio::test]
    async fn eddsa_invalid_pem_fails_construction() {
        let err = JwtAuthProvider::new_eddsa(b"not a PEM", None, None).unwrap_err();
        assert!(matches!(err, AuthError::KeyLoadFailed(_)), "got: {err}");
    }

    #[tokio::test]
    async fn eddsa_rotation_rejects_rsa_pem() {
        let provider = JwtAuthProvider::new_eddsa(TEST_ED25519_PUBLIC_KEY, None, None).unwrap();
        let err = provider.rotate_key(TEST_RSA_PUBLIC_KEY).unwrap_err();
        assert!(matches!(err, AuthError::KeyLoadFailed(_)), "got: {err}");
    }

    #[tokio::test]
    async fn rs256_rotation_rejects_eddsa_pem() {
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None).unwrap();
        let err = provider.rotate_key(TEST_ED25519_PUBLIC_KEY).unwrap_err();
        assert!(matches!(err, AuthError::KeyLoadFailed(_)), "got: {err}");
    }

    #[tokio::test]
    async fn a_static_key_holds_a_token_to_its_ml_dsa_cosignature() {
        use crate::auth::cosign::test_signer::Signer;
        let signer = Signer::from_seed(11);
        let provider = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None)
            .unwrap()
            .with_cosignature(CosignaturePolicy::Require, Some(signer.public()));
        let token = sign_token(
            &TestClaims {
                sub: "user-1".to_string(),
                exp: future_exp(),
                iat: 1_000_000,
                iss: None,
                aud: None,
            },
            TEST_RSA_PRIVATE_KEY,
        );
        assert!(provider.validate_token(&token).await.is_err());
        let claims = provider
            .validate_cosigned(&token, Some(&signer.cosign(&token)))
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-1");

        let rotated = Signer::from_seed(12);
        provider.rotate_ml_dsa_key(rotated.public()).unwrap();
        assert!(
            provider
                .validate_cosigned(&token, Some(&signer.cosign(&token)))
                .await
                .is_err()
        );
        assert!(
            provider
                .validate_cosigned(&token, Some(&rotated.cosign(&token)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn prefer_beside_an_ml_dsa_key_refuses_a_token_without_its_cosignature() {
        use crate::auth::cosign::test_signer::Signer;
        let signer = Signer::from_seed(13);
        let token = sign_token(
            &TestClaims {
                sub: "user-1".to_string(),
                exp: future_exp(),
                iat: 1_000_000,
                iss: None,
                aud: None,
            },
            TEST_RSA_PRIVATE_KEY,
        );

        let without_key = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None)
            .unwrap()
            .with_cosignature(CosignaturePolicy::Prefer, None);
        assert!(without_key.validate_token(&token).await.is_ok());
        let posture = without_key.cosignature_posture().unwrap();
        assert_eq!(posture.effective(), CosignaturePolicy::Prefer);

        let with_key = JwtAuthProvider::new(TEST_RSA_PUBLIC_KEY, None, None)
            .unwrap()
            .with_cosignature(CosignaturePolicy::Prefer, Some(signer.public()));
        let refused = with_key.validate_token(&token).await.unwrap_err();
        assert!(cosignature::is_cosignature_refusal(&refused));
        assert!(
            with_key
                .validate_cosigned(&token, Some(&signer.cosign(&token)))
                .await
                .is_ok()
        );
        let posture = with_key.cosignature_posture().unwrap();
        assert_eq!(posture.source, "jwt-pem");
        assert_eq!(posture.effective(), CosignaturePolicy::Require);
    }
}
