//! Construction of the agent's authentication stack.
//!
//! Both the OSS agent and the enterprise agent serve an HTTP API that has to
//! recognise the same principals, so the provider is built here once rather
//! than at each composition root.

use std::sync::Arc;

use adapters::auth::bootstrap_key::{BOOTSTRAP_KEY_NAME, BootstrapKeyFile, KeyOrigin};
use adapters::auth::cosign::MlDsaKey;
use adapters::auth::jwt_provider::JwtAuthProvider;
use adapters::auth::oidc_provider::{self, OidcAuthProvider};
use domain::auth::cosignature::{CosignaturePolicy, CosignaturePosture};
use infrastructure::config::{AuthConfig, PqMode};
use ports::secondary::auth_provider::AuthProvider;
use tracing::{info, warn};

use crate::reload::AuthProviderHandle;

/// A token provider paired with the handle that can hot-reload its keys.
type TokenProvider = (Option<AuthProviderHandle>, Option<Arc<dyn AuthProvider>>);

/// Everything the HTTP layer needs to authenticate a request.
///
/// Both fields are `None` when authentication is disabled. Callers must
/// read that as "no principal can be established", not as "every caller is
/// authenticated": a request without a verified principal carries no identity
/// and no role.
pub struct AuthStack {
    /// Handle for hot-reloading keys, `None` when auth is disabled.
    pub handle: Option<AuthProviderHandle>,
    /// The provider used to validate credentials, `None` when auth is disabled.
    pub provider: Option<Arc<dyn AuthProvider>>,
}

impl AuthStack {
    /// The stack of an agent running with authentication turned off.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            handle: None,
            provider: None,
        }
    }
}

/// Build the authentication stack described by `auth`.
///
/// Returns [`AuthStack::disabled`] when `auth.enabled` is false.
///
/// When authentication is on and the configuration names no method, the key
/// the agent drew for itself is the method. It is read here rather than merged
/// into the configuration the rest of the process holds, so the running config
/// an operator can read back carries no key at all.
///
/// # Errors
///
/// Returns an error when a JWKS endpoint is unreachable, a PEM key is missing
/// or malformed, the generated key cannot be read or written, or
/// authentication is enabled with no method configured and none generated.
pub async fn build_auth_stack(auth: &AuthConfig) -> anyhow::Result<AuthStack> {
    if !auth.enabled {
        return Ok(AuthStack::disabled());
    }

    let (token_handle, token_provider) = build_token_provider(auth).await?;
    let generated = generated_key(auth)?;
    let api_key_provider = build_api_key_provider(auth, generated.as_deref());

    let final_provider: Arc<dyn AuthProvider> = match (token_provider, api_key_provider) {
        (Some(tp), Some(akp)) => {
            info!("composite auth: token-based + API keys");
            Arc::new(adapters::auth::composite_provider::CompositeAuthProvider::new(vec![tp, akp]))
        }
        (Some(tp), None) => tp,
        (None, Some(akp)) => akp,
        (None, None) => {
            // Should not happen - config validation catches this
            return Err(anyhow::anyhow!(
                "auth is enabled but no auth method configured"
            ));
        }
    };

    let handle = token_handle.unwrap_or(AuthProviderHandle::ApiKeyOnly);
    Ok(AuthStack {
        handle: Some(handle),
        provider: Some(final_provider),
    })
}

/// Build the token half of the stack: OIDC, or JWT from a static PEM key or a
/// JWKS endpoint. Yields `(None, None)` when no token source is configured.
#[allow(clippy::too_many_lines)]
async fn build_token_provider(auth: &AuthConfig) -> anyhow::Result<TokenProvider> {
    if let Some(ref oidc) = auth.oidc {
        let jwk_set = oidc_provider::fetch_jwks(&oidc.jwks_url)
            .await
            .map_err(|e| anyhow::anyhow!("failed to fetch JWKS: {e}"))?;
        let provider =
            OidcAuthProvider::new(jwk_set, oidc.issuer.as_deref(), oidc.audience.as_deref())
                .map_err(|e| anyhow::anyhow!("failed to initialize OIDC auth provider: {e}"))?
                .with_cosignature_policy(cosignature_policy(auth));
        info!(jwks_url = %oidc.jwks_url, "OIDC authentication enabled");
        log_cosignature_posture(&provider.posture());
        if oidc.audience.is_none() {
            // A provider signs tokens for every application it serves. With no
            // audience pinned, a token minted for any of them is accepted here.
            warn!(
                jwks_url = %oidc.jwks_url,
                "auth.oidc.audience is unset: a token the provider issued for another application is accepted by this agent"
            );
        }
        let arc = Arc::new(provider);
        return Ok((
            Some(AuthProviderHandle::Oidc(Arc::clone(&arc))),
            Some(Arc::clone(&arc) as Arc<dyn AuthProvider>),
        ));
    }

    match auth
        .jwt
        .key_source()
        .map_err(|e| anyhow::anyhow!("auth.jwt config error: {e}"))?
    {
        infrastructure::config::JwtKeySource::Pem { path } => {
            let pem_bytes = std::fs::read(&path)
                .map_err(|e| anyhow::anyhow!("failed to read JWT public key at '{path}': {e}"))?;
            let provider = match auth.jwt.algorithm {
                infrastructure::config::JwtAlgorithm::RS256 => JwtAuthProvider::new(
                    &pem_bytes,
                    auth.jwt.issuer.as_deref(),
                    auth.jwt.audience.as_deref(),
                ),
                infrastructure::config::JwtAlgorithm::EdDSA => JwtAuthProvider::new_eddsa(
                    &pem_bytes,
                    auth.jwt.issuer.as_deref(),
                    auth.jwt.audience.as_deref(),
                ),
            }
            .map_err(|e| anyhow::anyhow!("failed to initialize JWT auth provider: {e}"))?;
            let ml_dsa = static_ml_dsa_key(auth)?;
            let provider = provider.with_cosignature(cosignature_policy(auth), ml_dsa);
            info!(
                algorithm = ?auth.jwt.algorithm,
                pq_tokens = auth.pq_tokens.as_str(),
                "JWT authentication enabled (static PEM)"
            );
            if let Some(posture) = provider.cosignature_posture() {
                log_cosignature_posture(&posture);
            }
            let arc = Arc::new(provider);
            Ok((
                Some(AuthProviderHandle::Jwt(Arc::clone(&arc))),
                Some(Arc::clone(&arc) as Arc<dyn AuthProvider>),
            ))
        }
        infrastructure::config::JwtKeySource::Jwks {
            ref url,
            refresh_on_unknown_kid,
            ..
        } => {
            let jwk_set = oidc_provider::fetch_jwks(url)
                .await
                .map_err(|e| anyhow::anyhow!("failed to fetch JWT JWKS: {e}"))?;
            let provider = match auth.jwt.algorithm {
                infrastructure::config::JwtAlgorithm::RS256 => OidcAuthProvider::new(
                    jwk_set,
                    auth.jwt.issuer.as_deref(),
                    auth.jwt.audience.as_deref(),
                ),
                infrastructure::config::JwtAlgorithm::EdDSA => OidcAuthProvider::new_for_eddsa(
                    jwk_set,
                    auth.jwt.issuer.as_deref(),
                    auth.jwt.audience.as_deref(),
                ),
            }
            .map_err(|e| anyhow::anyhow!("failed to initialize JWT JWKS auth provider: {e}"))?;
            let refresher: Arc<dyn oidc_provider::JwksRefresher> =
                Arc::new(oidc_provider::HttpJwksRefresher::new(url.clone()));
            let provider = provider
                .with_refresher(refresher, refresh_on_unknown_kid)
                .with_cosignature_policy(cosignature_policy(auth))
                .with_source_name("jwt-jwks");
            info!(
                algorithm = ?auth.jwt.algorithm,
                pq_tokens = auth.pq_tokens.as_str(),
                jwks_url = %url,
                refresh_on_unknown_kid,
                "JWT authentication enabled (JWKS)"
            );
            log_cosignature_posture(&provider.posture());
            let arc = Arc::new(provider);
            Ok((
                Some(AuthProviderHandle::Oidc(Arc::clone(&arc))),
                Some(Arc::clone(&arc) as Arc<dyn AuthProvider>),
            ))
        }
        infrastructure::config::JwtKeySource::None => Ok((None, None)),
    }
}

/// Say at startup what a token from `posture.source` must carry: the policy
/// configured, the one in force once the key set is read, and why.
fn log_cosignature_posture(posture: &CosignaturePosture) {
    info!(
        source = posture.source,
        configured = posture.configured.as_str(),
        effective = posture.effective().as_str(),
        ml_dsa_key_published = posture.ml_dsa_key_published,
        reason = posture.reason(),
        "token cosignature posture"
    );
}

/// What `auth.pq_tokens` asks of a token verified through `auth.jwt` or
/// `auth.oidc`. `prefer` becomes `require` wherever the key set publishes an
/// ML-DSA-65 key.
pub(crate) fn cosignature_policy(auth: &AuthConfig) -> CosignaturePolicy {
    match auth.pq_tokens {
        PqMode::Prefer => CosignaturePolicy::Prefer,
        PqMode::Require => CosignaturePolicy::Require,
        PqMode::Disable => CosignaturePolicy::Disable,
    }
}

/// The ML-DSA-65 key beside a static classical key, from
/// `auth.jwt.ml_dsa_public_key_path`; `None` when no path is set.
pub(crate) fn static_ml_dsa_key(auth: &AuthConfig) -> anyhow::Result<Option<MlDsaKey>> {
    let Some(path) = auth
        .jwt
        .ml_dsa_public_key_path
        .as_deref()
        .filter(|p| !p.is_empty())
    else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read ML-DSA-65 public key at '{path}': {e}"))?;
    MlDsaKey::from_base64(&text)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("auth.jwt.ml_dsa_public_key_path '{path}': {e}"))
}

/// Read, or draw once, the key the agent keeps for itself.
///
/// Yields `None` when another method is configured or when the operator
/// emptied `auth.bootstrap_key_path` to refuse the generated key. The key is
/// never written to the log, not even on the start that drew it: the log says
/// where the file is, and the file, `0600` to the agent, is the one place to
/// read it, because a credential in a log is a credential in every log shipper
/// that reads it.
fn generated_key(auth: &AuthConfig) -> anyhow::Result<Option<String>> {
    if auth.bootstrap_key_path.is_empty() {
        return Ok(None);
    }
    let configured_method = auth.oidc.is_some()
        || !auth.api_keys.is_empty()
        || auth
            .jwt
            .key_source()
            .is_ok_and(|s| s != infrastructure::config::JwtKeySource::None);
    if configured_method {
        return Ok(None);
    }

    let file = BootstrapKeyFile::new(&auth.bootstrap_key_path);
    let drawn = file.load_or_create().map_err(|e| {
        anyhow::anyhow!(
            "could not read or create the API key at '{}': {e}",
            auth.bootstrap_key_path
        )
    })?;

    match drawn.origin {
        KeyOrigin::Generated => info!(
            path = %file.path().display(),
            "no authentication method was configured, so an API key was generated and \
             kept at this path, readable by the agent's user alone: read it there and \
             send it as 'Authorization: Bearer <key>'"
        ),
        KeyOrigin::Loaded => info!(
            path = %file.path().display(),
            "authenticating with the API key kept at this path"
        ),
    }

    Ok(Some(drawn.key))
}

/// Build the static API key half of the stack, `None` when no keys are listed
/// and none was generated.
fn build_api_key_provider(
    auth: &AuthConfig,
    generated: Option<&str>,
) -> Option<Arc<dyn AuthProvider>> {
    if auth.api_keys.is_empty() && generated.is_none() {
        return None;
    }
    let mut entries: Vec<_> = auth
        .api_keys
        .iter()
        .map(|k| {
            (
                k.name.clone(),
                k.key.clone(),
                k.role.clone(),
                k.namespaces.clone(),
            )
        })
        .collect();
    if let Some(key) = generated {
        entries.push((
            BOOTSTRAP_KEY_NAME.to_owned(),
            key.to_owned(),
            "admin".to_owned(),
            Vec::new(),
        ));
    }
    // Use configured salt or read 32 random bytes from /dev/urandom.
    let salt = auth.api_key_salt.as_deref().map_or_else(
        || {
            let mut buf = vec![0u8; 32];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
                .expect("/dev/urandom should be readable");
            if !auth.api_keys.is_empty() {
                warn!(
                    "no api_key_salt configured - using ephemeral salt, API keys will invalidate on restart"
                );
            }
            buf
        },
        |s| s.as_bytes().to_vec(),
    );
    info!(key_count = entries.len(), "API key authentication enabled");
    Some(
        Arc::new(adapters::auth::api_key_provider::ApiKeyAuthProvider::new(
            entries, &salt,
        )) as Arc<dyn AuthProvider>,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Points a config at a key file of this test's own, so a test never
    /// reads or writes the path a running agent uses.
    fn with_key_file(name: &str) -> (AuthConfig, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ebpfsentinel-auth-bootstrap-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        let auth = AuthConfig {
            bootstrap_key_path: dir.join("api-key").to_string_lossy().into_owned(),
            ..AuthConfig::default()
        };
        (auth, dir)
    }

    #[tokio::test]
    async fn a_config_turning_it_off_yields_no_provider() {
        let auth = AuthConfig {
            enabled: false,
            ..AuthConfig::default()
        };
        let stack = build_auth_stack(&auth).await.unwrap();
        assert!(stack.provider.is_none());
        assert!(stack.handle.is_none());
    }

    #[tokio::test]
    async fn authentication_is_on_unless_somebody_turned_it_off() {
        // The API this guards reloads configuration, writes firewall rules and
        // arms the IPS. An agent answering every local caller is the posture
        // this default exists to refuse, so the pin is on the value itself.
        assert!(AuthConfig::default().enabled);
    }

    #[tokio::test]
    async fn a_config_naming_no_method_authenticates_off_a_generated_key() {
        let (auth, dir) = with_key_file("generated");

        let stack = build_auth_stack(&auth).await.unwrap();
        let provider = stack.provider.expect("a generated key is a method");
        let key = std::fs::read_to_string(&auth.bootstrap_key_path).expect("kept");

        let claims = provider.validate_token(&key).await.unwrap();
        assert_eq!(claims.role.as_deref(), Some("admin"));
        assert!(provider.validate_token("sk-nonsense").await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Collects every formatted line a subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_drawn_key_is_never_written_to_the_log() {
        let (auth, dir) = with_key_file("never-logged");
        let sink = Captured::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();

        let (drawn, reread) = tracing::subscriber::with_default(subscriber, || {
            (
                generated_key(&auth).unwrap().expect("drawn"),
                generated_key(&auth).unwrap().expect("read back"),
            )
        });
        assert_eq!(drawn, reread);

        let log = String::from_utf8(
            sink.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .expect("utf-8");
        assert!(!log.contains(&drawn), "the key reached the log: {log}");
        assert!(
            log.contains(&auth.bootstrap_key_path),
            "the log must say where the key is: {log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_restart_keeps_the_key_the_first_start_drew() {
        let (auth, dir) = with_key_file("restart");

        build_auth_stack(&auth).await.unwrap();
        let first = std::fs::read_to_string(&auth.bootstrap_key_path).expect("kept");
        let stack = build_auth_stack(&auth).await.unwrap();
        let second = std::fs::read_to_string(&auth.bootstrap_key_path).expect("kept");

        assert_eq!(first, second, "a restart must not lock an operator out");
        assert!(
            stack
                .provider
                .expect("provider")
                .validate_token(&first)
                .await
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_configured_method_draws_no_key_of_its_own() {
        let (mut auth, dir) = with_key_file("configured");
        auth.api_keys.push(infrastructure::config::ApiKeyConfig {
            name: "admin".into(),
            key: "sk-configured".into(),
            role: "admin".into(),
            namespaces: vec![],
        });

        build_auth_stack(&auth).await.unwrap();

        assert!(
            !std::path::Path::new(&auth.bootstrap_key_path).exists(),
            "an operator who brought a key is not given a second one"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_keys_alone_are_enough_to_authenticate() {
        let mut auth = AuthConfig {
            enabled: true,
            ..AuthConfig::default()
        };
        auth.api_keys.push(infrastructure::config::ApiKeyConfig {
            name: "admin".into(),
            key: "secret-key".into(),
            role: "admin".into(),
            namespaces: vec![],
        });
        auth.api_key_salt = Some("fixed-salt".into());

        let stack = build_auth_stack(&auth).await.unwrap();
        let provider = stack.provider.expect("api keys must produce a provider");
        let claims = provider.validate_token("secret-key").await.unwrap();
        assert_eq!(claims.role.as_deref(), Some("admin"));
        assert!(provider.validate_token("wrong-key").await.is_err());
    }

    #[tokio::test]
    async fn refusing_the_generated_key_without_naming_a_method_is_an_error() {
        let auth = AuthConfig {
            enabled: true,
            bootstrap_key_path: String::new(),
            ..AuthConfig::default()
        };
        assert!(build_auth_stack(&auth).await.is_err());
    }
}
