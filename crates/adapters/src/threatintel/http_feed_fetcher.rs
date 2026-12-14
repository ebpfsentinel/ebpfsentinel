use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use domain::common::error::DomainError;
use domain::egress::EgressPolicy;
use domain::threatintel::entity::{FeedConfig, FeedFormat};
use ports::secondary::feed_source::FeedSource;

use crate::egress::guarded_client_builder;

/// Maximum feed response size: 100 MiB. Prevents OOM from
/// compromised or misconfigured feeds returning unbounded data.
const MAX_FEED_RESPONSE_SIZE: usize = 100 * 1024 * 1024;

/// HTTP-based feed fetcher using reqwest.
///
/// Supports custom auth headers and timeouts. This is the primary adapter
/// for downloading threat intelligence feeds from any HTTP/HTTPS source.
pub struct HttpFeedFetcher {
    client: reqwest::Client,
    /// Client for a CrowdSec local API, which sits on the host or the local
    /// network and so cannot pass the address guard. Only a feed in the
    /// CrowdSec format reaches it, and only the configuration's CrowdSec block
    /// produces one. It follows no redirect either, so the local API cannot
    /// send the agent anywhere else.
    local_client: reqwest::Client,
}

impl HttpFeedFetcher {
    /// Create a fetcher held to the default egress policy, connecting
    /// directly (30s timeout, no redirects).
    pub fn new() -> Result<Self, DomainError> {
        Self::with_egress(&EgressPolicy::default(), None)
    }

    /// Create a fetcher held to `policy`, through `proxy` when one is set
    /// (30s timeout, no redirects). The proxy environment variables are
    /// never read.
    pub fn with_egress(policy: &EgressPolicy, proxy: Option<&str>) -> Result<Self, DomainError> {
        let client = guarded_client_builder(policy, proxy)
            .map_err(|e| DomainError::EngineError(format!("egress.proxy unusable: {e}")))?
            .timeout(Duration::from_secs(30))
            .user_agent("ebpfsentinel-agent/0.1")
            .build()
            .map_err(|e| DomainError::EngineError(format!("HTTP client init failed: {e}")))?;
        let local_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("ebpfsentinel-agent/0.1")
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| DomainError::EngineError(format!("HTTP client init failed: {e}")))?;

        Ok(Self {
            client,
            local_client,
        })
    }

    /// Create with a custom reqwest client (for testing or advanced config).
    pub fn with_client(client: reqwest::Client) -> Self {
        Self {
            local_client: client.clone(),
            client,
        }
    }

    async fn do_fetch(&self, config: &FeedConfig) -> Result<Vec<u8>, DomainError> {
        let client = if config.format == FeedFormat::Crowdsec {
            &self.local_client
        } else {
            &self.client
        };
        let mut request = client.get(&config.url);

        // Apply optional auth header (validated at config load; re-check with typed API)
        if let Some(ref auth) = config.auth_header
            && let Some((name, value)) = auth.split_once(':')
        {
            let header_name = reqwest::header::HeaderName::from_bytes(name.trim().as_bytes())
                .map_err(|e| {
                    DomainError::EngineError(format!(
                        "feed '{}' auth header name invalid: {e}",
                        config.id
                    ))
                })?;
            let header_value =
                reqwest::header::HeaderValue::from_str(value.trim()).map_err(|e| {
                    DomainError::EngineError(format!(
                        "feed '{}' auth header value invalid: {e}",
                        config.id
                    ))
                })?;
            request = request.header(header_name, header_value);
        }

        let mut response = request.send().await.map_err(|e| {
            DomainError::EngineError(format!("feed fetch failed for '{}': {e}", config.id))
        })?;

        if !response.status().is_success() {
            return Err(DomainError::EngineError(format!(
                "feed '{}' returned HTTP {}",
                config.id,
                response.status()
            )));
        }

        // Read response body in chunks with a size cap to prevent OOM
        // On 64-bit, u64→usize never truncates; on 32-bit we saturate to usize::MAX
        // which is fine since it will exceed MAX_FEED_RESPONSE_SIZE and be rejected.
        let content_length: usize = response
            .content_length()
            .unwrap_or(0)
            .try_into()
            .unwrap_or(usize::MAX);

        if content_length > MAX_FEED_RESPONSE_SIZE {
            return Err(DomainError::EngineError(format!(
                "feed '{}' response too large: {} bytes (max {} bytes)",
                config.id, content_length, MAX_FEED_RESPONSE_SIZE
            )));
        }

        let mut body = Vec::with_capacity(content_length.min(MAX_FEED_RESPONSE_SIZE));
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            DomainError::EngineError(format!("feed '{}' body read failed: {e}", config.id))
        })? {
            if body.len() + chunk.len() > MAX_FEED_RESPONSE_SIZE {
                return Err(DomainError::EngineError(format!(
                    "feed '{}' response exceeded {} byte limit",
                    config.id, MAX_FEED_RESPONSE_SIZE
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(body)
    }
}

impl Default for HttpFeedFetcher {
    fn default() -> Self {
        Self::new().expect("default HTTP client should build")
    }
}

impl FeedSource for HttpFeedFetcher {
    fn fetch_feed<'a>(
        &'a self,
        config: &'a FeedConfig,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DomainError>> + Send + 'a>> {
        Box::pin(self.do_fetch(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_feed_fetcher_is_send_sync() {
        fn assert_impl<T: Send + Sync>() {}
        assert_impl::<HttpFeedFetcher>();
    }

    #[test]
    fn http_feed_fetcher_implements_feed_source() {
        fn assert_impl<T: FeedSource>() {}
        assert_impl::<HttpFeedFetcher>();
    }

    #[test]
    fn both_clients_build_with_the_address_guard_and_no_redirect() {
        // `Default` panics where `new` fails, so the fallible constructor is
        // what a test can name: the TLS backend, the guarded resolver and the
        // redirect policy must all be accepted by the client builder.
        let built = HttpFeedFetcher::new();
        assert!(built.is_ok(), "{:?}", built.err());
    }

    #[test]
    fn the_fetcher_builds_held_to_a_listed_policy_through_a_proxy() {
        let policy = EgressPolicy::from_entries(&["10.20.0.0/16".to_string()]).unwrap();
        let built = HttpFeedFetcher::with_egress(&policy, Some("http://proxy.corp:3128"));
        assert!(built.is_ok(), "{:?}", built.err());
    }
}
