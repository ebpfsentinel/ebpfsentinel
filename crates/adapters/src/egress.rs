//! The HTTP client every agent-initiated request is built from.
//!
//! The policy is asked twice. The configuration loader holds each URL to it
//! as written; the resolver here holds each address a name resolves to, the
//! one the client will actually connect to, which closes what a written URL
//! cannot show: a public name whose record points at a private address, or
//! one that changes between the check and the connection.
//!
//! The client follows no redirect, so a destination cannot send the agent
//! somewhere the policy was never asked about, and it reads no proxy from the
//! environment: without `egress.proxy` it connects directly.

use std::net::SocketAddr;
use std::sync::Arc;

use domain::egress::EgressPolicy;
use domain::egress::entity::url_host;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// A resolver that refuses a name resolving to any address the policy does
/// not open for it.
#[derive(Debug, Clone)]
pub struct EgressGuardResolver {
    policy: Arc<EgressPolicy>,
}

impl EgressGuardResolver {
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }

    /// Keep the addresses of `host` the policy opens, or refuse the name
    /// when any of them is refused: a name with one private record among
    /// public ones is not reached at all.
    ///
    /// # Errors
    ///
    /// The first address the policy refuses.
    pub fn admit(&self, host: &str, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
        for addr in &addrs {
            if !self.policy.allows_resolved(host, addr.ip()) {
                return Err(format!(
                    "refusing to connect to {} for host '{host}': egress.allow_private does not list it",
                    addr.ip()
                ));
            }
        }
        Ok(addrs)
    }
}

impl Resolve for EgressGuardResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = self.clone();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            // Port 0 is a placeholder; reqwest substitutes the real port.
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .collect();
            let admitted = guard
                .admit(&host, addrs)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(admitted.into_iter()) as Addrs)
        })
    }
}

/// The egress policy and the one proxy, read once and applied to every client
/// a process builds toward a destination its configuration names. A binary
/// building clients of its own holds them through [`EgressGuard::hold`]
/// rather than rereading the configuration per client.
#[derive(Clone)]
pub struct EgressGuard {
    policy: EgressPolicy,
    proxy: Option<reqwest::Proxy>,
}

impl EgressGuard {
    /// The guard for `policy` and `proxy`. The proxy's host is admitted
    /// wherever it resolves, short of a metadata endpoint.
    ///
    /// # Errors
    ///
    /// A proxy URL reqwest cannot read.
    pub fn new(policy: &EgressPolicy, proxy: Option<&str>) -> Result<Self, reqwest::Error> {
        let mut policy = policy.clone();
        if let Some(host) = proxy.and_then(proxy_host) {
            policy = policy.exempting(host);
        }
        let proxy = proxy.map(reqwest::Proxy::all).transpose()?;
        Ok(Self { policy, proxy })
    }

    /// The policy the resolver applies, the proxy's host exempted.
    #[must_use]
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// `builder` held to the policy: the guarded resolver, no redirect, and
    /// the configured proxy as the only proxy, or none, so a proxy named in
    /// the environment is never read.
    pub fn hold(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        let builder = builder
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(EgressGuardResolver::new(self.policy.clone())));
        match &self.proxy {
            Some(proxy) => builder.proxy(proxy.clone()),
            None => builder.no_proxy(),
        }
    }
}

/// A client builder held to `policy`: the guarded resolver, no redirect, and
/// `proxy` as the only proxy, or none. The proxy's host is admitted wherever
/// it resolves, short of a metadata endpoint. The caller adds its timeout,
/// user agent and TLS settings, then builds.
///
/// # Errors
///
/// A proxy URL reqwest cannot read.
pub fn guarded_client_builder(
    policy: &EgressPolicy,
    proxy: Option<&str>,
) -> Result<reqwest::ClientBuilder, reqwest::Error> {
    Ok(EgressGuard::new(policy, proxy)?.hold(reqwest::Client::builder()))
}

fn proxy_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let host = url_host(rest);
    (!host.is_empty()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        SocketAddr::new(s.parse().unwrap(), 0)
    }

    #[test]
    fn a_name_resolving_to_a_private_address_is_refused_by_default() {
        let guard = EgressGuardResolver::new(EgressPolicy::default());
        assert!(guard.admit("feed.example", vec![addr("10.0.0.1")]).is_err());
        assert!(
            guard
                .admit("feed.example", vec![addr("1.2.3.4"), addr("127.0.0.1")])
                .is_err()
        );
        assert!(guard.admit("feed.example", vec![addr("1.2.3.4")]).is_ok());
    }

    #[test]
    fn a_listed_name_or_range_is_admitted_and_metadata_never() {
        let policy =
            EgressPolicy::from_entries(&["*.corp".to_string(), "10.30.0.0/16".to_string()])
                .unwrap();
        let guard = EgressGuardResolver::new(policy);
        assert!(guard.admit("misp.corp", vec![addr("192.168.1.9")]).is_ok());
        assert!(guard.admit("feed.example", vec![addr("10.30.0.4")]).is_ok());
        assert!(
            guard
                .admit("feed.example", vec![addr("10.31.0.4")])
                .is_err()
        );
        assert!(
            guard
                .admit("misp.corp", vec![addr("169.254.169.254")])
                .is_err()
        );
        assert!(
            guard
                .admit("misp.corp", vec![addr("::ffff:169.254.169.254")])
                .is_err()
        );
    }

    #[test]
    fn the_builder_accepts_the_guard_with_and_without_a_proxy() {
        let direct = guarded_client_builder(&EgressPolicy::default(), None)
            .and_then(reqwest::ClientBuilder::build);
        assert!(direct.is_ok(), "{:?}", direct.err());
        let proxied =
            guarded_client_builder(&EgressPolicy::default(), Some("http://proxy.corp:3128"))
                .and_then(reqwest::ClientBuilder::build);
        assert!(proxied.is_ok(), "{:?}", proxied.err());
    }

    #[test]
    fn a_guard_exempts_its_proxy_and_holds_any_builder() {
        let guard = EgressGuard::new(&EgressPolicy::default(), Some("http://10.0.0.3:3128"))
            .expect("a proxy URL reqwest reads");
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(guard.policy().allows_resolved("10.0.0.3", ip("10.0.0.3")));
        assert!(
            !guard
                .policy()
                .allows_resolved("feed.example", ip("10.0.0.9"))
        );
        let held = guard
            .hold(reqwest::Client::builder().timeout(std::time::Duration::from_secs(1)))
            .build();
        assert!(held.is_ok(), "{:?}", held.err());
        assert!(EgressGuard::new(&EgressPolicy::default(), Some("http://[::1")).is_err());
    }

    #[test]
    fn the_proxy_host_is_read_from_its_url() {
        assert_eq!(proxy_host("http://u:p@proxy.corp:3128"), Some("proxy.corp"));
        assert_eq!(proxy_host("https://[fd00::3]:8443/"), Some("fd00::3"));
        assert_eq!(proxy_host("socks5://p:1080"), None);
    }
}
