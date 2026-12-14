//! Where the agent may connect on its own initiative.
//!
//! Every outbound request the agent makes by itself (a threat-intel feed, a
//! DNS blocklist, the `CrowdSec` signal push) is held to one policy: no
//! loopback or private address unless `allow_private` lists it, and never a
//! link-local address or a cloud metadata endpoint, whatever is listed. An
//! entry is an address, a CIDR, a host name or `*.domain`; an entry covering
//! a metadata endpoint, or a loopback range wider than one address, refuses
//! the file.
//!
//! `proxy` sends those requests through an HTTP(S) proxy. Without it the
//! agent connects directly and ignores `HTTP_PROXY` and `HTTPS_PROXY` from its
//! environment, so where it connects is decided by this file alone. The
//! proxy host is the operator's own and is admitted wherever it resolves,
//! short of a metadata endpoint.
//!
//! Both are read at start: a change takes effect at the next restart.

use domain::egress::{EgressPolicy, entity::url_host};
use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Where the agent may connect on its own initiative.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct EgressConfig {
    /// Private destinations the agent may reach: addresses, CIDRs, host
    /// names or `*.domain`. Loopback opens only by naming the address or
    /// `localhost` exactly; link-local addresses and cloud metadata
    /// endpoints never open.
    pub allow_private: Vec<String>,

    /// An HTTP(S) proxy every agent-initiated request goes through, as
    /// `http://host:port`. Absent, requests go direct and the proxy
    /// environment variables are ignored.
    pub proxy: Option<String>,
}

impl EgressConfig {
    fn invalid(field: &str, message: impl Into<String>) -> ConfigError {
        ConfigError::Validation {
            field: format!("egress.{field}"),
            message: message.into(),
        }
    }

    /// Refuse an entry the policy would refuse, and a proxy that is not an
    /// http(s) URL naming a host.
    ///
    /// # Errors
    ///
    /// The first refused entry, or the proxy.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.policy()?;
        if let Some(proxy) = &self.proxy {
            let rest = proxy
                .strip_prefix("http://")
                .or_else(|| proxy.strip_prefix("https://"))
                .ok_or_else(|| Self::invalid("proxy", "must use http:// or https:// scheme"))?;
            let host = url_host(rest);
            if host.is_empty() {
                return Err(Self::invalid("proxy", "must name a host"));
            }
            if EgressPolicy::never_opens_host(host) {
                return Err(Self::invalid(
                    "proxy",
                    "must not target a link-local address or a cloud metadata endpoint",
                ));
            }
        }
        Ok(())
    }

    /// The policy `allow_private` describes, the proxy host exempted.
    ///
    /// # Errors
    ///
    /// The first entry the policy refuses.
    pub fn policy(&self) -> Result<EgressPolicy, ConfigError> {
        let policy = EgressPolicy::from_entries(&self.allow_private)
            .map_err(|refusal| Self::invalid("allow_private", refusal.to_string()))?;
        Ok(match self.proxy_host() {
            Some(host) => policy.exempting(host),
            None => policy,
        })
    }

    /// The proxy's host, when a proxy is set.
    #[must_use]
    pub fn proxy_host(&self) -> Option<&str> {
        let proxy = self.proxy.as_deref()?;
        let rest = proxy
            .strip_prefix("http://")
            .or_else(|| proxy.strip_prefix("https://"))?;
        let host = url_host(rest);
        (!host.is_empty()).then_some(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn parse(yaml: &str) -> EgressConfig {
        serde_norway::from_str(yaml).unwrap()
    }

    #[test]
    fn the_default_lists_nothing_and_goes_direct() {
        let cfg = EgressConfig::default();
        cfg.validate().unwrap();
        assert!(cfg.proxy_host().is_none());
        assert_eq!(cfg.policy().unwrap(), EgressPolicy::default());
    }

    #[test]
    fn listed_entries_open_their_targets() {
        let cfg = parse("allow_private: ['10.20.0.0/16', '*.corp', misp.internal]\n");
        cfg.validate().unwrap();
        let policy = cfg.policy().unwrap();
        assert!(policy.allows("10.20.1.1".parse::<IpAddr>().unwrap()));
        assert!(policy.lists_host("misp.corp"));
        assert!(policy.allows_host("misp.internal"));
    }

    #[test]
    fn an_entry_over_metadata_refuses_the_file() {
        for entry in [
            "169.254.0.0/16",
            "0.0.0.0/0",
            "metadata.google.internal",
            "*.internal",
        ] {
            let cfg = EgressConfig {
                allow_private: vec![entry.to_string()],
                proxy: None,
            };
            let err = cfg.validate().unwrap_err();
            assert!(err.to_string().contains("egress.allow_private"), "{err}");
        }
    }

    #[test]
    fn a_loopback_range_refuses_the_file() {
        let cfg = parse("allow_private: ['127.0.0.0/8']\n");
        assert!(cfg.validate().is_err());
        parse("allow_private: ['127.0.0.1', localhost]\n")
            .validate()
            .unwrap();
    }

    #[test]
    fn the_proxy_is_an_http_url_and_its_host_is_exempt() {
        let cfg = parse("proxy: http://proxy.corp:3128\n");
        cfg.validate().unwrap();
        assert_eq!(cfg.proxy_host(), Some("proxy.corp"));
        let policy = cfg.policy().unwrap();
        assert!(policy.allows_resolved("proxy.corp", "10.0.0.3".parse::<IpAddr>().unwrap()));
        assert!(!policy.allows_resolved("other.corp", "10.0.0.3".parse::<IpAddr>().unwrap()));

        for bad in ["socks5://p:1080", "http://", "http://169.254.169.254:80"] {
            let cfg = EgressConfig {
                allow_private: Vec::new(),
                proxy: Some(bad.to_string()),
            };
            assert!(cfg.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(serde_norway::from_str::<EgressConfig>("allow: [10.0.0.0/8]\n").is_err());
    }
}
