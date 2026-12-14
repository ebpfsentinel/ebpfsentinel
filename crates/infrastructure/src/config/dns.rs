//! DNS domain configuration structs and conversion logic.

use std::net::SocketAddr;

use domain::egress::EgressPolicy;
use serde::{Deserialize, Serialize};

use super::common::{ConfigError, check_limit, default_true};

/// Maximum blocklist domains (across inline + feeds).
const MAX_BLOCKLIST_DOMAINS: usize = 50_000;
/// Maximum blocklist feeds.
const MAX_BLOCKLIST_FEEDS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default)]
    pub cache: DnsCacheConfig,

    #[serde(default)]
    pub blocklist: DnsBlocklistSectionConfig,

    #[serde(default)]
    pub reputation: ReputationSectionConfig,

    /// Additional `DoH` resolver domains for encrypted DNS detection.
    #[serde(default)]
    pub doh_resolvers: Vec<String>,

    /// A resolver the agent answers itself, refusing each listed container
    /// the names its list does not carry.
    #[serde(default)]
    pub allowlist: DnsAllowListConfig,
}

/// Most upstream resolvers the allow-list resolver may forward to.
const MAX_ALLOWLIST_UPSTREAMS: usize = 8;

/// The agent's own resolver and the names each container may resolve
/// through it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsAllowListConfig {
    #[serde(default)]
    pub enabled: bool,

    /// Where the resolver listens, UDP and TCP; the address the containers
    /// are pointed at, usually the bridge gateway on port 53.
    #[serde(default)]
    pub listen: Option<SocketAddr>,

    /// Resolvers queries are forwarded to, tried in order.
    #[serde(default)]
    pub upstream: Vec<SocketAddr>,

    /// One entry per governed container.
    #[serde(default)]
    pub containers: Vec<DnsAllowListContainerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsAllowListContainerConfig {
    /// Container name, or full id.
    pub container: String,
    /// Exact names and `*.suffix` wildcards it may resolve.
    #[serde(default)]
    pub domains: Vec<String>,
}

impl DnsAllowListConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let Some(listen) = self.listen else {
            return Err(ConfigError::Validation {
                field: "dns.allowlist.listen".to_string(),
                message: "the address the containers are pointed at is required".to_string(),
            });
        };
        if listen.ip().is_loopback() || listen.ip().is_unspecified() {
            return Err(ConfigError::Validation {
                field: "dns.allowlist.listen".to_string(),
                message: "must be an address the containers reach directly, such as the bridge \
                          gateway: on loopback every query arrives from the host, and on the \
                          unspecified address the resolver would answer every network"
                    .to_string(),
            });
        }
        if self.upstream.is_empty() {
            return Err(ConfigError::Validation {
                field: "dns.allowlist.upstream".to_string(),
                message: "at least one upstream resolver is required".to_string(),
            });
        }
        if self.upstream.contains(&listen) {
            return Err(ConfigError::Validation {
                field: "dns.allowlist.upstream".to_string(),
                message: "the resolver cannot forward to itself".to_string(),
            });
        }
        check_limit(
            "dns.allowlist.upstream",
            self.upstream.len(),
            MAX_ALLOWLIST_UPSTREAMS,
        )?;
        self.to_domain_allowlist()
            .map(|_| ())
            .map_err(|e| ConfigError::Validation {
                field: "dns.allowlist.containers".to_string(),
                message: e.to_string(),
            })
    }

    /// The allow-list the resolver decides with.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal of a repeated container, a bad pattern
    /// or a list past its bounds.
    pub fn to_domain_allowlist(
        &self,
    ) -> Result<domain::dns::allowlist::DnsAllowList, domain::dns::error::DnsError> {
        domain::dns::allowlist::DnsAllowList::new(self.containers.iter().map(|entry| {
            (
                entry.container.as_str(),
                entry.domains.iter().map(String::as_str),
            )
        }))
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache: DnsCacheConfig::default(),
            blocklist: DnsBlocklistSectionConfig::default(),
            reputation: ReputationSectionConfig::default(),
            doh_resolvers: Vec::new(),
            allowlist: DnsAllowListConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReputationSectionConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_max_tracked_domains")]
    pub max_tracked_domains: usize,

    #[serde(default = "default_auto_block_threshold")]
    pub auto_block_threshold: f64,

    #[serde(default)]
    pub auto_block_enabled: bool,

    #[serde(default = "default_auto_block_ttl")]
    pub auto_block_ttl_secs: u64,

    #[serde(default = "default_decay_half_life_hours")]
    pub decay_half_life_hours: u64,

    /// Country codes considered high-risk for `GeoIP` reputation scoring.
    #[serde(default)]
    pub high_risk_countries: Vec<String>,
}

fn default_max_tracked_domains() -> usize {
    50_000
}
fn default_auto_block_threshold() -> f64 {
    0.8
}
fn default_auto_block_ttl() -> u64 {
    3600
}
fn default_decay_half_life_hours() -> u64 {
    24
}

impl Default for ReputationSectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_tracked_domains: default_max_tracked_domains(),
            auto_block_threshold: default_auto_block_threshold(),
            auto_block_enabled: false,
            auto_block_ttl_secs: default_auto_block_ttl(),
            decay_half_life_hours: default_decay_half_life_hours(),
            high_risk_countries: Vec::new(),
        }
    }
}

impl ReputationSectionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(0.0..=1.0).contains(&self.auto_block_threshold) {
            return Err(ConfigError::Validation {
                field: "dns.reputation.auto_block_threshold".to_string(),
                message: "must be between 0.0 and 1.0".to_string(),
            });
        }
        if self.max_tracked_domains < 1_000 || self.max_tracked_domains > 100_000 {
            return Err(ConfigError::Validation {
                field: "dns.reputation.max_tracked_domains".to_string(),
                message: "must be between 1,000 and 100,000".to_string(),
            });
        }
        if self.auto_block_ttl_secs == 0 {
            return Err(ConfigError::Validation {
                field: "dns.reputation.auto_block_ttl_secs".to_string(),
                message: "must be >= 1".to_string(),
            });
        }
        if self.decay_half_life_hours == 0 {
            return Err(ConfigError::Validation {
                field: "dns.reputation.decay_half_life_hours".to_string(),
                message: "must be >= 1".to_string(),
            });
        }
        if self.high_risk_countries.len() > 250 {
            return Err(ConfigError::Validation {
                field: "dns.reputation.high_risk_countries".to_string(),
                message: format!(
                    "too many country codes: {} (max 250)",
                    self.high_risk_countries.len()
                ),
            });
        }
        Ok(())
    }

    pub fn to_domain_config(&self) -> domain::dns::entity::ReputationConfig {
        domain::dns::entity::ReputationConfig {
            enabled: self.enabled,
            max_tracked_domains: self.max_tracked_domains,
            auto_block_threshold: self.auto_block_threshold,
            auto_block_enabled: self.auto_block_enabled,
            auto_block_ttl_secs: self.auto_block_ttl_secs,
            decay_half_life_hours: self.decay_half_life_hours,
            high_risk_countries: self.high_risk_countries.clone(),
        }
    }
}

impl DnsConfig {
    /// Validate the section; blocklist feed URLs are held to `egress`.
    pub(super) fn validate(&self, egress: &EgressPolicy) -> Result<(), ConfigError> {
        self.cache.validate()?;
        self.blocklist.validate(egress)?;
        self.reputation.validate()?;
        self.allowlist.validate()?;
        Ok(())
    }

    pub fn to_domain_cache_config(&self) -> domain::dns::entity::DnsCacheConfig {
        domain::dns::entity::DnsCacheConfig {
            max_entries: self.cache.max_entries,
            min_ttl_secs: self.cache.min_ttl_secs,
            purge_interval_secs: self.cache.purge_interval_secs,
        }
    }

    pub fn to_domain_blocklist_config(
        &self,
    ) -> Result<domain::dns::entity::DomainBlocklistConfig, ConfigError> {
        use domain::dns::entity::{BlocklistAction, DomainPattern, InjectTarget};

        let action = match self.blocklist.action.as_str() {
            "block" => BlocklistAction::Block,
            "alert" => BlocklistAction::Alert,
            "log" => BlocklistAction::Log,
            other => {
                return Err(ConfigError::InvalidValue {
                    field: "dns.blocklist.action".to_string(),
                    value: other.to_string(),
                    expected: "block, alert, log".to_string(),
                });
            }
        };

        let inject_target = match self.blocklist.inject_target.as_str() {
            "threatintel" => InjectTarget::ThreatIntel,
            "firewall" => InjectTarget::Firewall,
            "ips" => InjectTarget::Ips,
            other => {
                return Err(ConfigError::InvalidValue {
                    field: "dns.blocklist.inject_target".to_string(),
                    value: other.to_string(),
                    expected: "threatintel, firewall, ips".to_string(),
                });
            }
        };

        let mut patterns = Vec::new();
        for (idx, domain_str) in self.blocklist.domains.iter().enumerate() {
            let pattern =
                DomainPattern::parse(domain_str).map_err(|e| ConfigError::Validation {
                    field: format!("dns.blocklist.domains[{idx}]"),
                    message: e.to_string(),
                })?;
            patterns.push(pattern);
        }

        Ok(domain::dns::entity::DomainBlocklistConfig {
            patterns,
            action,
            inject_target,
            grace_period_secs: self.blocklist.grace_period_secs,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsBlocklistSectionConfig {
    #[serde(default)]
    pub domains: Vec<String>,

    #[serde(default = "default_blocklist_action")]
    pub action: String,

    #[serde(default = "default_inject_target")]
    pub inject_target: String,

    #[serde(default = "default_grace_period")]
    pub grace_period_secs: u64,

    #[serde(default)]
    pub feeds: Vec<DnsBlocklistFeedConfig>,
}

impl Default for DnsBlocklistSectionConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            action: "block".to_string(),
            inject_target: "threatintel".to_string(),
            grace_period_secs: 300,
            feeds: Vec::new(),
        }
    }
}

impl DnsBlocklistSectionConfig {
    fn validate(&self, egress: &EgressPolicy) -> Result<(), ConfigError> {
        check_limit(
            "dns.blocklist.domains",
            self.domains.len(),
            MAX_BLOCKLIST_DOMAINS,
        )?;
        check_limit("dns.blocklist.feeds", self.feeds.len(), MAX_BLOCKLIST_FEEDS)?;

        // Validate action
        if !["block", "alert", "log"].contains(&self.action.as_str()) {
            return Err(ConfigError::InvalidValue {
                field: "dns.blocklist.action".to_string(),
                value: self.action.clone(),
                expected: "block, alert, log".to_string(),
            });
        }

        // Validate inject_target
        if !["threatintel", "firewall", "ips"].contains(&self.inject_target.as_str()) {
            return Err(ConfigError::InvalidValue {
                field: "dns.blocklist.inject_target".to_string(),
                value: self.inject_target.clone(),
                expected: "threatintel, firewall, ips".to_string(),
            });
        }

        // Validate each domain pattern
        for (idx, domain_str) in self.domains.iter().enumerate() {
            let pattern = domain::dns::entity::DomainPattern::parse(domain_str).map_err(|e| {
                ConfigError::Validation {
                    field: format!("dns.blocklist.domains[{idx}]"),
                    message: e.to_string(),
                }
            })?;

            // Check wildcard depth
            if let domain::dns::entity::DomainPattern::Wildcard { suffix, .. } = &pattern {
                let depth = suffix.chars().filter(|&c| c == '.').count() + 1;
                if depth > 5 {
                    return Err(ConfigError::Validation {
                        field: format!("dns.blocklist.domains[{idx}]"),
                        message: format!(
                            "wildcard pattern '*.{suffix}' has {depth} label levels (max 5)"
                        ),
                    });
                }
            }
        }

        // Validate feeds
        for (idx, feed) in self.feeds.iter().enumerate() {
            feed.validate(idx, egress)?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsBlocklistFeedConfig {
    pub name: String,
    pub url: String,

    #[serde(default = "default_blocklist_feed_format")]
    pub format: String,

    #[serde(default = "default_feed_refresh_interval")]
    pub refresh_interval_secs: u64,
}

impl DnsBlocklistFeedConfig {
    fn validate(&self, idx: usize, egress: &EgressPolicy) -> Result<(), ConfigError> {
        let prefix = format!("dns.blocklist.feeds[{idx}]");

        if self.name.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.name"),
                message: "feed name must not be empty".to_string(),
            });
        }
        if self.url.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.url"),
                message: "feed URL must not be empty".to_string(),
            });
        }
        // The agent fetches this URL itself, so it is held to the same
        // scheme and egress policy as a threat-intel feed.
        domain::threatintel::entity::FeedConfig::validate_url_with(egress, &self.url).map_err(
            |message| ConfigError::Validation {
                field: format!("{prefix}.url"),
                message: message.to_string(),
            },
        )?;
        if !["plaintext", "hosts"].contains(&self.format.as_str()) {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.format"),
                value: self.format.clone(),
                expected: "plaintext, hosts".to_string(),
            });
        }
        if self.refresh_interval_secs < 60 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.refresh_interval_secs"),
                message: "must be at least 60 seconds".to_string(),
            });
        }
        Ok(())
    }
}

fn default_blocklist_action() -> String {
    "block".to_string()
}
fn default_inject_target() -> String {
    "threatintel".to_string()
}
fn default_grace_period() -> u64 {
    300
}
fn default_blocklist_feed_format() -> String {
    "plaintext".to_string()
}
fn default_feed_refresh_interval() -> u64 {
    3600
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsCacheConfig {
    #[serde(default = "default_dns_max_entries")]
    pub max_entries: usize,

    #[serde(default = "default_dns_min_ttl")]
    pub min_ttl_secs: u64,

    #[serde(default = "default_dns_purge_interval")]
    pub purge_interval_secs: u64,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            min_ttl_secs: 60,
            purge_interval_secs: 30,
        }
    }
}

impl DnsCacheConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.max_entries < 1_000 || self.max_entries > 1_000_000 {
            return Err(ConfigError::Validation {
                field: "dns.cache.max_entries".to_string(),
                message: "must be between 1,000 and 1,000,000".to_string(),
            });
        }
        if self.min_ttl_secs < 10 {
            return Err(ConfigError::Validation {
                field: "dns.cache.min_ttl_secs".to_string(),
                message: "must be at least 10 seconds".to_string(),
            });
        }
        if self.purge_interval_secs < 10 {
            return Err(ConfigError::Validation {
                field: "dns.cache.purge_interval_secs".to_string(),
                message: "must be at least 10 seconds".to_string(),
            });
        }
        Ok(())
    }
}

fn default_dns_max_entries() -> usize {
    100_000
}
fn default_dns_min_ttl() -> u64 {
    60
}
fn default_dns_purge_interval() -> u64 {
    30
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_dns_config() -> DnsConfig {
        DnsConfig::default()
    }

    fn allowlist(yaml: &str) -> DnsAllowListConfig {
        serde_norway::from_str(yaml).unwrap()
    }

    #[test]
    fn an_enabled_allowlist_parses_and_builds() {
        let cfg = allowlist(
            "enabled: true\nlisten: 172.17.0.1:53\nupstream: [1.1.1.1:53]\n\
             containers:\n  - container: web\n    domains: [api.github.com, '*.debian.org']\n",
        );
        cfg.validate().unwrap();
        assert!(cfg.to_domain_allowlist().unwrap().governs("web"));
    }

    #[test]
    fn a_disabled_allowlist_needs_nothing() {
        DnsAllowListConfig::default().validate().unwrap();
    }

    #[test]
    fn an_enabled_allowlist_is_refused_without_a_reachable_listen_or_an_upstream() {
        for yaml in [
            "enabled: true\nupstream: [1.1.1.1:53]\n",
            "enabled: true\nlisten: 127.0.0.1:53\nupstream: [1.1.1.1:53]\n",
            "enabled: true\nlisten: 0.0.0.0:53\nupstream: [1.1.1.1:53]\n",
            "enabled: true\nlisten: 172.17.0.1:53\n",
            "enabled: true\nlisten: 172.17.0.1:53\nupstream: [172.17.0.1:53]\n",
        ] {
            assert!(allowlist(yaml).validate().is_err(), "{yaml}");
        }
    }

    #[test]
    fn a_bad_pattern_or_a_repeated_container_is_refused() {
        let base = "enabled: true\nlisten: 172.17.0.1:53\nupstream: [1.1.1.1:53]\n";
        for containers in [
            "containers:\n  - container: web\n    domains: ['*.']\n",
            "containers:\n  - container: web\n  - container: web\n",
        ] {
            assert!(
                allowlist(&format!("{base}{containers}"))
                    .validate()
                    .is_err()
            );
        }
    }

    // ── Default config ─────────────────────────────────────────────

    #[test]
    fn default_config() {
        let cfg = DnsConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.cache.max_entries, 100_000);
        assert_eq!(cfg.cache.min_ttl_secs, 60);
        assert_eq!(cfg.cache.purge_interval_secs, 30);
        assert!(cfg.blocklist.domains.is_empty());
        assert_eq!(cfg.blocklist.action, "block");
        assert_eq!(cfg.blocklist.inject_target, "threatintel");
    }

    // ── DnsCacheConfig::validate ───────────────────────────────────

    #[test]
    fn cache_max_entries_too_low() {
        let mut cfg = valid_dns_config();
        cfg.cache.max_entries = 500;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("max_entries"), "error: {err}");
    }

    #[test]
    fn cache_max_entries_too_high() {
        let mut cfg = valid_dns_config();
        cfg.cache.max_entries = 2_000_000;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("max_entries"), "error: {err}");
    }

    #[test]
    fn cache_min_ttl_too_low() {
        let mut cfg = valid_dns_config();
        cfg.cache.min_ttl_secs = 5;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("min_ttl_secs"), "error: {err}");
    }

    #[test]
    fn cache_purge_interval_too_low() {
        let mut cfg = valid_dns_config();
        cfg.cache.purge_interval_secs = 5;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("purge_interval"), "error: {err}");
    }

    #[test]
    fn cache_valid_passes() {
        let cfg = valid_dns_config();
        assert!(cfg.validate(&EgressPolicy::default()).is_ok());
    }

    // ── ReputationSectionConfig::validate ──────────────────────────

    #[test]
    fn reputation_threshold_out_of_range() {
        let mut cfg = valid_dns_config();
        cfg.reputation.auto_block_threshold = 1.5;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(
            err.to_string().contains("auto_block_threshold"),
            "error: {err}"
        );
    }

    #[test]
    fn reputation_max_tracked_domains_out_of_range() {
        let mut cfg = valid_dns_config();
        cfg.reputation.max_tracked_domains = 500;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(
            err.to_string().contains("max_tracked_domains"),
            "error: {err}"
        );
    }

    #[test]
    fn reputation_auto_block_ttl_zero() {
        let mut cfg = valid_dns_config();
        cfg.reputation.auto_block_ttl_secs = 0;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("auto_block_ttl"), "error: {err}");
    }

    #[test]
    fn reputation_decay_half_life_zero() {
        let mut cfg = valid_dns_config();
        cfg.reputation.decay_half_life_hours = 0;
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("decay_half_life"), "error: {err}");
    }

    // ── DnsBlocklistSectionConfig::validate ────────────────────────

    #[test]
    fn blocklist_invalid_action() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.action = "nuke".to_string();
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("action"), "error: {err}");
    }

    #[test]
    fn blocklist_invalid_inject_target() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.inject_target = "nowhere".to_string();
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("inject_target"), "error: {err}");
    }

    // ── DnsBlocklistFeedConfig::validate ───────────────────────────

    #[test]
    fn feed_empty_name() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.feeds.push(DnsBlocklistFeedConfig {
            name: String::new(),
            url: "https://example.com/list.txt".to_string(),
            format: "plaintext".to_string(),
            refresh_interval_secs: 3600,
        });
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("name"), "error: {err}");
    }

    #[test]
    fn feed_invalid_format() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.feeds.push(DnsBlocklistFeedConfig {
            name: "test-feed".to_string(),
            url: "https://example.com/list.txt".to_string(),
            format: "csv".to_string(),
            refresh_interval_secs: 3600,
        });
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("format"), "error: {err}");
    }

    #[test]
    fn feed_refresh_interval_too_low() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.feeds.push(DnsBlocklistFeedConfig {
            name: "test-feed".to_string(),
            url: "https://example.com/list.txt".to_string(),
            format: "plaintext".to_string(),
            refresh_interval_secs: 10,
        });
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("refresh_interval"), "error: {err}");
    }

    #[test]
    fn feed_url_targeting_a_private_address_is_refused() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.feeds.push(DnsBlocklistFeedConfig {
            name: "internal".to_string(),
            url: "http://169.254.169.254/latest/meta-data".to_string(),
            format: "plaintext".to_string(),
            refresh_interval_secs: 3600,
        });
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("url"), "error: {err}");
    }

    #[test]
    fn feed_url_must_be_http() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.feeds.push(DnsBlocklistFeedConfig {
            name: "local".to_string(),
            url: "file:///etc/hosts".to_string(),
            format: "plaintext".to_string(),
            refresh_interval_secs: 3600,
        });
        let err = cfg.validate(&EgressPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("url"), "error: {err}");
    }

    // ── to_domain_cache_config ─────────────────────────────────────

    #[test]
    fn to_domain_cache_config_correct() {
        let cfg = valid_dns_config();
        let domain = cfg.to_domain_cache_config();
        assert_eq!(domain.max_entries, 100_000);
        assert_eq!(domain.min_ttl_secs, 60);
        assert_eq!(domain.purge_interval_secs, 30);
    }

    // ── to_domain_blocklist_config ─────────────────────────────────

    #[test]
    fn to_domain_blocklist_config_with_domain_pattern() {
        let mut cfg = valid_dns_config();
        cfg.blocklist.domains.push("*.evil.com".to_string());
        let domain = cfg.to_domain_blocklist_config().unwrap();
        assert_eq!(domain.patterns.len(), 1);
        assert!(matches!(
            domain.action,
            domain::dns::entity::BlocklistAction::Block
        ));
        assert!(matches!(
            domain.inject_target,
            domain::dns::entity::InjectTarget::ThreatIntel
        ));
    }
}
