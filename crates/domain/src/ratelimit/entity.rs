use serde::{Deserialize, Serialize};

use crate::common::entity::RuleId;
use crate::firewall::entity::IpCidr;
use ebpf_common::ratelimit::{
    ALGO_FIXED_WINDOW, ALGO_LEAKY_BUCKET, ALGO_SLIDING_WINDOW, ALGO_TOKEN_BUCKET,
    RATELIMIT_ACTION_DROP, RATELIMIT_ACTION_PASS, RATELIMIT_RULE_DEFAULT, RATELIMIT_RULE_TIER,
    RATELIMIT_RULE_UNNAMED, RateLimitConfig as EbpfConfig, RateLimitKey as EbpfKey,
    RateLimitKeyV6 as EbpfKeyV6,
};

use super::error::RateLimitError;

/// Action when rate limit is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateLimitAction {
    /// Drop the packet (`XDP_DROP`).
    Drop,
    /// Forward the packet the bucket had no token for (`XDP_PASS`), counting
    /// it apart from the drops so a limit can be sized against live traffic:
    /// the event, the audit line and the alert are produced exactly as for a
    /// drop, and nothing is enforced.
    Pass,
}

/// Rate limiting algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAlgorithm {
    /// Token bucket: smooth rate limiting with burst allowance.
    #[default]
    TokenBucket,
    /// Fixed window: hard counter reset every 1-second window.
    FixedWindow,
    /// Sliding window: 8 sub-slots for smoother window-based limiting.
    SlidingWindow,
    /// Leaky bucket: constant drain rate with capacity limit.
    LeakyBucket,
}

/// A rate limit policy: one source host, one bucket.
///
/// The eBPF config maps are keyed by the source address, one map per
/// address family, so a policy names exactly one host, IPv4 or IPv6. Everything the policies do not name falls back to the
/// section defaults, which give every unnamed source its own bucket. Whole
/// countries are covered by [`CountryTierConfig`], which resolves to CIDRs
/// and matches with an LPM trie.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitPolicy {
    pub id: RuleId,
    /// Tokens per second (refill rate).
    pub rate: u64,
    /// Maximum tokens (bucket size). Must be >= 1.
    pub burst: u64,
    /// Action when rate is exceeded.
    pub action: RateLimitAction,
    /// Source host this policy limits: an IPv4 `/32` or an IPv6 `/128`. The
    /// config maps are exact-match hashes on one address, so a prefix cannot
    /// match.
    pub src_ip: IpCidr,
    pub enabled: bool,
    /// Rate limiting algorithm to use.
    pub algorithm: RateLimitAlgorithm,
    /// Interface group bitmask for multi-interface rule scoping.
    /// 0 = floating (applies to all interfaces). Bit 31 = invert.
    #[serde(default)]
    pub group_mask: u32,
    /// Tenant this policy belongs to. 0 = global: the policy applies to every
    /// tenant, which is the only behaviour a standalone agent can produce.
    /// A non-zero value keys the policy under that tenant, and the data plane
    /// falls back to the global entry for traffic it resolves elsewhere.
    #[serde(default)]
    pub tenant_id: u32,
}

/// The key a policy is written under: the IPv4 config map or the IPv6 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitMapKey {
    V4(EbpfKey),
    V6(EbpfKeyV6),
}

impl RateLimitMapKey {
    /// The tenant the key is scoped to.
    pub fn tenant_id(&self) -> u32 {
        match self {
            Self::V4(k) => k.tenant_id,
            Self::V6(k) => k.tenant_id,
        }
    }
}

/// An IPv6 address as the data plane reads it off the header: four 32-bit
/// words, each from four bytes in network order.
pub fn ipv6_words(addr: [u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]),
        u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]),
        u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]),
        u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]),
    ]
}

impl RateLimitPolicy {
    /// Validate all fields of this policy.
    pub fn validate(&self) -> Result<(), RateLimitError> {
        self.id
            .validate()
            .map_err(|reason| RateLimitError::InvalidPolicy(reason.to_string()))?;

        if self.rate == 0 {
            return Err(RateLimitError::InvalidRate);
        }
        if self.burst == 0 {
            return Err(RateLimitError::InvalidBurst);
        }

        match self.src_ip {
            IpCidr::V4 { addr, prefix_len } => {
                if prefix_len != 32 {
                    return Err(RateLimitError::InvalidPolicy(format!(
                        "source must be a single host, got a /{prefix_len} prefix",
                    )));
                }
                if addr == 0 {
                    return Err(RateLimitError::InvalidPolicy(
                        "source 0.0.0.0 is the entry the section defaults own".to_string(),
                    ));
                }
            }
            IpCidr::V6 { addr, prefix_len } => {
                if prefix_len != 128 {
                    return Err(RateLimitError::InvalidPolicy(format!(
                        "source must be a single host, got a /{prefix_len} prefix",
                    )));
                }
                if addr == [0; 16] {
                    return Err(RateLimitError::InvalidPolicy(
                        "source :: is the unspecified address, no packet carries it".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Convert to the key of the config map of the policy's address family:
    /// the source host this policy limits.
    pub fn to_ebpf_key(&self) -> RateLimitMapKey {
        match self.src_ip {
            IpCidr::V4 { addr, .. } => RateLimitMapKey::V4(EbpfKey {
                tenant_id: self.tenant_id,
                src_ip: addr,
            }),
            IpCidr::V6 { addr, .. } => RateLimitMapKey::V6(EbpfKeyV6 {
                tenant_id: self.tenant_id,
                src_addr: ipv6_words(addr),
            }),
        }
    }

    /// Convert to an eBPF map config value.
    /// Field interpretation depends on the selected algorithm.
    pub fn to_ebpf_config(&self) -> EbpfConfig {
        let action = match self.action {
            RateLimitAction::Drop => RATELIMIT_ACTION_DROP,
            RateLimitAction::Pass => RATELIMIT_ACTION_PASS,
        };

        match self.algorithm {
            RateLimitAlgorithm::TokenBucket => {
                let ns_per_token = 1_000_000_000u64.checked_div(self.rate).unwrap_or(0);
                EbpfConfig {
                    ns_per_token,
                    burst: self.burst,
                    action,
                    algorithm: ALGO_TOKEN_BUCKET,
                    _padding: [0; 2],
                    group_mask: self.group_mask,
                    tenant_id: self.tenant_id,
                    rule: RATELIMIT_RULE_UNNAMED,
                }
            }
            RateLimitAlgorithm::FixedWindow => EbpfConfig {
                ns_per_token: self.rate,
                burst: 0,
                action,
                algorithm: ALGO_FIXED_WINDOW,
                _padding: [0; 2],
                group_mask: self.group_mask,
                tenant_id: self.tenant_id,
                rule: RATELIMIT_RULE_UNNAMED,
            },
            RateLimitAlgorithm::SlidingWindow => EbpfConfig {
                ns_per_token: self.rate,
                burst: 0,
                action,
                algorithm: ALGO_SLIDING_WINDOW,
                _padding: [0; 2],
                group_mask: self.group_mask,
                tenant_id: self.tenant_id,
                rule: RATELIMIT_RULE_UNNAMED,
            },
            RateLimitAlgorithm::LeakyBucket => EbpfConfig {
                ns_per_token: self.rate,
                burst: self.burst,
                action,
                algorithm: ALGO_LEAKY_BUCKET,
                _padding: [0; 2],
                group_mask: self.group_mask,
                tenant_id: self.tenant_id,
                rule: RATELIMIT_RULE_UNNAMED,
            },
        }
    }
}

/// The `rule` a loaded policy carries in the kernel: its position in the
/// list handed to the map, plus one, so zero stays "no rule".
#[must_use]
pub fn ratelimit_rule(position: usize) -> u32 {
    u32::try_from(position)
        .ok()
        .and_then(|p| p.checked_add(1))
        .filter(|r| *r < RATELIMIT_RULE_TIER)
        .unwrap_or(RATELIMIT_RULE_UNNAMED)
}

/// The name of the rule a rate limit event carries, read against the list of
/// policies loaded in that order: the policy's id, `default` or the country
/// tier, `None` where nothing names it.
#[must_use]
pub fn ratelimit_rule_name(rule: u32, loaded: &[RuleId]) -> Option<String> {
    match rule {
        RATELIMIT_RULE_UNNAMED => None,
        RATELIMIT_RULE_DEFAULT => Some("default".to_string()),
        r if r & RATELIMIT_RULE_TIER != 0 => Some(format!("tier-{}", r & 0xFF)),
        r => loaded.get(r as usize - 1).map(|id| id.0.clone()),
    }
}

/// Country-tier rate limit configuration.
///
/// Maps a set of country codes to a tier ID with specific rate limit parameters.
/// Used to load per-country rate limits into eBPF LPM Trie maps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryTierConfig {
    /// Tier ID (1-15). 0 is reserved for the default tier.
    pub tier_id: u8,
    /// ISO 3166-1 alpha-2 country codes assigned to this tier.
    pub country_codes: Vec<String>,
    /// Packets per second (rate).
    pub rate: u64,
    /// Maximum burst (bucket size).
    pub burst: u64,
    /// Rate limiting algorithm.
    pub algorithm: RateLimitAlgorithm,
    /// Action when rate exceeded.
    pub action: RateLimitAction,
}

impl CountryTierConfig {
    /// Convert to an eBPF `RateLimitConfig` for the tier config array map.
    pub fn to_ebpf_config(&self) -> EbpfConfig {
        let action = match self.action {
            RateLimitAction::Drop => RATELIMIT_ACTION_DROP,
            RateLimitAction::Pass => RATELIMIT_ACTION_PASS,
        };

        match self.algorithm {
            RateLimitAlgorithm::TokenBucket => {
                let ns_per_token = 1_000_000_000u64.checked_div(self.rate).unwrap_or(0);
                EbpfConfig {
                    ns_per_token,
                    burst: self.burst,
                    action,
                    algorithm: ALGO_TOKEN_BUCKET,
                    _padding: [0; 2],
                    group_mask: 0,
                    tenant_id: 0,
                    rule: RATELIMIT_RULE_TIER | u32::from(self.tier_id),
                }
            }
            RateLimitAlgorithm::FixedWindow => EbpfConfig {
                ns_per_token: self.rate,
                burst: 0,
                action,
                algorithm: ALGO_FIXED_WINDOW,
                _padding: [0; 2],
                group_mask: 0,
                tenant_id: 0,
                rule: RATELIMIT_RULE_TIER | u32::from(self.tier_id),
            },
            RateLimitAlgorithm::SlidingWindow => EbpfConfig {
                ns_per_token: self.rate,
                burst: 0,
                action,
                algorithm: ALGO_SLIDING_WINDOW,
                _padding: [0; 2],
                group_mask: 0,
                tenant_id: 0,
                rule: RATELIMIT_RULE_TIER | u32::from(self.tier_id),
            },
            RateLimitAlgorithm::LeakyBucket => EbpfConfig {
                ns_per_token: self.rate,
                burst: self.burst,
                action,
                algorithm: ALGO_LEAKY_BUCKET,
                _padding: [0; 2],
                group_mask: 0,
                tenant_id: 0,
                rule: RATELIMIT_RULE_TIER | u32::from(self.tier_id),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_names_the_policy_behind_its_rule() {
        let loaded = [RuleId("first".into()), RuleId("second".into())];
        assert_eq!(
            ratelimit_rule_name(ratelimit_rule(1), &loaded).as_deref(),
            Some("second")
        );
        assert_eq!(
            ratelimit_rule_name(RATELIMIT_RULE_DEFAULT, &loaded).as_deref(),
            Some("default")
        );
        assert_eq!(
            ratelimit_rule_name(RATELIMIT_RULE_TIER | 3, &loaded).as_deref(),
            Some("tier-3")
        );
        assert_eq!(ratelimit_rule_name(RATELIMIT_RULE_UNNAMED, &loaded), None);
        // A reload between the event and its reading leaves the slot empty.
        assert_eq!(ratelimit_rule_name(ratelimit_rule(5), &loaded), None);
    }
    use crate::firewall::entity::IpNetwork;

    fn make_policy(id: &str, rate: u64, burst: u64) -> RateLimitPolicy {
        RateLimitPolicy {
            id: RuleId(id.to_string()),
            rate,
            burst,
            action: RateLimitAction::Drop,
            src_ip: IpNetwork::V4 {
                addr: 0xC0A8_0164,
                prefix_len: 32,
            },
            enabled: true,
            algorithm: RateLimitAlgorithm::default(),
            group_mask: 0,
            tenant_id: 0,
        }
    }

    #[test]
    fn validate_ok() {
        assert!(make_policy("rl-001", 1000, 2000).validate().is_ok());
    }

    #[test]
    fn validate_empty_id() {
        assert!(make_policy("", 1000, 2000).validate().is_err());
    }

    #[test]
    fn validate_zero_rate() {
        assert!(make_policy("rl-001", 0, 2000).validate().is_err());
    }

    #[test]
    fn validate_zero_burst() {
        assert!(make_policy("rl-001", 1000, 0).validate().is_err());
    }

    /// A prefix would be silently narrowed to its network address by the
    /// exact-match config map, so it is refused instead.
    #[test]
    fn validate_rejects_a_prefix() {
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.src_ip = IpNetwork::V4 {
            addr: 0x0A00_0000,
            prefix_len: 8,
        };
        assert!(policy.validate().is_err());
    }

    /// An IPv6 host is a key of the IPv6 config map; a prefix or the
    /// unspecified address is not.
    #[test]
    fn validate_accepts_an_ipv6_host_and_nothing_wider() {
        let mut host = [0u8; 16];
        host[0] = 0xfd;
        host[15] = 1;
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.src_ip = IpNetwork::V6 {
            addr: host,
            prefix_len: 128,
        };
        assert!(policy.validate().is_ok());

        policy.src_ip = IpNetwork::V6 {
            addr: host,
            prefix_len: 64,
        };
        assert!(policy.validate().is_err());

        policy.src_ip = IpNetwork::V6 {
            addr: [0; 16],
            prefix_len: 128,
        };
        assert!(policy.validate().is_err());
    }

    /// The IPv6 key holds the address in the words the data plane builds
    /// from the header, so the two meet on the same entry.
    #[test]
    fn to_ebpf_key_of_an_ipv6_host_is_the_header_words() {
        let mut policy = make_policy("rl-v6", 1000, 2000);
        policy.tenant_id = 3;
        policy.src_ip = IpNetwork::V6 {
            addr: [
                0xfd, 0x00, 0x00, 0x59, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x00, 0x05,
            ],
            prefix_len: 128,
        };
        assert_eq!(
            policy.to_ebpf_key(),
            RateLimitMapKey::V6(EbpfKeyV6 {
                tenant_id: 3,
                src_addr: [0xfd00_0059, 0, 0, 5],
            })
        );
    }

    /// Key 0 is where the section defaults live; a policy claiming it would
    /// replace them for every unnamed source.
    #[test]
    fn validate_rejects_the_default_entry() {
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.src_ip = IpNetwork::V4 {
            addr: 0,
            prefix_len: 32,
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn to_ebpf_key_is_the_source_host() {
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.src_ip = IpNetwork::V4 {
            addr: 0xC0A8_0101,
            prefix_len: 32,
        };
        assert_eq!(
            policy.to_ebpf_key(),
            RateLimitMapKey::V4(EbpfKey {
                tenant_id: 0,
                src_ip: 0xC0A8_0101,
            })
        );
    }

    #[test]
    fn ebpf_key_and_config_carry_the_policy_tenant() {
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.tenant_id = 9;
        assert_eq!(policy.to_ebpf_key().tenant_id(), 9);
        assert_eq!(policy.to_ebpf_config().tenant_id, 9);
    }

    #[test]
    fn to_ebpf_config_token_bucket() {
        let policy = make_policy("rl-001", 1000, 2000);
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 1_000_000); // 1e9 / 1000
        assert_eq!(cfg.burst, 2000);
        assert_eq!(cfg.action, RATELIMIT_ACTION_DROP);
        assert_eq!(cfg.algorithm, ALGO_TOKEN_BUCKET);
    }

    #[test]
    fn to_ebpf_config_pass_action() {
        let mut policy = make_policy("rl-001", 1000, 2000);
        policy.action = RateLimitAction::Pass;
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.action, RATELIMIT_ACTION_PASS);
    }

    #[test]
    fn to_ebpf_config_ns_per_token_precision() {
        let policy = make_policy("rl-001", 100, 200);
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 10_000_000); // 1e9 / 100
    }

    #[test]
    fn to_ebpf_config_single_token_per_second() {
        let policy = make_policy("rl-001", 1, 1);
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 1_000_000_000);
        assert_eq!(cfg.burst, 1);
    }

    #[test]
    fn to_ebpf_config_fixed_window() {
        let mut policy = make_policy("rl-001", 500, 1);
        policy.algorithm = RateLimitAlgorithm::FixedWindow;
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 500); // rate stored directly
        assert_eq!(cfg.burst, 0);
        assert_eq!(cfg.algorithm, ALGO_FIXED_WINDOW);
    }

    #[test]
    fn to_ebpf_config_sliding_window() {
        let mut policy = make_policy("rl-001", 1000, 1);
        policy.algorithm = RateLimitAlgorithm::SlidingWindow;
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 1000); // max packets per window
        assert_eq!(cfg.burst, 0);
        assert_eq!(cfg.algorithm, ALGO_SLIDING_WINDOW);
    }

    #[test]
    fn to_ebpf_config_leaky_bucket() {
        let mut policy = make_policy("rl-001", 100, 500);
        policy.algorithm = RateLimitAlgorithm::LeakyBucket;
        let cfg = policy.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 100); // drain rate
        assert_eq!(cfg.burst, 500); // capacity
        assert_eq!(cfg.algorithm, ALGO_LEAKY_BUCKET);
    }

    #[test]
    fn default_algorithm_is_token_bucket() {
        assert_eq!(
            RateLimitAlgorithm::default(),
            RateLimitAlgorithm::TokenBucket
        );
    }

    #[test]
    fn country_tier_config_to_ebpf_config_token_bucket() {
        let tier = CountryTierConfig {
            tier_id: 1,
            country_codes: vec!["RU".to_string()],
            rate: 500,
            burst: 1000,
            algorithm: RateLimitAlgorithm::TokenBucket,
            action: RateLimitAction::Drop,
        };
        let cfg = tier.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 2_000_000); // 1e9 / 500
        assert_eq!(cfg.burst, 1000);
        assert_eq!(cfg.action, RATELIMIT_ACTION_DROP);
        assert_eq!(cfg.algorithm, ALGO_TOKEN_BUCKET);
    }

    #[test]
    fn country_tier_config_to_ebpf_config_fixed_window() {
        let tier = CountryTierConfig {
            tier_id: 2,
            country_codes: vec!["CN".to_string()],
            rate: 200,
            burst: 1,
            algorithm: RateLimitAlgorithm::FixedWindow,
            action: RateLimitAction::Pass,
        };
        let cfg = tier.to_ebpf_config();
        assert_eq!(cfg.ns_per_token, 200);
        assert_eq!(cfg.burst, 0);
        assert_eq!(cfg.action, RATELIMIT_ACTION_PASS);
        assert_eq!(cfg.algorithm, ALGO_FIXED_WINDOW);
    }
}
