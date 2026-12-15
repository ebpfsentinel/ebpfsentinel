//! `DDoS` detection and mitigation configuration.

use std::collections::HashMap;

use domain::common::entity::RuleId;
use domain::ddos::entity::{DdosAttackType, DdosMitigationAction, DdosPolicy};
use serde::{Deserialize, Serialize};

use super::common::{ConfigError, default_true};
use super::conntrack::DdosConnTrackConfig;

/// Maximum number of `DDoS` policies.
pub(super) const MAX_DDOS_POLICIES: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DdosConfig {
    #[serde(default)]
    pub enabled: bool,

    /// SYN flood protection settings (eBPF-side).
    #[serde(default)]
    pub syn_protection: SynProtectionConfig,

    /// ICMP flood protection settings (eBPF-side).
    #[serde(default)]
    pub icmp_protection: IcmpProtectionConfig,

    /// UDP amplification protection settings (eBPF-side).
    #[serde(default)]
    pub amplification_protection: AmpProtectionConfig,

    /// Per-source flood thresholds and the kernel connection table (eBPF-side).
    #[serde(default)]
    pub connection_tracking: DdosConnTrackConfig,

    /// Detection policies (userspace domain engine).
    #[serde(default)]
    pub policies: Vec<DdosPolicyConfig>,

    /// Capacity of each per-source kernel table the guards keep (SYN rate,
    /// ICMP rate, amplification rate, half-open counts and RST/FIN/ACK flood
    /// counters), in sources tracked at once. Each table is per CPU, so it
    /// costs this many slots on every online CPU and evicts the least
    /// recently seen source when full. A table whose guard is off at start
    /// is created with 1,024 slots instead. Applies at the next agent start.
    #[serde(default = "default_max_tracked_sources")]
    pub max_tracked_sources: u32,
}

/// Smallest and largest `ddos.max_tracked_sources`.
pub const DDOS_MIN_TRACKED_SOURCES: u32 = 1_024;
pub const DDOS_MAX_TRACKED_SOURCES: u32 = 1_048_576;

fn default_max_tracked_sources() -> u32 {
    16_384
}

impl Default for DdosConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            syn_protection: SynProtectionConfig::default(),
            icmp_protection: IcmpProtectionConfig::default(),
            amplification_protection: AmpProtectionConfig::default(),
            connection_tracking: DdosConnTrackConfig::default(),
            policies: Vec::new(),
            max_tracked_sources: default_max_tracked_sources(),
        }
    }
}

impl DdosConfig {
    /// Bounds on the per-source table capacity.
    pub(super) fn validate_capacity(&self) -> Result<(), ConfigError> {
        if !(DDOS_MIN_TRACKED_SOURCES..=DDOS_MAX_TRACKED_SOURCES)
            .contains(&self.max_tracked_sources)
        {
            return Err(ConfigError::Validation {
                field: "ddos.max_tracked_sources".to_string(),
                message: format!(
                    "must be between {DDOS_MIN_TRACKED_SOURCES} and {DDOS_MAX_TRACKED_SOURCES}"
                ),
            });
        }
        self.connection_tracking.validate_capacity()
    }
}

// ── SYN Protection ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SynProtectionConfig {
    #[serde(default)]
    pub enabled: bool,

    /// Use threshold mode (only activate when SYN rate exceeds threshold).
    #[serde(default = "default_true")]
    pub threshold_mode: bool,

    /// SYN packets per second threshold (only in threshold mode).
    #[serde(default = "default_syn_threshold")]
    pub threshold_pps: u64,
}

fn default_syn_threshold() -> u64 {
    10_000
}

impl Default for SynProtectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_mode: true,
            threshold_pps: default_syn_threshold(),
        }
    }
}

// ── ICMP Protection ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IcmpProtectionConfig {
    #[serde(default)]
    pub enabled: bool,

    /// Maximum ICMP echo requests per second per source IP.
    #[serde(default = "default_icmp_max_pps")]
    pub max_pps: u32,

    /// Maximum ICMP payload size in bytes.
    #[serde(default = "default_icmp_max_payload")]
    pub max_payload_size: u16,
}

fn default_icmp_max_pps() -> u32 {
    10
}

fn default_icmp_max_payload() -> u16 {
    64
}

impl Default for IcmpProtectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_pps: default_icmp_max_pps(),
            max_payload_size: default_icmp_max_payload(),
        }
    }
}

// ── Amplification Protection ────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AmpProtectionConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub ports: Vec<AmpPortConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AmpPortConfig {
    pub port: u16,

    #[serde(default = "default_amp_protocol")]
    pub protocol: String,

    /// Maximum packets per second from this source port per destination.
    pub max_pps: u32,
}

fn default_amp_protocol() -> String {
    "udp".to_string()
}

impl AmpPortConfig {
    pub(super) fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("ddos.amplification_protection.ports[{idx}]");

        if self.port == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.port"),
                message: "port must be > 0".to_string(),
            });
        }

        if self.max_pps == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.max_pps"),
                message: "max_pps must be > 0, use enabled: false to switch the guard off"
                    .to_string(),
            });
        }

        // Amplification abuses services that answer far more than they are
        // asked, which the kernel path only tracks over UDP. Anything else
        // would be accepted here and then silently ignored.
        if !self.protocol.eq_ignore_ascii_case("udp") {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.protocol"),
                value: self.protocol.clone(),
                expected: "udp".to_string(),
            });
        }

        Ok(())
    }
}

// ── DDoS Policy Config ─────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DdosPolicyConfig {
    pub id: String,

    /// Attack type: `syn_flood`, `udp_amplification`, `icmp_flood`, etc.
    pub attack_type: String,

    /// Packets per second threshold to trigger detection.
    pub detection_threshold_pps: u64,

    /// Action when attack is detected: alert, throttle, block.
    #[serde(default = "default_mitigation_action")]
    pub mitigation_action: String,

    /// Duration in seconds to auto-block sources (0 = indefinite).
    #[serde(default = "default_auto_block_duration")]
    pub auto_block_duration_secs: u64,

    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Per-country pps thresholds (ISO 3166-1 alpha-2 codes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_thresholds: Option<HashMap<String, u64>>,
}

fn default_mitigation_action() -> String {
    "alert".to_string()
}

fn default_auto_block_duration() -> u64 {
    300
}

impl DdosPolicyConfig {
    pub(super) fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("ddos.policies[{idx}]");

        if self.id.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.id"),
                message: "policy ID must not be empty".to_string(),
            });
        }

        if self.detection_threshold_pps == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.detection_threshold_pps"),
                message: "threshold must be > 0".to_string(),
            });
        }

        parse_attack_type(&self.attack_type).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.attack_type"),
            value: self.attack_type.clone(),
            expected: "syn_flood, udp_amplification, icmp_flood, rst_flood, fin_flood, ack_flood, volumetric".to_string(),
        })?;

        parse_mitigation_action(&self.mitigation_action).map_err(|()| {
            ConfigError::InvalidValue {
                field: format!("{prefix}.mitigation_action"),
                value: self.mitigation_action.clone(),
                expected: "alert, throttle, block".to_string(),
            }
        })?;

        Ok(())
    }

    pub fn to_domain_policy(&self) -> Result<DdosPolicy, ConfigError> {
        let attack_type =
            parse_attack_type(&self.attack_type).map_err(|()| ConfigError::InvalidValue {
                field: "attack_type".to_string(),
                value: self.attack_type.clone(),
                expected: "syn_flood, udp_amplification, icmp_flood, rst_flood, fin_flood, ack_flood, volumetric".to_string(),
            })?;

        let mitigation_action = parse_mitigation_action(&self.mitigation_action).map_err(|()| {
            ConfigError::InvalidValue {
                field: "mitigation_action".to_string(),
                value: self.mitigation_action.clone(),
                expected: "alert, throttle, block".to_string(),
            }
        })?;

        Ok(DdosPolicy {
            id: RuleId(self.id.clone()),
            attack_type,
            detection_threshold_pps: self.detection_threshold_pps,
            mitigation_action,
            auto_block_duration_secs: self.auto_block_duration_secs,
            enabled: self.enabled,
            country_thresholds: self.country_thresholds.clone(),
        })
    }
}

fn parse_attack_type(s: &str) -> Result<DdosAttackType, ()> {
    match s.to_lowercase().as_str() {
        "syn_flood" | "synflood" => Ok(DdosAttackType::SynFlood),
        "udp_amplification" | "udpamplification" => Ok(DdosAttackType::UdpAmplification),
        "icmp_flood" | "icmpflood" => Ok(DdosAttackType::IcmpFlood),
        "rst_flood" | "rstflood" => Ok(DdosAttackType::RstFlood),
        "fin_flood" | "finflood" => Ok(DdosAttackType::FinFlood),
        "ack_flood" | "ackflood" => Ok(DdosAttackType::AckFlood),
        "volumetric" => Ok(DdosAttackType::Volumetric),
        _ => Err(()),
    }
}

fn parse_mitigation_action(s: &str) -> Result<DdosMitigationAction, ()> {
    match s.to_lowercase().as_str() {
        "alert" | "log" => Ok(DdosMitigationAction::Alert),
        "throttle" | "ratelimit" => Ok(DdosMitigationAction::Throttle),
        "block" | "drop" | "deny" => Ok(DdosMitigationAction::Block),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_policy_config() -> DdosPolicyConfig {
        DdosPolicyConfig {
            id: "syn-flood-1".to_string(),
            attack_type: "syn_flood".to_string(),
            detection_threshold_pps: 5000,
            mitigation_action: "block".to_string(),
            auto_block_duration_secs: 300,
            enabled: true,
            country_thresholds: None,
        }
    }

    #[test]
    fn valid_policy_passes_validation() {
        assert!(valid_policy_config().validate(0).is_ok());
    }

    #[test]
    fn empty_id_fails_validation() {
        let mut cfg = valid_policy_config();
        cfg.id = String::new();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn zero_threshold_fails_validation() {
        let mut cfg = valid_policy_config();
        cfg.detection_threshold_pps = 0;
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn invalid_attack_type_fails_validation() {
        let mut cfg = valid_policy_config();
        cfg.attack_type = "invalid".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn invalid_action_fails_validation() {
        let mut cfg = valid_policy_config();
        cfg.mitigation_action = "invalid".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn to_domain_policy_succeeds() {
        let policy = valid_policy_config().to_domain_policy().unwrap();
        assert_eq!(policy.id.0, "syn-flood-1");
        assert_eq!(policy.attack_type, DdosAttackType::SynFlood);
        assert_eq!(policy.detection_threshold_pps, 5000);
        assert_eq!(policy.mitigation_action, DdosMitigationAction::Block);
    }

    #[test]
    fn parse_all_attack_types() {
        assert!(parse_attack_type("syn_flood").is_ok());
        assert!(parse_attack_type("udp_amplification").is_ok());
        assert!(parse_attack_type("icmp_flood").is_ok());
        assert!(parse_attack_type("rst_flood").is_ok());
        assert!(parse_attack_type("fin_flood").is_ok());
        assert!(parse_attack_type("ack_flood").is_ok());
        assert!(parse_attack_type("volumetric").is_ok());
        assert!(parse_attack_type("unknown").is_err());
    }

    #[test]
    fn parse_all_mitigation_actions() {
        assert!(parse_mitigation_action("alert").is_ok());
        assert!(parse_mitigation_action("throttle").is_ok());
        assert!(parse_mitigation_action("block").is_ok());
        assert!(parse_mitigation_action("unknown").is_err());
    }

    #[test]
    fn default_config_is_disabled() {
        let cfg = DdosConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.syn_protection.enabled);
        assert!(!cfg.icmp_protection.enabled);
        assert!(!cfg.amplification_protection.enabled);
        assert!(!cfg.connection_tracking.enabled);
        assert!(cfg.policies.is_empty());
        assert_eq!(cfg.max_tracked_sources, 16_384);
        assert_eq!(cfg.connection_tracking.capacity(), 65_536);
    }

    #[test]
    fn tracked_sources_and_conn_table_are_bounded() {
        let mut cfg = DdosConfig::default();
        assert!(cfg.validate_capacity().is_ok());
        cfg.max_tracked_sources = 100;
        assert!(cfg.validate_capacity().is_err());
        cfg.max_tracked_sources = DDOS_MAX_TRACKED_SOURCES;
        assert!(cfg.validate_capacity().is_ok());
        cfg.connection_tracking.max_entries = Some(100);
        assert!(cfg.validate_capacity().is_err());
        cfg.connection_tracking.max_entries = Some(8_192);
        assert!(cfg.validate_capacity().is_ok());
        assert_eq!(cfg.connection_tracking.capacity(), 8_192);
    }
}
