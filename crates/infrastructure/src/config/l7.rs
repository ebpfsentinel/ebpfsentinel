//! L7 (Layer 7) domain configuration structs and conversion logic.

use domain::common::entity::RuleId;
use domain::firewall::entity::FirewallAction;
use domain::l7::domain_matcher::DomainMatcher;
use domain::l7::entity::{L7Matcher, L7Rule};
use serde::{Deserialize, Serialize};

use super::common::{ConfigError, default_true, parse_action, parse_cidr};
use super::firewall::PortRangeConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct L7Config {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub ports: Vec<u16>,

    #[serde(default)]
    pub rules: Vec<L7RuleConfig>,

    /// Userspace TCP stream reassembly.
    #[serde(default)]
    pub reassembly: ReassemblyConfig,

    /// JA4 fingerprint cache persistence.
    #[serde(default)]
    pub fingerprints: FingerprintsConfig,

    /// Alert on a connection speaking a protocol other than the one its
    /// well-known port promises.
    #[serde(default)]
    pub port_mismatch: PortMismatchConfig,
}

/// Port-promise checking: the first payload of each connection on a listed
/// port is compared with the protocols that port promises.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortMismatchConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Listed ports left out on purpose, such as 443 on a host that
    /// multiplexes SSH and TLS on it.
    #[serde(default)]
    pub ignore_ports: Vec<u16>,
}

impl Default for PortMismatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ignore_ports: Vec::new(),
        }
    }
}

impl PortMismatchConfig {
    /// Refuse an ignored port that promises nothing, which ignores nothing
    /// and is most likely a typo for one that does.
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        use domain::l7::port_promise::{PROMISES, promise_of};
        if let Some(port) = self
            .ignore_ports
            .iter()
            .find(|port| promise_of(**port).is_none())
        {
            let listed: Vec<String> = PROMISES.iter().map(|p| p.port.to_string()).collect();
            return Err(ConfigError::Validation {
                field: "l7.port_mismatch.ignore_ports".into(),
                message: format!(
                    "port {port} promises no protocol, so there is nothing to ignore; the ports checked are {}",
                    listed.join(", ")
                ),
            });
        }
        Ok(())
    }

    /// The tracker's configuration, or `None` when the check is off.
    pub fn to_domain(&self) -> Option<domain::l7::port_promise::PortPromiseConfig> {
        self.enabled
            .then(|| domain::l7::port_promise::PortPromiseConfig {
                ignore_ports: self.ignore_ports.clone(),
                ..domain::l7::port_promise::PortPromiseConfig::default()
            })
    }
}

/// JA4 fingerprint cache persistence configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FingerprintsConfig {
    /// Optional filesystem path for the redb store. When set, the JA4
    /// cache mirrors its entries to this database so the agent can
    /// repopulate it after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_path: Option<String>,
}

/// Userspace L7 stream reassembly configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReassemblyConfig {
    /// Enables per-flow reassembly. When `false`, each `PacketEvent`
    /// payload is parsed independently (legacy behaviour).
    #[serde(default)]
    pub enabled: bool,

    /// Maximum number of tracked flows; oldest flow is evicted on overflow.
    #[serde(default = "default_reassembly_max_flows")]
    pub max_flows: usize,

    /// Maximum bytes retained per flow.
    #[serde(default = "default_reassembly_max_buffer_per_flow")]
    pub max_buffer_per_flow: usize,

    /// Idle timeout in seconds. Flows not seeing new bytes for this
    /// long are flushed to the parser on the next sweep.
    #[serde(default = "default_reassembly_idle_timeout_secs")]
    pub idle_timeout_secs: u64,

    /// Sweep interval in seconds for the flush-expired background task.
    #[serde(default = "default_reassembly_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
}

impl Default for ReassemblyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_flows: default_reassembly_max_flows(),
            max_buffer_per_flow: default_reassembly_max_buffer_per_flow(),
            idle_timeout_secs: default_reassembly_idle_timeout_secs(),
            sweep_interval_secs: default_reassembly_sweep_interval_secs(),
        }
    }
}

impl ReassemblyConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_flows == 0 {
            return Err(ConfigError::Validation {
                field: "l7.reassembly.max_flows".into(),
                message: "must be at least 1".into(),
            });
        }
        if self.max_buffer_per_flow == 0 {
            return Err(ConfigError::Validation {
                field: "l7.reassembly.max_buffer_per_flow".into(),
                message: "must be at least 1".into(),
            });
        }
        if self.idle_timeout_secs == 0 {
            return Err(ConfigError::Validation {
                field: "l7.reassembly.idle_timeout_secs".into(),
                message: "must be at least 1 second".into(),
            });
        }
        if self.sweep_interval_secs == 0 {
            return Err(ConfigError::Validation {
                field: "l7.reassembly.sweep_interval_secs".into(),
                message: "must be at least 1 second".into(),
            });
        }
        Ok(())
    }

    /// Convert to the domain-layer [`domain::l7::reassembler::ReassemblerConfig`].
    pub fn to_domain(&self) -> domain::l7::reassembler::ReassemblerConfig {
        domain::l7::reassembler::ReassemblerConfig {
            max_flows: self.max_flows,
            max_buffer_per_flow: self.max_buffer_per_flow,
            idle_timeout_ns: self.idle_timeout_secs.saturating_mul(1_000_000_000),
        }
    }
}

fn default_reassembly_max_flows() -> usize {
    1_000
}

fn default_reassembly_max_buffer_per_flow() -> usize {
    16 * 1024
}

fn default_reassembly_idle_timeout_secs() -> u64 {
    5
}

fn default_reassembly_sweep_interval_secs() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct L7RuleConfig {
    pub id: String,
    pub priority: u32,
    pub action: String,
    pub protocol: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default, rename = "grpc_method")]
    pub grpc_method: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub smb_command: Option<u16>,
    #[serde(default)]
    pub is_smb2: Option<bool>,

    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub dst_port: Option<PortRangeConfig>,

    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Source country codes (ISO 3166-1 alpha-2) for country-based matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_country_codes: Option<Vec<String>>,

    /// Destination country codes (ISO 3166-1 alpha-2) for country-based matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_country_codes: Option<Vec<String>>,

    /// Source IP alias reference (resolved from top-level or firewall aliases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip_alias: Option<String>,

    /// Destination IP alias reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip_alias: Option<String>,

    /// Destination port alias reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port_alias: Option<String>,
}

impl L7Config {
    /// Whether a rule of this section may refuse a request before the server
    /// sees it: an enabled section with an enabled rule that denies. Such a
    /// refusal answers with a RST pair, which draws on the same per-source
    /// throttle as the firewall's forged refusals, so the table is sized for
    /// it. Whether a given rule is judged on the first segment is the
    /// compiler's business; a deny rule it leaves to the agent costs a table
    /// sized for nothing, never a refusal answered unthrottled.
    #[must_use]
    pub fn may_refuse_before_server(&self) -> bool {
        self.enabled
            && self.rules.iter().any(|rule| {
                rule.enabled
                    && matches!(
                        parse_action(&rule.action),
                        Ok(FirewallAction::Deny | FirewallAction::Reject)
                    )
            })
    }
}

impl L7RuleConfig {
    pub(super) fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("l7.rules[{idx}]");

        if self.id.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.id"),
                message: "rule ID must not be empty".to_string(),
            });
        }

        // The engine sorts on priority and refuses zero, so catching it here
        // turns a start-up failure deep in the rule loader into a message
        // naming the rule that carries it.
        if self.priority == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.priority"),
                message: "priority must be at least 1; rules are evaluated from the \
                          lowest number up"
                    .to_string(),
            });
        }

        parse_action(&self.action).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.action"),
            value: self.action.clone(),
            expected: "allow, deny, log".to_string(),
        })?;

        parse_l7_protocol(&self.protocol).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.protocol"),
            value: self.protocol.clone(),
            expected: L7_PROTOCOLS.join(", "),
        })?;

        if let Some(ref cidr) = self.src_ip {
            parse_cidr(cidr).map_err(|e| ConfigError::InvalidCidr {
                value: cidr.clone(),
                reason: e.to_string(),
            })?;
        }
        if let Some(ref cidr) = self.dst_ip {
            parse_cidr(cidr).map_err(|e| ConfigError::InvalidCidr {
                value: cidr.clone(),
                reason: e.to_string(),
            })?;
        }

        // Validate domain patterns (host/sni) at config time
        if let Some(ref host) = self.host {
            DomainMatcher::new(host).map_err(|e| ConfigError::Validation {
                field: format!("{prefix}.host"),
                message: e.to_string(),
            })?;
        }
        if let Some(ref sni) = self.sni {
            DomainMatcher::new(sni).map_err(|e| ConfigError::Validation {
                field: format!("{prefix}.sni"),
                message: e.to_string(),
            })?;
        }

        Ok(())
    }

    pub fn to_domain_rule(&self) -> Result<L7Rule, ConfigError> {
        let action = parse_action(&self.action).map_err(|()| ConfigError::InvalidValue {
            field: "action".to_string(),
            value: self.action.clone(),
            expected: "allow, deny, log".to_string(),
        })?;

        let matcher = self.build_matcher()?;

        let src_ip = self
            .src_ip
            .as_deref()
            .map(parse_cidr)
            .transpose()
            .map_err(|e| ConfigError::InvalidCidr {
                value: self.src_ip.clone().unwrap_or_default(),
                reason: e.to_string(),
            })?;

        let dst_ip = self
            .dst_ip
            .as_deref()
            .map(parse_cidr)
            .transpose()
            .map_err(|e| ConfigError::InvalidCidr {
                value: self.dst_ip.clone().unwrap_or_default(),
                reason: e.to_string(),
            })?;

        let dst_port = self
            .dst_port
            .as_ref()
            .map(PortRangeConfig::to_domain)
            .transpose()?;

        Ok(L7Rule {
            id: RuleId(self.id.clone()),
            priority: self.priority,
            action,
            matcher,
            src_ip,
            dst_ip,
            dst_port,
            enabled: self.enabled,
            src_country_codes: self.src_country_codes.clone(),
            dst_country_codes: self.dst_country_codes.clone(),
            src_ip_alias: self.src_ip_alias.clone(),
            dst_ip_alias: self.dst_ip_alias.clone(),
            dst_port_alias: self.dst_port_alias.clone(),
        })
    }

    fn build_matcher(&self) -> Result<L7Matcher, ConfigError> {
        match self.protocol.to_lowercase().as_str() {
            "http" => {
                let host_pattern = self
                    .host
                    .as_deref()
                    .map(DomainMatcher::new)
                    .transpose()
                    .map_err(|e| ConfigError::Validation {
                        field: "l7.rules.host".to_string(),
                        message: e.to_string(),
                    })?;
                Ok(L7Matcher::Http {
                    method: self.method.clone(),
                    path_pattern: self.path.clone(),
                    host_pattern,
                    content_type: self.content_type.clone(),
                })
            }
            "tls" => {
                let sni_pattern = self
                    .sni
                    .as_deref()
                    .map(DomainMatcher::new)
                    .transpose()
                    .map_err(|e| ConfigError::Validation {
                        field: "l7.rules.sni".to_string(),
                        message: e.to_string(),
                    })?;
                Ok(L7Matcher::Tls { sni_pattern })
            }
            "grpc" => Ok(L7Matcher::Grpc {
                service_pattern: self.service.clone(),
                method_pattern: self.grpc_method.clone(),
            }),
            "smtp" => Ok(L7Matcher::Smtp {
                command: self.command.clone(),
            }),
            "ftp" => Ok(L7Matcher::Ftp {
                command: self.command.clone(),
            }),
            "smb" => Ok(L7Matcher::Smb {
                command: self.smb_command,
                is_smb2: self.is_smb2,
            }),
            "ssh" => Ok(L7Matcher::Ssh {
                software_pattern: self.service.clone(),
            }),
            "redis" => Ok(L7Matcher::Redis {
                command: self.command.clone(),
                key_pattern: self.path.clone(),
            }),
            "mysql" => Ok(L7Matcher::MySql {
                command: self.smb_command.map(|v| {
                    #[allow(clippy::cast_possible_truncation)]
                    let b = v as u8;
                    b
                }),
                query_pattern: self.path.clone(),
            }),
            "postgres" => Ok(L7Matcher::Postgres {
                message_type: self.command.as_deref().and_then(|s| s.bytes().next()),
                query_pattern: self.path.clone(),
            }),
            "dns-tcp" => Ok(L7Matcher::DnsTcp {
                qname_pattern: self.host.clone(),
            }),
            "imap" => Ok(L7Matcher::Imap {
                command: self.command.clone(),
            }),
            "pop3" => Ok(L7Matcher::Pop3 {
                command: self.command.clone(),
            }),
            other => Err(ConfigError::InvalidValue {
                field: "protocol".to_string(),
                value: other.to_string(),
                expected: L7_PROTOCOLS.join(", "),
            }),
        }
    }
}

/// Every protocol [`L7RuleConfig::build_matcher`] knows how to build a
/// matcher for. Single source of truth so the accepted set and the set an
/// error message reports can never drift apart.
const L7_PROTOCOLS: &[&str] = &[
    "http", "tls", "grpc", "smtp", "ftp", "smb", "ssh", "redis", "mysql", "postgres", "dns-tcp",
    "imap", "pop3",
];

fn parse_l7_protocol(s: &str) -> Result<(), ()> {
    if L7_PROTOCOLS.contains(&s.to_lowercase().as_str()) {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Default config ───────────────────────────────────────────────

    #[test]
    fn default_config() {
        let cfg = L7Config::default();
        assert!(!cfg.enabled);
        assert!(cfg.ports.is_empty());
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn the_port_mismatch_check_is_on_by_default() {
        let cfg: L7Config = serde_norway::from_str("enabled: true\nports: [443]").unwrap();
        assert!(cfg.port_mismatch.enabled);
        assert!(cfg.port_mismatch.validate().is_ok());
        assert!(cfg.port_mismatch.to_domain().is_some());
    }

    #[test]
    fn a_disabled_port_mismatch_check_builds_no_tracker() {
        let cfg: L7Config = serde_norway::from_str("port_mismatch:\n  enabled: false").unwrap();
        assert!(cfg.port_mismatch.to_domain().is_none());
    }

    #[test]
    fn an_ignored_port_reaches_the_tracker() {
        let cfg = PortMismatchConfig {
            enabled: true,
            ignore_ports: vec![443],
        };
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.to_domain().unwrap().ignore_ports, vec![443]);
    }

    #[test]
    fn ignoring_a_port_that_promises_nothing_is_refused() {
        let cfg = PortMismatchConfig {
            enabled: true,
            ignore_ports: vec![2222],
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("l7.port_mismatch.ignore_ports"), "{err}");
        assert!(err.contains("2222"), "{err}");
    }

    // ── Helpers ──────────────────────────────────────────────────────

    fn valid_http_rule() -> L7RuleConfig {
        serde_norway::from_str(
            r#"
id: r1
priority: 10
action: deny
protocol: http
host: "*.example.com"
"#,
        )
        .unwrap()
    }

    #[test]
    fn only_an_enabled_deny_rule_may_refuse_before_the_server() {
        let mut cfg = L7Config {
            enabled: true,
            rules: vec![valid_http_rule()],
            ..L7Config::default()
        };
        assert!(cfg.may_refuse_before_server());
        cfg.rules[0].action = "reject".to_string();
        assert!(cfg.may_refuse_before_server());
        cfg.rules[0].action = "allow".to_string();
        assert!(!cfg.may_refuse_before_server());
        cfg.rules[0].action = "deny".to_string();
        cfg.rules[0].enabled = false;
        assert!(!cfg.may_refuse_before_server());
        cfg.rules[0].enabled = true;
        cfg.enabled = false;
        assert!(!cfg.may_refuse_before_server());
    }

    // ── validate() ───────────────────────────────────────────────────

    #[test]
    fn validate_empty_id_error() {
        let mut rule = valid_http_rule();
        rule.id = String::new();
        let err = rule.validate(0).unwrap_err();
        assert!(err.to_string().contains("rule ID must not be empty"));
    }

    #[test]
    fn validate_invalid_action_error() {
        let mut rule = valid_http_rule();
        rule.action = "nuke".to_string();
        let err = rule.validate(0).unwrap_err();
        assert!(err.to_string().contains("nuke"));
    }

    #[test]
    fn validate_invalid_protocol_error() {
        let mut rule = valid_http_rule();
        rule.protocol = "quic".to_string();
        let err = rule.validate(0).unwrap_err();
        assert!(err.to_string().contains("quic"));
        // The reported set is the set the matcher builder actually covers,
        // not a stale prefix of it.
        let message = err.to_string();
        for protocol in L7_PROTOCOLS {
            assert!(
                message.contains(protocol),
                "protocol '{protocol}' missing from: {message}"
            );
        }
    }

    #[test]
    fn validate_every_listed_protocol_builds_a_matcher() {
        for protocol in L7_PROTOCOLS {
            let mut rule = valid_http_rule();
            (*protocol).clone_into(&mut rule.protocol);
            rule.validate(0)
                .unwrap_or_else(|e| panic!("'{protocol}' rejected by validate: {e}"));
            rule.to_domain_rule()
                .unwrap_or_else(|e| panic!("'{protocol}' has no matcher: {e}"));
        }
    }

    #[test]
    fn validate_zero_priority_error() {
        let mut rule = valid_http_rule();
        rule.priority = 0;
        let err = rule.validate(0).unwrap_err();
        assert!(err.to_string().contains("priority"));
    }

    #[test]
    fn validate_invalid_src_ip_cidr_error() {
        let mut rule = valid_http_rule();
        rule.src_ip = Some("not-a-cidr".to_string());
        let err = rule.validate(0).unwrap_err();
        assert!(err.to_string().contains("not-a-cidr"));
    }

    #[test]
    fn validate_valid_http_rule_passes() {
        let rule = valid_http_rule();
        rule.validate(0).unwrap();
    }

    // ── to_domain_rule() ─────────────────────────────────────────────

    #[test]
    fn to_domain_http_rule_with_host_pattern() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r#"
id: http1
priority: 5
action: allow
protocol: http
method: GET
path: "/api/*"
host: "*.example.com"
content_type: application/json
"#,
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        assert_eq!(domain.id.0, "http1");
        assert_eq!(domain.priority, 5);
        assert!(matches!(
            domain.action,
            domain::firewall::entity::FirewallAction::Allow
        ));
        match &domain.matcher {
            L7Matcher::Http {
                method,
                path_pattern,
                host_pattern,
                content_type,
            } => {
                assert_eq!(method.as_deref(), Some("GET"));
                assert_eq!(path_pattern.as_deref(), Some("/api/*"));
                assert!(host_pattern.is_some());
                assert_eq!(content_type.as_deref(), Some("application/json"));
            }
            _ => panic!("expected Http matcher"),
        }
    }

    #[test]
    fn to_domain_tls_rule_with_sni_pattern() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r#"
id: tls1
priority: 1
action: deny
protocol: tls
sni: "*.evil.com"
"#,
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        match &domain.matcher {
            L7Matcher::Tls { sni_pattern } => {
                assert!(sni_pattern.is_some());
            }
            _ => panic!("expected Tls matcher"),
        }
    }

    #[test]
    fn to_domain_grpc_rule() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r"
id: grpc1
priority: 2
action: allow
protocol: grpc
service: myservice
grpc_method: MyMethod
",
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        match &domain.matcher {
            L7Matcher::Grpc {
                service_pattern,
                method_pattern,
            } => {
                assert_eq!(service_pattern.as_deref(), Some("myservice"));
                assert_eq!(method_pattern.as_deref(), Some("MyMethod"));
            }
            _ => panic!("expected Grpc matcher"),
        }
    }

    #[test]
    fn to_domain_smtp_rule() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r"
id: smtp1
priority: 3
action: log
protocol: smtp
command: EHLO
",
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        match &domain.matcher {
            L7Matcher::Smtp { command } => {
                assert_eq!(command.as_deref(), Some("EHLO"));
            }
            _ => panic!("expected Smtp matcher"),
        }
    }

    #[test]
    fn to_domain_ftp_rule() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r"
id: ftp1
priority: 4
action: deny
protocol: ftp
command: RETR
",
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        match &domain.matcher {
            L7Matcher::Ftp { command } => {
                assert_eq!(command.as_deref(), Some("RETR"));
            }
            _ => panic!("expected Ftp matcher"),
        }
    }

    #[test]
    fn to_domain_smb_rule() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r"
id: smb1
priority: 5
action: deny
protocol: smb
smb_command: 5
is_smb2: true
",
        )
        .unwrap();
        let domain = rule.to_domain_rule().unwrap();
        match &domain.matcher {
            L7Matcher::Smb { command, is_smb2 } => {
                assert_eq!(*command, Some(5));
                assert_eq!(*is_smb2, Some(true));
            }
            _ => panic!("expected Smb matcher"),
        }
    }

    #[test]
    fn to_domain_invalid_protocol_error() {
        let rule: L7RuleConfig = serde_norway::from_str(
            r"
id: bad1
priority: 1
action: allow
protocol: quic
",
        )
        .unwrap();
        assert!(rule.to_domain_rule().is_err());
    }
}
