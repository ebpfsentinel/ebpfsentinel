//! Shared parsing helpers and error types used across all config modules.

use std::path::Path;

use domain::common::entity::{DomainMode, Protocol, Severity};
use domain::firewall::entity::{FirewallAction, IpNetwork};

// ── Security limits ────────────────────────────────────────────────
//
// Maximum counts per domain to prevent OOM from excessive config.
// These can be overridden via the `limits` section in the future.

/// Maximum firewall rules in a configuration. What the datapath holds depends
/// on each rule's shape, so the exact refusal is the loader's: a rule on one
/// TCP or UDP port or on an exact five-tuple is answered by a table lookup
/// (`FW_PORT_TABLE`, every port; `FW_HASH_5TUPLE`, 65 536 entries), every
/// other rule by the scan, which holds `ebpf_common::firewall::MAX_FIREWALL_RULES`
/// per address family. A reload past either is refused whole.
pub(super) const MAX_FIREWALL_RULES: usize = 65_536;
/// Maximum IDS rules.
pub(super) const MAX_IDS_RULES: usize = 50_000;
/// Maximum IPS rules.
pub(super) const MAX_IPS_RULES: usize = 50_000;
/// Maximum L7 rules.
pub(super) const MAX_L7_RULES: usize = 10_000;
/// Maximum L7 inspection ports (must match `ebpf_common::event::MAX_L7_PORTS`
/// and the `L7_PORTS` `HashMap` capacity in `tc-ids`).
pub(super) const MAX_L7_PORTS: usize = 256;
/// Maximum DLP patterns.
pub(super) const MAX_DLP_PATTERNS: usize = 1_000;
/// Maximum threat intel feeds.
pub(super) const MAX_THREATINTEL_FEEDS: usize = 100;
/// Maximum rate limit policies.
pub(super) const MAX_RATELIMIT_RULES: usize = 10_000;
/// Maximum alerting routes.
pub(super) const MAX_ALERTING_ROUTES: usize = 100;
/// Maximum compiled regex size (10 MiB) - matches domain engine limit.
pub(super) const REGEX_SIZE_LIMIT: usize = 10 * (1 << 20);
/// Maximum regex nesting depth - matches domain engine limit.
pub(super) const REGEX_NEST_LIMIT: u32 = 200;

// ── Config errors ──────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error reading config: {0}")]
    Io(#[from] std::io::Error),

    #[error("YAML parse error: {0}")]
    Yaml(String),

    #[error("validation error: {field}: {message}")]
    Validation { field: String, message: String },

    #[error("invalid CIDR notation '{value}': {reason}")]
    InvalidCidr { value: String, reason: String },

    #[error("invalid port range '{value}': {reason}")]
    InvalidPortRange { value: String, reason: String },

    #[error("invalid value '{value}' for field '{field}': expected one of {expected}")]
    InvalidValue {
        field: String,
        value: String,
        expected: String,
    },

    #[error(
        "{label} {path} is readable by anyone (mode {mode:04o}); chmod 640 or stricter, \
         since it may hold credentials"
    )]
    Exposed {
        label: String,
        path: String,
        mode: u32,
    },
}

/// The code of a refusal a serde reader wrote, YAML or JSON, told apart by
/// the words serde puts in it: an unknown field, a wrong type, an unknown
/// variant or refused value, a missing field; anything else is text that
/// did not parse. The enterprise loader classifies its own refusals here.
#[must_use]
pub fn refusal_code(message: &str) -> domain::error_code::ErrorCode {
    use domain::error_code::{
        CFG_KEY_MISSING, CFG_TYPE_MISMATCH, CFG_UNKNOWN_KEY, CFG_VALUE_REFUSED, CFG_YAML_INVALID,
    };
    if message.contains("unknown field") {
        CFG_UNKNOWN_KEY
    } else if message.contains("invalid type") {
        CFG_TYPE_MISMATCH
    } else if message.contains("unknown variant") || message.contains("invalid value") {
        CFG_VALUE_REFUSED
    } else if message.contains("missing field") {
        CFG_KEY_MISSING
    } else {
        CFG_YAML_INVALID
    }
}

impl ConfigError {
    /// The code whose page explains this refusal and its fix; a YAML error
    /// through [`refusal_code`].
    #[must_use]
    pub fn code(&self) -> domain::error_code::ErrorCode {
        use domain::error_code::{CFG_FILE_EXPOSED, CFG_FILE_UNREADABLE, CFG_VALUE_REFUSED};
        match self {
            Self::Io(_) => CFG_FILE_UNREADABLE,
            Self::Exposed { .. } => CFG_FILE_EXPOSED,
            Self::Yaml(message) => refusal_code(message),
            Self::Validation { .. }
            | Self::InvalidCidr { .. }
            | Self::InvalidPortRange { .. }
            | Self::InvalidValue { .. } => CFG_VALUE_REFUSED,
        }
    }
}

impl From<serde_norway::Error> for ConfigError {
    fn from(e: serde_norway::Error) -> Self {
        Self::Yaml(e.to_string())
    }
}

// ── Shared serde defaults ──────────────────────────────────────────

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn default_mode() -> String {
    "alert".to_string()
}

// ── Parsing helpers ────────────────────────────────────────────────

/// Parse a CIDR string into an `IpNetwork`.
///
/// Supports both IPv4 (`"192.168.1.0/24"`, `"10.0.0.1"`) and
/// IPv6 (`"2001:db8::/32"`, `"::1"`).
pub fn parse_cidr(s: &str) -> Result<IpNetwork, ConfigError> {
    // Detect IPv6 vs IPv4 by presence of ':'
    if s.contains(':') {
        parse_cidr_v6(s)
    } else {
        parse_cidr_v4(s)
    }
}

/// Parse an IPv4 CIDR string like `"192.168.1.0/24"` or `"10.0.0.1"`.
fn parse_cidr_v4(s: &str) -> Result<IpNetwork, ConfigError> {
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, prefix)) => {
            let len = prefix.parse::<u8>().map_err(|_| ConfigError::InvalidCidr {
                value: s.to_string(),
                reason: format!("invalid prefix length: '{prefix}'"),
            })?;
            if len > 32 {
                return Err(ConfigError::InvalidCidr {
                    value: s.to_string(),
                    reason: format!("prefix length {len} must be 0-32"),
                });
            }
            (ip, len)
        }
        None => (s, 32),
    };

    let octets: Vec<&str> = ip_str.split('.').collect();
    if octets.len() != 4 {
        return Err(ConfigError::InvalidCidr {
            value: s.to_string(),
            reason: format!("expected 4 octets, got {}", octets.len()),
        });
    }

    let mut addr: u32 = 0;
    for (i, octet_str) in octets.iter().enumerate() {
        let octet = octet_str
            .parse::<u8>()
            .map_err(|_| ConfigError::InvalidCidr {
                value: s.to_string(),
                reason: format!("invalid octet: '{octet_str}'"),
            })?;
        addr |= u32::from(octet) << (24 - i * 8);
    }

    Ok(IpNetwork::V4 { addr, prefix_len })
}

/// Parse an IPv6 CIDR string like `"2001:db8::/32"` or `"::1"`.
fn parse_cidr_v6(s: &str) -> Result<IpNetwork, ConfigError> {
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, prefix)) => {
            let len = prefix.parse::<u8>().map_err(|_| ConfigError::InvalidCidr {
                value: s.to_string(),
                reason: format!("invalid prefix length: '{prefix}'"),
            })?;
            if len > 128 {
                return Err(ConfigError::InvalidCidr {
                    value: s.to_string(),
                    reason: format!("prefix length {len} must be 0-128"),
                });
            }
            (ip, len)
        }
        None => (s, 128),
    };

    let ipv6_addr: std::net::Ipv6Addr = ip_str.parse().map_err(|e| ConfigError::InvalidCidr {
        value: s.to_string(),
        reason: format!("invalid IPv6 address: {e}"),
    })?;

    Ok(IpNetwork::V6 {
        addr: ipv6_addr.octets(),
        prefix_len,
    })
}

/// Reject a file that is world-readable (Unix only).
///
/// Security best practice: config files containing secrets (API keys,
/// auth headers, TLS keys) should be readable only by the owner
/// and group (mode 0640 or stricter).
#[cfg(unix)]
pub(super) fn reject_if_world_readable(path: &Path, label: &str) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(path) {
        let mode = metadata.permissions().mode();
        if mode & 0o004 != 0 {
            return Err(ConfigError::Exposed {
                label: label.to_string(),
                path: path.display().to_string(),
                mode: mode & 0o7777,
            });
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn reject_if_world_readable(_path: &Path, _label: &str) -> Result<(), ConfigError> {
    Ok(())
}

/// Allowed parent directories for TLS/JWT key file paths.
///
/// Prevents path traversal attacks where an attacker controlling the config
/// could point `cert_path`/`key_path` at sensitive system files.
const ALLOWED_KEY_PREFIXES: &[&str] = &[
    "/etc/ebpfsentinel/",
    "/etc/ssl/",
    "/etc/tls/",
    "/etc/pki/",
    "/var/lib/ebpfsentinel/",
    "/run/secrets/",
    "/tmp/",
];

/// Validate that a key/cert file path is under an allowed directory.
pub(super) fn validate_key_path(path: &str, field: &str) -> Result<(), ConfigError> {
    use std::path::{Component, Path};

    // Reject any `..` component first: a textual `starts_with` check alone is
    // bypassable by traversal - `/etc/ebpfsentinel/../../root/.ssh/id_rsa`
    // starts with an allowed prefix yet resolves outside it.
    if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ConfigError::Validation {
            field: field.to_string(),
            message: format!("path '{path}' must not contain '..' components"),
        });
    }

    if ALLOWED_KEY_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return Ok(());
    }

    Err(ConfigError::Validation {
        field: field.to_string(),
        message: format!(
            "path '{path}' is not under an allowed directory - \
             accepted prefixes: /etc/ebpfsentinel/, /etc/ssl/, /etc/tls/, \
             /etc/pki/, /var/lib/ebpfsentinel/, /run/secrets/, /tmp/"
        ),
    })
}

/// Enforce a maximum count on a config collection.
pub(super) fn check_limit(field: &str, count: usize, max: usize) -> Result<(), ConfigError> {
    if count > max {
        return Err(ConfigError::Validation {
            field: field.to_string(),
            message: format!("count {count} exceeds maximum {max}"),
        });
    }
    Ok(())
}

/// Validate a content regex with the same limits, against the byte engine
/// the detection path runs it on.
///
/// The two engines do not accept the same patterns: one that can match
/// bytes which are not valid UTF-8, such as `(?-u)\xC0`, is legal here and
/// refused by the text engine, so a content pattern has to be checked
/// against the engine that will actually run it.
pub(super) fn validate_bytes_regex(pattern: &str, field: &str) -> Result<(), ConfigError> {
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|e| ConfigError::Validation {
            field: field.to_string(),
            message: format!("invalid regex: {e}"),
        })?;
    Ok(())
}

/// Validate a regex pattern with size and nesting limits.
pub(super) fn validate_regex(pattern: &str, field: &str) -> Result<(), ConfigError> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|e| ConfigError::Validation {
            field: field.to_string(),
            message: format!("invalid regex: {e}"),
        })?;
    Ok(())
}

/// Parse a domain mode string to the domain enum.
///
/// The vocabulary itself is the domain's, because a per-feed override reads it
/// too and a second copy here would be a second answer to the same word.
pub fn parse_domain_mode(s: &str) -> Result<DomainMode, ConfigError> {
    DomainMode::parse(s).ok_or_else(|| ConfigError::InvalidValue {
        field: "mode".to_string(),
        value: s.to_string(),
        expected: "alert, block".to_string(),
    })
}

pub(super) fn parse_action(s: &str) -> Result<FirewallAction, ()> {
    match s.to_lowercase().as_str() {
        "allow" | "pass" => Ok(FirewallAction::Allow),
        "deny" | "drop" | "block" => Ok(FirewallAction::Deny),
        "log" => Ok(FirewallAction::Log),
        "reject" | "reset" => Ok(FirewallAction::Reject),
        _ => Err(()),
    }
}

pub(super) fn parse_protocol(s: &str) -> Result<Protocol, ()> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "any" | "*" => Ok(Protocol::Any),
        _ => Err(()),
    }
}

/// Parse a conntrack state string to the domain `ConnState` for firewall rules.
pub(super) fn parse_ct_state(s: &str) -> Result<domain::firewall::entity::ConnState, ()> {
    match s.to_lowercase().as_str() {
        "new" => Ok(domain::firewall::entity::ConnState::New),
        "established" => Ok(domain::firewall::entity::ConnState::Established),
        "related" => Ok(domain::firewall::entity::ConnState::Related),
        "invalid" => Ok(domain::firewall::entity::ConnState::Invalid),
        _ => Err(()),
    }
}

pub(super) fn parse_severity(s: &str) -> Result<Severity, ()> {
    match s.to_lowercase().as_str() {
        "low" | "info" => Ok(Severity::Low),
        "medium" | "warning" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" | "crit" => Ok(Severity::Critical),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Error codes ───────────────────────────────────────────────

    fn code_of(yaml: &str) -> &'static str {
        super::super::AgentConfig::from_yaml(yaml)
            .expect_err("the document is refused")
            .code()
            .as_str()
    }

    #[test]
    fn each_kind_of_refused_document_carries_its_code() {
        assert_eq!(code_of("agent: {\n  interfaces: [eth0"), "CFG-003");
        assert_eq!(code_of("agent:\n  no_such_key: 1\n"), "CFG-004");
        assert_eq!(code_of("agent:\n  interfaces: 7\n"), "CFG-005");
        assert_eq!(code_of("agent:\n  log_level: loudest\n"), "CFG-006");
    }

    #[test]
    fn a_validation_and_an_exposed_file_carry_their_codes() {
        let invalid = ConfigError::Validation {
            field: "firewall.rules".to_owned(),
            message: "too many".to_owned(),
        };
        assert_eq!(invalid.code().as_str(), "CFG-006");
        let exposed = ConfigError::Exposed {
            label: "config file".to_owned(),
            path: "/etc/ebpfsentinel/config.yaml".to_owned(),
            mode: 0o644,
        };
        assert_eq!(exposed.code().as_str(), "CFG-002");
        assert!(exposed.to_string().contains("mode 0644"));
        let unreadable = ConfigError::Io(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(unreadable.code().as_str(), "CFG-001");
    }

    // ── CIDR parsing ──────────────────────────────────────────────

    #[test]
    fn parse_cidr_with_prefix() {
        let cidr = parse_cidr("192.168.1.0/24").unwrap();
        assert!(matches!(
            cidr,
            IpNetwork::V4 {
                addr: 0xC0A8_0100,
                prefix_len: 24
            }
        ));
    }

    #[test]
    fn parse_cidr_single_host() {
        let cidr = parse_cidr("10.0.0.1").unwrap();
        assert!(matches!(
            cidr,
            IpNetwork::V4 {
                addr: 0x0A00_0001,
                prefix_len: 32
            }
        ));
    }

    #[test]
    fn parse_cidr_zero() {
        let cidr = parse_cidr("0.0.0.0/0").unwrap();
        assert!(matches!(
            cidr,
            IpNetwork::V4 {
                addr: 0,
                prefix_len: 0
            }
        ));
    }

    #[test]
    fn parse_cidr_invalid_prefix() {
        assert!(parse_cidr("10.0.0.0/33").is_err());
    }

    #[test]
    fn parse_cidr_invalid_octets() {
        assert!(parse_cidr("10.0.0").is_err());
        assert!(parse_cidr("10.0.0.0.0/24").is_err());
        assert!(parse_cidr("256.0.0.0/24").is_err());
    }

    #[test]
    fn parse_cidr_invalid_format() {
        assert!(parse_cidr("not-an-ip").is_err());
    }

    // ── IPv6 CIDR parsing ──────────────────────────────────────────

    #[test]
    fn parse_cidr_v6_loopback() {
        let cidr = parse_cidr("::1").unwrap();
        match cidr {
            IpNetwork::V6 { addr, prefix_len } => {
                assert_eq!(prefix_len, 128);
                // ::1 = all zeros except last byte = 1
                let mut expected = [0u8; 16];
                expected[15] = 1;
                assert_eq!(addr, expected);
            }
            IpNetwork::V4 { .. } => panic!("expected V6"),
        }
    }

    #[test]
    fn parse_cidr_v6_with_prefix() {
        let cidr = parse_cidr("2001:db8::/32").unwrap();
        match cidr {
            IpNetwork::V6 { addr, prefix_len } => {
                assert_eq!(prefix_len, 32);
                assert_eq!(addr[0], 0x20);
                assert_eq!(addr[1], 0x01);
                assert_eq!(addr[2], 0x0d);
                assert_eq!(addr[3], 0xb8);
                // remaining bytes should be zero
                assert_eq!(&addr[4..], &[0u8; 12]);
            }
            IpNetwork::V4 { .. } => panic!("expected V6"),
        }
    }

    #[test]
    fn parse_cidr_v6_link_local() {
        let cidr = parse_cidr("fe80::1/64").unwrap();
        match cidr {
            IpNetwork::V6 { addr, prefix_len } => {
                assert_eq!(prefix_len, 64);
                assert_eq!(addr[0], 0xfe);
                assert_eq!(addr[1], 0x80);
                assert_eq!(addr[15], 1);
            }
            IpNetwork::V4 { .. } => panic!("expected V6"),
        }
    }

    #[test]
    fn parse_cidr_v6_invalid_prefix() {
        assert!(parse_cidr("::1/129").is_err());
    }

    #[test]
    fn parse_cidr_v6_invalid_address() {
        assert!(parse_cidr("not::a::valid::ipv6::too::many::colons::here").is_err());
    }

    // ── Action / Protocol parsing ─────────────────────────────────

    #[test]
    fn parse_action_variants() {
        assert_eq!(parse_action("allow").unwrap(), FirewallAction::Allow);
        assert_eq!(parse_action("pass").unwrap(), FirewallAction::Allow);
        assert_eq!(parse_action("deny").unwrap(), FirewallAction::Deny);
        assert_eq!(parse_action("drop").unwrap(), FirewallAction::Deny);
        assert_eq!(parse_action("block").unwrap(), FirewallAction::Deny);
        assert_eq!(parse_action("log").unwrap(), FirewallAction::Log);
        assert_eq!(parse_action("reject").unwrap(), FirewallAction::Reject);
        assert_eq!(parse_action("reset").unwrap(), FirewallAction::Reject);
        assert_eq!(parse_action("REJECT").unwrap(), FirewallAction::Reject);
        assert_eq!(parse_action("ALLOW").unwrap(), FirewallAction::Allow);
        assert!(parse_action("invalid").is_err());
    }

    #[test]
    fn parse_protocol_variants() {
        assert_eq!(parse_protocol("tcp").unwrap(), Protocol::Tcp);
        assert_eq!(parse_protocol("udp").unwrap(), Protocol::Udp);
        assert_eq!(parse_protocol("icmp").unwrap(), Protocol::Icmp);
        assert_eq!(parse_protocol("any").unwrap(), Protocol::Any);
        assert_eq!(parse_protocol("*").unwrap(), Protocol::Any);
        assert_eq!(parse_protocol("TCP").unwrap(), Protocol::Tcp);
        assert!(parse_protocol("invalid").is_err());
    }

    // ── DomainMode parsing ───────────────────────────────────────

    #[test]
    fn parse_domain_mode_alert() {
        assert_eq!(parse_domain_mode("alert").unwrap(), DomainMode::Alert);
        assert_eq!(parse_domain_mode("monitor").unwrap(), DomainMode::Alert);
        assert_eq!(parse_domain_mode("observe").unwrap(), DomainMode::Alert);
        assert_eq!(parse_domain_mode("ALERT").unwrap(), DomainMode::Alert);
    }

    #[test]
    fn parse_domain_mode_block() {
        assert_eq!(parse_domain_mode("block").unwrap(), DomainMode::Block);
        assert_eq!(parse_domain_mode("enforce").unwrap(), DomainMode::Block);
        assert_eq!(parse_domain_mode("BLOCK").unwrap(), DomainMode::Block);
    }

    #[test]
    fn parse_domain_mode_invalid() {
        assert!(parse_domain_mode("invalid").is_err());
    }

    // ── Key-path allowlist ────────────────────────────────────────

    #[test]
    fn validate_key_path_accepts_allowed_dirs() {
        assert!(validate_key_path("/etc/ebpfsentinel/tls.key", "key").is_ok());
        assert!(validate_key_path("/run/secrets/jwt.pem", "key").is_ok());
    }

    #[test]
    fn validate_key_path_rejects_outside_allowlist() {
        assert!(validate_key_path("/root/.ssh/id_rsa", "key").is_err());
        // Sibling-prefix confusion is blocked by the trailing slash.
        assert!(validate_key_path("/etc/sslzzz/evil.key", "key").is_err());
    }

    #[test]
    fn validate_key_path_rejects_dotdot_traversal() {
        // Textually starts with an allowed prefix but escapes it via `..`.
        assert!(validate_key_path("/etc/ebpfsentinel/../../root/.ssh/id_rsa", "key").is_err());
        assert!(validate_key_path("/run/secrets/../../etc/shadow", "key").is_err());
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            /// Arbitrary strings must never panic - only Ok or Err.
            #[test]
            fn cidr_parser_never_panics(s in ".*") {
                let _ = parse_cidr(&s);
            }

            /// Valid IPv4 CIDR always parses successfully.
            #[test]
            fn cidr_v4_valid_round_trip(
                a in 0u8..=255,
                b in 0u8..=255,
                c in 0u8..=255,
                d in 0u8..=255,
                prefix in 0u8..=32,
            ) {
                let input = format!("{a}.{b}.{c}.{d}/{prefix}");
                let result = parse_cidr(&input);
                prop_assert!(result.is_ok(), "failed to parse valid CIDR: {input}");
                if let Ok(IpNetwork::V4 { addr, prefix_len }) = result {
                    prop_assert_eq!(prefix_len, prefix);
                    let expected = u32::from_be_bytes([a, b, c, d]);
                    prop_assert_eq!(addr, expected);
                }
            }

            /// Valid IPv4 host (no prefix) always parses with /32.
            #[test]
            fn cidr_v4_host_round_trip(
                a in 0u8..=255,
                b in 0u8..=255,
                c in 0u8..=255,
                d in 0u8..=255,
            ) {
                let input = format!("{a}.{b}.{c}.{d}");
                let result = parse_cidr(&input);
                prop_assert!(result.is_ok());
                if let Ok(IpNetwork::V4 { prefix_len, .. }) = result {
                    prop_assert_eq!(prefix_len, 32);
                }
            }

            /// Valid IPv6 CIDR always parses successfully.
            #[test]
            fn cidr_v6_valid_round_trip(prefix in 0u8..=128) {
                let input = format!("2001:db8::1/{prefix}");
                let result = parse_cidr(&input);
                prop_assert!(result.is_ok(), "failed to parse valid IPv6 CIDR: {input}");
                if let Ok(IpNetwork::V6 { prefix_len, .. }) = result {
                    prop_assert_eq!(prefix_len, prefix);
                }
            }

            /// Invalid prefix lengths are rejected.
            #[test]
            fn cidr_v4_rejects_large_prefix(prefix in 33u8..=255) {
                let input = format!("10.0.0.0/{prefix}");
                prop_assert!(parse_cidr(&input).is_err());
            }

            #[test]
            fn cidr_v6_rejects_large_prefix(prefix in 129u8..=255) {
                let input = format!("::1/{prefix}");
                prop_assert!(parse_cidr(&input).is_err());
            }
        }
    }
}
