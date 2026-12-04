//! Where a firewall rule came from, and what a configuration reload does
//! with it.
//!
//! The configuration file is what a restart reads. A rule written through the
//! API is not in it, so a reload that installed the file's rules alone would
//! take every such rule away without a word. A reload therefore replaces the
//! rules the file gave and keeps the ones the API gave; a restart, which reads
//! the file and nothing else, starts without them.
//!
//! When the file names a rule the API wrote, by the same identifier, the
//! file's rule is installed and the API's is dropped: the file is what the
//! next restart will run, so the reload lands where a restart would.

use crate::common::entity::RuleId;

use super::entity::FirewallRule;

/// Who gave the agent a firewall rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuleOrigin {
    /// The configuration file: a reload replaces it with what the file says
    /// now, and a restart reads it again.
    #[default]
    Config,
    /// The API: a reload keeps it, a restart does not.
    Api,
}

impl RuleOrigin {
    /// The name the API answers with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Api => "api",
        }
    }
}

/// The rule set a reload installs, and what became of the rules the API
/// had written.
#[derive(Debug, Clone)]
pub struct ReloadedRules {
    /// The file's rules followed by the API rules kept beside them.
    pub rules: Vec<FirewallRule>,
    /// The API rules kept, which keep their origin.
    pub kept: Vec<RuleId>,
    /// The API rules dropped because the file now names a rule with the same
    /// identifier; the file's rule is the one installed.
    pub superseded: Vec<RuleId>,
}

/// Merge the rules a reload read from the file with the rules the API wrote.
///
/// Every rule from `config` is installed. A rule from `api` is kept unless a
/// rule in `config` carries its identifier, in which case it is reported as
/// superseded and the file's rule stands alone.
pub fn merge_on_reload(config: Vec<FirewallRule>, api: Vec<FirewallRule>) -> ReloadedRules {
    let mut kept = Vec::new();
    let mut superseded = Vec::new();
    let mut rules = config;
    let from_file = rules.len();
    for rule in api {
        if rules[..from_file].iter().any(|r| r.id == rule.id) {
            superseded.push(rule.id);
        } else {
            kept.push(rule.id.clone());
            rules.push(rule);
        }
    }
    ReloadedRules {
        rules,
        kept,
        superseded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::entity::Protocol;
    use crate::firewall::entity::{FirewallAction, RuleMode, Scope};

    fn rule(id: &str, priority: u32, action: FirewallAction) -> FirewallRule {
        FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId(id.to_string()),
            priority,
            action,
            protocol: Protocol::Any,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: Scope::Global,
            enabled: true,
            vlan_id: None,
            src_alias: None,
            dst_alias: None,
            src_port_alias: None,
            dst_port_alias: None,
            src_mac_alias: None,
            dst_mac_alias: None,
            ct_states: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            negate_src: false,
            negate_dst: false,
            dscp_match: None,
            dscp_mark: None,
            max_states: None,
            src_mac: None,
            dst_mac: None,
            schedule: None,
            system: false,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            description: None,
        }
    }

    fn ids(rules: &[FirewallRule]) -> Vec<&str> {
        rules.iter().map(|r| r.id.0.as_str()).collect()
    }

    #[test]
    fn a_rule_is_from_the_file_unless_said_otherwise() {
        assert_eq!(RuleOrigin::default(), RuleOrigin::Config);
        assert_eq!(RuleOrigin::Config.as_str(), "config");
        assert_eq!(RuleOrigin::Api.as_str(), "api");
    }

    #[test]
    fn a_reload_installs_the_file_and_keeps_what_the_api_wrote() {
        let merged = merge_on_reload(
            vec![rule("file-a", 10, FirewallAction::Allow)],
            vec![rule("api-a", 20, FirewallAction::Deny)],
        );
        assert_eq!(ids(&merged.rules), ["file-a", "api-a"]);
        assert_eq!(merged.kept, [RuleId("api-a".to_string())]);
        assert!(merged.superseded.is_empty());
    }

    #[test]
    fn the_file_wins_when_both_name_the_same_rule() {
        let merged = merge_on_reload(
            vec![rule("shared", 10, FirewallAction::Allow)],
            vec![
                rule("shared", 99, FirewallAction::Deny),
                rule("api-only", 20, FirewallAction::Deny),
            ],
        );
        assert_eq!(ids(&merged.rules), ["shared", "api-only"]);
        assert_eq!(merged.rules[0].action, FirewallAction::Allow);
        assert_eq!(merged.rules[0].priority, 10);
        assert_eq!(merged.kept, [RuleId("api-only".to_string())]);
        assert_eq!(merged.superseded, [RuleId("shared".to_string())]);
    }

    #[test]
    fn an_empty_file_leaves_only_the_api_rules() {
        let merged = merge_on_reload(Vec::new(), vec![rule("api-a", 20, FirewallAction::Deny)]);
        assert_eq!(ids(&merged.rules), ["api-a"]);
    }

    #[test]
    fn no_api_rule_is_the_file_alone() {
        let merged = merge_on_reload(
            vec![
                rule("file-a", 10, FirewallAction::Allow),
                rule("file-b", 20, FirewallAction::Deny),
            ],
            Vec::new(),
        );
        assert_eq!(ids(&merged.rules), ["file-a", "file-b"]);
        assert!(merged.kept.is_empty());
        assert!(merged.superseded.is_empty());
    }
}
