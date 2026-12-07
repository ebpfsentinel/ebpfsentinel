//! The L7 rules the classifier judges on a connection's first segment.
//!
//! The classifier holds an ordered list of at most [`EDGE_MAX_RULES`] rules
//! and walks it first match, as [`super::engine::L7Engine`] walks the whole
//! rule set. Compiling keeps one promise: the kernel refuses a subset of what
//! the agent refuses, never more. So the list is the head of the rule set in
//! priority order, cut at the first rule the kernel cannot judge the way the
//! agent does; everything below the cut is judged after the request only.
//!
//! A rule of a protocol the reader never reads (anything but HTTP/1.x and
//! TLS) cannot match a segment the reader judged, so it is left out without
//! cutting the list. A refusing rule may compile to a narrower match than the
//! agent's (a path pattern as a prefix, a host substring as a tail before the
//! port): a request it misses goes on down the list or to the agent. An
//! allowing or logging rule compiles only to exactly the agent's match, since
//! a narrower one would let a refusal below it fire where the agent allows.

use ebpf_common::l7edge::{
    EDGE_ACTION_ALLOW, EDGE_ACTION_DENY, EDGE_ACTION_LOG, EDGE_FIELD, EDGE_MAX_RULES, EDGE_METHOD,
    EDGE_PROTO_HTTP, EDGE_PROTO_TLS, EdgeRule, HOST_ANY, HOST_EXACT, HOST_PREFIX, HOST_SUFFIX,
    HOST_TAIL,
};
use serde::{Deserialize, Serialize};

use crate::common::entity::RuleId;
use crate::firewall::entity::{FirewallAction, IpCidr, PortRange};

use super::domain_matcher::{DomainMatcher, DomainShape};
use super::entity::{L7Matcher, L7Rule};

/// Where a rule's refusal can happen first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcedAt {
    /// The classifier judges the rule on the first segment and refuses a
    /// match before the server receives it.
    BeforeServer,
    /// The agent judges the rule once the request is captured; a refusal
    /// stops the rest of the connection.
    AfterRequest,
}

impl EnforcedAt {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeServer => "before_server",
            Self::AfterRequest => "after_request",
        }
    }
}

/// The compiled list and where each rule of the set is enforced.
#[derive(Clone, Default)]
pub struct EdgePlan {
    /// The kernel's list, in priority order.
    pub rules: Vec<EdgeRule>,
    /// The rules the list holds, by id.
    pub before_server: Vec<RuleId>,
}

impl EdgePlan {
    /// Where the rule `id` is enforced first.
    pub fn enforced_at(&self, id: &RuleId) -> EnforcedAt {
        if self.before_server.contains(id) {
            EnforcedAt::BeforeServer
        } else {
            EnforcedAt::AfterRequest
        }
    }
}

impl std::fmt::Debug for EdgePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgePlan")
            .field("before_server", &self.before_server)
            .finish_non_exhaustive()
    }
}

/// FNV-1a over the rule id: a stable 32-bit name for the rule in a kernel
/// table, where a string does not fit.
pub fn rule_hash(rule_id: &str) -> u32 {
    rule_id.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

/// What one rule becomes in the list.
enum Compiled {
    /// Judged in the kernel.
    Rule(Box<EdgeRule>),
    /// Never matches a segment the reader judged: left out, the list goes on.
    Skip,
    /// The kernel cannot judge it as the agent does: the list ends here.
    Stop,
}

/// Compile `rules` (any order; sorted by priority as the engine sorts them)
/// into the classifier's list.
pub fn compile(rules: &[L7Rule]) -> EdgePlan {
    let mut ordered: Vec<&L7Rule> = rules.iter().filter(|r| r.enabled).collect();
    ordered.sort_by_key(|r| r.priority);
    let mut plan = EdgePlan::default();
    for rule in ordered {
        match compile_rule(rule) {
            Compiled::Skip => {}
            Compiled::Stop => break,
            Compiled::Rule(edge) => {
                if plan.rules.len() >= EDGE_MAX_RULES as usize {
                    break;
                }
                plan.rules.push(*edge);
                plan.before_server.push(rule.id.clone());
            }
        }
    }
    plan
}

fn compile_rule(rule: &L7Rule) -> Compiled {
    let (kind, method, path, host) = match &rule.matcher {
        L7Matcher::Http {
            method,
            path_pattern,
            host_pattern,
            content_type,
        } => {
            if content_type.is_some() {
                return Compiled::Stop;
            }
            (
                EDGE_PROTO_HTTP,
                method.as_deref(),
                path_pattern.as_deref(),
                host_pattern.as_ref(),
            )
        }
        L7Matcher::Tls { sni_pattern } => (EDGE_PROTO_TLS, None, None, sni_pattern.as_ref()),
        _ => return Compiled::Skip,
    };
    if rule.src_ip_alias.is_some()
        || rule.dst_ip_alias.is_some()
        || rule.dst_port_alias.is_some()
        || rule.src_country_codes.is_some()
        || rule.dst_country_codes.is_some()
    {
        return Compiled::Stop;
    }
    let (action, exact_only) = match rule.action {
        FirewallAction::Deny | FirewallAction::Reject => (EDGE_ACTION_DENY, false),
        FirewallAction::Allow => (EDGE_ACTION_ALLOW, true),
        FirewallAction::Log => (EDGE_ACTION_LOG, true),
    };
    let mut edge = EdgeRule::any(kind, action, rule_hash(&rule.id.0));
    if let Some(range) = rule.dst_port {
        let PortRange { start, end } = range;
        edge.port_lo = start;
        edge.port_hi = end;
    }
    if let Some(net) = rule.src_ip {
        (edge.src_family, edge.src_addr, edge.src_prefix) = network(net);
    }
    if let Some(net) = rule.dst_ip {
        (edge.dst_family, edge.dst_addr, edge.dst_prefix) = network(net);
    }
    if let Some(method) = method {
        // An empty method matches nothing in the agent, any method here.
        if method.is_empty() || !fill(&mut edge.method, method, EDGE_METHOD) {
            return Compiled::Stop;
        }
        edge.method_len = method.len() as u8;
    }
    // An empty path pattern is a substring of every path: no constraint.
    if let Some(path) = path.filter(|p| !p.is_empty()) {
        if exact_only || !fill(&mut edge.path, path, EDGE_FIELD) {
            return Compiled::Stop;
        }
        edge.path_len = path.len() as u8;
    }
    if let Some(host) = host
        && !compile_host(&mut edge, host, exact_only)
    {
        return Compiled::Stop;
    }
    Compiled::Rule(Box::new(edge))
}

/// Store the host pattern; `false` when the kernel cannot hold it, or holds
/// only a narrower match and the rule needs the exact one.
fn compile_host(edge: &mut EdgeRule, host: &DomainMatcher, exact_only: bool) -> bool {
    let (mode, text) = match host.shape() {
        DomainShape::Exact(name) => (HOST_EXACT, name.to_string()),
        DomainShape::Under(suffix) => (HOST_SUFFIX, format!(".{suffix}")),
        DomainShape::Starting(prefix) => (HOST_PREFIX, format!("{prefix}.")),
        DomainShape::Contains(needle) if !exact_only && !needle.is_empty() => {
            (HOST_TAIL, needle.to_string())
        }
        DomainShape::Contains(_) | DomainShape::Regex => return false,
    };
    if !fill(&mut edge.host, &text, EDGE_FIELD) {
        return false;
    }
    edge.host_mode = mode;
    edge.host_len = text.len() as u8;
    debug_assert_ne!(edge.host_mode, HOST_ANY);
    true
}

/// Copy `text` lowercased into `field`; `false` when it is not ASCII or does
/// not fit in `max` bytes.
fn fill<const N: usize>(field: &mut [u8; N], text: &str, max: usize) -> bool {
    if !text.is_ascii() || text.len() > max.min(N) {
        return false;
    }
    for (slot, byte) in field.iter_mut().zip(text.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    true
}

/// A network in the classifier's layout: an IPv4 address in the first word,
/// every word in host order.
fn network(net: IpCidr) -> (u8, [u32; 4], u8) {
    match net {
        IpCidr::V4 { addr, prefix_len } => (4, [addr, 0, 0, 0], prefix_len),
        IpCidr::V6 { addr, prefix_len } => (6, IpCidr::v6_addr_to_u32x4(&addr), prefix_len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::entity::IpNetwork;

    fn rule(id: &str, priority: u32, action: FirewallAction, matcher: L7Matcher) -> L7Rule {
        L7Rule {
            id: RuleId(id.to_string()),
            priority,
            action,
            matcher,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            src_ip_alias: None,
            dst_ip_alias: None,
            dst_port_alias: None,
            src_country_codes: None,
            dst_country_codes: None,
            enabled: true,
        }
    }

    fn http(method: Option<&str>, path: Option<&str>, host: Option<&str>) -> L7Matcher {
        L7Matcher::Http {
            method: method.map(str::to_string),
            path_pattern: path.map(str::to_string),
            host_pattern: host.map(|h| DomainMatcher::new(h).unwrap()),
            content_type: None,
        }
    }

    fn tls(sni: &str) -> L7Matcher {
        L7Matcher::Tls {
            sni_pattern: Some(DomainMatcher::new(sni).unwrap()),
        }
    }

    #[test]
    fn the_rule_hash_is_fnv1a() {
        assert_eq!(rule_hash(""), 0x811c_9dc5);
        assert_eq!(rule_hash("a"), 0xe40c_292c);
        assert_eq!(rule_hash("foobar"), 0xbf9c_f968);
    }

    #[test]
    fn a_deny_compiles_its_fields_lowercased() {
        let mut r = rule(
            "deny-admin",
            10,
            FirewallAction::Deny,
            http(Some("POST"), Some("/Admin"), Some("Api.Example.com")),
        );
        r.dst_port = Some(PortRange {
            start: 80,
            end: 8080,
        });
        r.src_ip = Some(IpNetwork::V4 {
            addr: 0x0a00_0000,
            prefix_len: 8,
        });
        let plan = compile(&[r]);
        assert_eq!(plan.rules.len(), 1);
        let e = &plan.rules[0];
        assert_eq!(e.kind, EDGE_PROTO_HTTP);
        assert_eq!(e.action, EDGE_ACTION_DENY);
        assert_eq!(e.rule_hash, rule_hash("deny-admin"));
        assert_eq!(&e.method[..usize::from(e.method_len)], b"post");
        assert_eq!(&e.path[..usize::from(e.path_len)], b"/admin");
        assert_eq!(e.host_mode, HOST_TAIL);
        assert_eq!(&e.host[..usize::from(e.host_len)], b"api.example.com");
        assert_eq!((e.port_lo, e.port_hi), (80, 8080));
        assert_eq!(
            (e.src_family, e.src_addr[0], e.src_prefix),
            (4, 0x0a00_0000, 8)
        );
        assert_eq!(e.dst_family, 0);
        assert_eq!(
            plan.enforced_at(&RuleId("deny-admin".into())),
            EnforcedAt::BeforeServer
        );
    }

    #[test]
    fn host_shapes_map_to_their_kernel_modes() {
        for (pattern, mode, text) in [
            ("*.example.com", HOST_SUFFIX, &b".example.com"[..]),
            ("example.*", HOST_PREFIX, b"example."),
            ("example", HOST_TAIL, b"example"),
        ] {
            let plan = compile(&[rule("r", 1, FirewallAction::Reject, tls(pattern))]);
            let e = &plan.rules[0];
            assert_eq!(e.kind, EDGE_PROTO_TLS);
            assert_eq!(e.host_mode, mode, "{pattern}");
            assert_eq!(&e.host[..usize::from(e.host_len)], text, "{pattern}");
        }
        let exact = L7Matcher::Tls {
            sni_pattern: Some(DomainMatcher::exact("Example.com").unwrap()),
        };
        let plan = compile(&[rule("r", 1, FirewallAction::Allow, exact)]);
        assert_eq!(plan.rules[0].host_mode, HOST_EXACT);
    }

    #[test]
    fn a_rule_the_kernel_cannot_judge_ends_the_list() {
        let mut aliased = rule("aliased", 2, FirewallAction::Deny, http(None, None, None));
        aliased.dst_ip_alias = Some("servers".into());
        let plan = compile(&[
            rule(
                "first",
                1,
                FirewallAction::Deny,
                http(Some("GET"), None, None),
            ),
            aliased,
            rule(
                "below",
                3,
                FirewallAction::Deny,
                http(Some("PUT"), None, None),
            ),
        ]);
        assert_eq!(plan.before_server, vec![RuleId("first".into())]);
        assert_eq!(
            plan.enforced_at(&RuleId("below".into())),
            EnforcedAt::AfterRequest
        );
    }

    #[test]
    fn what_ends_the_list() {
        let mut regex = rule("x", 1, FirewallAction::Deny, tls("~^ads\\."));
        let stops = |r: L7Rule| compile(&[r]).rules.is_empty();
        assert!(stops(regex.clone()));
        regex.matcher = L7Matcher::Http {
            method: None,
            path_pattern: None,
            host_pattern: None,
            content_type: Some("json".into()),
        };
        assert!(stops(regex.clone()));
        for matcher in [
            http(Some(""), None, None),
            http(Some("AVERYLONGMETHODNAME"), None, None),
            http(None, Some(&"/a".repeat(65)), None),
            http(None, Some("/caf\u{e9}"), None),
        ] {
            assert!(stops(rule("x", 1, FirewallAction::Deny, matcher)));
        }
        let mut geo = rule("x", 1, FirewallAction::Deny, http(None, None, None));
        geo.src_country_codes = Some(vec!["KP".into()]);
        assert!(stops(geo));
    }

    #[test]
    fn an_allow_or_log_compiles_only_to_the_agents_exact_match() {
        for action in [FirewallAction::Allow, FirewallAction::Log] {
            let stops = |m: L7Matcher| compile(&[rule("x", 1, action, m)]).rules.is_empty();
            assert!(stops(http(None, Some("/admin"), None)));
            assert!(stops(tls("example")));
            assert!(!stops(tls("*.example.com")));
            assert!(!stops(tls("example.*")));
            assert!(!stops(http(Some("GET"), Some(""), None)));
        }
    }

    #[test]
    fn another_protocol_and_a_disabled_rule_are_left_out_without_ending_the_list() {
        let mut disabled = rule(
            "off",
            2,
            FirewallAction::Deny,
            http(None, Some("/regex"), None),
        );
        disabled.enabled = false;
        disabled.matcher = tls("~x");
        let plan = compile(&[
            rule(
                "ssh",
                1,
                FirewallAction::Deny,
                L7Matcher::Ssh {
                    software_pattern: None,
                },
            ),
            disabled,
            rule(
                "deny",
                3,
                FirewallAction::Deny,
                http(None, Some("/a"), None),
            ),
        ]);
        assert_eq!(plan.before_server, vec![RuleId("deny".into())]);
    }

    #[test]
    fn the_list_is_in_priority_order_and_holds_at_most_its_capacity() {
        let rules: Vec<L7Rule> = (0..100u32)
            .rev()
            .map(|i| {
                rule(
                    &format!("r{i}"),
                    i + 1,
                    FirewallAction::Deny,
                    http(None, Some("/x"), None),
                )
            })
            .collect();
        let plan = compile(&rules);
        assert_eq!(plan.rules.len(), EDGE_MAX_RULES as usize);
        assert_eq!(plan.before_server[0], RuleId("r0".into()));
        assert_eq!(
            plan.enforced_at(&RuleId("r64".into())),
            EnforcedAt::AfterRequest
        );
    }

    #[test]
    fn a_v6_network_keeps_its_words_in_host_order() {
        let mut r = rule("v6", 1, FirewallAction::Deny, http(None, None, None));
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[0xfd, 0, 0, 1]);
        r.dst_ip = Some(IpNetwork::V6 {
            addr,
            prefix_len: 32,
        });
        let e = &compile(&[r]).rules[0];
        assert_eq!(
            (e.dst_family, e.dst_addr[0], e.dst_prefix),
            (6, 0xfd00_0001, 32)
        );
    }
}
