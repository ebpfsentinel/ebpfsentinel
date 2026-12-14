//! Policy routing: traffic picked by source, zone, mark or DSCP leaves through
//! a named gateway or a named routing table instead of the elected default.
//!
//! The domain decides what the kernel should hold and nothing else: a policy
//! compiles into routing rules (`ip rule` lines) and, for a gateway action, a
//! default route in a table of its own. A gateway that its health check
//! declared down has its rules withdrawn, so the traffic falls back to the main
//! table, whose default route follows the failover election.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::entity::{GatewayId, GatewayState};
use super::error::RoutingError;

/// Most policies one agent holds.
pub const MAX_ROUTE_POLICIES: usize = 256;

/// First policy rule preference. Every policy rule sits in
/// `[RULE_PREF_BASE, RULE_PREF_BASE + MAX_POLICY_PRIORITY]`, after the
/// kernel's local rule (0) and before its main rule (32766); that range and
/// [`SPECIFIC_ROUTES_PREF`] are what the agent flushes before writing its own
/// again.
pub const RULE_PREF_BASE: u32 = 20_000;

/// Preference of the one rule written ahead of every policy while any is in
/// force: the main table consulted with its default route ignored
/// (`suppress_prefixlength 0`). A policy moves the traffic that would have
/// taken the default route; a connected subnet or a more specific route of
/// the main table still wins, so a selected source keeps reaching its own
/// neighbours.
pub const SPECIFIC_ROUTES_PREF: u32 = RULE_PREF_BASE - 1;

/// Highest priority a policy may carry; lower is consulted first.
pub const MAX_POLICY_PRIORITY: u32 = 9_999;

/// Table holding the default route of gateway `id` is `GATEWAY_TABLE_BASE + id`.
pub const GATEWAY_TABLE_BASE: u32 = 2_000;

/// Tables the kernel reserves (unspec, default, main, local): a policy naming
/// one would either do nothing or move traffic the agent does not own.
const RESERVED_TABLES: [u32; 4] = [0, 253, 254, 255];

/// An IPv4 prefix, `address/len`, with the host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Prefix {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Ipv4Prefix {
    /// Parse `a.b.c.d/n`, or a bare address as a `/32`.
    ///
    /// # Errors
    ///
    /// Returns a message naming what is wrong with the text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (
                addr,
                len.parse::<u8>()
                    .map_err(|_| format!("'{len}' is not a prefix length"))?,
            ),
            None => (text, 32),
        };
        if len > 32 {
            return Err(format!("/{len} is longer than an IPv4 address"));
        }
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| format!("'{addr}' is not an IPv4 address"))?;
        let mask = if len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(len))
        };
        Ok(Self {
            addr: Ipv4Addr::from(u32::from(addr) & mask),
            len,
        })
    }
}

impl std::fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// What a policy selects. At least one field is set; set fields all have to
/// hold for a packet to be selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMatch {
    /// Source prefix of the packet.
    pub source: Option<Ipv4Prefix>,
    /// Zone the packet arrived from, resolved to the zone's interfaces.
    pub zone: Option<String>,
    /// Firewall mark the packet carries (`fwmark`), set by whatever marks it.
    pub fwmark: Option<u32>,
    /// DSCP code point (0-63) of the packet.
    pub dscp: Option<u8>,
}

impl RouteMatch {
    fn is_empty(&self) -> bool {
        self.source.is_none() && self.zone.is_none() && self.fwmark.is_none() && self.dscp.is_none()
    }
}

/// Where selected traffic goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteAction {
    /// Out through this gateway while its health check holds; back to the
    /// elected default route while it is down.
    Gateway(GatewayId),
    /// Looked up in this routing table, which the operator maintains.
    Table(u32),
}

/// One routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub id: String,
    /// Lower is consulted first; the rule preference is
    /// `RULE_PREF_BASE + priority`.
    pub priority: u32,
    pub selector: RouteMatch,
    pub action: RouteAction,
    pub enabled: bool,
}

/// One routing rule the kernel should hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelRule {
    pub pref: u32,
    pub from: Option<Ipv4Prefix>,
    /// Incoming interface (`iif`), one rule per interface of a zone.
    pub iif: Option<String>,
    pub fwmark: Option<u32>,
    /// The `tos` selector: the DSCP shifted into the type-of-service byte.
    pub tos: Option<u8>,
    pub table: u32,
    /// Policy the rule was compiled from, for logs and the API.
    pub policy_id: String,
}

/// A default route in a gateway's own table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelRoute {
    pub table: u32,
    pub gateway_ip: String,
    pub interface: String,
}

/// What the kernel should hold for a set of policies, at one instant of the
/// gateways' health.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPlan {
    pub rules: Vec<KernelRule>,
    pub routes: Vec<KernelRoute>,
    /// Policies whose rules are withdrawn because their gateway is down or
    /// disabled: their traffic follows the elected default route.
    pub withdrawn: Vec<String>,
}

impl PolicyPlan {
    /// Whether the rule at [`SPECIFIC_ROUTES_PREF`] is written: only while a
    /// policy rule is, so an agent with no policy in force leaves the rule
    /// list as the kernel set it.
    #[must_use]
    pub fn keeps_specific_routes(&self) -> bool {
        !self.rules.is_empty()
    }
}

/// Check every policy against the gateways and zones it names.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidPolicy`] for the first policy that could
/// never be programmed.
pub fn validate_policies(
    policies: &[RoutePolicy],
    gateway_ids: &[GatewayId],
    zone_exists: &dyn Fn(&str) -> bool,
) -> Result<(), RoutingError> {
    if policies.len() > MAX_ROUTE_POLICIES {
        return Err(RoutingError::InvalidPolicy {
            id: String::new(),
            reason: format!("at most {MAX_ROUTE_POLICIES} policies"),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for policy in policies {
        let invalid = |reason: String| RoutingError::InvalidPolicy {
            id: policy.id.clone(),
            reason,
        };
        if policy.id.trim().is_empty() {
            return Err(invalid("a policy needs an id".into()));
        }
        if !seen.insert(policy.id.as_str()) {
            return Err(invalid("the id is already used".into()));
        }
        if policy.priority > MAX_POLICY_PRIORITY {
            return Err(invalid(format!(
                "priority {} is above {MAX_POLICY_PRIORITY}",
                policy.priority
            )));
        }
        if policy.selector.is_empty() {
            return Err(invalid(
                "a policy selects nothing without a source, zone, fwmark or dscp".into(),
            ));
        }
        if policy.selector.fwmark == Some(0) {
            return Err(invalid(
                "fwmark 0 is every unmarked packet: name a mark".into(),
            ));
        }
        if let Some(dscp) = policy.selector.dscp
            && dscp > 63
        {
            return Err(invalid(format!("dscp {dscp} is above 63")));
        }
        if let Some(zone) = &policy.selector.zone
            && !zone_exists(zone)
        {
            return Err(invalid(format!("zone '{zone}' is not defined")));
        }
        match policy.action {
            RouteAction::Gateway(id) if !gateway_ids.contains(&id) => {
                return Err(invalid(format!("gateway {id} is not defined")));
            }
            RouteAction::Table(table) if RESERVED_TABLES.contains(&table) => {
                return Err(invalid(format!("table {table} is reserved by the kernel")));
            }
            RouteAction::Table(table)
                if (GATEWAY_TABLE_BASE..=GATEWAY_TABLE_BASE + u32::from(u8::MAX))
                    .contains(&table) =>
            {
                return Err(invalid(format!(
                    "tables {GATEWAY_TABLE_BASE}-{} hold the gateways' routes: name the gateway",
                    GATEWAY_TABLE_BASE + u32::from(u8::MAX)
                )));
            }
            RouteAction::Gateway(_) | RouteAction::Table(_) => {}
        }
    }
    Ok(())
}

/// Compile the enabled policies into the rules and routes the kernel should
/// hold, given the gateways' current health and the zones' interfaces.
pub fn compile(
    policies: &[RoutePolicy],
    gateways: &[&GatewayState],
    zone_interfaces: &dyn Fn(&str) -> Vec<String>,
) -> PolicyPlan {
    let mut plan = PolicyPlan::default();
    let mut ordered: Vec<&RoutePolicy> = policies.iter().filter(|p| p.enabled).collect();
    ordered.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));
    for policy in ordered {
        let table = match policy.action {
            RouteAction::Table(table) => table,
            RouteAction::Gateway(id) => {
                let Some(state) = gateways.iter().find(|s| s.gateway.id == id) else {
                    plan.withdrawn.push(policy.id.clone());
                    continue;
                };
                if !state.is_usable() {
                    plan.withdrawn.push(policy.id.clone());
                    continue;
                }
                let table = GATEWAY_TABLE_BASE + u32::from(id);
                let route = KernelRoute {
                    table,
                    gateway_ip: state.gateway.gateway_ip.clone(),
                    interface: state.gateway.interface.clone(),
                };
                if !plan.routes.contains(&route) {
                    plan.routes.push(route);
                }
                table
            }
        };
        let base = KernelRule {
            pref: RULE_PREF_BASE + policy.priority,
            from: policy.selector.source,
            iif: None,
            fwmark: policy.selector.fwmark,
            tos: policy.selector.dscp.map(|d| d << 2),
            table,
            policy_id: policy.id.clone(),
        };
        match &policy.selector.zone {
            None => plan.rules.push(base),
            Some(zone) => {
                let interfaces = zone_interfaces(zone);
                if interfaces.is_empty() {
                    // A zone with no interface selects nothing: writing the
                    // rule without `iif` would select every interface.
                    plan.withdrawn.push(policy.id.clone());
                }
                for iface in interfaces {
                    plan.rules.push(KernelRule {
                        iif: Some(iface),
                        ..base.clone()
                    });
                }
            }
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::entity::{Gateway, GatewayStatus};

    #[test]
    fn specific_routes_are_kept_only_while_a_rule_is_in_force() {
        assert!(!PolicyPlan::default().keeps_specific_routes());
        let plan = PolicyPlan {
            rules: vec![KernelRule {
                pref: RULE_PREF_BASE,
                from: None,
                iif: Some("eth1".into()),
                fwmark: None,
                tos: None,
                table: 100,
                policy_id: "p".into(),
            }],
            ..PolicyPlan::default()
        };
        assert!(plan.keeps_specific_routes());
    }

    fn gateway(id: u8) -> GatewayState {
        GatewayState::new(Gateway {
            id,
            name: format!("wan{id}"),
            interface: format!("eth{id}"),
            gateway_ip: format!("10.0.{id}.1"),
            priority: u32::from(id),
            enabled: true,
            health_check: None,
        })
    }

    fn policy(id: &str, priority: u32, selector: RouteMatch, action: RouteAction) -> RoutePolicy {
        RoutePolicy {
            id: id.into(),
            priority,
            selector,
            action,
            enabled: true,
        }
    }

    fn by_source(prefix: &str) -> RouteMatch {
        RouteMatch {
            source: Some(Ipv4Prefix::parse(prefix).expect("prefix")),
            ..RouteMatch::default()
        }
    }

    fn zones(zone: &str) -> Vec<String> {
        match zone {
            "lan" => vec!["eth3".into(), "eth4".into()],
            _ => Vec::new(),
        }
    }

    #[test]
    fn a_prefix_drops_its_host_bits_and_a_bare_address_is_a_host() {
        assert_eq!(
            Ipv4Prefix::parse("10.1.2.3/24")
                .expect("prefix")
                .to_string(),
            "10.1.2.0/24"
        );
        assert_eq!(
            Ipv4Prefix::parse("10.1.2.3").expect("host").to_string(),
            "10.1.2.3/32"
        );
        assert!(Ipv4Prefix::parse("10.1.2.3/33").is_err());
        assert!(Ipv4Prefix::parse("fd00::/8").is_err());
    }

    #[test]
    fn a_policy_selecting_nothing_or_naming_what_does_not_exist_is_refused() {
        let ids = [1u8];
        let known = |z: &str| z == "lan";
        let empty = policy("p", 1, RouteMatch::default(), RouteAction::Gateway(1));
        assert!(validate_policies(&[empty], &ids, &known).is_err());
        let ghost = policy("p", 1, by_source("10.0.0.0/8"), RouteAction::Gateway(9));
        assert!(validate_policies(&[ghost], &ids, &known).is_err());
        let main = policy("p", 1, by_source("10.0.0.0/8"), RouteAction::Table(254));
        assert!(validate_policies(&[main], &ids, &known).is_err());
        let owned = policy("p", 1, by_source("10.0.0.0/8"), RouteAction::Table(2_001));
        assert!(validate_policies(&[owned], &ids, &known).is_err());
        let zone = RouteMatch {
            zone: Some("dmz".into()),
            ..RouteMatch::default()
        };
        assert!(
            validate_policies(
                &[policy("p", 1, zone, RouteAction::Table(100))],
                &ids,
                &known
            )
            .is_err()
        );
        let dscp = RouteMatch {
            dscp: Some(64),
            ..RouteMatch::default()
        };
        assert!(
            validate_policies(
                &[policy("p", 1, dscp, RouteAction::Table(100))],
                &ids,
                &known
            )
            .is_err()
        );
        let twice = [
            policy("p", 1, by_source("10.0.0.0/8"), RouteAction::Table(100)),
            policy("p", 2, by_source("10.0.0.0/8"), RouteAction::Table(100)),
        ];
        assert!(validate_policies(&twice, &ids, &known).is_err());
        let fine = policy("p", 1, by_source("10.0.0.0/8"), RouteAction::Gateway(1));
        assert!(validate_policies(&[fine], &ids, &known).is_ok());
    }

    #[test]
    fn a_gateway_policy_gets_the_gateways_own_table_and_route() {
        let gw = gateway(1);
        let plan = compile(
            &[policy(
                "branch",
                5,
                by_source("10.10.0.0/16"),
                RouteAction::Gateway(1),
            )],
            &[&gw],
            &zones,
        );
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(plan.rules[0].pref, RULE_PREF_BASE + 5);
        assert_eq!(plan.rules[0].table, GATEWAY_TABLE_BASE + 1);
        assert_eq!(
            plan.routes,
            vec![KernelRoute {
                table: GATEWAY_TABLE_BASE + 1,
                gateway_ip: "10.0.1.1".into(),
                interface: "eth1".into(),
            }]
        );
        assert!(plan.withdrawn.is_empty());
    }

    #[test]
    fn a_down_gateway_withdraws_its_policies_so_the_default_route_carries_them() {
        let mut gw = gateway(1);
        gw.status = GatewayStatus::Down;
        let plan = compile(
            &[policy(
                "branch",
                5,
                by_source("10.10.0.0/16"),
                RouteAction::Gateway(1),
            )],
            &[&gw],
            &zones,
        );
        assert!(plan.rules.is_empty());
        assert!(plan.routes.is_empty());
        assert_eq!(plan.withdrawn, vec!["branch".to_string()]);
    }

    #[test]
    fn a_zone_becomes_one_rule_per_interface_and_dscp_lands_in_the_tos_byte() {
        let selector = RouteMatch {
            zone: Some("lan".into()),
            dscp: Some(46),
            ..RouteMatch::default()
        };
        let plan = compile(
            &[policy("voice", 1, selector, RouteAction::Table(100))],
            &[],
            &zones,
        );
        let iifs: Vec<_> = plan.rules.iter().filter_map(|r| r.iif.clone()).collect();
        assert_eq!(iifs, vec!["eth3".to_string(), "eth4".to_string()]);
        assert!(plan.rules.iter().all(|r| r.tos == Some(46 << 2)));
        assert!(plan.routes.is_empty());
    }

    #[test]
    fn a_zone_without_interfaces_writes_no_rule_rather_than_one_for_every_interface() {
        let selector = RouteMatch {
            zone: Some("empty".into()),
            ..RouteMatch::default()
        };
        let plan = compile(
            &[policy("p", 1, selector, RouteAction::Table(100))],
            &[],
            &zones,
        );
        assert!(plan.rules.is_empty());
        assert_eq!(plan.withdrawn, vec!["p".to_string()]);
    }

    #[test]
    fn disabled_policies_compile_to_nothing_and_order_follows_priority() {
        let mut off = policy("off", 1, by_source("10.0.0.0/8"), RouteAction::Table(100));
        off.enabled = false;
        let plan = compile(
            &[
                policy("late", 9, by_source("10.2.0.0/16"), RouteAction::Table(101)),
                off,
                policy(
                    "early",
                    2,
                    by_source("10.1.0.0/16"),
                    RouteAction::Table(100),
                ),
            ],
            &[],
            &zones,
        );
        let ids: Vec<_> = plan.rules.iter().map(|r| r.policy_id.as_str()).collect();
        assert_eq!(ids, vec!["early", "late"]);
    }
}
