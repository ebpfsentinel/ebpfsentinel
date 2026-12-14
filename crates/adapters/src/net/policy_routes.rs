//! Routing policies written as kernel routing rules: one `ip rule` per
//! compiled rule, in the preference range the agent owns, and a default route
//! per gateway table. The rootless agent holds no `CAP_NET_ADMIN`, so the
//! warden writes them, fenced to what the configuration compiles into.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use domain::common::error::DomainError;
use domain::routing::policy::{
    KernelRoute, KernelRule, MAX_POLICY_PRIORITY, PolicyPlan, RULE_PREF_BASE, SPECIFIC_ROUTES_PREF,
};
use ebpfsentinel_warden_client::{PolicyRouting, PolicyRuleSpec, ReconnectingClient, RouteSpec};
use ports::secondary::policy_route_port::PolicyRoutePort;

/// Env var carrying the warden control-plane socket path.
const WARDEN_SOCK_ENV: &str = "EBPFSENTINEL_WARDEN_SOCK";

/// Set once a plan was written or refused, so the capability report tells
/// "no policy configured" apart from "the rules could not be written".
static PUBLISHED: AtomicBool = AtomicBool::new(false);
/// Rules the kernel holds from the last plan written.
static RULES_WRITTEN: AtomicUsize = AtomicUsize::new(0);
/// Why the last plan could not be written.
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Rules the agent wrote, `None` while no plan was ever applied, with the
/// reason the last write failed when it did.
#[must_use]
pub fn policy_rules_written() -> Option<(usize, Option<String>)> {
    if !PUBLISHED.load(Ordering::Acquire) {
        return None;
    }
    let error = LAST_ERROR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Some((RULES_WRITTEN.load(Ordering::Acquire), error))
}

fn publish(rules: usize, error: Option<String>) {
    RULES_WRITTEN.store(rules, Ordering::Release);
    // The value is replaced whole, so a poisoned guard holds nothing partial.
    *LAST_ERROR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = error;
    PUBLISHED.store(true, Ordering::Release);
}

/// The plan as the warden takes it: the rules and the gateway tables'
/// default routes. The warden policy is derived through the same function, so
/// a plan the agent sends and the fence it is checked against never disagree
/// on how a rule is spelled.
#[must_use]
pub fn warden_plan(plan: &PolicyPlan) -> PolicyRouting {
    PolicyRouting {
        rules: plan
            .rules
            .iter()
            .map(|r| PolicyRuleSpec {
                pref: r.pref,
                from: r.from.map(|p| p.to_string()),
                iif: r.iif.clone(),
                fwmark: r.fwmark,
                tos: r.tos,
                table: r.table,
            })
            .collect(),
        routes: plan
            .routes
            .iter()
            .map(|r| RouteSpec {
                dst_cidr: "default".to_owned(),
                gateway: r.gateway_ip.clone(),
                iface: r.interface.clone(),
                table: r.table,
            })
            .collect(),
    }
}

/// Writes routing policies with `ip rule` and `ip route`, or through the
/// warden when the agent runs rootless.
pub struct IpPolicyRoutes {
    /// Warden control-plane client, present for the rootless agent. Held
    /// behind a `Mutex` because the port method takes `&self`.
    warden: Option<Mutex<ReconnectingClient>>,
}

impl IpPolicyRoutes {
    #[must_use]
    pub fn new() -> Self {
        let warden = std::env::var_os(WARDEN_SOCK_ENV)
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| Mutex::new(ReconnectingClient::new(p)));
        Self { warden }
    }
}

impl Default for IpPolicyRoutes {
    fn default() -> Self {
        Self::new()
    }
}

/// Preferences of the rules the agent owns, read from `ip -j rule show`.
fn owned_prefs(json: &str) -> Vec<u32> {
    let Ok(rules) = serde_json::from_str::<Vec<serde_json::Value>>(json) else {
        return Vec::new();
    };
    rules
        .iter()
        .filter_map(|r| r.get("priority").and_then(serde_json::Value::as_u64))
        .filter_map(|p| u32::try_from(p).ok())
        .filter(|p| (SPECIFIC_ROUTES_PREF..=RULE_PREF_BASE + MAX_POLICY_PRIORITY).contains(p))
        .collect()
}

/// Arguments of `ip` adding one rule.
fn rule_args(rule: &KernelRule) -> Vec<String> {
    let mut args = vec![
        "-4".to_string(),
        "rule".to_string(),
        "add".to_string(),
        "pref".to_string(),
        rule.pref.to_string(),
    ];
    if let Some(from) = rule.from {
        args.extend(["from".to_string(), from.to_string()]);
    }
    if let Some(iif) = &rule.iif {
        args.extend(["iif".to_string(), iif.clone()]);
    }
    if let Some(mark) = rule.fwmark {
        args.extend(["fwmark".to_string(), format!("{mark:#x}")]);
    }
    if let Some(tos) = rule.tos {
        args.extend(["tos".to_string(), format!("{tos:#04x}")]);
    }
    args.extend(["table".to_string(), rule.table.to_string()]);
    args
}

/// Arguments of `ip` adding the rule that keeps the main table's specific
/// routes ahead of every policy.
fn specific_routes_args() -> Vec<String> {
    [
        "-4",
        "rule",
        "add",
        "pref",
        &SPECIFIC_ROUTES_PREF.to_string(),
        "lookup",
        "main",
        "suppress_prefixlength",
        "0",
    ]
    .iter()
    .map(ToString::to_string)
    .collect()
}

/// Arguments of `ip` writing a gateway table's default route.
fn route_args(route: &KernelRoute) -> Vec<String> {
    [
        "-4",
        "route",
        "replace",
        "default",
        "via",
        &route.gateway_ip,
        "dev",
        &route.interface,
        "table",
        &route.table.to_string(),
    ]
    .iter()
    .map(ToString::to_string)
    .collect()
}

fn run_ip(args: &[String]) -> Result<(), DomainError> {
    let status = Command::new("ip")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| {
            DomainError::EngineError(format!("failed to run `ip`: {e} (iproute2 installed?)"))
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(DomainError::EngineError(format!(
            "`ip {}` exited with status {status} (CAP_NET_ADMIN?)",
            args.join(" ")
        )))
    }
}

fn read_rules() -> Result<String, DomainError> {
    let out = Command::new("ip")
        .args(["-4", "-j", "rule", "show"])
        .stderr(Stdio::null())
        .output()
        .map_err(|e| {
            DomainError::EngineError(format!(
                "failed to run `ip rule show`: {e} (iproute2 installed?)"
            ))
        })?;
    if !out.status.success() {
        return Err(DomainError::EngineError(format!(
            "`ip -4 -j rule show` exited with status {}",
            out.status
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

impl IpPolicyRoutes {
    fn write(plan: &PolicyPlan) -> Result<(), DomainError> {
        // Remove what the agent wrote last time, then write the plan: a
        // preference the agent owns holds only the agent's rules.
        for pref in owned_prefs(&read_rules()?) {
            run_ip(&[
                "-4".to_string(),
                "rule".to_string(),
                "del".to_string(),
                "pref".to_string(),
                pref.to_string(),
            ])?;
        }
        for route in &plan.routes {
            run_ip(&route_args(route))?;
        }
        if plan.keeps_specific_routes() {
            run_ip(&specific_routes_args())?;
        }
        for rule in &plan.rules {
            run_ip(&rule_args(rule))?;
        }
        Ok(())
    }
}

impl PolicyRoutePort for IpPolicyRoutes {
    fn apply_policy_plan(&self, plan: &PolicyPlan) -> Result<(), DomainError> {
        let written = match &self.warden {
            Some(warden) => warden
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .policy_routing_apply(&warden_plan(plan))
                .map_err(|e| {
                    DomainError::EngineError(format!(
                        "the warden did not write the routing policies: {e}"
                    ))
                }),
            None => Self::write(plan),
        };
        match written {
            Ok(()) => {
                publish(plan.rules.len(), None);
                Ok(())
            }
            Err(e) => {
                publish(0, Some(e.to_string()));
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::routing::policy::Ipv4Prefix;

    #[test]
    fn only_the_preferences_the_agent_owns_are_flushed() {
        let json = r#"[{"priority":0,"src":"all","table":"local"},
            {"priority":19998,"src":"all","table":"9"},
            {"priority":19999,"src":"all","table":"main","suppress_prefixlength":0},
            {"priority":20010,"src":"10.20.0.0","srclen":16,"table":"2001"},
            {"priority":30000,"src":"all","table":"7"},
            {"priority":32766,"src":"all","table":"main"}]"#;
        assert_eq!(owned_prefs(json), vec![19_999, 20_010]);
        assert!(owned_prefs("not json").is_empty());
    }

    #[test]
    fn a_rule_carries_every_selector_it_was_compiled_with() {
        let rule = KernelRule {
            pref: 20_005,
            from: Some(Ipv4Prefix::parse("10.20.0.0/16").expect("prefix")),
            iif: Some("eth3".into()),
            fwmark: Some(16),
            tos: Some(46 << 2),
            table: 2_001,
            policy_id: "branch".into(),
        };
        assert_eq!(
            rule_args(&rule).join(" "),
            "-4 rule add pref 20005 from 10.20.0.0/16 iif eth3 fwmark 0x10 tos 0xb8 table 2001"
        );
    }

    #[test]
    fn the_main_table_is_consulted_first_without_its_default_route() {
        assert_eq!(
            specific_routes_args().join(" "),
            "-4 rule add pref 19999 lookup main suppress_prefixlength 0"
        );
    }

    #[test]
    fn the_warden_is_sent_each_rule_and_gateway_route_as_compiled() {
        let plan = PolicyPlan {
            rules: vec![KernelRule {
                pref: 20_005,
                from: Some(Ipv4Prefix::parse("10.20.0.0/16").expect("prefix")),
                iif: None,
                fwmark: Some(16),
                tos: None,
                table: 2_001,
                policy_id: "branch".into(),
            }],
            routes: vec![KernelRoute {
                table: 2_001,
                gateway_ip: "198.51.100.1".into(),
                interface: "eth2".into(),
            }],
            withdrawn: Vec::new(),
        };
        let sent = warden_plan(&plan);
        assert_eq!(
            sent.rules,
            vec![PolicyRuleSpec {
                pref: 20_005,
                from: Some("10.20.0.0/16".into()),
                iif: None,
                fwmark: Some(16),
                tos: None,
                table: 2_001,
            }]
        );
        assert_eq!(
            sent.routes,
            vec![RouteSpec {
                dst_cidr: "default".into(),
                gateway: "198.51.100.1".into(),
                iface: "eth2".into(),
                table: 2_001,
            }]
        );
    }

    #[test]
    fn a_gateway_table_gets_a_default_route_through_its_gateway() {
        let route = KernelRoute {
            table: 2_002,
            gateway_ip: "198.51.100.1".into(),
            interface: "eth2".into(),
        };
        assert_eq!(
            route_args(&route).join(" "),
            "-4 route replace default via 198.51.100.1 dev eth2 table 2002"
        );
    }
}
