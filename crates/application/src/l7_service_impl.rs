use std::sync::{Arc, Mutex, PoisonError};

use domain::common::entity::RuleId;
use domain::common::error::DomainError;
use domain::firewall::entity::FirewallAction;
use domain::l7::edge::{EdgePlan, compile};
use domain::l7::engine::L7Engine;
use domain::l7::entity::{L7Rule, ParsedProtocol};
use ebpf_common::event::PacketEvent;
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::l7_edge_list_port::L7EdgeListPort;
use ports::secondary::metrics_port::MetricsPort;

/// Application-level L7 firewall service.
///
/// Orchestrates the L7 domain engine and metrics updates.
/// Designed to be wrapped in `ArcSwap` for lock-free reads.
#[derive(Clone)]
pub struct L7AppService {
    engine: L7Engine,
    metrics: Arc<dyn MetricsPort>,
    enabled: bool,
    geoip: Option<Arc<dyn GeoIpPort>>,
    /// The classifier's first-segment list, rewritten from the rule set
    /// whenever the rules or the enabled state change.
    edge: Option<Arc<Mutex<Box<dyn L7EdgeListPort>>>>,
}

impl L7AppService {
    pub fn new(engine: L7Engine, metrics: Arc<dyn MetricsPort>) -> Self {
        Self {
            engine,
            metrics,
            enabled: true,
            geoip: None,
            edge: None,
        }
    }

    /// Hand over the classifier's first-segment list and write it from the
    /// rules loaded now.
    pub fn set_edge_port(&mut self, port: Box<dyn L7EdgeListPort>) {
        self.edge = Some(Arc::new(Mutex::new(port)));
        self.sync_edge();
    }

    /// Forget the list (the classifier was unloaded).
    pub fn clear_edge_port(&mut self) {
        self.edge = None;
    }

    /// Rewrite the classifier's list from the rule set: empty while the
    /// service is disabled, so the kernel never refuses what the engine
    /// would not. A failed write is logged; the engine still judges every
    /// request after it reaches the server.
    fn sync_edge(&self) {
        let Some(edge) = &self.edge else {
            return;
        };
        let plan = self.edge_plan();
        // The list is rewritten whole on every write, so a write cut short
        // by a panic leaves nothing the next write does not replace.
        let mut port = edge.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = port.replace(&plan.rules) {
            tracing::warn!(error = %e, "L7 first-segment list not written");
        } else {
            tracing::debug!(rules = plan.rules.len(), "L7 first-segment list written");
        }
    }

    /// Set the `GeoIP` port for country-based rule matching.
    pub fn set_geoip_port(&mut self, port: Arc<dyn GeoIpPort>) {
        self.geoip = Some(port);
    }

    /// Evaluate a parsed L7 event against all loaded rules.
    ///
    /// Resolves source and destination countries via the `GeoIP` port
    /// for country-based rule matching. Returns the action and rule ID of the
    /// first matching rule, or `None`.
    pub fn evaluate(
        &self,
        header: &PacketEvent,
        parsed: &ParsedProtocol,
    ) -> Option<(FirewallAction, RuleId)> {
        if !self.enabled {
            return None;
        }

        let src_country = self.resolve_country(header.src_addr, header.is_ipv6());
        let dst_country = self.resolve_country(header.dst_addr, header.is_ipv6());

        let result = self.engine.evaluate_with_country(
            header,
            parsed,
            src_country.as_deref(),
            dst_country.as_deref(),
        );
        if let Some((_, rule)) = &result {
            let action_label = match rule.action {
                FirewallAction::Allow => "allow",
                FirewallAction::Deny => "deny",
                FirewallAction::Log => "log",
                FirewallAction::Reject => "reject",
            };
            self.metrics.record_packet("l7", action_label);
        }
        result.map(|(_, rule)| (rule.action, rule.id.clone()))
    }

    fn resolve_country(&self, addr: [u32; 4], is_ipv6: bool) -> Option<String> {
        let geoip = self.geoip.as_ref()?;
        let ip = crate::addr_to_ip(addr, is_ipv6);
        geoip.lookup(&ip).and_then(|info| info.country_code)
    }

    /// Reload all L7 rules atomically.
    pub fn reload_rules(&mut self, rules: Vec<L7Rule>) -> Result<(), DomainError> {
        let count = rules.len();
        self.engine.reload(rules)?;
        self.update_metrics();
        self.sync_edge();
        tracing::info!(count, "L7 rules reloaded");
        Ok(())
    }

    /// Add an L7 rule.
    pub fn add_rule(&mut self, rule: L7Rule) -> Result<(), DomainError> {
        self.engine.add_rule(rule)?;
        self.update_metrics();
        self.sync_edge();
        Ok(())
    }

    /// Remove an L7 rule by ID.
    pub fn remove_rule(&mut self, id: &RuleId) -> Result<(), DomainError> {
        self.engine.remove_rule(id)?;
        self.update_metrics();
        self.sync_edge();
        Ok(())
    }

    /// The first-segment list the classifier holds and which rules it
    /// covers: empty while no classifier is attached or the service is
    /// disabled, every rule then enforced after the request.
    pub fn edge_plan(&self) -> EdgePlan {
        if self.edge.is_some() && self.enabled {
            compile(self.engine.rules())
        } else {
            EdgePlan::default()
        }
    }

    /// Return a slice of all loaded rules.
    pub fn rules(&self) -> &[L7Rule] {
        self.engine.rules()
    }

    /// Return the number of loaded rules.
    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// Return whether the L7 service is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Set the enabled state.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        tracing::info!(enabled, "L7 service toggled");
        self.sync_edge();
    }

    fn update_metrics(&self) {
        self.metrics
            .set_rules_loaded("l7", self.engine.rule_count() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::l7::entity::{HttpRequest, L7Matcher, ParsedProtocol};
    use ports::test_utils::NoopMetrics;

    fn make_service() -> L7AppService {
        L7AppService::new(L7Engine::new(), Arc::new(NoopMetrics))
    }

    fn make_header() -> PacketEvent {
        PacketEvent {
            timestamp_ns: 0,
            src_addr: [0xC0A8_0001, 0, 0, 0],
            dst_addr: [0x0A00_0001, 0, 0, 0],
            src_port: 12345,
            dst_port: 80,
            protocol: 6,
            event_type: 6,
            action: 0,
            flags: 0,
            vlan_id: 0,
            cpu_id: 0,
            socket_cookie: 0,
            cgroup_id: 0,
            cgroup1_id: 0,
            rss_hash: 0,
            rss_hash_type: 0,
            rx_hw_timestamp_ns: 0,
            pkt_len: 0,
            _pad: 0,
            rule_id: 0,
        }
    }

    fn make_http_parsed() -> ParsedProtocol {
        ParsedProtocol::Http(HttpRequest {
            method: "DELETE".to_string(),
            path: "/admin/users".to_string(),
            version: "HTTP/1.1".to_string(),
            host: None,
            content_type: None,
            headers: vec![],
        })
    }

    fn make_deny_rule() -> L7Rule {
        L7Rule {
            id: RuleId("l7-001".to_string()),
            priority: 10,
            action: FirewallAction::Deny,
            matcher: L7Matcher::Http {
                method: Some("DELETE".to_string()),
                path_pattern: None,
                host_pattern: None,
                content_type: None,
            },
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
            src_country_codes: None,
            dst_country_codes: None,
            src_ip_alias: None,
            dst_ip_alias: None,
            dst_port_alias: None,
        }
    }

    /// Records every list written, as the classifier would hold it.
    #[derive(Clone, Default)]
    struct RecordedList(Arc<Mutex<Vec<Vec<u32>>>>);

    impl L7EdgeListPort for RecordedList {
        fn replace(&mut self, rules: &[ebpf_common::l7edge::EdgeRule]) -> Result<(), DomainError> {
            self.0
                .lock()
                .unwrap()
                .push(rules.iter().map(|r| r.rule_hash).collect());
            Ok(())
        }
    }

    impl RecordedList {
        fn last(&self) -> Vec<u32> {
            self.0.lock().unwrap().last().cloned().unwrap()
        }
    }

    #[test]
    fn the_first_segment_list_follows_every_change_to_the_rules() {
        let hash = domain::l7::edge::rule_hash("l7-001");
        let list = RecordedList::default();
        let mut svc = make_service();
        svc.add_rule(make_deny_rule()).unwrap();
        svc.set_edge_port(Box::new(list.clone()));
        assert_eq!(list.last(), vec![hash], "written when handed over");

        svc.set_enabled(false);
        assert!(list.last().is_empty(), "a disabled service refuses nothing");
        svc.set_enabled(true);
        assert_eq!(list.last(), vec![hash]);

        svc.remove_rule(&RuleId("l7-001".to_string())).unwrap();
        assert!(list.last().is_empty());
        svc.reload_rules(vec![make_deny_rule()]).unwrap();
        assert_eq!(list.last(), vec![hash]);

        // A clone (the service is swapped whole on every change) writes to
        // the same list.
        let mut copy = svc.clone();
        copy.remove_rule(&RuleId("l7-001".to_string())).unwrap();
        assert!(list.last().is_empty());

        copy.clear_edge_port();
        let writes = list.0.lock().unwrap().len();
        copy.add_rule(make_deny_rule()).unwrap();
        assert_eq!(list.0.lock().unwrap().len(), writes, "no list, no write");
    }

    #[test]
    fn evaluate_match_returns_action_and_rule_id() {
        let mut svc = make_service();
        svc.add_rule(make_deny_rule()).unwrap();

        let result = svc.evaluate(&make_header(), &make_http_parsed());
        let (action, rule_id) = result.unwrap();
        assert_eq!(action, FirewallAction::Deny);
        assert_eq!(rule_id.0, "l7-001");
    }

    #[test]
    fn evaluate_no_match_returns_none() {
        let svc = make_service();
        let result = svc.evaluate(&make_header(), &make_http_parsed());
        assert!(result.is_none());
    }

    #[test]
    fn disabled_service_returns_none() {
        let mut svc = make_service();
        svc.add_rule(make_deny_rule()).unwrap();
        svc.set_enabled(false);

        let result = svc.evaluate(&make_header(), &make_http_parsed());
        assert!(result.is_none());
    }

    #[test]
    fn reload_updates_rules() {
        let mut svc = make_service();
        svc.add_rule(make_deny_rule()).unwrap();
        assert_eq!(svc.rule_count(), 1);

        svc.reload_rules(vec![]).unwrap();
        assert_eq!(svc.rule_count(), 0);
    }
}
