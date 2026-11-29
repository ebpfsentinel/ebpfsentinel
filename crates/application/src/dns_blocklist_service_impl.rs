use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use domain::common::entity::Severity;
use domain::dns::blocklist::{DomainBlocklistEngine, InjectionDelta};
use domain::dns::entity::{
    BlocklistAction, DnsAlert, DnsAlertReason, DomainBlocklistConfig, DomainBlocklistStats,
    InjectTarget, ReputationFactor,
};
use domain::dns::reputation::ResolutionHistory;
use ebpf_common::firewall::{ACTION_DROP, FirewallLpmEntryV4, FirewallLpmEntryV6};
use ports::secondary::domain_reputation_port::DomainReputationPort;
use ports::secondary::ebpf_map_write_port::{EbpfMapWritePort, IocMetadata};
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::ips_blacklist_port::IpsBlacklistPort;
use ports::secondary::lpm_coordinator_port::LpmCoordinatorPort;
use ports::secondary::metrics_port::MetricsPort;
use tokio::sync::mpsc;

use crate::alert_event::AlertEvent;

/// The tag the firewall's prefix tries know this blocklist's entries by.
const FIREWALL_SOURCE: &str = "dns";

/// What applying one downloaded feed changed in the blocklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedApplyOutcome {
    /// Patterns the feed now holds.
    pub applied: usize,
    /// Entries rejected as malformed or already present.
    pub skipped: usize,
    /// Patterns the previous run of this feed held.
    pub removed: usize,
}

/// Application-level DNS blocklist service.
///
/// Wraps the domain `DomainBlocklistEngine` with thread-safe access,
/// performs eBPF map writes via `EbpfMapWritePort`, and updates metrics.
pub struct DnsBlocklistAppService {
    engine: RwLock<DomainBlocklistEngine>,
    map_writer: RwLock<Option<Arc<dyn EbpfMapWritePort>>>,
    lpm: RwLock<Option<Arc<dyn LpmCoordinatorPort>>>,
    ips_port: Option<Arc<dyn IpsBlacklistPort>>,
    geoip: RwLock<Option<Arc<dyn GeoIpPort>>>,
    reputation_port: RwLock<Option<Arc<dyn DomainReputationPort>>>,
    high_risk_countries: RwLock<Vec<String>>,
    resolutions: Mutex<ResolutionHistory>,
    metrics: Arc<dyn MetricsPort>,
    cleanup_interval: Duration,
    alert_tx: RwLock<Option<mpsc::Sender<AlertEvent>>>,
}

impl DnsBlocklistAppService {
    pub fn new(
        config: DomainBlocklistConfig,
        map_writer: Option<Arc<dyn EbpfMapWritePort>>,
        metrics: Arc<dyn MetricsPort>,
    ) -> Self {
        Self {
            cleanup_interval: Duration::from_secs(config.grace_period_secs.min(60)),
            engine: RwLock::new(DomainBlocklistEngine::new(config)),
            map_writer: RwLock::new(map_writer),
            lpm: RwLock::new(None),
            ips_port: None,
            geoip: RwLock::new(None),
            reputation_port: RwLock::new(None),
            high_risk_countries: RwLock::new(Vec::new()),
            resolutions: Mutex::new(ResolutionHistory::default()),
            metrics,
            alert_tx: RwLock::new(None),
        }
    }

    /// Set the eBPF map writer for runtime IP injection/removal.
    ///
    /// Called after eBPF programs are loaded and shared map handles are available.
    pub fn set_map_writer(&self, writer: Arc<dyn EbpfMapWritePort>) {
        let mut w = self
            .map_writer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *w = Some(writer);
    }

    /// Hand over the firewall's prefix tries for `inject_target: firewall`.
    ///
    /// The tries may be new (a firewall loaded after start-up or reloaded),
    /// so every address the blocklist currently holds is written at once.
    pub fn set_lpm_coordinator(&self, coordinator: Arc<dyn LpmCoordinatorPort>) {
        *self
            .lpm
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(coordinator);
        self.sync_firewall();
    }

    /// Put the firewall's `dns` prefixes in line with what the blocklist
    /// holds: every address dropped both as a source and as a destination,
    /// so the node neither reaches it nor answers it. Nothing at all when
    /// the blocklist targets another surface.
    fn sync_firewall(&self) {
        let guard = self
            .lpm
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(lpm) = guard.as_ref() else {
            return;
        };
        let (target, ips) = {
            let engine = self
                .engine
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (engine.inject_target(), engine.injected_ips())
        };
        let result = if target == InjectTarget::Firewall {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for ip in ips {
                match ip {
                    std::net::IpAddr::V4(a) => v4.push(FirewallLpmEntryV4 {
                        prefix_len: 32,
                        addr: a.octets(),
                        action: ACTION_DROP,
                    }),
                    std::net::IpAddr::V6(a) => v6.push(FirewallLpmEntryV6 {
                        prefix_len: 128,
                        addr: a.octets(),
                        action: ACTION_DROP,
                    }),
                }
            }
            lpm.replace_source_entries(FIREWALL_SOURCE, &v4, &v4, &v6, &v6)
        } else {
            lpm.remove_all_for_source(FIREWALL_SOURCE)
        };
        if let Err(e) = result {
            tracing::warn!("DNS blocklist: firewall prefixes not updated: {e}");
        }
    }

    /// Set the IPS blacklist port for `inject_target: ips` injection.
    #[must_use]
    pub fn with_ips_port(mut self, port: Arc<dyn IpsBlacklistPort>) -> Self {
        self.ips_port = Some(port);
        self
    }

    /// Set the alert channel for emitting DNS blocklist alerts.
    #[must_use]
    pub fn with_alert_tx(self, tx: mpsc::Sender<AlertEvent>) -> Self {
        self.set_alert_tx(tx);
        self
    }

    /// Set the alert channel on a service already shared, for a build that
    /// creates its alert pipeline after its services.
    pub fn set_alert_tx(&self, tx: mpsc::Sender<AlertEvent>) {
        *self
            .alert_tx
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
    }

    /// Set the `GeoIP` port for country-based reputation scoring.
    pub fn set_geoip_port(&self, port: Arc<dyn GeoIpPort>) {
        *self
            .geoip
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(port);
    }

    /// Set the reputation every resolution feeds: the blocklist hit, the CTI
    /// indicator behind it, what the answers say (entropy, TTL, rate), the
    /// L7 rules a name trips and, with `GeoIP`, the country it resolves to.
    pub fn set_reputation_port(&self, port: Arc<dyn DomainReputationPort>) {
        *self
            .reputation_port
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(port);
    }

    /// Set the list of high-risk country codes for reputation scoring.
    pub fn set_high_risk_countries(&self, countries: Vec<String>) {
        *self
            .high_risk_countries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = countries;
    }

    /// Check if a domain is blocklisted and, if so, inject resolved IPs
    /// into the appropriate eBPF map.
    pub fn on_dns_response(
        &self,
        domain: &str,
        resolved_ips: &[std::net::IpAddr],
        ttl_secs: u32,
        now_ns: u64,
    ) {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let blocklist_match = engine.evaluate(domain);
        let Some(bm) = blocklist_match else {
            drop(engine);
            self.feed_reputation(domain, resolved_ips, ttl_secs, now_ns, ListMatch::Unlisted);
            return;
        };
        let matched_source = bm.source.clone();

        let action = bm.action;
        let inject_target = bm.inject_target;
        let pattern_str = bm.pattern.to_string();

        // `alert` and `log` name the resolution in the alert stream and stop
        // there; only `block` puts the resolved addresses in front of the data
        // plane. The tracking state is entered for `block` alone: recording a
        // resolution the maps never received would have the expiry sweep and a
        // later reload remove addresses nothing ever injected.
        if action != BlocklistAction::Block {
            drop(engine);
            self.metrics.increment_dns_blocked_domains();
            self.emit_blocklist_alert(domain, resolved_ips, action, &pattern_str, now_ns);
            self.feed_reputation(
                domain,
                resolved_ips,
                ttl_secs,
                now_ns,
                ListMatch::of(matched_source.as_deref()),
            );
            return;
        }

        let delta = engine.on_blocked_resolution(domain, resolved_ips, ttl_secs, now_ns);
        let injected_count = engine.injected_ip_count();
        drop(engine);

        self.metrics.increment_dns_blocked_domains();
        self.emit_blocklist_alert(domain, resolved_ips, action, &pattern_str, now_ns);

        self.enforce(domain, inject_target, ttl_secs, &delta);

        self.metrics.set_dns_injected_ips(injected_count as u64);

        self.feed_reputation(
            domain,
            resolved_ips,
            ttl_secs,
            now_ns,
            ListMatch::of(matched_source.as_deref()),
        );
    }

    /// Apply an injection delta to whichever data-plane surface the blocklist
    /// targets. Reached for `action: block` only.
    fn enforce(
        &self,
        domain: &str,
        inject_target: InjectTarget,
        ttl_secs: u32,
        delta: &InjectionDelta,
    ) {
        if inject_target == InjectTarget::Firewall {
            if !delta.to_inject.is_empty() || !delta.to_remove.is_empty() {
                self.sync_firewall();
            }
        } else if inject_target == InjectTarget::Ips {
            // Route to IPS blacklist
            if let Some(ref ips) = self.ips_port {
                let grace = {
                    let eng = self
                        .engine
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    eng.grace_period_secs()
                };
                let ttl = Duration::from_secs(u64::from(ttl_secs) + grace);
                for ip in &delta.to_inject {
                    let reason = format!("dns-blocklist: {domain}");
                    if let Err(e) = ips.add_to_blacklist(*ip, reason, ttl) {
                        tracing::warn!(
                            ip = %ip,
                            domain = domain,
                            "failed to inject blocklisted IP into IPS blacklist: {e}"
                        );
                    }
                }
                for ip in &delta.to_remove {
                    if let Err(e) = ips.remove_from_blacklist(ip) {
                        tracing::warn!(
                            ip = %ip,
                            domain = domain,
                            "failed to remove stale IP from IPS blacklist: {e}"
                        );
                    }
                }
            } else {
                tracing::debug!(
                    domain = domain,
                    "domain matched blocklist with inject_target=ips but no IPS port configured"
                );
            }
        } else if let Some(ref writer) = *self
            .map_writer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            let metadata = IocMetadata {
                source: "dns-blocklist".to_string(),
                domain: Some(domain.to_string()),
                threat_type: "blocklisted-domain".to_string(),
                confidence: 100,
            };

            for ip in &delta.to_inject {
                let result = match inject_target {
                    InjectTarget::ThreatIntel => writer.inject_threatintel_ip(*ip, &metadata),
                    // `Ips` and `Firewall` are routed by the branches above.
                    InjectTarget::Ips | InjectTarget::Firewall => Ok(()),
                };
                if let Err(e) = result {
                    tracing::warn!(
                        ip = %ip,
                        domain = domain,
                        "failed to inject blocklisted IP into eBPF map: {e}"
                    );
                }
            }

            for ip in &delta.to_remove {
                let result = match inject_target {
                    InjectTarget::ThreatIntel => writer.remove_threatintel_ip(*ip),
                    // `Ips` and `Firewall` are routed by the branches above.
                    InjectTarget::Ips | InjectTarget::Firewall => Ok(()),
                };
                if let Err(e) = result {
                    tracing::warn!(
                        ip = %ip,
                        domain = domain,
                        "failed to remove stale blocklisted IP from eBPF map: {e}"
                    );
                }
            }
        } else {
            tracing::debug!(
                domain = domain,
                "domain matched blocklist but no eBPF map writer configured"
            );
        }
    }

    /// Emit a DNS blocklist alert to the alert pipeline (if configured).
    fn emit_blocklist_alert(
        &self,
        domain: &str,
        resolved_ips: &[std::net::IpAddr],
        action: BlocklistAction,
        pattern: &str,
        now_ns: u64,
    ) {
        let tx = self
            .alert_tx
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(ref tx) = tx {
            let severity = match action {
                BlocklistAction::Block => Severity::High,
                BlocklistAction::Alert => Severity::Medium,
                BlocklistAction::Log => Severity::Low,
            };
            let dns_alert = DnsAlert {
                domain: domain.to_string(),
                resolved_ips: resolved_ips.to_vec(),
                reason: DnsAlertReason::Blocklist {
                    pattern: pattern.to_string(),
                },
                severity,
                timestamp_ns: now_ns,
                container: None,
            };
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(AlertEvent::Dns(dns_alert))
            {
                self.metrics.record_event_dropped("alert_channel_full");
            }
        }
    }

    /// A name an L7 rule matched on (an HTTP host, a TLS server name) earns
    /// the L7 factor in its reputation.
    pub fn on_l7_rule_match(&self, host: &str, rule_id: &str) {
        if host.starts_with('[') {
            return;
        }
        let host = host.split(':').next().unwrap_or(host).trim_end_matches('.');
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            return;
        }
        let Some(reputation) = self.reputation() else {
            return;
        };
        reputation.update_reputation(
            host,
            ReputationFactor::L7RuleMatch {
                rule_id: rule_id.to_string(),
            },
        );
    }

    fn reputation(&self) -> Option<Arc<dyn DomainReputationPort>> {
        self.reputation_port
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Hand the reputation every factor this resolution earns. `matched` says
    /// whether the name matched a blocklist pattern, and where that pattern
    /// came from.
    fn feed_reputation(
        &self,
        domain: &str,
        resolved_ips: &[std::net::IpAddr],
        ttl_secs: u32,
        now_ns: u64,
        matched: ListMatch<'_>,
    ) {
        let Some(reputation) = self.reputation() else {
            return;
        };
        let mut factors = resolution_match_factors(matched);
        factors.extend(
            self.resolutions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .observe(domain, u64::from(ttl_secs), now_ns),
        );
        factors.extend(self.country_factor(resolved_ips));
        for factor in factors {
            reputation.update_reputation(domain, factor);
        }
    }

    /// The high-risk country the resolved addresses sit in, when `GeoIP` and
    /// a country list are both configured.
    fn country_factor(&self, resolved_ips: &[std::net::IpAddr]) -> Option<ReputationFactor> {
        let geoip = self
            .geoip
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        let countries = self
            .high_risk_countries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        resolved_ips.iter().find_map(|ip| {
            let cc = geoip.lookup(ip)?.country_code?;
            countries
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&cc))
                .then_some(ReputationFactor::HighRiskCountry { country_code: cc })
        })
    }

    /// Run the background cleanup loop for expired injected IPs.
    pub async fn cleanup_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(self.cleanup_interval);
        loop {
            interval.tick().await;
            self.cleanup_expired();
        }
    }

    /// Remove expired injected IPs from eBPF maps.
    fn cleanup_expired(&self) {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            * 1_000_000_000;

        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired = engine.collect_expired(now_ns);
        let inject_target = engine.inject_target();
        let injected_count = engine.injected_ip_count();
        drop(engine);

        if !expired.is_empty() {
            if inject_target == InjectTarget::Firewall {
                self.sync_firewall();
            } else if inject_target == InjectTarget::Ips {
                if let Some(ref ips) = self.ips_port {
                    for ip in &expired {
                        if let Err(e) = ips.remove_from_blacklist(ip) {
                            tracing::warn!(ip = %ip, "failed to remove expired IP from IPS blacklist: {e}");
                        }
                    }
                }
            } else if let Some(ref writer) = *self
                .map_writer
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                for ip in &expired {
                    let result = match inject_target {
                        InjectTarget::ThreatIntel => writer.remove_threatintel_ip(*ip),
                        // `Ips` and `Firewall` are routed by the branches above.
                        InjectTarget::Ips | InjectTarget::Firewall => Ok(()),
                    };
                    if let Err(e) = result {
                        tracing::warn!(ip = %ip, "failed to remove expired IP from eBPF map: {e}");
                    }
                }
            }
            tracing::debug!(
                count = expired.len(),
                remaining = injected_count,
                "cleaned up expired DNS blocklist IPs"
            );
        }

        self.metrics.set_dns_injected_ips(injected_count as u64);
    }

    /// Reload blocklist configuration. Returns the number of IPs removed
    /// from eBPF maps due to patterns no longer matching.
    pub fn reload(&self, config: DomainBlocklistConfig) -> usize {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inject_target = engine.inject_target();
        let removed = engine.reload(config);
        let injected_count = engine.injected_ip_count();
        drop(engine);

        // Whether the target stayed or moved, the firewall holds what the
        // reloaded blocklist says, and nothing when it no longer targets it.
        self.sync_firewall();
        if inject_target == InjectTarget::Ips {
            if let Some(ref ips) = self.ips_port {
                for ip in &removed {
                    if let Err(e) = ips.remove_from_blacklist(ip) {
                        tracing::warn!(ip = %ip, "failed to remove IP from IPS blacklist after reload: {e}");
                    }
                }
            }
        } else if let Some(ref writer) = *self
            .map_writer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            for ip in &removed {
                let result = match inject_target {
                    InjectTarget::ThreatIntel => writer.remove_threatintel_ip(*ip),
                    // `Ips` and `Firewall` are routed by the branches above.
                    InjectTarget::Ips | InjectTarget::Firewall => Ok(()),
                };
                if let Err(e) = result {
                    tracing::warn!(ip = %ip, "failed to remove IP after blocklist reload: {e}");
                }
            }
        }

        self.metrics.set_dns_injected_ips(injected_count as u64);
        removed.len()
    }

    /// List all blocklist patterns with their per-pattern match counts.
    pub fn list_patterns_with_counts(&self) -> Vec<(String, u64)> {
        let engine = self
            .engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine
            .list_patterns_with_counts()
            .into_iter()
            .map(|(p, c)| (p.to_string(), c))
            .collect()
    }

    /// Current blocklist action.
    pub fn action(&self) -> BlocklistAction {
        let engine = self
            .engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.action()
    }

    /// Current blocklist statistics.
    pub fn stats(&self) -> DomainBlocklistStats {
        let engine = self
            .engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.stats()
    }

    /// Add a domain pattern to the runtime blocklist.
    pub fn add_pattern(&self, raw: &str) -> Result<(), String> {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.add_pattern(raw).map_err(|e| e.to_string())
    }

    /// Add a domain pattern with a source tag for bulk cleanup.
    pub fn add_pattern_with_source(&self, raw: &str, source: Option<String>) -> Result<(), String> {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine
            .add_pattern_with_source(raw, source)
            .map_err(|e| e.to_string())
    }

    /// Replace every pattern carrying `source` with `domains`.
    ///
    /// This is how a downloaded feed is applied: the previous contents of that
    /// feed are dropped first, so a domain the publisher removed stops being
    /// blocked instead of living on until the agent restarts. Patterns from
    /// other sources, and the ones written in the configuration file, are left
    /// untouched.
    ///
    /// Returns the number of patterns now held for that source. Malformed and
    /// duplicate entries are counted as skipped rather than failing the feed:
    /// one bad line in a public list must not cost the other thousands.
    pub fn replace_source_patterns(&self, source: &str, domains: &[String]) -> FeedApplyOutcome {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = engine.remove_patterns_by_source(source);
        let mut applied = 0;
        let mut skipped = 0;
        for domain in domains {
            match engine.add_pattern_with_source(domain, Some(source.to_string())) {
                Ok(()) => applied += 1,
                Err(e) => {
                    skipped += 1;
                    tracing::debug!(domain = %domain, source, error = %e, "feed pattern skipped");
                }
            }
        }
        FeedApplyOutcome {
            applied,
            skipped,
            removed,
        }
    }

    /// Remove a domain pattern from the runtime blocklist.
    pub fn remove_pattern(&self, raw: &str) -> Result<(), String> {
        let mut engine = self
            .engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.remove_pattern(raw).map_err(|e| e.to_string())
    }
}

/// What matching the blocklist says about a name: a hit on the list, and a
/// CTI indicator when the pattern came from a threat intel feed rather than
/// from the configuration file or a blocklist feed.
fn resolution_match_factors(matched: ListMatch<'_>) -> Vec<ReputationFactor> {
    match matched {
        ListMatch::Unlisted => Vec::new(),
        ListMatch::Configuration => vec![ReputationFactor::BlocklistHit {
            list_name: "configuration".to_string(),
        }],
        ListMatch::Tagged(tag) => match crate::dns_feed_update::feed_of_tag(tag) {
            Some(feed) => vec![ReputationFactor::BlocklistHit {
                list_name: feed.to_string(),
            }],
            None => vec![
                ReputationFactor::BlocklistHit {
                    list_name: tag.to_string(),
                },
                ReputationFactor::CtiMatch {
                    feed_name: tag.to_string(),
                    threat_type: "domain".to_string(),
                },
            ],
        },
    }
}

/// Whether a resolved name matched the blocklist, and where the pattern came
/// from: the configuration file, or a feed whose tag the pattern carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListMatch<'a> {
    Unlisted,
    Configuration,
    Tagged(&'a str),
}

impl<'a> ListMatch<'a> {
    /// The match of a pattern whose source tag is `source`, `None` for one
    /// written in the configuration file.
    const fn of(source: Option<&'a str>) -> Self {
        match source {
            None => Self::Configuration,
            Some(tag) => Self::Tagged(tag),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::dns::entity::DomainPattern;
    use ports::test_utils::NoopMetrics;
    use std::net::IpAddr;
    use std::sync::Mutex;

    /// Test mock that records injected/removed IPs.
    struct MockMapWriter {
        injected: Mutex<Vec<IpAddr>>,
        removed: Mutex<Vec<IpAddr>>,
    }

    impl MockMapWriter {
        fn new() -> Self {
            Self {
                injected: Mutex::new(Vec::new()),
                removed: Mutex::new(Vec::new()),
            }
        }
    }

    impl EbpfMapWritePort for MockMapWriter {
        fn inject_threatintel_ip(
            &self,
            ip: IpAddr,
            _metadata: &IocMetadata,
        ) -> Result<(), domain::common::error::DomainError> {
            self.injected.lock().unwrap().push(ip);
            Ok(())
        }

        fn remove_threatintel_ip(
            &self,
            ip: IpAddr,
        ) -> Result<(), domain::common::error::DomainError> {
            self.removed.lock().unwrap().push(ip);
            Ok(())
        }
    }

    fn test_config(patterns: Vec<&str>) -> DomainBlocklistConfig {
        DomainBlocklistConfig {
            patterns: patterns
                .into_iter()
                .map(|p| DomainPattern::parse(p).unwrap())
                .collect(),
            action: BlocklistAction::Block,
            inject_target: InjectTarget::ThreatIntel,
            grace_period_secs: 300,
        }
    }

    fn test_config_ips(patterns: Vec<&str>) -> DomainBlocklistConfig {
        DomainBlocklistConfig {
            patterns: patterns
                .into_iter()
                .map(|p| DomainPattern::parse(p).unwrap())
                .collect(),
            action: BlocklistAction::Block,
            inject_target: InjectTarget::Ips,
            grace_period_secs: 300,
        }
    }

    /// Mock IPS blacklist port that records add/remove calls.
    struct MockIpsBlacklist {
        added: Mutex<Vec<(IpAddr, String)>>,
        removed: Mutex<Vec<IpAddr>>,
    }

    impl MockIpsBlacklist {
        fn new() -> Self {
            Self {
                added: Mutex::new(Vec::new()),
                removed: Mutex::new(Vec::new()),
            }
        }
    }

    impl ports::secondary::ips_blacklist_port::IpsBlacklistPort for MockIpsBlacklist {
        fn add_to_blacklist(
            &self,
            ip: IpAddr,
            reason: String,
            _ttl: std::time::Duration,
        ) -> Result<(), domain::common::error::DomainError> {
            self.added.lock().unwrap().push((ip, reason));
            Ok(())
        }

        fn remove_from_blacklist(
            &self,
            ip: &IpAddr,
        ) -> Result<(), domain::common::error::DomainError> {
            self.removed.lock().unwrap().push(*ip);
            Ok(())
        }
    }

    #[test]
    fn on_dns_response_injects_blocked_domain() {
        let writer = Arc::new(MockMapWriter::new());
        let svc = DnsBlocklistAppService::new(
            test_config(vec!["bad.com"]),
            Some(writer.clone()),
            Arc::new(NoopMetrics),
        );

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        let injected = writer.injected.lock().unwrap();
        assert_eq!(*injected, vec![ip]);
    }

    #[test]
    fn log_action_does_not_inject_into_ebpf_map() {
        let writer = Arc::new(MockMapWriter::new());
        let mut config = test_config(vec!["bad.com"]);
        config.action = BlocklistAction::Log;
        let svc = DnsBlocklistAppService::new(config, Some(writer.clone()), Arc::new(NoopMetrics));

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        assert!(writer.injected.lock().unwrap().is_empty());
        // The match is still observed, so the pattern's hit count moves.
        assert_eq!(svc.list_patterns_with_counts()[0].1, 1);
        assert_eq!(svc.stats().ips_injected, 0);
    }

    #[test]
    fn alert_action_does_not_blacklist_via_ips_port() {
        let ips = Arc::new(MockIpsBlacklist::new());
        let mut config = test_config_ips(vec!["bad.com"]);
        config.action = BlocklistAction::Alert;
        let svc = DnsBlocklistAppService::new(config, None, Arc::new(NoopMetrics))
            .with_ips_port(ips.clone());

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        assert!(ips.added.lock().unwrap().is_empty());
    }

    #[test]
    fn on_dns_response_ignores_non_blocked() {
        let writer = Arc::new(MockMapWriter::new());
        let svc = DnsBlocklistAppService::new(
            test_config(vec!["bad.com"]),
            Some(writer.clone()),
            Arc::new(NoopMetrics),
        );

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("good.com", &[ip], 300, 0);

        assert!(writer.injected.lock().unwrap().is_empty());
    }

    #[test]
    fn on_dns_response_handles_reresolution() {
        let writer = Arc::new(MockMapWriter::new());
        let svc = DnsBlocklistAppService::new(
            test_config(vec!["bad.com"]),
            Some(writer.clone()),
            Arc::new(NoopMetrics),
        );

        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        let ip3: IpAddr = "3.3.3.3".parse().unwrap();

        svc.on_dns_response("bad.com", &[ip1, ip2], 300, 0);
        svc.on_dns_response("bad.com", &[ip1, ip3], 300, 10_000_000_000);

        // ip3 was injected, ip2 was removed
        let injected = writer.injected.lock().unwrap();
        assert!(injected.contains(&ip1));
        assert!(injected.contains(&ip2));
        assert!(injected.contains(&ip3));
        let removed = writer.removed.lock().unwrap();
        assert!(removed.contains(&ip2));
    }

    #[test]
    fn works_without_map_writer() {
        let svc =
            DnsBlocklistAppService::new(test_config(vec!["bad.com"]), None, Arc::new(NoopMetrics));

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0); // should not panic
    }

    #[test]
    fn reload_removes_unblocked_ips() {
        let writer = Arc::new(MockMapWriter::new());
        let svc = DnsBlocklistAppService::new(
            test_config(vec!["bad.com", "evil.org"]),
            Some(writer.clone()),
            Arc::new(NoopMetrics),
        );

        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip1], 300, 0);
        svc.on_dns_response("evil.org", &[ip2], 300, 0);

        let removed_count = svc.reload(test_config(vec!["bad.com"]));
        assert_eq!(removed_count, 1);

        let removed = writer.removed.lock().unwrap();
        assert!(removed.contains(&ip2));
    }

    #[test]
    fn stats_reports_correctly() {
        let svc = DnsBlocklistAppService::new(
            test_config(vec!["bad.com", "*.evil.org"]),
            None,
            Arc::new(NoopMetrics),
        );

        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        let stats = svc.stats();
        assert_eq!(stats.pattern_count, 2);
        assert_eq!(stats.domains_blocked, 1);
        assert_eq!(stats.ips_injected, 1);
    }

    // ── IPS injection target tests ───────────────────────────────

    #[test]
    fn ips_inject_target_routes_to_ips_port() {
        let ips = Arc::new(MockIpsBlacklist::new());
        let svc = DnsBlocklistAppService::new(
            test_config_ips(vec!["bad.com"]),
            None,
            Arc::new(NoopMetrics),
        )
        .with_ips_port(
            Arc::clone(&ips) as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>
        );

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        let added = ips.added.lock().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].0, ip);
        assert!(added[0].1.contains("bad.com"));
    }

    #[test]
    fn ips_inject_target_does_not_use_ebpf_writer() {
        let writer = Arc::new(MockMapWriter::new());
        let ips = Arc::new(MockIpsBlacklist::new());
        let svc = DnsBlocklistAppService::new(
            test_config_ips(vec!["bad.com"]),
            Some(writer.clone()),
            Arc::new(NoopMetrics),
        )
        .with_ips_port(
            Arc::clone(&ips) as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>
        );

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0);

        // IPS port should be used, not the eBPF writer
        assert!(writer.injected.lock().unwrap().is_empty());
        assert_eq!(ips.added.lock().unwrap().len(), 1);
    }

    #[test]
    fn ips_inject_target_handles_reresolution() {
        let ips = Arc::new(MockIpsBlacklist::new());
        let svc = DnsBlocklistAppService::new(
            test_config_ips(vec!["bad.com"]),
            None,
            Arc::new(NoopMetrics),
        )
        .with_ips_port(
            Arc::clone(&ips) as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>
        );

        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        let ip3: IpAddr = "3.3.3.3".parse().unwrap();

        svc.on_dns_response("bad.com", &[ip1, ip2], 300, 0);
        svc.on_dns_response("bad.com", &[ip1, ip3], 300, 10_000_000_000);

        // ip2 should have been removed via IPS port
        let removed = ips.removed.lock().unwrap();
        assert!(removed.contains(&ip2));

        // ip3 should have been added
        let added = ips.added.lock().unwrap();
        assert!(added.iter().any(|(ip, _)| *ip == ip3));
    }

    #[test]
    fn ips_inject_target_reload_removes_via_ips_port() {
        let ips = Arc::new(MockIpsBlacklist::new());
        let svc = DnsBlocklistAppService::new(
            test_config_ips(vec!["bad.com", "evil.org"]),
            None,
            Arc::new(NoopMetrics),
        )
        .with_ips_port(
            Arc::clone(&ips) as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>
        );

        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip1], 300, 0);
        svc.on_dns_response("evil.org", &[ip2], 300, 0);

        let removed_count = svc.reload(test_config_ips(vec!["bad.com"]));
        assert_eq!(removed_count, 1);

        let removed = ips.removed.lock().unwrap();
        assert!(removed.contains(&ip2));
    }

    #[test]
    fn ips_inject_target_without_port_does_not_panic() {
        let svc = DnsBlocklistAppService::new(
            test_config_ips(vec!["bad.com"]),
            None,
            Arc::new(NoopMetrics),
        );

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        svc.on_dns_response("bad.com", &[ip], 300, 0); // should not panic
    }

    /// Records what the `dns` source holds in the firewall tries.
    #[derive(Default)]
    struct RecordingLpm {
        dst_v4: Mutex<Vec<[u8; 4]>>,
        src_v4: Mutex<Vec<[u8; 4]>>,
    }

    impl LpmCoordinatorPort for RecordingLpm {
        fn replace_source_entries(
            &self,
            source: &str,
            src_v4: &[FirewallLpmEntryV4],
            dst_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
            _dst_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), domain::common::error::DomainError> {
            assert_eq!(source, "dns");
            assert!(
                dst_v4
                    .iter()
                    .all(|e| e.action == ACTION_DROP && e.prefix_len == 32)
            );
            *self.src_v4.lock().unwrap() = src_v4.iter().map(|e| e.addr).collect();
            *self.dst_v4.lock().unwrap() = dst_v4.iter().map(|e| e.addr).collect();
            Ok(())
        }

        fn insert_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }

        fn remove_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }

        fn remove_all_for_source(
            &self,
            source: &str,
        ) -> Result<(), domain::common::error::DomainError> {
            assert_eq!(source, "dns");
            self.src_v4.lock().unwrap().clear();
            self.dst_v4.lock().unwrap().clear();
            Ok(())
        }
    }

    fn test_config_firewall(patterns: Vec<&str>) -> DomainBlocklistConfig {
        DomainBlocklistConfig {
            inject_target: InjectTarget::Firewall,
            ..test_config(patterns)
        }
    }

    #[test]
    fn a_firewall_target_drops_the_resolved_address_both_ways() {
        let lpm = Arc::new(RecordingLpm::default());
        let svc = DnsBlocklistAppService::new(
            test_config_firewall(vec!["bad.com", "worse.com"]),
            None,
            Arc::new(NoopMetrics),
        );
        // Resolved before the firewall was there: written when it arrives.
        svc.on_dns_response("bad.com", &["1.2.3.4".parse().unwrap()], 300, 0);
        svc.set_lpm_coordinator(Arc::clone(&lpm) as Arc<dyn LpmCoordinatorPort>);
        assert_eq!(*lpm.dst_v4.lock().unwrap(), vec![[1, 2, 3, 4]]);
        assert_eq!(*lpm.src_v4.lock().unwrap(), vec![[1, 2, 3, 4]]);

        svc.on_dns_response("worse.com", &["5.6.7.8".parse().unwrap()], 300, 1);
        let mut held = lpm.dst_v4.lock().unwrap().clone();
        held.sort_unstable();
        assert_eq!(held, vec![[1, 2, 3, 4], [5, 6, 7, 8]]);

        // A reload that unblocks both domains lifts every address.
        svc.reload(test_config_firewall(vec!["other.com"]));
        assert!(lpm.dst_v4.lock().unwrap().is_empty());
    }

    #[test]
    fn moving_off_the_firewall_target_lifts_its_entries() {
        let lpm = Arc::new(RecordingLpm::default());
        let svc = DnsBlocklistAppService::new(
            test_config_firewall(vec!["bad.com"]),
            None,
            Arc::new(NoopMetrics),
        );
        svc.set_lpm_coordinator(Arc::clone(&lpm) as Arc<dyn LpmCoordinatorPort>);
        svc.on_dns_response("bad.com", &["1.2.3.4".parse().unwrap()], 300, 0);
        assert_eq!(lpm.dst_v4.lock().unwrap().len(), 1);
        svc.reload(test_config(vec!["bad.com"]));
        assert!(lpm.dst_v4.lock().unwrap().is_empty());
    }

    // ── Reputation fed by every resolution ──────────────────────────

    fn reputation() -> Arc<crate::domain_reputation_service_impl::DomainReputationAppService> {
        Arc::new(
            crate::domain_reputation_service_impl::DomainReputationAppService::new(
                domain::dns::entity::ReputationConfig {
                    enabled: true,
                    max_tracked_domains: 100,
                    auto_block_threshold: 0.8,
                    auto_block_enabled: false,
                    auto_block_ttl_secs: 3600,
                    decay_half_life_hours: 24,
                    high_risk_countries: Vec::new(),
                },
                Arc::new(NoopMetrics),
            ),
        )
    }

    fn wired(
        patterns: Vec<&str>,
    ) -> (
        DnsBlocklistAppService,
        Arc<crate::domain_reputation_service_impl::DomainReputationAppService>,
    ) {
        let svc = DnsBlocklistAppService::new(test_config(patterns), None, Arc::new(NoopMetrics));
        let rep = reputation();
        // No GeoIP port: every factor but the country one must still arrive.
        svc.set_reputation_port(Arc::clone(&rep) as Arc<dyn DomainReputationPort>);
        (svc, rep)
    }

    fn factor_kinds(
        rep: &crate::domain_reputation_service_impl::DomainReputationAppService,
        domain: &str,
    ) -> Vec<&'static str> {
        let mut kinds: Vec<&'static str> = rep.get_reputation(domain).map_or_else(Vec::new, |r| {
            r.factors.iter().map(ReputationFactor::kind_key).collect()
        });
        kinds.sort_unstable();
        kinds
    }

    #[test]
    fn a_domain_a_cti_feed_names_reaches_the_default_threshold_without_geoip() {
        let (svc, rep) = wired(vec![]);
        svc.add_pattern_with_source("c2.example", Some("stix:feed-1".to_string()))
            .unwrap();
        svc.on_dns_response("c2.example", &["192.0.2.7".parse().unwrap()], 300, 1);
        assert_eq!(factor_kinds(&rep, "c2.example"), vec!["blocklist", "cti"]);
        assert!(rep.get_score("c2.example").unwrap() >= 0.8);
    }

    #[test]
    fn a_configured_or_feed_pattern_is_a_blocklist_hit_and_not_a_cti_match() {
        let (svc, rep) = wired(vec!["listed.example"]);
        svc.replace_source_patterns(
            &crate::dns_feed_update::source_tag("hosts"),
            &["fed.example".to_string()],
        );
        for domain in ["listed.example", "fed.example"] {
            svc.on_dns_response(domain, &["192.0.2.8".parse().unwrap()], 300, 1);
            assert_eq!(factor_kinds(&rep, domain), vec!["blocklist"], "{domain}");
        }
    }

    #[test]
    fn a_benign_name_never_enters_the_reputation_table() {
        let (svc, rep) = wired(vec![]);
        svc.on_dns_response("example.com", &["192.0.2.9".parse().unwrap()], 300, 1);
        assert!(rep.get_reputation("example.com").is_none());
    }

    #[test]
    fn what_the_answers_say_reaches_the_reputation() {
        let (svc, rep) = wired(vec![]);
        for i in 0..3 {
            svc.on_dns_response("xk7qz9vbn2wmjp.com", &["192.0.2.10".parse().unwrap()], 5, i);
        }
        assert_eq!(
            factor_kinds(&rep, "xk7qz9vbn2wmjp.com"),
            vec!["entropy", "ttl"]
        );
    }

    #[test]
    fn a_host_an_l7_rule_matched_earns_the_l7_factor() {
        let (svc, rep) = wired(vec![]);
        svc.on_l7_rule_match("Shop.Example:8443", "l7-deny-shop");
        assert_eq!(factor_kinds(&rep, "shop.example"), vec!["l7"]);
        svc.on_l7_rule_match("192.0.2.1", "l7-deny-ip");
        svc.on_l7_rule_match("[2001:db8::1]:443", "l7-deny-ip");
        assert_eq!(rep.list_all(0, 10).len(), 1);
    }

    // ── Every documented factor has a producer ──────────────────────

    /// Variant names of `ReputationFactor`, read from its definition.
    fn factor_variants(entity: &str) -> Vec<String> {
        let start = entity.find("pub enum ReputationFactor {").unwrap();
        let body = &entity[start..];
        let body = &body[..body.find("\n}").unwrap()];
        body.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//") && !l.starts_with("pub enum"))
            .filter_map(|l| {
                let name: String = l.chars().take_while(char::is_ascii_alphanumeric).collect();
                (!name.is_empty() && name.starts_with(|c: char| c.is_ascii_uppercase()))
                    .then_some(name)
            })
            .collect()
    }

    /// Whether `code` builds `ReputationFactor::<variant>` outside a pattern:
    /// the braces are followed neither by `=>` (a match arm) nor by `=` (an
    /// `if let`), and do not open on `..` (a wildcard).
    fn constructs(code: &str, variant: &str) -> bool {
        let needle = format!("ReputationFactor::{variant}");
        code.match_indices(&needle).any(|(at, _)| {
            let rest = code[at + needle.len()..].trim_start();
            let Some(inner) = rest.strip_prefix('{') else {
                return false;
            };
            if inner.trim_start().starts_with("..") {
                return false;
            }
            let Some(close) = inner.find('}') else {
                return false;
            };
            let after = inner[close + 1..].trim_start();
            !after.starts_with("=>") && !after.starts_with('=') && !after.starts_with('|')
        })
    }

    fn production_sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                if !matches!(
                    name.as_str(),
                    "target" | "ebpf-programs" | "tests" | "benches"
                ) {
                    production_sources(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let production = text.split("#[cfg(test)]").next().unwrap_or("").to_string();
                out.push((path.display().to_string(), production));
            }
        }
    }

    #[test]
    fn every_reputation_factor_has_a_producer_outside_tests() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let entity = std::fs::read_to_string(crates.join("domain/src/dns/entity.rs")).unwrap();
        let variants = factor_variants(&entity);
        assert!(variants.len() >= 7, "read {variants:?} off the enum");

        let mut sources = Vec::new();
        production_sources(&crates, &mut sources);
        let unfed: Vec<&String> = variants
            .iter()
            .filter(|v| !sources.iter().any(|(_, code)| constructs(code, v)))
            .collect();
        assert!(
            unfed.is_empty(),
            "reputation factors the documentation weighs but no production code \
             ever builds, so a domain can never earn them: {unfed:?}"
        );
    }
}
