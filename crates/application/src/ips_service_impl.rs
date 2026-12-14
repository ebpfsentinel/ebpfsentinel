use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use domain::common::entity::DomainMode;
use domain::common::error::DomainError;
use domain::ids::entity::{IdsRule, SamplingMode};
use domain::ips::engine::IpsEngine;
use domain::ips::entity::{
    BlacklistEntry, EnforcementAction, IpsPolicy, PersistedBlock, WhitelistEntry,
};
use domain::ips::error::IpsError;
use domain::response::enforcement::Enforcement;
use ebpf_common::firewall::{ACTION_DROP, ACTION_REJECT, FirewallLpmEntryV4, FirewallLpmEntryV6};
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::lpm_coordinator_port::LpmCoordinatorPort;
use ports::secondary::metrics_port::MetricsPort;
use ports::secondary::mitigation_store::MitigationStore;

/// Prefix length that turns an address into a host route.
fn host_prefix_len(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Application-level IPS service.
///
/// Orchestrates the IPS domain engine (blacklist + detection counting)
/// and metrics updates. Designed to be wrapped in `ArcSwap` for lock-free reads.
#[derive(Clone)]
pub struct IpsAppService {
    engine: IpsEngine,
    rules: Vec<IdsRule>,
    metrics: Arc<dyn MetricsPort>,
    mode: DomainMode,
    enabled: bool,
    geoip: Option<Arc<dyn GeoIpPort>>,
    lpm_coordinator: Option<Arc<dyn LpmCoordinatorPort>>,
    store: Option<Arc<dyn MitigationStore>>,
}

impl IpsAppService {
    pub fn new(engine: IpsEngine, metrics: Arc<dyn MetricsPort>) -> Self {
        Self {
            engine,
            rules: Vec::new(),
            metrics,
            mode: DomainMode::default(),
            enabled: true,
            geoip: None,
            lpm_coordinator: None,
            store: None,
        }
    }

    /// Write every blacklist decision down, so a restart does not unblock what
    /// the agent decided to block.
    ///
    /// The store is written through on the way out and read back by whoever
    /// owns startup, which hands the entries still in force to
    /// [`Self::restore_block`]. A store that fails costs the agent its memory
    /// of a decision and never the decision itself: every write logs and
    /// carries on.
    pub fn set_mitigation_store(&mut self, store: Arc<dyn MitigationStore>) {
        self.store = Some(store);
    }

    /// Write down what is currently known about `ip`, if it is blacklisted.
    fn write_down(&self, ip: IpAddr) {
        let Some(ref store) = self.store else {
            return;
        };
        let entries = self.engine.blacklist_entries();
        let Some(entry) = entries.get(&ip) else {
            return;
        };
        let block = PersistedBlock::from_entry(entry, SystemTime::now());
        if let Err(e) = store.save_block(&block) {
            tracing::warn!(%ip, error = %e, "IPS block not written down, it will not survive a restart");
        }
    }

    /// Forget a written-down block, because it was lifted or expired.
    fn forget(&self, ip: IpAddr) {
        let Some(ref store) = self.store else {
            return;
        };
        if let Err(e) = store.remove_block(ip) {
            tracing::warn!(%ip, error = %e, "lifted IPS block still written down, a restart would reinstate it");
        }
    }

    /// Put a block that was written down before the restart back in force, for
    /// `remaining` rather than for its original TTL.
    ///
    /// The record is not written again: it already carries the time the block
    /// was taken, and re-dating it on every restart is what would turn an hour
    /// of containment into an open-ended one. The detection count starts over,
    /// because what is restored is the decision, not the evidence behind it.
    pub fn restore_block(
        &self,
        block: &PersistedBlock,
        remaining: Duration,
    ) -> Result<(), DomainError> {
        self.engine
            .add_to_blacklist(
                block.ip,
                block.reason.clone(),
                block.auto_generated,
                remaining,
            )
            .map_err(DomainError::from)?;
        self.update_blacklist_metric();
        self.apply_enforcements(&[EnforcementAction::BlacklistIp {
            ip: block.ip,
            ttl: remaining,
        }]);
        Ok(())
    }

    /// Set the `GeoIP` port for country-aware auto-blacklist thresholds.
    pub fn set_geoip_port(&mut self, port: Arc<dyn GeoIpPort>) {
        self.geoip = Some(port);
    }

    /// Set the LPM coordinator for kernel-side /24 subnet enforcement.
    ///
    /// The tries are empty when a firewall has just been loaded, so every
    /// blacklist entry still in force is installed in them.
    pub fn set_lpm_coordinator(&mut self, coordinator: Arc<dyn LpmCoordinatorPort>) {
        self.lpm_coordinator = Some(coordinator);
        let in_force: Vec<EnforcementAction> = self
            .engine
            .blacklist_entries()
            .into_values()
            .filter(|entry| !entry.is_expired())
            .map(|entry| EnforcementAction::BlacklistIp {
                ip: entry.ip,
                ttl: entry.ttl.saturating_sub(entry.added_at.elapsed()),
            })
            .collect();
        self.apply_enforcements(&in_force);
    }

    pub fn mode(&self) -> DomainMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: DomainMode) {
        self.mode = mode;
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        tracing::info!(enabled, "IPS service toggled");
    }

    /// Whether a block written now through [`Self::add_to_blacklist`] drops
    /// the source in the datapath.
    ///
    /// In alert mode a block is recorded and nothing is installed, and with
    /// no firewall program loaded there is no map for the host route to go
    /// into. The reason names the setting that would make it enforce.
    pub fn block_enforcement(&self) -> Enforcement {
        if self.mode != DomainMode::Block {
            return Enforcement::inert(
                "ips.mode is alert: a block is recorded, not installed; set ips.mode: block",
            );
        }
        if self.lpm_coordinator.is_none() {
            return Enforcement::inert(
                "the firewall program is not loaded, so a block has no datapath to go into; set firewall.enabled: true",
            );
        }
        Enforcement::Enforces
    }

    /// Check if a source IP is blacklisted. Returns `true` if the IP
    /// is actively blocked by the IPS blacklist.
    pub fn is_blacklisted(&self, ip: IpAddr) -> bool {
        self.engine.is_blacklisted(ip)
    }

    /// Record a detection event for the given source IP.
    /// Returns enforcement actions if the threshold is reached.
    ///
    /// In `Alert` mode, the detection is still counted and the blacklist
    /// entry is created, but the caller should not enforce the action
    /// (observation only).
    pub fn record_detection(&self, ip: IpAddr) -> Vec<EnforcementAction> {
        let src_country = self.resolve_country(&ip);
        let actions = self
            .engine
            .record_detection_with_country(ip, src_country.as_deref());

        if !actions.is_empty() {
            self.metrics.record_ips_block();
            self.update_blacklist_metric();
            self.apply_enforcements(&actions);
            // An automatic block is the one most likely to be lost to a
            // restart, because nobody typed it and nobody will type it again.
            for action in &actions {
                if let EnforcementAction::BlacklistIp { ip, .. } = action {
                    self.write_down(*ip);
                }
            }
        }

        actions
    }

    /// Manually add an IP to the blacklist.
    ///
    /// The entry is pushed to the firewall LPM Trie as a host route, so the
    /// kernel drops the source without waiting for a userspace verdict. When
    /// the datapath refuses the route, the entry is taken back out of the
    /// blacklist and the refusal is returned as
    /// [`IpsError::EnforcementFailed`]: a block the kernel does not hold is
    /// not reported as a block.
    pub fn add_to_blacklist(
        &self,
        ip: IpAddr,
        reason: String,
        ttl: Duration,
    ) -> Result<(), IpsError> {
        self.engine.add_to_blacklist(ip, reason, false, ttl)?;
        if let Err(e) = self.install_host_route(ip, ttl) {
            if let Err(rollback) = self.engine.remove_from_blacklist(&ip) {
                tracing::warn!(%ip, "IPS blacklist: refused entry could not be taken back: {rollback}");
            }
            tracing::warn!(addr = %ip, "IPS blacklist: datapath refused the entry: {e}");
            return Err(IpsError::EnforcementFailed(format!(
                "the datapath refused the host route for {ip}: {e}"
            )));
        }
        self.update_blacklist_metric();
        self.write_down(ip);
        tracing::info!(%ip, "IPS blacklist entry added");
        Ok(())
    }

    /// Install the host route that drops `ip` for `ttl`, when the IPS
    /// enforces and a firewall is loaded. In alert mode, or before a firewall
    /// is attached, there is nothing to install and nothing can be refused.
    ///
    /// The route carries its deadline into the kernel, so the block ends at
    /// its time even while the agent is stopped.
    fn install_host_route(&self, ip: IpAddr, ttl: Duration) -> Result<(), DomainError> {
        let Some(ref coordinator) = self.lpm_coordinator else {
            return Ok(());
        };
        if self.mode != DomainMode::Block {
            tracing::debug!("IPS in alert mode: enforcement recorded but not installed");
            return Ok(());
        }
        let (v4, v6) = Self::ip_to_lpm_entries(ip, host_prefix_len(ip), ACTION_DROP);
        coordinator.insert_entries_until("ips", &v4, &v6, ttl)?;
        tracing::info!(addr = %ip, "IPS blacklist: injected LPM entry");
        Ok(())
    }

    /// Stop a source an imported rule's `drop` or `reject` matched on.
    ///
    /// The source joins the blacklist for the policy's blacklist duration,
    /// and its later packets are dropped by the firewall, or answered with a
    /// TCP reset or an ICMP unreachable when `answer` is set. The packet that
    /// matched has already gone through: the agent reads a copy of it.
    ///
    /// Returns whether the block was installed. In alert mode it is recorded
    /// only, as every IPS block; a source already blocked or whitelisted is
    /// left as it is. A block brought back after a restart drops, whichever
    /// action installed it.
    pub fn stop_source(&self, ip: IpAddr, reason: String, answer: bool) -> bool {
        let ttl = self.engine.policy().max_blacklist_duration;
        if let Err(e) = self.engine.add_to_blacklist(ip, reason, true, ttl) {
            tracing::debug!(%ip, "imported rule did not block its source: {e}");
            return false;
        }
        self.metrics.record_ips_block();
        self.update_blacklist_metric();
        self.write_down(ip);
        if self.mode != DomainMode::Block {
            return false;
        }
        let Some(ref coordinator) = self.lpm_coordinator else {
            return false;
        };
        let action = if answer { ACTION_REJECT } else { ACTION_DROP };
        let (v4, v6) = Self::ip_to_lpm_entries(ip, host_prefix_len(ip), action);
        match coordinator.insert_entries_until("ips", &v4, &v6, ttl) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(addr = %ip, "imported rule: failed to inject LPM entry: {e}");
                false
            }
        }
    }

    /// Remove an IP from the blacklist, and its host route from the datapath.
    pub fn remove_from_blacklist(&self, ip: IpAddr) -> Result<(), DomainError> {
        self.engine
            .remove_from_blacklist(&ip)
            .map_err(DomainError::from)?;
        self.update_blacklist_metric();
        self.apply_enforcements(&[EnforcementAction::UnblacklistIp { ip }]);
        self.forget(ip);
        tracing::info!(%ip, "IPS blacklist entry removed");
        Ok(())
    }

    /// List all current blacklist entries.
    pub fn list_blacklist(&self) -> Vec<BlacklistEntry> {
        self.engine.blacklist_entries().values().cloned().collect()
    }

    /// Remove all entries from the blacklist, and their host routes.
    ///
    /// Subnet blocks are left alone: they are tracked separately and expire
    /// on their own TTL.
    pub fn clear_blacklist(&self) {
        let removals: Vec<EnforcementAction> = self
            .engine
            .blacklist_entries()
            .into_keys()
            .map(|ip| EnforcementAction::UnblacklistIp { ip })
            .collect();
        self.engine.clear_blacklist();
        self.update_blacklist_metric();
        self.apply_enforcements(&removals);
        if let Some(ref store) = self.store
            && let Err(e) = store.clear_blocks()
        {
            tracing::warn!(error = %e, "cleared IPS blacklist still written down, a restart would reinstate it");
        }
        tracing::info!("IPS blacklist cleared");
    }

    /// Return the current blacklist size.
    pub fn blacklist_size(&self) -> usize {
        self.engine.blacklist_size()
    }

    /// Run periodic cleanup of expired entries. Returns enforcement actions
    /// for the map updater to remove entries from the eBPF map.
    pub fn cleanup_expired(&self) -> Vec<EnforcementAction> {
        let actions = self.engine.cleanup_expired();
        if !actions.is_empty() {
            self.update_blacklist_metric();
            self.apply_enforcements(&actions);
            for action in &actions {
                if let EnforcementAction::UnblacklistIp { ip } = action {
                    self.forget(*ip);
                }
            }
        }
        actions
    }

    /// Update the IPS policy (e.g., during hot-reload).
    pub fn set_policy(&mut self, policy: IpsPolicy) {
        self.engine.set_policy(policy);
    }

    /// Read-only access to the current policy.
    pub fn policy(&self) -> &IpsPolicy {
        self.engine.policy()
    }

    /// Replace the whitelist entries (delegates to engine).
    pub fn reload_whitelist(&mut self, entries: Vec<WhitelistEntry>) {
        self.engine.set_whitelist(entries);
    }

    /// Set the sampling mode for detection processing.
    pub fn set_sampling(&mut self, mode: SamplingMode) {
        self.engine.set_sampling(mode);
    }

    /// Check whether a packet should be processed based on the sampling mode.
    pub fn should_process(&self, src_ip: u32, dst_ip: u32) -> bool {
        self.engine.should_process(src_ip, dst_ip)
    }

    /// Reload IPS rules. Stores them for per-rule mode tracking.
    /// Returns `Ok(())` on success, or a domain error if rule IDs
    /// are duplicated.
    pub fn reload_rules(&mut self, rules: Vec<IdsRule>) -> Result<(), DomainError> {
        // Check for duplicate IDs
        let mut seen = std::collections::HashSet::new();
        for rule in &rules {
            if !seen.insert(&rule.id) {
                return Err(DomainError::DuplicateRule(rule.id.0.clone()));
            }
        }
        self.rules = rules;
        self.metrics
            .set_rules_loaded("ips", self.rules.len() as u64);
        Ok(())
    }

    /// List all current IPS rules with their modes.
    pub fn list_rules(&self) -> &[IdsRule] {
        &self.rules
    }

    /// Number of IPS rules loaded.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Toggle a single rule's mode. Returns the old mode for logging,
    /// or an error if the rule is not found.
    pub fn update_rule_mode(
        &mut self,
        rule_id: &str,
        new_mode: DomainMode,
    ) -> Result<DomainMode, DomainError> {
        let rule = self
            .rules
            .iter_mut()
            .find(|r| r.id.0 == rule_id)
            .ok_or_else(|| DomainError::RuleNotFound(rule_id.to_string()))?;
        let old_mode = rule.mode;
        rule.mode = new_mode;
        Ok(old_mode)
    }

    /// Push enforcement actions to the firewall LPM Trie maps.
    ///
    /// A blacklisted IP becomes a host route (/32 or /128) and a subnet block
    /// becomes a /24 or /48, both under the `ips` source tag so that reloading
    /// another source never erases them.
    ///
    /// In `Alert` mode nothing is installed: the blacklist still records what
    /// would have been blocked, which is what makes the mode a dry run rather
    /// than an off switch. Removals always go through, so lowering the mode
    /// never strands an entry in the kernel.
    fn apply_enforcements(&self, actions: &[EnforcementAction]) {
        let Some(ref coordinator) = self.lpm_coordinator else {
            return;
        };
        let enforcing = self.mode == DomainMode::Block;

        for action in actions {
            if !enforcing
                && matches!(
                    action,
                    EnforcementAction::BlacklistIp { .. } | EnforcementAction::BlockSubnet { .. }
                )
            {
                tracing::debug!("IPS in alert mode: enforcement recorded but not installed");
                continue;
            }
            match action {
                EnforcementAction::BlacklistIp { ip, ttl } => {
                    let (src_v4, src_v6) =
                        Self::ip_to_lpm_entries(*ip, host_prefix_len(*ip), ACTION_DROP);
                    if let Err(e) = coordinator.insert_entries_until("ips", &src_v4, &src_v6, *ttl)
                    {
                        tracing::warn!(addr = %ip, "IPS blacklist: failed to inject LPM entry: {e}");
                    } else {
                        tracing::info!(addr = %ip, "IPS blacklist: injected LPM entry");
                    }
                }
                EnforcementAction::UnblacklistIp { ip } => {
                    let (src_v4, src_v6) =
                        Self::ip_to_lpm_entries(*ip, host_prefix_len(*ip), ACTION_DROP);
                    if let Err(e) = coordinator.remove_entries("ips", &src_v4, &src_v6) {
                        tracing::warn!(addr = %ip, "IPS blacklist: failed to remove LPM entry: {e}");
                    } else {
                        tracing::info!(addr = %ip, "IPS blacklist: removed LPM entry");
                    }
                }
                EnforcementAction::BlockSubnet {
                    addr,
                    prefix_len,
                    ttl,
                } => {
                    let (src_v4, src_v6) = Self::ip_to_lpm_entries(*addr, *prefix_len, ACTION_DROP);
                    if let Err(e) = coordinator.insert_entries_until("ips", &src_v4, &src_v6, *ttl)
                    {
                        tracing::warn!(
                            addr = %addr,
                            prefix_len,
                            "IPS subnet block: failed to inject LPM entry: {e}"
                        );
                    } else {
                        tracing::info!(
                            addr = %addr,
                            prefix_len,
                            "IPS subnet block: injected LPM entry"
                        );
                    }
                }
                EnforcementAction::UnblockSubnet { addr, prefix_len } => {
                    let (src_v4, src_v6) = Self::ip_to_lpm_entries(*addr, *prefix_len, ACTION_DROP);
                    if let Err(e) = coordinator.remove_entries("ips", &src_v4, &src_v6) {
                        tracing::warn!(
                            addr = %addr,
                            prefix_len,
                            "IPS subnet unblock: failed to remove LPM entry: {e}"
                        );
                    } else {
                        tracing::info!(
                            addr = %addr,
                            prefix_len,
                            "IPS subnet unblock: removed LPM entry"
                        );
                    }
                }
            }
        }
    }

    /// Convert an IP address + prefix to LPM entry vectors.
    fn ip_to_lpm_entries(
        addr: IpAddr,
        prefix_len: u8,
        action: u8,
    ) -> (Vec<FirewallLpmEntryV4>, Vec<FirewallLpmEntryV6>) {
        match addr {
            IpAddr::V4(v4) => {
                let entry = FirewallLpmEntryV4 {
                    prefix_len: u32::from(prefix_len),
                    addr: v4.octets(),
                    action,
                };
                (vec![entry], Vec::new())
            }
            IpAddr::V6(v6) => {
                let entry = FirewallLpmEntryV6 {
                    prefix_len: u32::from(prefix_len),
                    addr: v6.octets(),
                    action,
                };
                (Vec::new(), vec![entry])
            }
        }
    }

    fn update_blacklist_metric(&self) {
        self.metrics
            .set_ips_blacklist_size(self.engine.blacklist_size() as u64);
    }

    /// Resolve the country code for an IP address via `GeoIP`.
    pub fn resolve_country(&self, ip: &IpAddr) -> Option<String> {
        let geoip = self.geoip.as_ref()?;
        geoip.lookup(ip).and_then(|info| info.country_code)
    }
}

/// Thread-safe wrapper implementing `IpsBlacklistPort` for use by the
/// DNS blocklist service. Delegates to the shared `IpsAppService` behind
/// an `ArcSwap` so that the same IPS state is used by the main pipeline
/// and the DNS blocklist injection path.
///
/// Uses `load()` for lock-free access. IPS `add_to_blacklist` and
/// `remove_from_blacklist` are now `&self` (interior mutability in the engine).
pub struct IpsBlacklistAdapter {
    inner: Arc<arc_swap::ArcSwap<IpsAppService>>,
}

impl IpsBlacklistAdapter {
    pub fn new(service: Arc<arc_swap::ArcSwap<IpsAppService>>) -> Self {
        Self { inner: service }
    }
}

impl ports::secondary::ips_blacklist_port::IpsBlacklistPort for IpsBlacklistAdapter {
    fn add_to_blacklist(
        &self,
        ip: IpAddr,
        reason: String,
        ttl: Duration,
    ) -> Result<(), DomainError> {
        let svc = self.inner.load();
        svc.add_to_blacklist(ip, reason, ttl)
            .map_err(DomainError::from)
    }

    fn remove_from_blacklist(&self, ip: &IpAddr) -> Result<(), DomainError> {
        let svc = self.inner.load();
        svc.remove_from_blacklist(*ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ports::secondary::metrics_port::{
        AlertMetrics, AuditMetrics, ConfigMetrics, ConntrackMetrics, ContainerMetrics, CtMetrics,
        DdosMetrics, DlpMetrics, DnsMetrics, DomainMetrics, EventMetrics, FingerprintMetrics,
        FirewallMetrics, IpsMetrics, LbMetrics, PacketMetrics, RoutingMetrics, SystemMetrics,
        ThreatIntelMetrics, ZoneMetrics,
    };
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestMetrics {
        blacklist_size: AtomicU64,
        blocks: AtomicU64,
    }

    impl TestMetrics {
        fn new() -> Self {
            Self {
                blacklist_size: AtomicU64::new(0),
                blocks: AtomicU64::new(0),
            }
        }
    }

    impl PacketMetrics for TestMetrics {}
    impl FirewallMetrics for TestMetrics {}
    impl AlertMetrics for TestMetrics {}
    impl IpsMetrics for TestMetrics {
        fn set_ips_blacklist_size(&self, size: u64) {
            self.blacklist_size.store(size, Ordering::Relaxed);
        }
        fn record_ips_block(&self) {
            self.blocks.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl DnsMetrics for TestMetrics {}
    impl DomainMetrics for TestMetrics {}
    impl SystemMetrics for TestMetrics {}
    impl ConfigMetrics for TestMetrics {}
    impl EventMetrics for TestMetrics {}
    impl DlpMetrics for TestMetrics {}
    impl DdosMetrics for TestMetrics {}
    impl ConntrackMetrics for TestMetrics {}
    impl RoutingMetrics for TestMetrics {}
    impl AuditMetrics for TestMetrics {}
    impl LbMetrics for TestMetrics {}
    impl FingerprintMetrics for TestMetrics {}
    impl ContainerMetrics for TestMetrics {}
    impl CtMetrics for TestMetrics {}
    impl ThreatIntelMetrics for TestMetrics {}
    impl ZoneMetrics for TestMetrics {}

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn make_service() -> (IpsAppService, Arc<TestMetrics>) {
        let metrics = Arc::new(TestMetrics::new());
        let policy = IpsPolicy {
            max_blacklist_duration: Duration::from_mins(1),
            auto_blacklist_threshold: 3,
            max_blacklist_size: 100,
            country_thresholds: None,
        };
        let engine = IpsEngine::new(policy);
        let svc = IpsAppService::new(engine, Arc::clone(&metrics) as Arc<dyn MetricsPort>);
        (svc, metrics)
    }

    #[test]
    fn mode_and_enabled_defaults() {
        let (svc, _) = make_service();
        assert_eq!(svc.mode(), DomainMode::Alert);
        assert!(svc.enabled());
    }

    #[test]
    fn set_mode_and_enabled() {
        let (mut svc, _) = make_service();
        svc.set_mode(DomainMode::Block);
        svc.set_enabled(false);
        assert_eq!(svc.mode(), DomainMode::Block);
        assert!(!svc.enabled());
    }

    #[test]
    fn blacklisted_ip_detected() {
        let (svc, _) = make_service();
        let addr = ip(10, 0, 0, 1);
        svc.add_to_blacklist(addr, "manual".into(), Duration::from_mins(1))
            .unwrap();
        assert!(svc.is_blacklisted(addr));
    }

    #[test]
    fn non_blacklisted_ip() {
        let (svc, _) = make_service();
        assert!(!svc.is_blacklisted(ip(10, 0, 0, 1)));
    }

    #[test]
    fn detection_threshold_triggers_enforcement() {
        let (svc, metrics) = make_service();
        let addr = ip(192, 168, 1, 100);

        assert!(svc.record_detection(addr).is_empty()); // 1
        assert!(svc.record_detection(addr).is_empty()); // 2
        let actions = svc.record_detection(addr); // 3 = threshold
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0], EnforcementAction::BlacklistIp { .. }));

        assert!(svc.is_blacklisted(addr));
        assert_eq!(metrics.blocks.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.blacklist_size.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn blacklist_crud() {
        let (svc, metrics) = make_service();
        let addr = ip(10, 0, 0, 1);

        // Add
        svc.add_to_blacklist(addr, "test".into(), Duration::from_mins(1))
            .unwrap();
        assert_eq!(svc.blacklist_size(), 1);
        assert_eq!(metrics.blacklist_size.load(Ordering::Relaxed), 1);

        // List
        let entries = svc.list_blacklist();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, addr);

        // Remove
        svc.remove_from_blacklist(addr).unwrap();
        assert_eq!(svc.blacklist_size(), 0);
        assert_eq!(metrics.blacklist_size.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn clear_blacklist() {
        let (svc, metrics) = make_service();
        svc.add_to_blacklist(ip(10, 0, 0, 1), "a".into(), Duration::from_mins(1))
            .unwrap();
        svc.add_to_blacklist(ip(10, 0, 0, 2), "b".into(), Duration::from_mins(1))
            .unwrap();
        svc.clear_blacklist();
        assert_eq!(svc.blacklist_size(), 0);
        assert_eq!(metrics.blacklist_size.load(Ordering::Relaxed), 0);
    }

    #[derive(Default)]
    struct TestStore {
        blocks: Mutex<std::collections::HashMap<IpAddr, PersistedBlock>>,
        cleared: AtomicU64,
    }

    impl MitigationStore for TestStore {
        fn save_block(&self, block: &PersistedBlock) -> Result<(), DomainError> {
            self.blocks.lock().unwrap().insert(block.ip, block.clone());
            Ok(())
        }

        fn remove_block(&self, ip: IpAddr) -> Result<(), DomainError> {
            self.blocks.lock().unwrap().remove(&ip);
            Ok(())
        }

        fn clear_blocks(&self) -> Result<(), DomainError> {
            self.blocks.lock().unwrap().clear();
            self.cleared.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn load_blocks(&self) -> Result<Vec<PersistedBlock>, DomainError> {
            Ok(self.blocks.lock().unwrap().values().cloned().collect())
        }

        fn save_action(
            &self,
            _action: &domain::response::entity::ResponseAction,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn remove_action(&self, _id: &str) -> Result<(), DomainError> {
            Ok(())
        }

        fn load_actions(
            &self,
        ) -> Result<Vec<domain::response::entity::ResponseAction>, DomainError> {
            Ok(Vec::new())
        }
    }

    struct FailingStore;

    impl MitigationStore for FailingStore {
        fn save_block(&self, _block: &PersistedBlock) -> Result<(), DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn remove_block(&self, _ip: IpAddr) -> Result<(), DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn clear_blocks(&self) -> Result<(), DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn load_blocks(&self) -> Result<Vec<PersistedBlock>, DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn save_action(
            &self,
            _action: &domain::response::entity::ResponseAction,
        ) -> Result<(), DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn remove_action(&self, _id: &str) -> Result<(), DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
        fn load_actions(
            &self,
        ) -> Result<Vec<domain::response::entity::ResponseAction>, DomainError> {
            Err(DomainError::EngineError("no disk".to_string()))
        }
    }

    fn service_with_store(store: Arc<dyn MitigationStore>) -> IpsAppService {
        let mut svc = IpsAppService::new(
            IpsEngine::new(IpsPolicy::default()),
            Arc::new(TestMetrics::new()),
        );
        svc.set_mitigation_store(store);
        svc
    }

    #[test]
    fn a_block_is_written_down_when_it_is_taken_and_forgotten_when_it_is_lifted() {
        let store = Arc::new(TestStore::default());
        let svc = service_with_store(store.clone());
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(30))
            .expect("the block");
        let written = store.load_blocks().unwrap();
        assert_eq!(
            written.len(),
            1,
            "the decision is on disk, not only in memory"
        );
        assert_eq!(written[0].reason, "manual");
        assert_eq!(written[0].ttl_secs, 1800);
        assert!(!written[0].auto_generated);

        svc.remove_from_blacklist(ip).expect("the lift");
        assert!(
            store.load_blocks().unwrap().is_empty(),
            "a lifted block must not come back on the next start"
        );
    }

    #[test]
    fn clearing_the_blacklist_clears_what_was_written_down() {
        let store = Arc::new(TestStore::default());
        let svc = service_with_store(store.clone());
        svc.add_to_blacklist(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
            "manual".to_string(),
            Duration::from_mins(5),
        )
        .expect("the block");

        svc.clear_blacklist();
        assert!(store.load_blocks().unwrap().is_empty());
        assert_eq!(store.cleared.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_expired_block_is_forgotten_by_the_sweeper() {
        let store = Arc::new(TestStore::default());
        let svc = service_with_store(store.clone());
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_nanos(1))
            .expect("the block");
        assert_eq!(store.load_blocks().unwrap().len(), 1);

        std::thread::sleep(Duration::from_millis(5));
        let actions = svc.cleanup_expired();
        assert_eq!(actions.len(), 1);
        assert!(
            store.load_blocks().unwrap().is_empty(),
            "an expiry sweeps the record too, or the restart reinstates it"
        );
    }

    #[test]
    fn a_restored_block_is_in_force_for_what_was_left_of_it() {
        let svc = service_with_store(Arc::new(TestStore::default()));
        let block = PersistedBlock {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)),
            reason: "ids threshold reached".to_string(),
            auto_generated: true,
            added_at_ns: 1_700_000_000_000_000_000,
            ttl_secs: 3600,
            detection_count: 9,
        };
        svc.restore_block(&block, Duration::from_mins(10))
            .expect("the restore");

        assert!(svc.is_blacklisted(block.ip));
        let entries = svc.list_blacklist();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ttl, Duration::from_mins(10));
        assert_eq!(entries[0].reason, "ids threshold reached");
        assert!(
            entries[0].auto_generated,
            "an automatic block comes back as automatic"
        );
    }

    #[test]
    fn a_restore_does_not_re_date_the_record() {
        let store = Arc::new(TestStore::default());
        let svc = service_with_store(store.clone());
        let block = PersistedBlock {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            reason: "manual".to_string(),
            auto_generated: false,
            added_at_ns: 1_700_000_000_000_000_000,
            ttl_secs: 3600,
            detection_count: 1,
        };
        svc.restore_block(&block, Duration::from_mins(10))
            .expect("the restore");
        assert!(
            store.load_blocks().unwrap().is_empty(),
            "restoring writes nothing: a restart loop must not push the expiry outwards"
        );
    }

    #[test]
    fn a_store_that_fails_costs_the_memory_and_not_the_block() {
        let svc = service_with_store(Arc::new(FailingStore));
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("the block is taken even with no store");
        assert!(svc.is_blacklisted(ip));
        svc.remove_from_blacklist(ip).expect("the lift still works");
        assert!(!svc.is_blacklisted(ip));
    }

    #[test]
    fn with_no_store_nothing_changes() {
        let svc = IpsAppService::new(
            IpsEngine::new(IpsPolicy::default()),
            Arc::new(TestMetrics::new()),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("the block");
        assert!(svc.is_blacklisted(ip));
    }

    #[test]
    fn cleanup_expired_updates_metrics() {
        let (svc, _) = make_service();
        svc.add_to_blacklist(ip(10, 0, 0, 1), "old".into(), Duration::from_millis(1))
            .unwrap();

        std::thread::sleep(Duration::from_millis(5));
        let actions = svc.cleanup_expired();
        assert_eq!(actions.len(), 1);
        assert_eq!(svc.blacklist_size(), 0);
    }

    #[test]
    fn policy_update() {
        let (mut svc, _) = make_service();
        let new_policy = IpsPolicy {
            max_blacklist_duration: Duration::from_mins(2),
            auto_blacklist_threshold: 5,
            max_blacklist_size: 500,
            country_thresholds: None,
        };
        svc.set_policy(new_policy);
        assert_eq!(svc.policy().auto_blacklist_threshold, 5);
    }

    // ── whitelist + rules ─────────────────────────────────────────

    use domain::common::entity::{Protocol, RuleId, Severity};
    use domain::ips::entity::WhitelistEntry;

    /// Records every LPM mutation so the tests can assert what reached the
    /// datapath rather than only what the engine bookkept.
    #[derive(Default)]
    struct RecordingCoordinator {
        inserted: Mutex<Vec<(u32, [u8; 4])>>,
        actions: Mutex<Vec<u8>>,
        removed: Mutex<Vec<(u32, [u8; 4])>>,
        /// The deadline each timed insert asked the datapath to keep.
        ttls: Mutex<Vec<Duration>>,
    }

    impl LpmCoordinatorPort for RecordingCoordinator {
        fn replace_source_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _dst_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
            _dst_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn insert_entries(
            &self,
            _source: &str,
            src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            let mut guard = self.inserted.lock().expect("lock");
            guard.extend(src_v4.iter().map(|e| (e.prefix_len, e.addr)));
            let mut actions = self.actions.lock().expect("lock");
            actions.extend(src_v4.iter().map(|e| e.action));
            Ok(())
        }

        fn insert_entries_until(
            &self,
            source: &str,
            src_v4: &[FirewallLpmEntryV4],
            src_v6: &[FirewallLpmEntryV6],
            ttl: Duration,
        ) -> Result<(), DomainError> {
            self.ttls.lock().expect("lock").push(ttl);
            self.insert_entries(source, src_v4, src_v6)
        }

        fn remove_entries(
            &self,
            _source: &str,
            src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            let mut guard = self.removed.lock().expect("lock");
            guard.extend(src_v4.iter().map(|e| (e.prefix_len, e.addr)));
            Ok(())
        }

        fn remove_all_for_source(&self, _source: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    fn service_with_coordinator() -> (IpsAppService, Arc<RecordingCoordinator>) {
        let (mut svc, _) = make_service();
        let coordinator = Arc::new(RecordingCoordinator::default());
        svc.set_lpm_coordinator(Arc::clone(&coordinator) as Arc<dyn LpmCoordinatorPort>);
        svc.set_mode(DomainMode::Block);
        (svc, coordinator)
    }

    #[test]
    fn a_block_enforces_only_in_block_mode_with_a_firewall_loaded() {
        let (mut alone, _) = make_service();
        let reason = alone.block_enforcement();
        assert!(reason.reason().is_some_and(|r| r.contains("ips.mode")));

        alone.set_mode(DomainMode::Block);
        let reason = alone.block_enforcement();
        assert!(
            reason
                .reason()
                .is_some_and(|r| r.contains("firewall.enabled"))
        );

        let (mut svc, _) = service_with_coordinator();
        assert_eq!(svc.block_enforcement(), Enforcement::Enforces);
        svc.set_mode(DomainMode::Alert);
        assert!(!svc.block_enforcement().enforces());
    }

    #[test]
    fn an_imported_drop_or_reject_blocks_its_source_from_the_next_packet() {
        let (svc, coordinator) = service_with_coordinator();
        let dropped = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6));
        let rejected = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

        assert!(svc.stop_source(dropped, "drop rule".to_string(), false));
        assert!(svc.stop_source(rejected, "reject rule".to_string(), true));
        // A source already blocked stays as it is.
        assert!(!svc.stop_source(dropped, "drop rule".to_string(), true));

        assert!(svc.is_blacklisted(dropped) && svc.is_blacklisted(rejected));
        assert_eq!(
            *coordinator.inserted.lock().expect("lock"),
            vec![(32, [203, 0, 113, 6]), (32, [203, 0, 113, 7])]
        );
        assert_eq!(
            *coordinator.actions.lock().expect("lock"),
            vec![ACTION_DROP, ACTION_REJECT]
        );
    }

    #[test]
    fn an_imported_drop_in_alert_mode_is_recorded_only() {
        let (mut svc, coordinator) = service_with_coordinator();
        svc.set_mode(DomainMode::Alert);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));

        assert!(!svc.stop_source(ip, "drop rule".to_string(), false));
        assert!(svc.is_blacklisted(ip));
        assert!(coordinator.inserted.lock().expect("lock").is_empty());
    }

    #[test]
    fn alert_mode_blacklists_without_touching_the_datapath() {
        let (mut svc, coordinator) = service_with_coordinator();
        svc.set_mode(DomainMode::Alert);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("blacklist accepted");

        assert!(svc.is_blacklisted(ip));
        assert!(coordinator.inserted.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_new_coordinator_receives_the_blacklist_in_force() {
        let (mut svc, _) = service_with_coordinator();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("blacklist accepted");

        let reloaded = Arc::new(RecordingCoordinator::default());
        svc.set_lpm_coordinator(Arc::clone(&reloaded) as Arc<dyn LpmCoordinatorPort>);

        let inserted = reloaded.inserted.lock().expect("lock");
        assert_eq!(*inserted, vec![(32, [203, 0, 113, 7])]);
    }

    #[test]
    fn blacklisting_installs_a_host_route() {
        let (svc, coordinator) = service_with_coordinator();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("blacklist accepted");

        let inserted = coordinator.inserted.lock().expect("lock");
        assert_eq!(*inserted, vec![(32, [203, 0, 113, 5])]);
    }

    #[test]
    fn every_block_carries_its_deadline_into_the_datapath() {
        let (svc, coordinator) = service_with_coordinator();
        let manual = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21));
        let imported = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22));

        svc.add_to_blacklist(manual, "manual".to_string(), Duration::from_secs(90))
            .expect("blacklist accepted");
        assert!(svc.stop_source(imported, "drop rule".to_string(), false));

        let ttls = coordinator.ttls.lock().expect("lock");
        assert_eq!(
            *ttls,
            vec![
                Duration::from_secs(90),
                svc.engine.policy().max_blacklist_duration
            ]
        );
    }

    #[test]
    fn a_block_brought_back_keeps_only_what_was_left_of_it() {
        let (mut svc, _) = service_with_coordinator();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 23));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("blacklist accepted");

        let reloaded = Arc::new(RecordingCoordinator::default());
        svc.set_lpm_coordinator(Arc::clone(&reloaded) as Arc<dyn LpmCoordinatorPort>);

        let ttls = reloaded.ttls.lock().expect("lock");
        assert_eq!(ttls.len(), 1);
        assert!(ttls[0] <= Duration::from_mins(5) && ttls[0] > Duration::ZERO);
    }

    /// A datapath whose LPM tries refuse every insert, as a full map does.
    struct RefusingCoordinator;

    impl LpmCoordinatorPort for RefusingCoordinator {
        fn replace_source_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _dst_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
            _dst_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn insert_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            Err(DomainError::EngineError(
                "LPM insert failed: No space left on device".to_string(),
            ))
        }

        fn remove_entries(
            &self,
            _source: &str,
            _src_v4: &[FirewallLpmEntryV4],
            _src_v6: &[FirewallLpmEntryV6],
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn remove_all_for_source(&self, _source: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[test]
    fn a_blacklist_entry_the_datapath_refuses_is_refused() {
        let store = Arc::new(TestStore::default());
        let (mut svc, metrics) = make_service();
        svc.set_mitigation_store(Arc::clone(&store) as Arc<dyn MitigationStore>);
        svc.set_lpm_coordinator(Arc::new(RefusingCoordinator) as Arc<dyn LpmCoordinatorPort>);
        svc.set_mode(DomainMode::Block);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        let err = svc
            .add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect_err("a refused host route refuses the entry");

        assert!(matches!(err, IpsError::EnforcementFailed(_)), "{err}");
        assert!(err.to_string().contains("203.0.113.9"), "{err}");
        assert!(!svc.is_blacklisted(ip));
        assert_eq!(svc.blacklist_size(), 0);
        assert_eq!(metrics.blacklist_size.load(Ordering::Relaxed), 0);
        assert!(store.blocks.lock().unwrap().is_empty());
    }

    #[test]
    fn a_refused_entry_does_not_reach_the_datapath_in_alert_mode() {
        let (mut svc, _) = make_service();
        svc.set_lpm_coordinator(Arc::new(RefusingCoordinator) as Arc<dyn LpmCoordinatorPort>);
        svc.set_mode(DomainMode::Alert);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("alert mode installs nothing, so nothing is refused");
        assert!(svc.is_blacklisted(ip));
    }

    #[test]
    fn unblacklisting_removes_the_host_route() {
        let (svc, coordinator) = service_with_coordinator();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        svc.add_to_blacklist(ip, "manual".to_string(), Duration::from_mins(5))
            .expect("blacklist accepted");

        svc.remove_from_blacklist(ip).expect("removal accepted");

        let removed = coordinator.removed.lock().expect("lock");
        assert_eq!(*removed, vec![(32, [203, 0, 113, 5])]);
    }

    #[test]
    fn auto_blacklisting_reaches_the_datapath() {
        let (svc, coordinator) = service_with_coordinator();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        for _ in 0..3 {
            svc.record_detection(ip);
        }

        let inserted = coordinator.inserted.lock().expect("lock");
        assert_eq!(*inserted, vec![(32, [198, 51, 100, 7])]);
    }

    #[test]
    fn clearing_the_blacklist_removes_every_host_route() {
        let (svc, coordinator) = service_with_coordinator();
        svc.add_to_blacklist(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            "manual".to_string(),
            Duration::from_mins(5),
        )
        .expect("blacklist accepted");

        svc.clear_blacklist();

        let removed = coordinator.removed.lock().expect("lock");
        assert_eq!(*removed, vec![(32, [203, 0, 113, 5])]);
    }

    fn make_ips_rule(id: &str, mode: DomainMode) -> IdsRule {
        IdsRule {
            id: RuleId(id.to_string()),
            description: format!("Test {id}"),
            severity: Severity::Medium,
            mode,
            protocol: Protocol::Tcp,
            dst_port: Some(22),
            src_port: None,
            pattern: String::new(),
            enabled: true,
            threshold: None,
            domain_pattern: None,
            domain_match_mode: None,
            country_thresholds: None,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            kill_process: false,
            imported: None,
        }
    }

    #[test]
    fn reload_whitelist_updates_engine() {
        let (mut svc, _) = make_service();
        let wl = vec![WhitelistEntry::new(ip(10, 0, 0, 1), None).unwrap()];
        svc.reload_whitelist(wl);
        // Whitelisted IP cannot be added to blacklist
        let result = svc.add_to_blacklist(ip(10, 0, 0, 1), "test".into(), Duration::from_mins(1));
        assert!(result.is_err());
    }

    #[test]
    fn reload_rules_stores_rules() {
        let (mut svc, _) = make_service();
        let rules = vec![
            make_ips_rule("ips-001", DomainMode::Alert),
            make_ips_rule("ips-002", DomainMode::Block),
        ];
        svc.reload_rules(rules).unwrap();
        assert_eq!(svc.rule_count(), 2);
    }

    #[test]
    fn reload_rules_duplicate_fails() {
        let (mut svc, _) = make_service();
        let rules = vec![
            make_ips_rule("ips-001", DomainMode::Alert),
            make_ips_rule("ips-001", DomainMode::Block),
        ];
        assert!(svc.reload_rules(rules).is_err());
    }

    #[test]
    fn list_rules_returns_all() {
        let (mut svc, _) = make_service();
        svc.reload_rules(vec![make_ips_rule("ips-001", DomainMode::Alert)])
            .unwrap();
        let rules = svc.list_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id.0, "ips-001");
    }

    #[test]
    fn update_rule_mode_toggles() {
        let (mut svc, _) = make_service();
        svc.reload_rules(vec![make_ips_rule("ips-001", DomainMode::Alert)])
            .unwrap();
        let old = svc.update_rule_mode("ips-001", DomainMode::Block).unwrap();
        assert_eq!(old, DomainMode::Alert);
        assert_eq!(svc.list_rules()[0].mode, DomainMode::Block);
    }

    #[test]
    fn update_rule_mode_nonexistent_fails() {
        let (mut svc, _) = make_service();
        let result = svc.update_rule_mode("ips-999", DomainMode::Block);
        assert!(matches!(result, Err(DomainError::RuleNotFound(_))));
    }
}
