use std::collections::HashSet;
use std::sync::Arc;

use arc_swap::ArcSwap;

use domain::common::entity::RuleId;
use domain::common::error::DomainError;
use domain::firewall::entity::IpNetwork;
use domain::ratelimit::engine::RateLimitEngine;
use domain::ratelimit::entity::{CountryTierConfig, RateLimitPolicy};
use domain::response::enforcement::Enforcement;
use ports::secondary::alias_resolution_port::AliasResolutionPort;
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::metrics_port::MetricsPort;
use ports::secondary::ratelimit_lpm_port::RateLimitLpmPort;
use ports::secondary::ratelimit_map_port::RateLimitMapPort;

/// Application-level rate limit service.
///
/// Orchestrates the rate limit domain engine, optional eBPF map sync,
/// and metrics updates. Designed to be wrapped in `RwLock` for shared access.
pub struct RateLimitAppService {
    engine: RateLimitEngine,
    map_port: Option<Box<dyn RateLimitMapPort + Send>>,
    lpm_port: Option<Box<dyn RateLimitLpmPort + Send>>,
    alias_resolution: Option<Arc<dyn AliasResolutionPort>>,
    geoip: Option<Arc<dyn GeoIpPort>>,
    metrics: Arc<dyn MetricsPort>,
    enabled: bool,
    default_rate: u64,
    default_burst: u64,
    default_algorithm: u8,
    /// The buckets a response installed, which a configuration reload keeps
    /// beside the file's policies and only their owner lifts, at expiry or
    /// on revoke. Every other policy came from the file or the API.
    containment_ids: HashSet<RuleId>,
    /// The policy ids in the order last handed to the map, which a rule an
    /// event carries is a position in.
    loaded_rules: Arc<ArcSwap<Vec<RuleId>>>,
}

impl RateLimitAppService {
    pub fn new(engine: RateLimitEngine, metrics: Arc<dyn MetricsPort>) -> Self {
        Self {
            engine,
            map_port: None,
            lpm_port: None,
            alias_resolution: None,
            geoip: None,
            metrics,
            enabled: true,
            default_rate: 0,
            default_burst: 0,
            default_algorithm: 0,
            containment_ids: HashSet::new(),
            loaded_rules: Arc::new(ArcSwap::from_pointee(Vec::new())),
        }
    }

    /// The policy ids in the order the map was loaded with, kept current
    /// across reloads, for naming the rule a rate limit event carries.
    pub fn loaded_rules_handle(&self) -> Arc<ArcSwap<Vec<RuleId>>> {
        Arc::clone(&self.loaded_rules)
    }

    /// Set the eBPF map port and perform an initial sync.
    pub fn set_map_port(&mut self, port: Box<dyn RateLimitMapPort + Send>) {
        self.map_port = Some(port);
        self.sync_ebpf_maps();
    }

    /// Clear the eBPF map port (program unloaded).
    pub fn clear_map_port(&mut self) {
        self.map_port = None;
    }

    /// Set the `GeoIP` port for country resolution.
    pub fn set_geoip_port(&mut self, port: Arc<dyn GeoIpPort>) {
        self.geoip = Some(port);
    }

    /// Set the eBPF LPM port for country-tier rate limiting.
    pub fn set_lpm_port(&mut self, port: Box<dyn RateLimitLpmPort + Send>) {
        self.lpm_port = Some(port);
    }

    /// Set the alias resolution port for country code → CIDR resolution.
    pub fn set_alias_resolution(&mut self, port: Arc<dyn AliasResolutionPort>) {
        self.alias_resolution = Some(port);
    }

    /// Reload country-tier rate limit configurations into eBPF LPM Trie maps.
    ///
    /// Resolves country codes to CIDRs via the alias resolution port,
    /// then loads CIDRs and tier configs into the LPM maps.
    pub fn reload_country_tiers(&mut self, tiers: &[CountryTierConfig]) -> Result<(), DomainError> {
        let Some(ref mut lpm_port) = self.lpm_port else {
            return Ok(());
        };
        let Some(ref resolver) = self.alias_resolution else {
            return Ok(());
        };

        // Clear existing tier CIDRs
        lpm_port.clear_tier_cidrs()?;

        let mut v4_entries: Vec<(u32, [u8; 4], u8)> = Vec::new();
        let mut v6_entries: Vec<(u32, [u8; 16], u8)> = Vec::new();
        let mut tier_configs: Vec<(u8, ebpf_common::ratelimit::RateLimitConfig)> = Vec::new();

        for tier in tiers {
            // Resolve country codes to CIDRs
            let networks = resolver.lookup_geoip(&tier.country_codes)?;

            for network in &networks {
                match network {
                    IpNetwork::V4 { addr, prefix_len } => {
                        let addr_bytes = addr.to_be_bytes();
                        v4_entries.push((u32::from(*prefix_len), addr_bytes, tier.tier_id));
                    }
                    IpNetwork::V6 { addr, prefix_len } => {
                        v6_entries.push((u32::from(*prefix_len), *addr, tier.tier_id));
                    }
                }
            }

            tier_configs.push((tier.tier_id, tier.to_ebpf_config()));

            tracing::info!(
                tier_id = tier.tier_id,
                countries = ?tier.country_codes,
                cidrs = networks.len(),
                "resolved country tier CIDRs"
            );
        }

        // Load into eBPF maps
        if !v4_entries.is_empty() {
            lpm_port.load_tier_cidrs_v4(&v4_entries)?;
        }
        if !v6_entries.is_empty() {
            lpm_port.load_tier_cidrs_v6(&v6_entries)?;
        }
        if !tier_configs.is_empty() {
            lpm_port.load_tier_configs(&tier_configs)?;
        }

        tracing::info!(
            tiers = tiers.len(),
            v4_cidrs = v4_entries.len(),
            v6_cidrs = v6_entries.len(),
            "country-tier rate limit configuration loaded"
        );

        Ok(())
    }

    /// Set the default rate limit parameters used for eBPF map sync.
    pub fn set_defaults(&mut self, rate: u64, burst: u64, algorithm: u8) {
        self.default_rate = rate;
        self.default_burst = burst;
        self.default_algorithm = algorithm;
    }

    /// Reload the policies the configuration gives, keeping every containment
    /// bucket beside them.
    ///
    /// The file's policies replace every other policy. A containment bucket
    /// stays, unless the file now names a policy with the same identifier:
    /// the file's policy is installed and the bucket is forgotten, because the
    /// file is what the next restart runs. A bucket kept here is still lifted
    /// by its owner when it expires.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine refuses the merged set, in which case
    /// the policies in force and the containment buckets are unchanged.
    pub fn reload_policies(&mut self, policies: Vec<RateLimitPolicy>) -> Result<(), DomainError> {
        let count = policies.len();
        let mut merged = policies;
        let from_file = merged.len();
        let mut kept = HashSet::new();
        let mut superseded = Vec::new();
        for held in self
            .engine
            .policies()
            .iter()
            .filter(|p| self.containment_ids.contains(&p.id))
        {
            if merged[..from_file].iter().any(|p| p.id == held.id) {
                superseded.push(held.id.clone());
            } else {
                kept.insert(held.id.clone());
                merged.push(held.clone());
            }
        }
        self.engine.reload(merged)?;
        for id in &superseded {
            tracing::warn!(
                id = id.0,
                "containment bucket replaced by the configuration policy with the same id"
            );
        }
        self.containment_ids = kept;
        self.sync_ebpf_maps();
        self.update_metrics();
        tracing::info!(
            count,
            containment = self.containment_ids.len(),
            "rate limit policies reloaded"
        );
        Ok(())
    }

    /// Add a rate limit policy.
    pub fn add_policy(&mut self, policy: RateLimitPolicy) -> Result<(), DomainError> {
        self.engine.add_policy(policy)?;
        self.sync_ebpf_maps();
        self.update_metrics();
        Ok(())
    }

    /// Install a containment bucket: a policy a response wrote, which a
    /// configuration reload keeps beside the file's policies until its owner
    /// lifts it through [`Self::remove_containment`].
    ///
    /// # Errors
    ///
    /// Returns an error when the policy is invalid or its identifier is
    /// already taken, in which case nothing is installed.
    pub fn add_containment(&mut self, policy: RateLimitPolicy) -> Result<(), DomainError> {
        let id = policy.id.clone();
        self.add_policy(policy)?;
        self.containment_ids.insert(id);
        Ok(())
    }

    /// Lift a containment bucket. Answers whether one was lifted: `false`
    /// when no containment bucket carries `id`, because it is already gone or
    /// a configuration policy took its identifier, which this call leaves in
    /// place.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine refuses the removal.
    pub fn remove_containment(&mut self, id: &RuleId) -> Result<bool, DomainError> {
        if !self.containment_ids.contains(id) {
            return Ok(false);
        }
        self.remove_policy(id)?;
        Ok(true)
    }

    /// Whether `id` names a bucket a response installed.
    pub fn is_containment(&self, id: &RuleId) -> bool {
        self.containment_ids.contains(id)
    }

    /// Remove a policy by ID, whoever wrote it.
    pub fn remove_policy(&mut self, id: &RuleId) -> Result<(), DomainError> {
        self.engine.remove_policy(id)?;
        self.containment_ids.remove(id);
        self.sync_ebpf_maps();
        self.update_metrics();
        Ok(())
    }

    /// Return a slice of all loaded policies.
    pub fn policies(&self) -> &[RateLimitPolicy] {
        self.engine.policies()
    }

    /// Return the number of loaded policies.
    pub fn policy_count(&self) -> usize {
        self.engine.policy_count()
    }

    /// Return whether the rate limit service is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Set the enabled state.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        tracing::info!(enabled, "rate limit service toggled");
    }

    /// Whether a policy written now is metered by the XDP rate limiter.
    ///
    /// With the rate limiter off or its program not loaded, a bucket is kept
    /// in memory and nothing drops. The reason names the setting that would
    /// make it enforce.
    pub fn enforcement(&self) -> Enforcement {
        if !self.enabled {
            return Enforcement::inert(
                "ratelimit.enabled is false: a bucket is kept, not metered; set ratelimit.enabled: true",
            );
        }
        if self.map_port.is_none() {
            return Enforcement::inert(
                "the xdp-ratelimit program is not loaded on this host, so a bucket reaches no datapath",
            );
        }
        Enforcement::Enforces
    }

    /// Full-reload sync: push all engine policies to the eBPF config map.
    fn sync_ebpf_maps(&mut self) {
        let Some(ref mut map) = self.map_port else {
            return;
        };

        let policies = self.engine.policies();
        self.loaded_rules
            .store(Arc::new(policies.iter().map(|p| p.id.clone()).collect()));
        if let Err(e) = map.load_policies(
            policies,
            self.default_rate,
            self.default_burst,
            self.default_algorithm,
        ) {
            tracing::warn!("failed to sync ratelimit policies to eBPF map: {e}");
        }
    }

    fn update_metrics(&self) {
        self.metrics
            .set_rules_loaded("ratelimit", self.engine.policy_count() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::ratelimit::entity::{RateLimitAction, RateLimitAlgorithm};
    use ports::test_utils::NoopMetrics;

    fn make_service() -> RateLimitAppService {
        RateLimitAppService::new(RateLimitEngine::new(), Arc::new(NoopMetrics))
    }

    fn make_policy(id: &str, rate: u64, burst: u64) -> RateLimitPolicy {
        RateLimitPolicy {
            id: RuleId(id.to_string()),
            rate,
            burst,
            action: RateLimitAction::Drop,
            src_ip: domain::firewall::entity::IpNetwork::V4 {
                addr: 0xC0A8_0164,
                prefix_len: 32,
            },
            enabled: true,
            algorithm: RateLimitAlgorithm::default(),
            group_mask: 0,
            tenant_id: 0,
        }
    }

    #[test]
    fn add_policy_succeeds() {
        let mut svc = make_service();
        assert!(svc.add_policy(make_policy("rl-001", 1000, 2000)).is_ok());
        assert_eq!(svc.policy_count(), 1);
    }

    #[test]
    fn remove_policy_succeeds() {
        let mut svc = make_service();
        svc.add_policy(make_policy("rl-001", 1000, 2000)).unwrap();
        assert!(svc.remove_policy(&RuleId("rl-001".to_string())).is_ok());
        assert_eq!(svc.policy_count(), 0);
    }

    #[test]
    fn reload_updates_policies() {
        let mut svc = make_service();
        svc.add_policy(make_policy("rl-001", 1000, 2000)).unwrap();
        assert_eq!(svc.policy_count(), 1);

        svc.reload_policies(vec![]).unwrap();
        assert_eq!(svc.policy_count(), 0);
    }

    #[test]
    fn enabled_toggle() {
        let mut svc = make_service();
        assert!(svc.enabled());

        svc.set_enabled(false);
        assert!(!svc.enabled());

        svc.set_enabled(true);
        assert!(svc.enabled());
    }

    #[test]
    fn policies_returns_correct_slice() {
        let mut svc = make_service();
        svc.add_policy(make_policy("rl-002", 500, 1000)).unwrap();
        svc.add_policy(make_policy("rl-001", 1000, 2000)).unwrap();

        let policies = svc.policies();
        assert_eq!(policies.len(), 2);
        // Sorted by ID
        assert_eq!(policies[0].id.0, "rl-001");
        assert_eq!(policies[1].id.0, "rl-002");
    }

    /// Keeps the identifiers of the last full sync, so a test reads what the
    /// kernel map would hold rather than what the engine lists.
    #[derive(Clone, Default)]
    struct SyncedIds(Arc<std::sync::Mutex<Vec<String>>>);

    impl SyncedIds {
        fn ids(&self) -> Vec<String> {
            self.0.lock().expect("lock").clone()
        }
    }

    impl RateLimitMapPort for SyncedIds {
        fn load_policies(
            &mut self,
            policies: &[RateLimitPolicy],
            _default_rate: u64,
            _default_burst: u64,
            _default_algorithm: u8,
        ) -> Result<(), DomainError> {
            *self.0.lock().expect("lock") = policies.iter().map(|p| p.id.0.clone()).collect();
            Ok(())
        }

        fn upsert_tenant_config(
            &mut self,
            _key: ebpf_common::ratelimit::RateLimitKey,
            _config: ebpf_common::ratelimit::RateLimitConfig,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn remove_tenant_config(
            &mut self,
            _key: ebpf_common::ratelimit::RateLimitKey,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        fn clear_config(&mut self) -> Result<(), DomainError> {
            Ok(())
        }

        fn config_count(&self) -> Result<usize, DomainError> {
            Ok(self.0.lock().expect("lock").len())
        }
    }

    #[test]
    fn a_reload_keeps_a_containment_bucket_in_the_kernel_map() {
        let map = SyncedIds::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_policy(make_policy("rl-file", 1000, 2000)).unwrap();
        svc.add_containment(make_policy("response-held", 50, 50))
            .unwrap();

        svc.reload_policies(vec![make_policy("rl-new", 300, 300)])
            .unwrap();

        assert_eq!(map.ids(), vec!["response-held", "rl-new"]);
        assert!(svc.is_containment(&RuleId("response-held".to_string())));
        assert!(!svc.is_containment(&RuleId("rl-new".to_string())));
    }

    #[test]
    fn a_reload_with_the_limiter_off_still_keeps_a_containment_bucket() {
        let mut svc = make_service();
        svc.add_containment(make_policy("response-held", 50, 50))
            .unwrap();
        svc.add_policy(make_policy("rl-file", 1000, 2000)).unwrap();

        svc.reload_policies(Vec::new()).unwrap();

        let ids: Vec<&str> = svc.policies().iter().map(|p| p.id.0.as_str()).collect();
        assert_eq!(ids, vec!["response-held"]);
    }

    #[test]
    fn a_file_policy_with_the_same_id_supersedes_a_containment_bucket() {
        let mut svc = make_service();
        svc.add_containment(make_policy("shared", 50, 50)).unwrap();

        svc.reload_policies(vec![make_policy("shared", 900, 900)])
            .unwrap();

        assert_eq!(svc.policies()[0].rate, 900);
        let id = RuleId("shared".to_string());
        assert!(!svc.is_containment(&id));
        // Its owner's expiry leaves the file's policy where it is.
        assert!(!svc.remove_containment(&id).unwrap());
        assert_eq!(svc.policy_count(), 1);
    }

    #[test]
    fn remove_containment_lifts_only_a_containment_bucket() {
        let mut svc = make_service();
        svc.add_containment(make_policy("response-held", 50, 50))
            .unwrap();
        svc.add_policy(make_policy("rl-file", 1000, 2000)).unwrap();

        assert!(
            !svc.remove_containment(&RuleId("rl-file".to_string()))
                .unwrap()
        );
        assert!(
            svc.remove_containment(&RuleId("response-held".to_string()))
                .unwrap()
        );
        assert_eq!(svc.policy_count(), 1);
        assert!(!svc.is_containment(&RuleId("response-held".to_string())));
    }

    #[test]
    fn a_refused_reload_keeps_the_containment_buckets() {
        let mut svc = make_service();
        svc.add_containment(make_policy("response-held", 50, 50))
            .unwrap();

        let duplicated = vec![make_policy("dup", 10, 10), make_policy("dup", 20, 20)];
        assert!(svc.reload_policies(duplicated).is_err());

        assert!(svc.is_containment(&RuleId("response-held".to_string())));
        assert_eq!(svc.policy_count(), 1);
    }

    #[test]
    fn a_bucket_is_metered_only_enabled_with_the_program_loaded() {
        let mut svc = make_service();
        let inert = svc.enforcement();
        assert!(inert.reason().is_some_and(|r| r.contains("xdp-ratelimit")));

        svc.set_map_port(Box::new(SyncedIds::default()));
        assert_eq!(svc.enforcement(), Enforcement::Enforces);

        svc.set_enabled(false);
        let inert = svc.enforcement();
        assert!(
            inert
                .reason()
                .is_some_and(|r| r.contains("ratelimit.enabled"))
        );
    }

    #[test]
    fn add_duplicate_fails() {
        let mut svc = make_service();
        svc.add_policy(make_policy("rl-001", 1000, 2000)).unwrap();
        assert!(svc.add_policy(make_policy("rl-001", 500, 1000)).is_err());
    }
}
