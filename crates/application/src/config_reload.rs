use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use domain::alias::entity::Alias;
use domain::audit::entity::{AuditAction, AuditComponent};
use domain::audit::rule_change::ChangeActor;
use domain::common::entity::DomainMode;
use domain::conntrack::entity::ConnTrackSettings;
use domain::ddos::entity::DdosPolicy;
use domain::dlp::entity::DlpPattern;
use domain::firewall::entity::FirewallRule;
use domain::ids::entity::{IdsRule, SamplingMode};
use domain::ids::suricata::RulesetImport;
use domain::ips::entity::{IpsPolicy, WhitelistEntry};
use domain::l7::entity::L7Rule;
use domain::nat::entity::NatRule;
use domain::ratelimit::entity::RateLimitPolicy;
use ports::secondary::metrics_port::MetricsPort;
use tokio::sync::{Mutex, RwLock};

use crate::alias_service_impl::AliasAppService;
use crate::audit_service_impl::{AuditAppService, RuleSnapshot, rule_snapshots};
use crate::conntrack_service_impl::ConnTrackAppService;
use crate::ddos_service_impl::DdosAppService;
use crate::dlp_service_impl::DlpAppService;
use crate::firewall_service_impl::FirewallAppService;
use crate::ids_service_impl::IdsAppService;
use crate::ips_service_impl::IpsAppService;
use crate::l7_service_impl::L7AppService;
use crate::lb_service_impl::LbAppService;
use crate::nat_service_impl::NatAppService;
use crate::ratelimit_service_impl::RateLimitAppService;
use crate::routing_service_impl::RoutingAppService;
use crate::schedule_service_impl::ScheduleService;
use crate::threatintel_service_impl::ThreatIntelAppService;
use crate::vip_announcer_service_impl::VipAnnouncerService;
use crate::zone_service_impl::ZoneAppService;

/// Per-domain reload serialization tokens.
///
/// Each domain owns its own `Mutex<()>` so concurrent reloads of
/// independent domains run in parallel. A reload is still serialized
/// against itself within a single domain (consistent with the
/// previous global-mutex semantics).
#[derive(Default)]
struct ReloadLocks {
    firewall: Mutex<()>,
    ids: Mutex<()>,
    ips: Mutex<()>,
    l7: Mutex<()>,
    ratelimit: Mutex<()>,
    ddos: Mutex<()>,
    threatintel: Mutex<()>,
    conntrack: Mutex<()>,
    dlp: Mutex<()>,
    nat: Mutex<()>,
    alias: Mutex<()>,
    routing: Mutex<()>,
    loadbalancer: Mutex<()>,
    vip_announcer: Mutex<()>,
    qos: Mutex<()>,
    zone: Mutex<()>,
    schedule: Mutex<()>,
    workload: Mutex<()>,
}

/// Application-level service for hot-reloading configuration.
///
/// Wraps reload logic with per-domain serialization (one reload at a
/// time per domain, but reloads of different domains run in
/// parallel), metrics recording, and structured logging.
pub struct ConfigReloadService {
    firewall_service: Arc<RwLock<FirewallAppService>>,
    ids_service: Arc<ArcSwap<IdsAppService>>,
    ips_service: Arc<ArcSwap<IpsAppService>>,
    l7_service: Arc<ArcSwap<L7AppService>>,
    ratelimit_service: Arc<RwLock<RateLimitAppService>>,
    ddos_service: Arc<ArcSwap<DdosAppService>>,
    threatintel_service: Arc<ArcSwap<ThreatIntelAppService>>,
    audit_service: Arc<AuditAppService>,
    conntrack_service: Option<Arc<RwLock<ConnTrackAppService>>>,
    dlp_service: Option<Arc<ArcSwap<DlpAppService>>>,
    nat_service: Option<Arc<RwLock<NatAppService>>>,
    alias_service: Option<Arc<RwLock<AliasAppService>>>,
    routing_service: Option<Arc<RwLock<RoutingAppService>>>,
    loadbalancer_service: Option<Arc<RwLock<LbAppService>>>,
    vip_announcer_service: Option<Arc<RwLock<VipAnnouncerService>>>,
    qos_service: Option<Arc<RwLock<crate::qos_service_impl::QosAppService>>>,
    cgroup_shaping: Option<Arc<crate::qos_cgroup_shaping_service::QosCgroupShapingService>>,
    zone_service: Option<Arc<RwLock<ZoneAppService>>>,
    schedule_service: Option<Arc<RwLock<ScheduleService>>>,
    workload_service: Option<Arc<crate::workload_policy_service::WorkloadPolicyService>>,
    metrics: Arc<dyn MetricsPort>,
    reload_locks: ReloadLocks,
}

impl ConfigReloadService {
    #[allow(clippy::similar_names, clippy::too_many_arguments)]
    pub fn new(
        firewall_service: Arc<RwLock<FirewallAppService>>,
        ids_service: Arc<ArcSwap<IdsAppService>>,
        ips_service: Arc<ArcSwap<IpsAppService>>,
        l7_service: Arc<ArcSwap<L7AppService>>,
        ratelimit_service: Arc<RwLock<RateLimitAppService>>,
        ddos_service: Arc<ArcSwap<DdosAppService>>,
        threatintel_service: Arc<ArcSwap<ThreatIntelAppService>>,
        audit_service: Arc<AuditAppService>,
        metrics: Arc<dyn MetricsPort>,
    ) -> Self {
        Self {
            firewall_service,
            ids_service,
            ips_service,
            l7_service,
            ratelimit_service,
            ddos_service,
            threatintel_service,
            audit_service,
            conntrack_service: None,
            dlp_service: None,
            nat_service: None,
            alias_service: None,
            routing_service: None,
            loadbalancer_service: None,
            vip_announcer_service: None,
            qos_service: None,
            cgroup_shaping: None,
            zone_service: None,
            schedule_service: None,
            workload_service: None,
            metrics,
            reload_locks: ReloadLocks::default(),
        }
    }

    /// Set the workload policy service for reload integration.
    pub fn set_workload_service(
        &mut self,
        svc: Arc<crate::workload_policy_service::WorkloadPolicyService>,
    ) {
        self.workload_service = Some(svc);
    }

    /// Put a new workload policy in force.
    ///
    /// The caller has already refused the file if it carries a refusing rule
    /// on a host where the hooks did not attach, so what arrives here is a
    /// policy the kernel can actually carry out.
    ///
    /// # Errors
    ///
    /// Whatever the kernel maps refuse.
    pub async fn reload_workload(
        &self,
        policy: domain::firewall::workload::WorkloadPolicy,
    ) -> Result<(), anyhow::Error> {
        let Some(ref workload_svc) = self.workload_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.workload.lock().await;

        let rules = policy.rules().len();
        workload_svc
            .apply(policy)
            .map_err(|e| anyhow::anyhow!("workload policy reload failed: {e}"))?;

        self.metrics.record_config_reload("workload", "success");
        tracing::info!(count = rules, "workload policy reloaded");
        Ok(())
    }

    /// Set the conntrack service for reload integration.
    pub fn set_conntrack_service(&mut self, svc: Arc<RwLock<ConnTrackAppService>>) {
        self.conntrack_service = Some(svc);
    }

    /// Set the DLP service for reload integration.
    pub fn set_dlp_service(&mut self, svc: Arc<ArcSwap<DlpAppService>>) {
        self.dlp_service = Some(svc);
    }

    /// Set the NAT service for reload integration.
    pub fn set_nat_service(&mut self, svc: Arc<RwLock<NatAppService>>) {
        self.nat_service = Some(svc);
    }

    /// Set the alias service for reload integration.
    pub fn set_alias_service(&mut self, svc: Arc<RwLock<AliasAppService>>) {
        self.alias_service = Some(svc);
    }

    /// Set the routing service for reload integration.
    pub fn set_routing_service(&mut self, svc: Arc<RwLock<RoutingAppService>>) {
        self.routing_service = Some(svc);
    }

    /// Set the load balancer service for reload integration.
    pub fn set_loadbalancer_service(&mut self, svc: Arc<RwLock<LbAppService>>) {
        self.loadbalancer_service = Some(svc);
    }

    /// Set the VIP announcer service for reload integration.
    pub fn set_vip_announcer_service(&mut self, svc: Arc<RwLock<VipAnnouncerService>>) {
        self.vip_announcer_service = Some(svc);
    }

    /// Set the `QoS` service for reload integration.
    pub fn set_qos_service(&mut self, svc: Arc<RwLock<crate::qos_service_impl::QosAppService>>) {
        self.qos_service = Some(svc);
    }

    /// Set the per-workload shaping service, whose rules follow `qos`.
    pub fn set_cgroup_shaping_service(
        &mut self,
        svc: Arc<crate::qos_cgroup_shaping_service::QosCgroupShapingService>,
    ) {
        self.cgroup_shaping = Some(svc);
    }

    /// Set the zone service for reload integration.
    pub fn set_zone_service(&mut self, svc: Arc<RwLock<ZoneAppService>>) {
        self.zone_service = Some(svc);
    }

    /// Set the schedule service for reload integration.
    pub fn set_schedule_service(&mut self, svc: Arc<RwLock<ScheduleService>>) {
        self.schedule_service = Some(svc);
    }

    /// Reload schedule definitions and rule-schedule mappings.
    pub async fn reload_schedules(
        &self,
        schedules: std::collections::HashMap<String, crate::schedule_service_impl::Schedule>,
        rule_schedule: crate::schedule_service_impl::RuleScheduleMap,
    ) -> Result<(), anyhow::Error> {
        let Some(ref sched_svc) = self.schedule_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.schedule.lock().await;

        let mut svc = sched_svc.write().await;
        let count = schedules.len();
        svc.reload(schedules, rule_schedule);

        self.metrics.record_config_reload("schedules", "success");
        tracing::info!(count, "schedule configuration reloaded");
        Ok(())
    }

    /// Reload zone configuration.
    pub async fn reload_zones(
        &self,
        zone_config: domain::zone::entity::ZoneConfig,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref zone_svc) = self.zone_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.zone.lock().await;

        let mut svc = zone_svc.write().await;
        svc.set_enabled(enabled);

        if enabled {
            svc.reload(zone_config)
                .map_err(|e| anyhow::anyhow!("zone reload failed: {e}"))?;
        }

        self.metrics.record_config_reload("zones", "success");
        tracing::info!(
            enabled,
            count = svc.zone_count(),
            "zone configuration reloaded"
        );
        Ok(())
    }

    /// Reload DLP patterns.
    pub async fn reload_dlp(
        &self,
        patterns: Vec<DlpPattern>,
        mode: DomainMode,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref dlp_svc) = self.dlp_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.dlp.lock().await;

        let mut svc = (**dlp_svc.load()).clone();
        svc.set_enabled(enabled);
        svc.set_mode(mode)
            .map_err(|e| anyhow::anyhow!("DLP mode change rejected: {e}"))?;

        if enabled {
            svc.reload_patterns(patterns)
                .map_err(|e| anyhow::anyhow!("DLP reload failed: {e}"))?;
        } else {
            svc.reload_patterns(Vec::new())
                .map_err(|e| anyhow::anyhow!("DLP reload failed: {e}"))?;
        }

        self.metrics.record_config_reload("dlp", "success");
        tracing::info!(
            enabled,
            count = svc.pattern_count(),
            "DLP configuration reloaded"
        );
        dlp_svc.store(Arc::new(svc));
        Ok(())
    }

    /// Reload load balancer services.
    pub async fn reload_loadbalancer(
        &self,
        services: Vec<domain::loadbalancer::entity::LbService>,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref lb_svc) = self.loadbalancer_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.loadbalancer.lock().await;

        let mut svc = lb_svc.write().await;
        svc.set_enabled(enabled);

        if enabled {
            svc.reload_services(services)
                .map_err(|e| anyhow::anyhow!("LB reload failed: {e}"))?;
        } else {
            svc.reload_services(Vec::new())
                .map_err(|e| anyhow::anyhow!("LB reload failed: {e}"))?;
        }

        self.metrics.record_config_reload("loadbalancer", "success");
        tracing::info!(
            enabled,
            count = svc.service_count(),
            "load balancer configuration reloaded"
        );
        Ok(())
    }

    /// Reload the L2 VIP announcer (role, interface, VIP list) and its BGP
    /// announcement policy.
    pub async fn reload_vip_announcer(
        &self,
        cfg: domain::loadbalancer::vip::VipAnnounceConfig,
        bgp: domain::loadbalancer::bgp::BgpConfig,
    ) -> Result<(), anyhow::Error> {
        let Some(ref svc) = self.vip_announcer_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.vip_announcer.lock().await;

        let role = cfg.role;
        let vip_count = cfg.vips.len();
        let interface = cfg.interface.clone();

        let mut announcer = svc.write().await;
        announcer
            .configure(cfg)
            .map_err(|e| anyhow::anyhow!("VIP announcer reload failed: {e}"))?;
        announcer
            .configure_bgp(bgp)
            .map_err(|e| anyhow::anyhow!("VIP announcer BGP reload failed: {e}"))?;
        drop(announcer);

        self.metrics
            .record_config_reload("vip_announcer", "success");
        tracing::info!(
            ?role,
            interface = %interface,
            vip_count,
            "VIP announcer configuration reloaded"
        );
        Ok(())
    }

    /// Reload `QoS` pipes, queues, classifiers and per-workload rates.
    pub async fn reload_qos(
        &self,
        pipes: Vec<domain::qos::entity::QosPipe>,
        queues: Vec<domain::qos::entity::QosQueue>,
        classifiers: Vec<domain::qos::entity::QosClassifier>,
        cgroup_shaping: Vec<domain::qos::cgroup_shaping::CgroupShapingRule>,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref qos_svc) = self.qos_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.qos.lock().await;

        if let Some(shaping) = &self.cgroup_shaping {
            shaping.set_rules(if enabled { cgroup_shaping } else { Vec::new() });
        }

        let mut svc = qos_svc.write().await;
        svc.set_enabled(enabled);

        if enabled {
            svc.reload_pipes(pipes)
                .map_err(|e| anyhow::anyhow!("QoS pipe reload failed: {e}"))?;
            svc.reload_queues(queues)
                .map_err(|e| anyhow::anyhow!("QoS queue reload failed: {e}"))?;
            svc.reload_classifiers(classifiers)
                .map_err(|e| anyhow::anyhow!("QoS classifier reload failed: {e}"))?;
        } else {
            svc.reload_pipes(Vec::new())
                .map_err(|e| anyhow::anyhow!("QoS pipe reload failed: {e}"))?;
            svc.reload_queues(Vec::new())
                .map_err(|e| anyhow::anyhow!("QoS queue reload failed: {e}"))?;
            svc.reload_classifiers(Vec::new())
                .map_err(|e| anyhow::anyhow!("QoS classifier reload failed: {e}"))?;
        }

        self.metrics.record_config_reload("qos", "success");
        tracing::info!(
            enabled,
            pipe_count = svc.pipes().len(),
            queue_count = svc.queues().len(),
            classifier_count = svc.classifiers().len(),
            "QoS configuration reloaded"
        );
        drop(svc);
        Ok(())
    }

    /// Reload conntrack settings.
    pub async fn reload_conntrack(
        &self,
        settings: ConnTrackSettings,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref ct_svc) = self.conntrack_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.conntrack.lock().await;

        let mut svc = ct_svc.write().await;
        svc.set_enabled(enabled);
        svc.reload_settings(settings)
            .map_err(|e| anyhow::anyhow!("conntrack reload failed: {e}"))?;

        self.metrics.record_config_reload("conntrack", "success");
        tracing::info!(enabled, "conntrack configuration reloaded");
        Ok(())
    }

    /// Reload NAT rules (DNAT, SNAT, and `NPTv6`).
    pub async fn reload_nat(
        &self,
        dnat_rules: Vec<NatRule>,
        snat_rules: Vec<NatRule>,
        nptv6_rules: Vec<domain::nat::entity::NptV6Rule>,
        hairpin_config: Option<ebpf_common::nat::HairpinConfig>,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref nat_svc) = self.nat_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.nat.lock().await;

        // Alias-named match criteria resolve to CIDRs before the rules reach
        // the kernel maps, which only match addresses.
        let (dnat_rules, snat_rules) = self.expand_nat_aliases(dnat_rules, snat_rules).await;

        let mut svc = nat_svc.write().await;
        svc.set_enabled(enabled);

        if enabled {
            svc.reload_dnat_rules(dnat_rules)
                .map_err(|e| anyhow::anyhow!("NAT DNAT reload failed: {e}"))?;
            svc.reload_snat_rules(snat_rules)
                .map_err(|e| anyhow::anyhow!("NAT SNAT reload failed: {e}"))?;
            svc.reload_nptv6_rules(nptv6_rules)
                .map_err(|e| anyhow::anyhow!("NAT NPTv6 reload failed: {e}"))?;
        } else {
            svc.reload_dnat_rules(Vec::new())
                .map_err(|e| anyhow::anyhow!("NAT DNAT reload failed: {e}"))?;
            svc.reload_snat_rules(Vec::new())
                .map_err(|e| anyhow::anyhow!("NAT SNAT reload failed: {e}"))?;
            svc.reload_nptv6_rules(Vec::new())
                .map_err(|e| anyhow::anyhow!("NAT NPTv6 reload failed: {e}"))?;
        }

        // Load hairpin NAT config (always applied, respects its own enabled flag)
        if let Some(ref hp_cfg) = hairpin_config {
            svc.load_hairpin_config(hp_cfg)
                .map_err(|e| anyhow::anyhow!("NAT hairpin config reload failed: {e}"))?;
        }

        self.metrics.record_config_reload("nat", "success");
        tracing::info!(
            enabled,
            count = svc.rule_count(),
            "NAT configuration reloaded"
        );
        Ok(())
    }

    /// Replace the alias references of NAT rules by the CIDRs they name.
    ///
    /// Without an alias service the rules pass through untouched, which is what
    /// a configuration with no `aliases` section produces anyway.
    async fn expand_nat_aliases(
        &self,
        dnat_rules: Vec<NatRule>,
        snat_rules: Vec<NatRule>,
    ) -> (Vec<NatRule>, Vec<NatRule>) {
        let Some(ref alias_svc) = self.alias_service else {
            return (dnat_rules, snat_rules);
        };
        let aliases = alias_svc.read().await;
        let dnat = crate::nat_aliases::expand_rule_aliases(dnat_rules, &aliases);
        let snat = crate::nat_aliases::expand_rule_aliases(snat_rules, &aliases);
        crate::nat_aliases::log_failures(&dnat.failures);
        crate::nat_aliases::log_failures(&snat.failures);
        (dnat.rules, snat.rules)
    }

    /// Republish to the firewall service what every alias resolves to.
    ///
    /// Firewall rules keep their alias references, so the kernel projection has
    /// to be rebuilt whenever either the rules or the aliases change.
    async fn refresh_firewall_alias_bindings(&self) {
        let Some(ref alias_svc) = self.alias_service else {
            return;
        };
        let bindings = {
            let aliases = alias_svc.read().await;
            crate::firewall_aliases::collect_bindings(&aliases)
        };
        self.firewall_service
            .write()
            .await
            .set_alias_bindings(bindings);
    }

    /// Reload aliases.
    pub async fn reload_aliases(&self, aliases: Vec<Alias>) -> Result<(), anyhow::Error> {
        let Some(ref alias_svc) = self.alias_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.alias.lock().await;

        let mut svc = alias_svc.write().await;
        let count = aliases.len();
        svc.reload_aliases(aliases)
            .map_err(|e| anyhow::anyhow!("alias reload failed: {e}"))?;
        drop(svc);

        // Firewall rules name aliases, and what those names cover has just
        // changed, so the kernel projection of the rules is rebuilt.
        self.refresh_firewall_alias_bindings().await;

        self.metrics.record_config_reload("aliases", "success");
        tracing::info!(count, "alias configuration reloaded");
        Ok(())
    }

    /// Reload routing gateways.
    pub async fn reload_routing(
        &self,
        gateways: Vec<domain::routing::entity::Gateway>,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let Some(ref routing_svc) = self.routing_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.routing.lock().await;

        let mut svc = routing_svc.write().await;
        svc.set_enabled(enabled);
        svc.reload_gateways(gateways)
            .map_err(|e| anyhow::anyhow!("routing reload failed: {e}"))?;

        self.metrics.record_config_reload("routing", "success");
        tracing::info!(
            enabled,
            count = svc.gateway_count(),
            "routing configuration reloaded"
        );
        Ok(())
    }

    /// Reload the routing policies and the zones' interfaces they match on.
    ///
    /// # Errors
    ///
    /// Returns an error when a policy names a gateway or zone that does not
    /// exist; the previous policies stay in force.
    pub async fn reload_routing_policies(
        &self,
        policies: Vec<domain::routing::policy::RoutePolicy>,
        zone_interfaces: std::collections::HashMap<String, Vec<String>>,
    ) -> Result<(), anyhow::Error> {
        let Some(ref routing_svc) = self.routing_service else {
            return Ok(());
        };
        let _guard = self.reload_locks.routing.lock().await;
        let mut svc = routing_svc.write().await;
        svc.set_zone_interfaces(zone_interfaces);
        svc.reload_policies(policies)
            .map_err(|e| anyhow::anyhow!("routing policies reload failed: {e}"))?;
        self.metrics
            .record_config_reload("routing_policies", "success");
        Ok(())
    }

    /// Publish the group bit each monitored interface carries, ahead of a
    /// firewall reload whose rules may be scoped to those interfaces.
    pub async fn set_firewall_interface_scope(
        &self,
        scope: crate::firewall_service_impl::InterfaceScopeBits,
    ) {
        let _guard = self.reload_locks.firewall.lock().await;
        self.firewall_service
            .write()
            .await
            .set_interface_scope(scope);
    }

    /// Tell the loaded firewall whether a per-source connection ceiling is in
    /// force after a conntrack reload, so a ceiling the reload adds is
    /// enforced without a restart.
    pub async fn set_firewall_source_limits(&self, enforced: bool) {
        let _guard = self.reload_locks.firewall.lock().await;
        self.firewall_service
            .write()
            .await
            .set_source_limits(enforced);
    }

    /// Apply the catch-all policy a reload read: recorded by the firewall
    /// service, which reports it and restores it when a deny-all posture is
    /// lifted, and written to the kernel's catch-all unless that posture is
    /// in force.
    pub async fn set_firewall_default_policy(&self, policy: u8) {
        let _guard = self.reload_locks.firewall.lock().await;
        self.firewall_service
            .write()
            .await
            .set_default_policy(policy);
    }

    /// Publish the anti-lockout settings ahead of a firewall reload, which is
    /// what installs the rules they produce.
    pub async fn set_firewall_anti_lockout(
        &self,
        settings: crate::firewall_service_impl::AntiLockoutSettings,
    ) {
        let _guard = self.reload_locks.firewall.lock().await;
        self.firewall_service
            .write()
            .await
            .set_anti_lockout(settings);
    }

    /// Reload firewall rules atomically with mode and enabled awareness.
    ///
    /// Acquires a serialization lock to ensure only one reload runs at a time.
    /// If `enabled` is false, clears all rules (default-to-pass).
    /// Detects and logs mode transitions.
    pub async fn reload(
        &self,
        rules: Vec<FirewallRule>,
        enabled: bool,
        mode: DomainMode,
    ) -> Result<(), anyhow::Error> {
        // Serialize concurrent firewall reloads only - other domains
        // can reload in parallel.
        let _guard = self.reload_locks.firewall.lock().await;

        let mut svc = self.firewall_service.write().await;

        // Detect mode transition
        let old_mode = svc.mode();
        if old_mode != mode {
            tracing::info!(
                component = "firewall",
                old_mode = old_mode.as_str(),
                new_mode = mode.as_str(),
                "domain mode changed"
            );
        }

        svc.set_mode(mode);
        svc.set_enabled(enabled);

        // If disabled, clear all rules (default-to-pass behavior), the ones
        // written through the API included. Enabled, the file's rules replace
        // the ones it gave before and the API's stay beside them.
        let effective_rules = if enabled { rules } else { Vec::new() };
        let rule_count = effective_rules.len();
        let before = firewall_snapshots(&svc.configured_rules());

        match svc.reload_config_rules(effective_rules, enabled) {
            Ok(()) => {
                let after = firewall_snapshots(&svc.configured_rules());
                drop(svc);
                self.audit_service.record_rule_diff(
                    AuditComponent::Firewall,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                // The new rules may name aliases the previous set did not.
                self.refresh_firewall_alias_bindings().await;
                self.metrics.record_config_reload("firewall", "success");
                tracing::info!(
                    rule_count = rule_count,
                    enabled = enabled,
                    mode = mode.as_str(),
                    "firewall configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!(
                        "firewall reloaded: {rule_count} rules, mode={}",
                        mode.as_str()
                    ),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::Firewall,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "firewall-config",
                    None,
                    Some(format!(
                        "{{\"rule_count\":{rule_count},\"mode\":\"{}\"}}",
                        mode.as_str()
                    )),
                );
                Ok(())
            }
            Err(e) => {
                drop(svc);
                self.metrics.record_config_reload("firewall", "failure");
                tracing::warn!(error = %e, "firewall configuration reload failed");
                Err(anyhow::anyhow!("firewall reload failed: {e}"))
            }
        }
    }

    /// Reload IDS rules atomically with mode, sampling, and enabled awareness.
    pub async fn reload_ids(
        &self,
        rules: Vec<IdsRule>,
        suricata_imports: Vec<RulesetImport>,
        enabled: bool,
        mode: DomainMode,
        sampling: SamplingMode,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.ids.lock().await;

        let mut svc = (**self.ids_service.load()).clone();

        let old_mode = svc.mode();
        if old_mode != mode {
            tracing::info!(
                component = "ids",
                old_mode = old_mode.as_str(),
                new_mode = mode.as_str(),
                "domain mode changed"
            );
        }

        svc.set_mode(mode);
        svc.set_enabled(enabled);
        svc.set_sampling(sampling);
        svc.set_suricata_imports(if enabled {
            suricata_imports
        } else {
            Vec::new()
        });

        let effective_rules = if enabled { rules } else { Vec::new() };
        let rule_count = effective_rules.len();
        let before = rule_snapshots(svc.list_rules(), |r| r.id.0.as_str());

        match svc.reload_rules(effective_rules) {
            Ok(()) => {
                let after = rule_snapshots(svc.list_rules(), |r| r.id.0.as_str());
                self.ids_service.store(Arc::new(svc));
                self.audit_service.record_rule_diff(
                    AuditComponent::Ids,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                self.metrics.record_config_reload("ids", "success");
                tracing::info!(
                    rule_count = rule_count,
                    enabled = enabled,
                    mode = mode.as_str(),
                    "IDS configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!("ids reloaded: {rule_count} rules, mode={}", mode.as_str()),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::Ids,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "ids-config",
                    None,
                    Some(format!(
                        "{{\"rule_count\":{rule_count},\"mode\":\"{}\"}}",
                        mode.as_str()
                    )),
                );
                Ok(())
            }
            Err(e) => {
                self.metrics.record_config_reload("ids", "failure");
                tracing::warn!(error = %e, "IDS configuration reload failed");
                Err(anyhow::anyhow!("IDS reload failed: {e}"))
            }
        }
    }

    /// Append the alias-named half of the IPS whitelist to its literal half.
    ///
    /// Aliases are reloaded before the IPS section, so the names resolve
    /// against the configuration being applied rather than the previous one.
    async fn whitelist_with_aliases(
        &self,
        mut whitelist: Vec<WhitelistEntry>,
        names: &[String],
    ) -> Vec<WhitelistEntry> {
        if names.is_empty() {
            return whitelist;
        }
        let Some(ref alias_service) = self.alias_service else {
            tracing::warn!(
                component = "ips",
                count = names.len(),
                "whitelist aliases ignored: no alias service is wired"
            );
            return whitelist;
        };
        let resolved = {
            let guard = alias_service.read().await;
            crate::ips_whitelist::resolve_whitelist_aliases(names, &guard)
        };
        for (name, reason) in &resolved.failures {
            tracing::warn!(
                component = "ips",
                alias = %name,
                error = %reason,
                "IPS whitelist alias could not be resolved"
            );
        }
        whitelist.extend(resolved.entries);
        whitelist
    }

    /// Reload IPS rules, whitelist, policy, and mode atomically.
    ///
    /// The fallible operation (`reload_rules`) runs first. Non-fallible
    /// state mutations (mode, enabled, policy, whitelist) are applied only
    /// on success, preventing partial state corruption.
    #[allow(clippy::too_many_arguments)]
    pub async fn reload_ips(
        &self,
        rules: Vec<IdsRule>,
        whitelist: Vec<WhitelistEntry>,
        whitelist_aliases: Vec<String>,
        enabled: bool,
        mode: DomainMode,
        policy: IpsPolicy,
        sampling: SamplingMode,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.ips.lock().await;

        let whitelist = self
            .whitelist_with_aliases(whitelist, &whitelist_aliases)
            .await;

        let mut svc = (**self.ips_service.load()).clone();

        // Collect per-rule mode changes before replacing rules
        let rule_mode_changes: Vec<_> = rules
            .iter()
            .filter_map(|new_rule| {
                svc.list_rules()
                    .iter()
                    .find(|r| r.id == new_rule.id)
                    .filter(|old_rule| old_rule.mode != new_rule.mode)
                    .map(|old_rule| (new_rule.id.0.clone(), old_rule.mode, new_rule.mode))
            })
            .collect();

        // Try fallible operation first
        let effective_rules = if enabled { rules } else { Vec::new() };
        let rule_count = effective_rules.len();
        let before = rule_snapshots(svc.list_rules(), |r| r.id.0.as_str());

        match svc.reload_rules(effective_rules.clone()) {
            Ok(()) => {
                // The kernel matches IPS rules out of the same array as the
                // IDS rules, so the shared array is rebuilt under the IDS lock
                // before anything is committed: a rule id used by both sets is
                // rejected here and leaves the running configuration alone.
                {
                    let _ids_guard = self.reload_locks.ids.lock().await;
                    if let Err(e) = crate::ids_service_impl::install_prevention_rules(
                        &self.ids_service,
                        effective_rules,
                    ) {
                        self.metrics.record_config_reload("ips", "failure");
                        tracing::warn!(error = %e, "IPS rules rejected by the shared rule array");
                        return Err(anyhow::anyhow!("ips reload failed: {e}"));
                    }
                }

                // Log global mode transition
                let old_mode = svc.mode();
                if old_mode != mode {
                    tracing::info!(
                        component = "ips",
                        old_mode = old_mode.as_str(),
                        new_mode = mode.as_str(),
                        "domain mode changed"
                    );
                }

                // Log per-rule mode changes
                for (rule_id, old_m, new_m) in &rule_mode_changes {
                    tracing::info!(
                        component = "ips",
                        rule_id = %rule_id,
                        old_mode = old_m.as_str(),
                        new_mode = new_m.as_str(),
                        "rule mode changed"
                    );
                }

                // Apply non-fallible state mutations
                svc.set_mode(mode);
                svc.set_enabled(enabled);
                svc.set_policy(policy);
                svc.reload_whitelist(whitelist);
                svc.set_sampling(sampling);

                let after = rule_snapshots(svc.list_rules(), |r| r.id.0.as_str());
                self.ips_service.store(Arc::new(svc));
                self.audit_service.record_rule_diff(
                    AuditComponent::Ips,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                self.metrics.record_config_reload("ips", "success");
                tracing::info!(
                    rule_count = rule_count,
                    enabled = enabled,
                    mode = mode.as_str(),
                    "IPS configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!("ips reloaded: {rule_count} rules, mode={}", mode.as_str()),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::Ips,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "ips-config",
                    None,
                    Some(format!(
                        "{{\"rule_count\":{rule_count},\"mode\":\"{}\"}}",
                        mode.as_str()
                    )),
                );
                Ok(())
            }
            Err(e) => {
                self.metrics.record_config_reload("ips", "failure");
                tracing::warn!(error = %e, "IPS configuration reload failed");
                Err(anyhow::anyhow!("IPS reload failed: {e}"))
            }
        }
    }

    /// Resolve the alias each L7 rule may name into the criterion it matches on.
    ///
    /// A rule naming none is returned untouched, and a rule whose alias cannot
    /// become a single network or port range is dropped with its reason rather
    /// than installed with that side of it unrestricted.
    async fn l7_rules_with_aliases(&self, rules: Vec<L7Rule>) -> Vec<L7Rule> {
        if !rules.iter().any(|r| {
            r.src_ip_alias.is_some() || r.dst_ip_alias.is_some() || r.dst_port_alias.is_some()
        }) {
            return rules;
        }
        let Some(ref alias_service) = self.alias_service else {
            tracing::warn!(
                component = "l7",
                "L7 rule aliases ignored: no alias service is wired"
            );
            return rules;
        };
        let resolved = {
            let guard = alias_service.read().await;
            crate::l7_aliases::resolve_rule_aliases(rules, &guard)
        };
        crate::l7_aliases::log_failures(&resolved.failures);
        resolved.rules
    }

    /// Reload L7 rules atomically with enabled awareness.
    pub async fn reload_l7(&self, rules: Vec<L7Rule>, enabled: bool) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.l7.lock().await;

        let mut svc = (**self.l7_service.load()).clone();

        svc.set_enabled(enabled);

        let effective_rules = if enabled {
            self.l7_rules_with_aliases(rules).await
        } else {
            Vec::new()
        };
        let rule_count = effective_rules.len();
        let before = rule_snapshots(svc.rules(), |r| r.id.0.as_str());

        match svc.reload_rules(effective_rules) {
            Ok(()) => {
                let after = rule_snapshots(svc.rules(), |r| r.id.0.as_str());
                self.l7_service.store(Arc::new(svc));
                self.audit_service.record_rule_diff(
                    AuditComponent::L7,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                self.metrics.record_config_reload("l7", "success");
                tracing::info!(
                    rule_count = rule_count,
                    enabled = enabled,
                    "L7 configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!("l7 reloaded: {rule_count} rules"),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::L7,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "l7-config",
                    None,
                    Some(format!("{{\"rule_count\":{rule_count}}}")),
                );
                Ok(())
            }
            Err(e) => {
                self.metrics.record_config_reload("l7", "failure");
                tracing::warn!(error = %e, "L7 configuration reload failed");
                Err(anyhow::anyhow!("L7 reload failed: {e}"))
            }
        }
    }

    /// Reload rate limit policies atomically with enabled awareness.
    ///
    /// `defaults` is the rate, burst and algorithm byte applied to traffic no
    /// policy matches; they are written with the policies, so a changed
    /// default reaches the datapath on the same reload.
    pub async fn reload_ratelimit(
        &self,
        policies: Vec<RateLimitPolicy>,
        enabled: bool,
        defaults: (u64, u64, u8),
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.ratelimit.lock().await;

        let mut svc = self.ratelimit_service.write().await;

        svc.set_enabled(enabled);
        let (rate, burst, algorithm) = defaults;
        svc.set_defaults(rate, burst, algorithm);

        let effective_policies = if enabled { policies } else { Vec::new() };
        let policy_count = effective_policies.len();
        let before = rule_snapshots(svc.policies(), |p| p.id.0.as_str());

        match svc.reload_policies(effective_policies) {
            Ok(()) => {
                let after = rule_snapshots(svc.policies(), |p| p.id.0.as_str());
                drop(svc);
                self.audit_service.record_rule_diff(
                    AuditComponent::Ratelimit,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                self.metrics.record_config_reload("ratelimit", "success");
                tracing::info!(
                    policy_count = policy_count,
                    enabled = enabled,
                    "ratelimit configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!("ratelimit reloaded: {policy_count} policies"),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::Ratelimit,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "ratelimit-config",
                    None,
                    Some(format!("{{\"policy_count\":{policy_count}}}")),
                );
                Ok(())
            }
            Err(e) => {
                drop(svc);
                self.metrics.record_config_reload("ratelimit", "failure");
                tracing::warn!(error = %e, "ratelimit configuration reload failed");
                Err(anyhow::anyhow!("ratelimit reload failed: {e}"))
            }
        }
    }
    /// Reload rate limit country tier configurations.
    pub async fn reload_ratelimit_country_tiers(
        &self,
        tiers: Vec<domain::ratelimit::entity::CountryTierConfig>,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.ratelimit.lock().await;

        let mut svc = self.ratelimit_service.write().await;
        let tier_count = tiers.len();

        match svc.reload_country_tiers(&tiers) {
            Ok(()) => {
                drop(svc);
                self.metrics
                    .record_config_reload("ratelimit_country_tiers", "success");
                tracing::info!(tier_count, "ratelimit country tiers reloaded successfully");
                Ok(())
            }
            Err(e) => {
                drop(svc);
                self.metrics
                    .record_config_reload("ratelimit_country_tiers", "failure");
                tracing::warn!(error = %e, "ratelimit country tiers reload failed");
                Err(anyhow::anyhow!(
                    "ratelimit country tiers reload failed: {e}"
                ))
            }
        }
    }

    /// Reload `DDoS` policies atomically with enabled awareness.
    pub async fn reload_ddos(
        &self,
        policies: Vec<DdosPolicy>,
        enabled: bool,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.ddos.lock().await;

        let mut svc = (**self.ddos_service.load()).clone();

        svc.set_enabled(enabled);

        let effective_policies = if enabled { policies } else { Vec::new() };
        let policy_count = effective_policies.len();
        let before = rule_snapshots(svc.policies(), |p| p.id.0.as_str());

        match svc.reload_policies(effective_policies) {
            Ok(()) => {
                let after = rule_snapshots(svc.policies(), |p| p.id.0.as_str());
                self.ddos_service.store(Arc::new(svc));
                self.audit_service.record_rule_diff(
                    AuditComponent::Ddos,
                    ChangeActor::ConfigReload,
                    &before,
                    &after,
                );
                self.metrics.record_config_reload("ddos", "success");
                tracing::info!(
                    policy_count = policy_count,
                    enabled = enabled,
                    "DDoS configuration reloaded successfully"
                );
                self.audit_service.record_config_change(
                    AuditAction::ConfigChanged,
                    &format!("ddos reloaded: {policy_count} policies"),
                );
                self.audit_service.record_rule_change(
                    AuditComponent::Ddos,
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload,
                    "ddos-config",
                    None,
                    Some(format!("{{\"policy_count\":{policy_count}}}")),
                );
                Ok(())
            }
            Err(e) => {
                self.metrics.record_config_reload("ddos", "failure");
                tracing::warn!(error = %e, "DDoS configuration reload failed");
                Err(anyhow::anyhow!("ddos reload failed: {e}"))
            }
        }
    }

    /// Reload threat intel configuration: feeds, enabled, mode, and country boosts.
    pub async fn reload_threatintel(
        &self,
        feeds: Vec<domain::threatintel::entity::FeedConfig>,
        enabled: bool,
        mode: DomainMode,
        country_confidence_boost: HashMap<String, i8>,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.reload_locks.threatintel.lock().await;

        let mut svc = (**self.threatintel_service.load()).clone();

        let old_mode = svc.mode();
        if old_mode != mode {
            tracing::info!(
                component = "threatintel",
                old_mode = old_mode.as_str(),
                new_mode = mode.as_str(),
                "domain mode changed"
            );
        }

        svc.set_mode(mode);
        svc.set_enabled(enabled);
        svc.set_feeds(feeds);
        svc.set_country_confidence_boost(country_confidence_boost);

        if !enabled && let Err(e) = svc.reload_iocs(Vec::new()) {
            self.metrics.record_config_reload("threatintel", "failure");
            tracing::warn!(error = %e, "threat intel clear failed");
            return Err(anyhow::anyhow!("threatintel reload failed: {e}"));
        }

        self.threatintel_service.store(Arc::new(svc));
        self.metrics.record_config_reload("threatintel", "success");
        tracing::info!(
            enabled = enabled,
            mode = mode.as_str(),
            "threat intel configuration reloaded successfully"
        );
        self.audit_service.record_config_change(
            AuditAction::ConfigChanged,
            &format!(
                "threatintel reloaded: enabled={enabled}, mode={}",
                mode.as_str()
            ),
        );
        self.audit_service.record_rule_change(
            AuditComponent::Threatintel,
            AuditAction::RuleUpdated,
            ChangeActor::ConfigReload,
            "threatintel-config",
            None,
            Some(format!(
                "{{\"enabled\":{enabled},\"mode\":\"{}\"}}",
                mode.as_str()
            )),
        );
        Ok(())
    }
}

/// The firewall rules as their history compares them. The `enabled` flag of
/// a scheduled rule is the schedule's to flip, so it is left at `true` on
/// both sides: a reload during an inactive window is not a change to the
/// rule.
fn firewall_snapshots(rules: &[FirewallRule]) -> Vec<RuleSnapshot> {
    let compared: Vec<FirewallRule> = rules
        .iter()
        .cloned()
        .map(|mut rule| {
            if rule.schedule.is_some() {
                rule.enabled = true;
            }
            rule
        })
        .collect();
    rule_snapshots(&compared, |r| r.id.0.as_str())
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;
    use domain::audit::entity::AuditEntry;
    use domain::audit::error::AuditError;
    use domain::common::entity::{Protocol, RuleId, Severity};
    use domain::ddos::engine::DdosEngine;
    use domain::firewall::engine::FirewallEngine;
    use domain::firewall::entity::{FirewallAction, Scope};
    use domain::ids::engine::IdsEngine;
    use domain::ips::engine::IpsEngine;
    use domain::l7::engine::L7Engine;
    use domain::ratelimit::engine::RateLimitEngine;
    use domain::ratelimit::entity::{RateLimitAction, RateLimitAlgorithm};
    use domain::threatintel::engine::ThreatIntelEngine;
    use ports::secondary::audit_sink::AuditSink;
    use ports::secondary::metrics_port::{
        AlertMetrics, AuditMetrics, ConfigMetrics, ConntrackMetrics, ContainerMetrics, CtMetrics,
        DdosMetrics, DlpMetrics, DnsMetrics, DomainMetrics, EventMetrics, FingerprintMetrics,
        FirewallMetrics, IpsMetrics, LbMetrics, PacketMetrics, RoutingMetrics, SystemMetrics,
        ThreatIntelMetrics, ZoneMetrics,
    };
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TestMetrics {
        success_count: AtomicU32,
        failure_count: AtomicU32,
    }

    impl TestMetrics {
        fn new() -> Self {
            Self {
                success_count: AtomicU32::new(0),
                failure_count: AtomicU32::new(0),
            }
        }
    }

    impl PacketMetrics for TestMetrics {}
    impl FirewallMetrics for TestMetrics {}
    impl AlertMetrics for TestMetrics {}
    impl IpsMetrics for TestMetrics {}
    impl DnsMetrics for TestMetrics {}
    impl DomainMetrics for TestMetrics {}
    impl SystemMetrics for TestMetrics {}
    impl ConfigMetrics for TestMetrics {
        fn record_config_reload(&self, _component: &str, result: &str) {
            match result {
                "success" => self.success_count.fetch_add(1, Ordering::Relaxed),
                "failure" => self.failure_count.fetch_add(1, Ordering::Relaxed),
                _ => 0,
            };
        }
    }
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

    fn make_fw_rule(id: &str, priority: u32) -> FirewallRule {
        FirewallRule {
            mode: domain::firewall::entity::RuleMode::Enforce,
            id: RuleId(id.to_string()),
            priority,
            action: FirewallAction::Deny,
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

    fn make_ids_rule(id: &str) -> IdsRule {
        IdsRule {
            id: RuleId(id.to_string()),
            description: format!("Test {id}"),
            severity: Severity::Medium,
            mode: DomainMode::Alert,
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

    struct NoopAuditSink;
    impl AuditSink for NoopAuditSink {
        fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
            Ok(())
        }
    }

    #[allow(clippy::type_complexity)]
    fn make_services() -> (
        Arc<RwLock<FirewallAppService>>,
        Arc<ArcSwap<IdsAppService>>,
        Arc<ArcSwap<IpsAppService>>,
        Arc<ArcSwap<L7AppService>>,
        Arc<RwLock<RateLimitAppService>>,
        Arc<ArcSwap<DdosAppService>>,
        Arc<ArcSwap<ThreatIntelAppService>>,
        Arc<AuditAppService>,
        Arc<TestMetrics>,
    ) {
        let metrics = Arc::new(TestMetrics::new());
        let mut fw_svc = FirewallAppService::new(
            FirewallEngine::new(),
            None,
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        // Disable anti-lockout in tests to avoid extra synthetic rules.
        fw_svc.set_anti_lockout(crate::firewall_service_impl::AntiLockoutSettings {
            enabled: false,
            ..Default::default()
        });
        let ids_svc = IdsAppService::new(
            IdsEngine::new(),
            None,
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        let ips_svc = IpsAppService::new(
            IpsEngine::default(),
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        let l7_svc = L7AppService::new(
            L7Engine::new(),
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        let rl_svc = RateLimitAppService::new(
            RateLimitEngine::new(),
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        let ddos_svc = DdosAppService::new(
            DdosEngine::new(),
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        let ti_svc = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
            vec![],
        );
        let audit_sink: Arc<dyn AuditSink> = Arc::new(NoopAuditSink);
        let audit_svc = AuditAppService::new(audit_sink);
        (
            Arc::new(RwLock::new(fw_svc)),
            Arc::new(ArcSwap::from_pointee(ids_svc)),
            Arc::new(ArcSwap::from_pointee(ips_svc)),
            Arc::new(ArcSwap::from_pointee(l7_svc)),
            Arc::new(RwLock::new(rl_svc)),
            Arc::new(ArcSwap::from_pointee(ddos_svc)),
            Arc::new(ArcSwap::from_pointee(ti_svc)),
            Arc::new(audit_svc),
            metrics,
        )
    }

    // ── Firewall reload tests ──────────────────────────────────────

    #[tokio::test]
    async fn reload_success_updates_rules_and_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let rules = vec![make_fw_rule("fw-001", 10), make_fw_rule("fw-002", 20)];
        reload.reload(rules, true, DomainMode::Alert).await.unwrap();

        let svc = fw_svc.read().await;
        assert_eq!(svc.rule_count(), 2);
        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn reload_replaces_previous_rules() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload(
                vec![make_fw_rule("old-1", 1), make_fw_rule("old-2", 2)],
                true,
                DomainMode::Alert,
            )
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.rule_count(), 2);

        reload
            .reload(vec![make_fw_rule("new-1", 10)], true, DomainMode::Alert)
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.rule_count(), 1);
        assert_eq!(fw_svc.read().await.list_rules()[0].id.0, "new-1");

        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn reload_keeps_the_rules_written_through_the_api() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload(vec![make_fw_rule("old-1", 1)], true, DomainMode::Alert)
            .await
            .unwrap();
        fw_svc
            .write()
            .await
            .add_api_rule(make_fw_rule("api-1", 5))
            .unwrap();

        reload
            .reload(vec![make_fw_rule("new-1", 10)], true, DomainMode::Alert)
            .await
            .unwrap();

        let svc = fw_svc.read().await;
        let mut ids: Vec<&str> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["api-1", "new-1"]);
        assert_eq!(
            svc.origin_of(&RuleId("api-1".to_string())),
            domain::firewall::origin::RuleOrigin::Api
        );
    }

    #[tokio::test]
    async fn reload_with_duplicate_ids_fails_and_records_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let rules = vec![make_fw_rule("fw-001", 10), make_fw_rule("fw-001", 20)];
        let result = reload.reload(rules, true, DomainMode::Alert).await;

        assert!(result.is_err());
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn reload_disabled_clears_rules() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload(vec![make_fw_rule("fw-001", 10)], true, DomainMode::Block)
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.rule_count(), 1);

        reload
            .reload(vec![make_fw_rule("fw-001", 10)], false, DomainMode::Block)
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.rule_count(), 0);
    }

    #[tokio::test]
    async fn reload_mode_change_updates_service() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload(vec![make_fw_rule("fw-001", 10)], true, DomainMode::Alert)
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.mode(), DomainMode::Alert);

        reload
            .reload(vec![make_fw_rule("fw-001", 10)], true, DomainMode::Block)
            .await
            .unwrap();
        assert_eq!(fw_svc.read().await.mode(), DomainMode::Block);

        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 2);
    }

    // ── IDS reload tests ───────────────────────────────────────────

    #[tokio::test]
    async fn ids_reload_success() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let rules = vec![make_ids_rule("ids-001"), make_ids_rule("ids-002")];
        reload
            .reload_ids(
                rules,
                Vec::new(),
                true,
                DomainMode::Alert,
                SamplingMode::None,
            )
            .await
            .unwrap();

        let svc = ids_svc.load();
        assert_eq!(svc.rule_count(), 2);
        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ids_reload_disabled_clears_rules() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ids(
                vec![make_ids_rule("ids-001")],
                Vec::new(),
                true,
                DomainMode::Alert,
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ids_svc.load().rule_count(), 1);

        reload
            .reload_ids(
                vec![make_ids_rule("ids-001")],
                Vec::new(),
                false,
                DomainMode::Alert,
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ids_svc.load().rule_count(), 0);
    }

    #[tokio::test]
    async fn ids_reload_failure_records_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        // Duplicate IDs should fail
        let rules = vec![make_ids_rule("ids-001"), make_ids_rule("ids-001")];
        let result = reload
            .reload_ids(
                rules,
                Vec::new(),
                true,
                DomainMode::Alert,
                SamplingMode::None,
            )
            .await;

        assert!(result.is_err());
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ids_reload_mode_change() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ids(
                vec![make_ids_rule("ids-001")],
                Vec::new(),
                true,
                DomainMode::Alert,
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ids_svc.load().mode(), DomainMode::Alert);

        reload
            .reload_ids(
                vec![make_ids_rule("ids-001")],
                Vec::new(),
                true,
                DomainMode::Block,
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ids_svc.load().mode(), DomainMode::Block);
    }

    // ── IPS reload tests ───────────────────────────────────────────

    fn make_ips_rule(id: &str, mode: DomainMode) -> IdsRule {
        IdsRule {
            id: RuleId(id.to_string()),
            description: format!("IPS {id}"),
            severity: Severity::High,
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

    #[tokio::test]
    async fn ips_reload_success() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let rules = vec![make_ips_rule("ips-001", DomainMode::Block)];
        reload
            .reload_ips(
                rules,
                Vec::new(),
                Vec::new(),
                true,
                DomainMode::Block,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();

        let svc = ips_svc.load();
        assert_eq!(svc.rule_count(), 1);
        assert_eq!(svc.mode(), DomainMode::Block);
        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ips_reload_disabled_clears_rules() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ips(
                vec![make_ips_rule("ips-001", DomainMode::Block)],
                Vec::new(),
                Vec::new(),
                true,
                DomainMode::Block,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ips_svc.load().rule_count(), 1);

        reload
            .reload_ips(
                vec![make_ips_rule("ips-001", DomainMode::Block)],
                Vec::new(),
                Vec::new(),
                false,
                DomainMode::Block,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ips_svc.load().rule_count(), 0);
    }

    #[tokio::test]
    async fn ips_reload_updates_whitelist() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let wl = vec![
            WhitelistEntry::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                None,
            )
            .unwrap(),
        ];

        reload
            .reload_ips(
                Vec::new(),
                wl,
                Vec::new(),
                true,
                DomainMode::Alert,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();

        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ips_reload_resolves_whitelist_aliases() {
        use domain::alias::entity::{Alias, AliasId, AliasKind};
        use domain::firewall::entity::IpNetwork;

        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let mut reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let mut alias_svc = AliasAppService::new(metrics.clone());
        alias_svc
            .reload_aliases(vec![Alias {
                id: AliasId("mgmt".to_string()),
                kind: AliasKind::IpSet {
                    values: vec![IpNetwork::V4 {
                        addr: 0x0A00_0000,
                        prefix_len: 8,
                    }],
                    exclude: Vec::new(),
                },
                description: None,
            }])
            .unwrap();
        reload.set_alias_service(Arc::new(RwLock::new(alias_svc)));

        reload
            .reload_ips(
                Vec::new(),
                Vec::new(),
                vec!["mgmt".to_string()],
                true,
                DomainMode::Alert,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();

        // An address covered by the alias must now be refused by the blacklist.
        let svc = (**ips_svc.load()).clone();
        assert!(
            svc.add_to_blacklist(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3)),
                "test".to_string(),
                std::time::Duration::from_mins(1),
            )
            .is_err()
        );
        assert!(
            svc.add_to_blacklist(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(11, 1, 2, 3)),
                "test".to_string(),
                std::time::Duration::from_mins(1),
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn ips_reload_mode_transition() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ips(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                true,
                DomainMode::Alert,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ips_svc.load().mode(), DomainMode::Alert);

        reload
            .reload_ips(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                true,
                DomainMode::Block,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await
            .unwrap();
        assert_eq!(ips_svc.load().mode(), DomainMode::Block);
    }

    #[tokio::test]
    async fn ips_reload_failure_records_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        // Duplicate IDs should fail
        let rules = vec![
            make_ips_rule("ips-001", DomainMode::Block),
            make_ips_rule("ips-001", DomainMode::Alert),
        ];
        let result = reload
            .reload_ips(
                rules,
                Vec::new(),
                Vec::new(),
                true,
                DomainMode::Block,
                IpsPolicy::default(),
                SamplingMode::None,
            )
            .await;

        assert!(result.is_err());
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 1);
    }

    // ── L7 reload tests ─────────────────────────────────────────────

    fn make_l7_rule(id: &str, priority: u32) -> L7Rule {
        use domain::l7::entity::L7Matcher;

        L7Rule {
            id: RuleId(id.to_string()),
            priority,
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

    #[tokio::test]
    async fn l7_reload_success() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let rules = vec![make_l7_rule("l7-001", 10), make_l7_rule("l7-002", 20)];
        reload.reload_l7(rules, true).await.unwrap();

        let svc = l7_svc.load();
        assert_eq!(svc.rule_count(), 2);
        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn l7_reload_disabled_clears_rules() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_l7(vec![make_l7_rule("l7-001", 10)], true)
            .await
            .unwrap();
        assert_eq!(l7_svc.load().rule_count(), 1);

        reload
            .reload_l7(vec![make_l7_rule("l7-001", 10)], false)
            .await
            .unwrap();
        assert_eq!(l7_svc.load().rule_count(), 0);
    }

    #[tokio::test]
    async fn l7_reload_failure_records_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        // Duplicate IDs should fail
        let rules = vec![make_l7_rule("l7-001", 10), make_l7_rule("l7-001", 20)];
        let result = reload.reload_l7(rules, true).await;

        assert!(result.is_err());
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 1);
    }

    // ── Ratelimit reload tests ──────────────────────────────────────

    fn make_rl_policy(id: &str, rate: u64, burst: u64) -> RateLimitPolicy {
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

    #[tokio::test]
    async fn ratelimit_reload_success() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        let policies = vec![make_rl_policy("rl-001", 1000, 2000)];
        reload
            .reload_ratelimit(policies, true, (0, 0, 0))
            .await
            .unwrap();

        let svc = rl_svc.read().await;
        assert_eq!(svc.policy_count(), 1);
        assert_eq!(metrics.success_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ratelimit_reload_keeps_a_response_bucket_on_or_off() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        rl_svc
            .write()
            .await
            .add_containment(make_rl_policy("response-held", 50, 50))
            .unwrap();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ratelimit(vec![make_rl_policy("rl-001", 1000, 2000)], true, (0, 0, 0))
            .await
            .unwrap();
        assert_eq!(rl_svc.read().await.policy_count(), 2);

        reload
            .reload_ratelimit(Vec::new(), false, (0, 0, 0))
            .await
            .unwrap();
        let svc = rl_svc.read().await;
        assert_eq!(svc.policy_count(), 1);
        assert!(svc.is_containment(&RuleId("response-held".to_string())));
    }

    /// Records the defaults each full sync writes.
    struct DefaultsRecorder(Arc<std::sync::Mutex<Vec<(u64, u64, u8)>>>);

    impl ports::secondary::ratelimit_map_port::RateLimitMapPort for DefaultsRecorder {
        fn load_policies(
            &mut self,
            _policies: &[RateLimitPolicy],
            default_rate: u64,
            default_burst: u64,
            default_algorithm: u8,
        ) -> Result<(), domain::common::error::DomainError> {
            self.0
                .lock()
                .expect("lock")
                .push((default_rate, default_burst, default_algorithm));
            Ok(())
        }

        fn upsert_tenant_config(
            &mut self,
            _key: ebpf_common::ratelimit::RateLimitKey,
            _config: ebpf_common::ratelimit::RateLimitConfig,
        ) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }

        fn remove_tenant_config(
            &mut self,
            _key: ebpf_common::ratelimit::RateLimitKey,
        ) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }

        fn clear_config(&mut self) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }

        fn config_count(&self) -> Result<usize, domain::common::error::DomainError> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn ratelimit_reload_writes_the_new_defaults() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        rl_svc
            .write()
            .await
            .set_map_port(Box::new(DefaultsRecorder(Arc::clone(&written))));
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ratelimit(
                vec![make_rl_policy("rl-001", 1000, 2000)],
                true,
                (500, 900, 2),
            )
            .await
            .unwrap();

        assert_eq!(written.lock().expect("lock").last(), Some(&(500, 900, 2)));
    }

    #[tokio::test]
    async fn ratelimit_reload_disabled_clears_policies() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        reload
            .reload_ratelimit(vec![make_rl_policy("rl-001", 1000, 2000)], true, (0, 0, 0))
            .await
            .unwrap();
        assert_eq!(rl_svc.read().await.policy_count(), 1);

        reload
            .reload_ratelimit(vec![make_rl_policy("rl-001", 1000, 2000)], false, (0, 0, 0))
            .await
            .unwrap();
        assert_eq!(rl_svc.read().await.policy_count(), 0);
    }

    #[tokio::test]
    async fn ratelimit_reload_failure_records_metric() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics) =
            make_services();
        let reload = ConfigReloadService::new(
            Arc::clone(&fw_svc),
            Arc::clone(&ids_svc),
            Arc::clone(&ips_svc),
            Arc::clone(&l7_svc),
            Arc::clone(&rl_svc),
            Arc::clone(&ddos_svc),
            Arc::clone(&ti_svc),
            Arc::clone(&audit_svc),
            metrics.clone(),
        );

        // Duplicate IDs should fail
        let policies = vec![
            make_rl_policy("rl-001", 1000, 2000),
            make_rl_policy("rl-001", 500, 1000),
        ];
        let result = reload.reload_ratelimit(policies, true, (0, 0, 0)).await;

        assert!(result.is_err());
        assert_eq!(metrics.failure_count.load(Ordering::Relaxed), 1);
    }

    /// Keeps every version it is given, so a test can read what a reload wrote.
    #[derive(Default)]
    struct RecordingRuleChanges {
        entries: std::sync::Mutex<Vec<domain::audit::rule_change::RuleChangeEntry>>,
    }

    impl ports::secondary::rule_change_store::RuleChangeStore for RecordingRuleChanges {
        fn store_change(
            &self,
            entry: &domain::audit::rule_change::RuleChangeEntry,
        ) -> Result<(), AuditError> {
            self.entries.lock().unwrap().push(entry.clone());
            Ok(())
        }
        fn query_rule_history(
            &self,
            _rule_id: &str,
            _limit: usize,
        ) -> Result<Vec<domain::audit::rule_change::RuleChangeEntry>, AuditError> {
            Ok(vec![])
        }
        fn next_version(&self, _rule_id: &str) -> Result<u64, AuditError> {
            Ok(1)
        }
    }

    #[tokio::test]
    async fn a_reload_records_each_rule_it_changed_with_both_snapshots() {
        let (fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, _, metrics) =
            make_services();
        let changes = Arc::new(RecordingRuleChanges::default());
        let audit_svc = Arc::new(
            AuditAppService::new(Arc::new(NoopAuditSink))
                .with_rule_change_store(Arc::clone(&changes)
                    as Arc<dyn ports::secondary::rule_change_store::RuleChangeStore>),
        );
        let reload = ConfigReloadService::new(
            fw_svc, ids_svc, ips_svc, l7_svc, rl_svc, ddos_svc, ti_svc, audit_svc, metrics,
        );

        let mut moved = make_fw_rule("fw-moved", 20);
        reload
            .reload(
                vec![
                    make_fw_rule("fw-kept", 10),
                    moved.clone(),
                    make_fw_rule("fw-gone", 30),
                ],
                true,
                DomainMode::Alert,
            )
            .await
            .unwrap();
        changes.entries.lock().unwrap().clear();

        moved.dst_port = Some(domain::firewall::entity::PortRange {
            start: 8443,
            end: 8443,
        });
        reload
            .reload(
                vec![make_fw_rule("fw-kept", 10), moved],
                true,
                DomainMode::Alert,
            )
            .await
            .unwrap();

        let entries = changes.entries.lock().unwrap();
        let per_rule: Vec<_> = entries
            .iter()
            .filter(|e| e.rule_id.starts_with("fw-"))
            .map(|e| (e.rule_id.as_str(), e.action, e.actor))
            .collect();
        assert_eq!(
            per_rule,
            [
                (
                    "fw-moved",
                    AuditAction::RuleUpdated,
                    ChangeActor::ConfigReload
                ),
                (
                    "fw-gone",
                    AuditAction::RuleRemoved,
                    ChangeActor::ConfigReload
                ),
            ],
            "the unchanged rule has no version, the others one each"
        );
        let updated = entries.iter().find(|e| e.rule_id == "fw-moved").unwrap();
        assert!(!updated.before.as_deref().unwrap().contains("8443"));
        assert!(updated.after.as_deref().unwrap().contains("8443"));
        let removed = entries.iter().find(|e| e.rule_id == "fw-gone").unwrap();
        assert!(removed.before.is_some() && removed.after.is_none());
    }
}
