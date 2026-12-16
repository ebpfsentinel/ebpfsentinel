use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::ddos_guards::DdosGuards;
use crate::http::agent_handler::{ContainerCoverage, EnricherState};
use crate::http::tls::load_rustls_config;
use crate::http::{AppState, run_http_server, run_metrics_server};
use adapters::audit::log_audit_sink::LogAuditSink;
use adapters::ebpf::{
    ConfigFlagsManager, ConnTrackMapManager, DlpEventReader, DnsEventReader, EbpfLoader,
    EbpfMapWriteAdapter, EventReader, FirewallMapManager, IdsMapManager, InterfaceGroupsManager,
    IpSetMapManager, L7PortsManager, LpmCoordinator, MetricsReader, NatMapManager, QosMapManager,
    RateLimitLpmManager, RateLimitMapManager, RingBufObserver, ScrubConfigManager,
    ThreatIntelMapManager, ZoneMapManager,
};
use adapters::grpc::server::{GrpcTlsConfig, run_grpc_server};
use adapters::metrics::AgentMetrics;
use adapters::storage::redb_alert_store::RedbAlertStore;
use adapters::storage::redb_audit_store::RedbAuditStore;
use adapters::storage::redb_rule_change_store::RedbRuleChangeStore;
use adapters::system_metrics;
use application::alert_pipeline::AlertPipeline;
use application::alias_service_impl::AliasAppService;
use application::audit_service_impl::AuditAppService;
use application::config_reload::ConfigReloadService;
use application::conntrack_service_impl::ConnTrackAppService;
use application::dlp_service_impl::DlpAppService;
use application::dns_blocklist_service_impl::DnsBlocklistAppService;
use application::dns_cache_service_impl::DnsCacheAppService;
use application::domain_reputation_service_impl::DomainReputationAppService;
use application::firewall_service_impl::{
    AntiLockoutSettings, FirewallAppService, InterfaceScopeBits,
};
use application::ids_service_impl::IdsAppService;
use application::ips_service_impl::{IpsAppService, IpsBlacklistAdapter};
use application::l7_service_impl::L7AppService;
use application::nat_service_impl::NatAppService;
use application::packet_pipeline::{AgentEvent, EventDispatcher};
use application::ratelimit_service_impl::RateLimitAppService;
use application::routing_service_impl::RoutingAppService;
use application::schedule_service_impl::ScheduleService;
use application::threatintel_service_impl::ThreatIntelAppService;
use application::zone_service_impl::ZoneAppService;
use arc_swap::ArcSwap;
use domain::alert::engine::AlertRouter;
use domain::alert::entity::Alert;
use domain::dlp::engine::DlpEngine;
use domain::firewall::engine::FirewallEngine;
use domain::ids::engine::IdsEngine;
use domain::ips::engine::IpsEngine;
use domain::l7::engine::L7Engine;
use domain::ratelimit::engine::RateLimitEngine;
use domain::threatintel::engine::ThreatIntelEngine;
use infrastructure::config::AgentConfig;
use infrastructure::constants::{
    ALERT_CHANNEL_CAPACITY, CAPTURE_STOP_TIMEOUT, CGROUP_SHAPING_READ_INTERVAL,
    CONTAINER_LABEL_CHANNEL_CAPACITY, EVENT_CHANNEL_CAPACITY, GRACEFUL_SHUTDOWN_TIMEOUT,
    WORKLOAD_DENIAL_CHANNEL_CAPACITY,
};
use infrastructure::logging::init_logging;
use ports::secondary::alert_store::{AlertStore, AlertTriageStore};
use ports::secondary::audit_sink::AuditSink;
use ports::secondary::audit_store::AuditStore;
use ports::secondary::auth_provider::AuthProvider;
use ports::secondary::ebpf_map_port::FirewallArrayMapPort;
use ports::secondary::host_refusal_port::{HostRefusalPort, HostRefusalRoute};
use ports::secondary::metrics_port::{ContainerMetrics, FirewallMetrics, MetricsPort};
use ports::secondary::rule_change_store::RuleChangeStore;
use tokio::sync::{RwLock, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use infrastructure::config::{LogFormat, LogLevel};

/// Distinct bpffs pin path for uprobe-dlp, so its `EVENTS` ring buffer is a
/// separate kernel object from the shared packet `EVENTS` (same ELF map name).
///
/// cgroup-attribution is loaded under the same path, because the one map it
/// shares with anybody is `DLP_TASK_SOCKET`, the join it writes and uprobe-dlp
/// reads. Under the default path the two objects would each create their own
/// copy and every TLS alert would miss the socket the kernel established.
/// Nothing else uprobe-dlp or cgroup-attribution declares is named by a third
/// object, so the isolation from the packet programs still holds.
///
/// It is a directory inside the default pin path rather than beside it: a
/// rootless agent's only bpffs is the one the warden delegated, mounted at
/// that path, and a sibling of it lands on the pod's tmpfs, where nothing can
/// be pinned. Every wipe of the default path happens where this one is wiped
/// too, so the nesting takes nothing away from the DLP objects early.
pub const DLP_PIN_PATH: &str = "/sys/fs/bpf/ebpfsentinel/dlp";

/// How often the guests' names are read again from the hypervisor records,
/// which is how long a rule naming a guest waits for one defined late or
/// renamed.
const GUEST_NAMES_REFRESH: Duration = Duration::from_secs(5);

/// The warden control socket path when the agent runs against a privilege broker,
/// or `None` when it runs standalone (host root). A set-but-empty value is treated
/// as unset.
/// Pin every XDP, TC and cgroup link on the host bpffs, so the datapath keeps
/// enforcing whatever happens to this process, and record what a graceful
/// exit does with the pins. A rootless agent's own bpffs dies with its mount
/// namespace, so the warden, which lives in the host's, holds the pins for
/// it. The store is chosen once per process; the exit policy follows the
/// latest configuration.
pub fn install_link_pins(config: &AgentConfig) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    adapters::ebpf::link_pin::set_on_exit(
        config.agent.on_exit == infrastructure::config::OnExit::Keep,
    );
    ONCE.call_once(|| {
        match warden_sock_from_env() {
            Some(sock) => adapters::ebpf::link_pin::pin_through_warden(sock),
            None => {
                adapters::ebpf::link_pin::pin_directly(ebpfsentinel_warden::link_pins::pin_dir());
            }
        }
        adapters::ebpf::link_pin::keep_on_panic();
    });
}

/// The warden's socket, from `EBPFSENTINEL_WARDEN_SOCK`; `None` when no
/// warden runs.
#[must_use]
pub fn warden_sock_from_env() -> Option<std::path::PathBuf> {
    std::env::var_os("EBPFSENTINEL_WARDEN_SOCK")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// Keep the TC chain inside every pod a pod profile selects. The links are
/// made by the warden, which alone can enter a pod's network namespace, and
/// the pods come from the Kubernetes pod inventory; without either, or with
/// no TC program loaded, the reason is said once and nothing is attached.
pub(crate) fn spawn_pod_tc_attacher(
    config: &AgentConfig,
    pods: &application::pod_coverage_service::PodCoverageService,
    chain: &TcChain,
    cancel: tokio_util::sync::CancellationToken,
) {
    use adapters::warden::pod_tc::{PodTcAttacher, WardenPodLinks};

    let programs = chain.programs.clone();
    let held = Arc::clone(&chain.held);
    if programs.is_empty() {
        warn!("profile: pod selected no pod chain - no TC program is loaded");
        return;
    }
    let Some(sock) = warden_sock_from_env() else {
        warn!(
            "profile: pod attaches nothing - entering a pod's network namespace is brokered by \
             the warden, and EBPFSENTINEL_WARDEN_SOCK is not set"
        );
        return;
    };
    let Some(inventory) = pods.inventory() else {
        warn!(
            "profile: pod attaches nothing - the pods are selected from the Kubernetes pod \
             inventory, and container.kubernetes is not running"
        );
        return;
    };
    let selector = config.agent.pod_selector.clone().unwrap_or_default();
    let count = programs.len();
    let mut attacher = PodTcAttacher::new(
        WardenPodLinks::new(&sock),
        programs,
        selector,
        host_proc_root(),
    );
    if let Some(dir) = &config.agent.pod_claims_dir {
        attacher = attacher.with_claims(adapters::container::pod_claims::PodClaimsDir::new(dir));
    } else {
        warn!(
            "profile: pod writes no claim - agent.pod_claims_dir is unset, so the node agent \
             keeps reading these pods' links and their traffic is counted by both"
        );
    }
    let task = adapters::warden::pod_tc::run(attacher, inventory, cancel);
    tokio::spawn(async move {
        task.await;
        drop(held);
    });
    info!(
        programs = count,
        "pod profile: chain kept inside the selected pods through the warden"
    );
}

/// The TC programs of one generation, in the order the chain runs, with a
/// duplicate of each program fd held for as long as a task attaches with it.
#[derive(Default)]
pub(crate) struct TcChain {
    pub(crate) programs: Vec<(
        String,
        std::os::fd::RawFd,
        adapters::ebpf::link_watcher::HookSide,
    )>,
    pub(crate) held: Arc<Vec<std::os::fd::OwnedFd>>,
}

impl TcChain {
    /// Every program of `wanted` whose flag is set and that one of `loaders`
    /// carries, in the order `wanted` names them.
    pub(crate) fn collect<'a>(
        wanted: &[(&str, bool, adapters::ebpf::link_watcher::HookSide)],
        loaders: impl IntoIterator<Item = &'a EbpfLoader>,
    ) -> Self {
        let loaders: Vec<&EbpfLoader> = loaders.into_iter().collect();
        let mut programs = Vec::new();
        let mut held = Vec::new();
        for &(name, ok, side) in wanted {
            if !ok {
                continue;
            }
            if let Some(fd) = loaders
                .iter()
                .find_map(|loader| loader.program_fd_owned(name))
            {
                let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
                held.push(fd);
                programs.push((name.to_string(), raw, side));
            }
        }
        Self {
            programs,
            held: Arc::new(held),
        }
    }
}

/// The services the link hot-plug watcher reports to.
pub(crate) struct LinkSinks<'a> {
    pub(crate) ids_workload_scope:
        &'a Arc<application::ids_workload_scope_service::IdsWorkloadScopeService>,
    pub(crate) cgroup_shaping:
        &'a Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>,
    pub(crate) pod_coverage: &'a Arc<application::pod_coverage_service::PodCoverageService>,
    pub(crate) guests: &'a Arc<application::guest_inventory_service::GuestInventoryService>,
    pub(crate) processes:
        Option<tokio::sync::mpsc::Sender<domain::process::entity::ProcessLifecycleEvent>>,
}

/// The guests behind the node's tap and macvtap devices, named from the
/// hypervisor's records when asked.
pub(crate) fn guest_inventory_service(
    config: &AgentConfig,
    scope: &Arc<application::ids_workload_scope_service::IdsWorkloadScopeService>,
) -> Arc<application::guest_inventory_service::GuestInventoryService> {
    Arc::new(
        application::guest_inventory_service::GuestInventoryService::new(Arc::new(
            adapters::hypervisor::HypervisorGuestNamer::new(
                &config.container.guests.proxmox_dir,
                &config.container.guests.libvirt_dir,
            ),
        ))
        .with_scope(
            Arc::clone(scope) as Arc<dyn ports::secondary::ids_workload_scope_port::GuestScopeSink>
        ),
    )
}

/// Attach `chain` on every workload link as it appears, until `cancel`,
/// reporting each link's owner to the scope and the shaping, and what is
/// covered to the pod coverage and the guests.
pub(crate) fn start_link_watcher(
    config: &AgentConfig,
    chain: &TcChain,
    sinks: LinkSinks<'_>,
    metrics: &Arc<AgentMetrics>,
    cancel: &tokio_util::sync::CancellationToken,
) {
    use adapters::ebpf::link_watcher::{
        HookPolicy, LinkHotPlugRegistry, LinkTable, OwnerReporting,
    };
    use infrastructure::config::AttachMode;
    use ports::secondary::ids_workload_scope_port::WorkloadLinkSink;

    if chain.programs.is_empty() {
        info!("link hot-plug watcher skipped (no TC programs loaded)");
        return;
    }
    let mut registry = LinkHotPlugRegistry::new();
    for (name, raw, side) in &chain.programs {
        registry.register(name.clone(), *raw, *side);
    }
    let registered = registry.program_count();
    let policy = match config.agent.attach_mode {
        AttachMode::Auto => HookPolicy::Auto,
        AttachMode::Tc => HookPolicy::Tcx,
        AttachMode::Netkit => HookPolicy::Netkit,
    };
    let table = LinkTable::new(policy, config.agent.interfaces.iter().cloned());
    // A packet on the host side of a container link carries no socket, so
    // the classifier learns the workload from the link; the process holding
    // it is fed to the process table as well, so the scope knows the
    // workload before anything in it execs.
    let mut owners = OwnerReporting::new(
        Arc::new(
            application::qos_cgroup_shaping_service::WorkloadLinkFanout::new(vec![
                Arc::clone(sinks.ids_workload_scope) as Arc<dyn WorkloadLinkSink>,
                Arc::clone(sinks.cgroup_shaping) as Arc<dyn WorkloadLinkSink>,
            ]),
        ) as Arc<dyn WorkloadLinkSink>,
        config.container.resolver.cgroup_root.clone().into(),
        host_proc_root(),
    );
    if let Some(processes) = sinks.processes {
        owners = owners.with_processes(processes);
    }
    registry.report_owners(owners);
    // A pod profile agent on this node says through the claims directory
    // which pods it inspects inside; their links are left to it while its
    // claim holds.
    if let Some(dir) = &config.agent.pod_claims_dir {
        registry.stand_back_for(adapters::container::pod_claims::PodClaimsDir::new(dir));
    }
    // A rule naming a guest is decided on the name its hypervisor gives it
    // now, which is written after the device exists and can change, so the
    // names are read again on a timer. A KubeVirt guest is named from its
    // launcher pod, so the pods the inventory holds, once Kubernetes is
    // read, go along on the same timer.
    {
        let guests = Arc::clone(sinks.guests);
        let pods = Arc::clone(sinks.pod_coverage);
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(GUEST_NAMES_REFRESH);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = tick.tick() => {
                        let seen = match pods.inventory() {
                            Some(inventory) => Some(inventory.pods().await),
                            None => None,
                        };
                        let guests = Arc::clone(&guests);
                        if let Err(err) = tokio::task::spawn_blocking(move || {
                            if let Some(seen) = seen {
                                guests.pods_seen(&seen);
                            }
                            guests.refresh_scope();
                        })
                        .await
                        {
                            warn!(error = %err, "guest names refresh failed");
                        }
                    }
                }
            }
        });
    }
    registry.report_coverage(Arc::new(
        application::pod_coverage_service::LinkCoverageFanout::new(vec![
            Arc::clone(sinks.pod_coverage)
                as Arc<dyn ports::secondary::pod_coverage_port::LinkCoverageSink>,
            Arc::clone(sinks.guests)
                as Arc<dyn ports::secondary::pod_coverage_port::LinkCoverageSink>,
        ]),
    ));
    sinks
        .pod_coverage
        .set_uplinks_attached(!config.agent.interfaces.is_empty());
    // Workload namespaces are found through the host procfs, which is a
    // mount rather than a shared pid namespace in a pod that runs without
    // hostPID.
    let watcher = adapters::ebpf::link_watcher::watch_links(
        Arc::new(registry),
        table,
        host_proc_root(),
        Arc::clone(metrics) as Arc<dyn ContainerMetrics>,
        cancel.clone(),
    );
    let held = Arc::clone(&chain.held);
    tokio::spawn(async move {
        watcher.await;
        drop(held);
    });
    info!(
        programs = registered,
        ?policy,
        "link hot-plug watcher started (rtnetlink, veth/netkit/macvlan/ipvlan/tap/macvtap/bridge members)"
    );
}

/// Host proc filesystem root used for cross-container DLP discovery. Defaults to
/// `/proc`; set `EBPFSENTINEL_HOST_PROC` (e.g. `/host/proc`) when the host proc is
/// bind-mounted into the agent container so it can resolve neighbouring
/// containers' SSL libraries. A set-but-empty value is treated as unset.
pub(crate) fn host_proc_root() -> std::path::PathBuf {
    std::env::var_os("EBPFSENTINEL_HOST_PROC")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::PathBuf::from("/proc"))
}

/// The procfs the container resolver walks to map a cgroup id to a container.
///
/// The configuration wins wherever it names something other than the default: a
/// deployment that wrote the key meant it. Where it did not, the agent follows
/// `EBPFSENTINEL_HOST_PROC`, so a container holding the host procfs resolves the
/// node's processes without the config file having to repeat the mount point -
/// which is what lets the same file serve a host and a container, and what lets
/// a pod drop the host pid namespace without losing container attribution.
pub(crate) fn resolver_proc_path(
    configured: &str,
    host_proc: &std::path::Path,
) -> std::path::PathBuf {
    if configured == "/proc" {
        host_proc.to_path_buf()
    } else {
        std::path::PathBuf::from(configured)
    }
}

/// The engine naming the container a cgroup belongs to, `None` when the
/// configuration turns it off.
pub(crate) fn container_resolver(
    config: &AgentConfig,
    proc_root: &std::path::Path,
) -> Option<Arc<domain::container::engine::ContainerResolverEngine>> {
    if !config.container.resolver.enabled {
        info!("Container resolver disabled via config");
        return None;
    }
    let proc_resolver = Arc::new(adapters::container::ProcContainerResolver::new(proc_root))
        as Arc<dyn domain::container::engine::CgroupReader>;
    let id_resolver = Arc::new(adapters::container::CgroupfsResolver::new(
        &config.container.resolver.cgroup_root,
    )) as Arc<dyn domain::container::engine::CgroupIdResolver>;
    let engine = domain::container::engine::ContainerResolverEngine::new(
        proc_resolver,
        config.container.resolver.cache_size,
    )
    .with_id_resolver(id_resolver);
    info!(
        cache_size = config.container.resolver.cache_size,
        proc_path = %proc_root.display(),
        cgroup_root = %config.container.resolver.cgroup_root,
        "Container resolver initialized"
    );
    Some(Arc::new(engine))
}

/// The service that compiles IDS rules scoped to workloads into the
/// classifier's two tables, reading cgroup paths through the same procfs the
/// container resolver walks.
pub(crate) fn ids_workload_scope_service(
    config: &AgentConfig,
) -> Arc<application::ids_workload_scope_service::IdsWorkloadScopeService> {
    let proc_root = resolver_proc_path(&config.container.resolver.proc_path, &host_proc_root());
    Arc::new(
        application::ids_workload_scope_service::IdsWorkloadScopeService::new().with_cgroups(
            Arc::new(adapters::container::ProcContainerResolver::new(&proc_root)),
        ),
    )
}

/// The service holding workloads to the rates `qos.cgroup_shaping` names,
/// on the interfaces the agent attaches to.
pub(crate) fn cgroup_shaping_service(
    config: &AgentConfig,
    metrics: &Arc<AgentMetrics>,
) -> anyhow::Result<Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>> {
    let proc_root = resolver_proc_path(&config.container.resolver.proc_path, &host_proc_root());
    let mut service =
        application::qos_cgroup_shaping_service::QosCgroupShapingService::new()
            .with_qdiscs(Arc::new(adapters::ebpf::NetlinkQdiscReader))
            .with_cgroups(Arc::new(adapters::container::ProcContainerResolver::new(
                &proc_root,
            )))
            .with_metrics(
                Arc::clone(metrics) as Arc<dyn ports::secondary::metrics_port::PacketMetrics>
            );
    // `fq` replaces the root qdisc, so it is put there only when asked.
    if config.qos.enabled && config.qos.install_fq {
        service = service.with_fq_installer(Arc::new(adapters::ebpf::NetlinkFqInstaller::new()));
    }
    if config.qos.enabled {
        service.set_rules(config.qos.to_domain_cgroup_shaping()?);
    }
    service.set_interfaces(config.agent.interfaces.clone());
    Ok(Arc::new(service))
}

/// Refresh the aliases read from the `GeoIP` database (country, ASN and
/// interface groups) every `geoip.refresh_interval_hours`, and give the
/// firewall the sets they now hold. Nothing runs when `GeoIP` is off or the
/// period is 0.
pub fn spawn_database_alias_refresh(
    alias_svc: Arc<RwLock<AliasAppService>>,
    firewall_svc: Arc<RwLock<application::firewall_service_impl::FirewallAppService>>,
    geoip: Option<&infrastructure::config::GeoIpConfig>,
    cancel: CancellationToken,
) {
    let hours = geoip
        .filter(|c| c.enabled)
        .map_or(0, |c| c.refresh_interval_hours);
    if hours == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(hours * 3600));
        interval.tick().await; // skip first (already done at startup)
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => {}
            }
            // URL tables and DNS names keep their own interval.
            match alias_svc.write().await.refresh_database_aliases() {
                Ok(n) => info!(count = n, "periodic GeoIP alias refresh completed"),
                Err(e) => warn!("periodic GeoIP alias refresh failed: {e}"),
            }
            // A refresh can give an alias its first content, and with it the
            // IP set the firewall rules naming it match against.
            let bindings =
                application::firewall_aliases::collect_bindings(&*alias_svc.read().await);
            firewall_svc.write().await.set_alias_bindings(bindings);
        }
    });
    info!(
        interval_hours = hours,
        "periodic database alias refresh task spawned"
    );
}

/// Refresh each URL table and DNS-name alias on the interval it carries.
///
/// One schedule holds every alias's next due time and the task sleeps until
/// the earliest, waking at least every few seconds so an alias a reload adds
/// is fetched without waiting out somebody else's interval. Resolution runs
/// outside the service lock: a slow server delays its own alias, not the
/// firewall reading the others.
pub fn spawn_timed_alias_refresh(
    alias_svc: Arc<RwLock<AliasAppService>>,
    firewall_svc: Arc<RwLock<application::firewall_service_impl::FirewallAppService>>,
    cancel: CancellationToken,
) {
    /// Longest sleep, so a reload is noticed within this.
    const RESCAN: Duration = Duration::from_secs(5);
    tokio::spawn(async move {
        let mut schedule = application::alias_refresh_schedule::AliasRefreshSchedule::new();
        let mut started = false;
        loop {
            let timed = alias_svc.read().await.timed_aliases();
            let due = schedule.due(std::time::Instant::now(), &timed, started);
            started = true;
            let mut changed = false;
            for name in due {
                let Some((alias, port)) = alias_svc.read().await.resolution_job(&name) else {
                    continue;
                };
                let ips = AliasAppService::resolve(&alias, port.as_ref());
                if alias_svc.write().await.apply_resolved(&alias, &ips) {
                    info!(alias = %name, members = ips.len(), "alias refreshed");
                    changed = true;
                }
            }
            if changed {
                let bindings =
                    application::firewall_aliases::collect_bindings(&*alias_svc.read().await);
                firewall_svc.write().await.set_alias_bindings(bindings);
            }
            let wake = schedule.next_due().map_or(RESCAN, |at| {
                at.saturating_duration_since(std::time::Instant::now())
                    .min(RESCAN)
            });
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(wake) => {}
            }
        }
    });
}

/// Load the configuration's pipes, queues and classifiers into the `QoS`
/// service and its freshly bound maps. Each part that cannot be read or
/// loaded is logged: shaping silently missing from a node reads, from the
/// outside, like a link that is simply slow.
pub(crate) fn sync_qos_from_config(
    svc: &mut application::qos_service_impl::QosAppService,
    config: &AgentConfig,
) {
    match config.qos_pipes() {
        Ok(pipes) => {
            if let Err(e) = svc.reload_pipes(pipes) {
                warn!("QoS pipes not loaded: {e}");
            }
        }
        Err(e) => warn!("QoS pipes unreadable, none loaded: {e}"),
    }
    match config.qos_queues() {
        Ok(queues) => {
            if let Err(e) = svc.reload_queues(queues) {
                warn!("QoS queues not loaded: {e}");
            }
        }
        Err(e) => warn!("QoS queues unreadable, none loaded: {e}"),
    }
    match config.qos_classifiers() {
        Ok(classifiers) => {
            if let Err(e) = svc.reload_classifiers(classifiers) {
                warn!("QoS classifiers not loaded: {e}");
            }
        }
        Err(e) => warn!("QoS classifiers unreadable, none loaded: {e}"),
    }
}

/// Hand a freshly loaded tc-qos object's shaping tables to the shaping
/// service, or tell it there are none, and start reading what they count.
pub(crate) fn install_cgroup_shaping(
    shaping: &Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>,
    loader: &mut EbpfLoader,
) {
    match adapters::ebpf::QosCgroupShapingMaps::new(loader.ebpf_mut()) {
        Ok(maps) => shaping.set_maps(Box::new(maps)),
        Err(e) => {
            shaping.clear_maps();
            warn!("per-workload shaping tables not available, no workload is held to a rate: {e}");
        }
    }
}

/// Hand a freshly loaded tc-ids object's table of refused connections to the
/// service that writes L7 refusals, or tell it there is none, so a verdict
/// reached without one is reported as not enforced.
pub(crate) fn install_l7_flow_refusals(
    refusals: &application::l7_flow_refusal_service::L7FlowRefusalService,
    loader: &mut EbpfLoader,
) {
    match adapters::ebpf::L7DeniedFlowsMap::new(loader.ebpf_mut()) {
        Ok(map) => refusals.set_map(Box::new(map)),
        Err(e) => {
            refusals.clear_map();
            warn!(
                "L7 refused-connection table not available, L7 deny verdicts are not enforced: {e}"
            );
        }
    }
}

/// Hand a freshly loaded tc-ids object's first-segment list to the L7
/// service, which writes it from the rules loaded now and after every change.
/// Without it the classifier refuses nothing on its own and every L7 verdict
/// is made after the request reaches the server.
pub(crate) fn install_l7_edge_list(l7_svc: &ArcSwap<L7AppService>, loader: &mut EbpfLoader) {
    let mut svc = (**l7_svc.load()).clone();
    match adapters::ebpf::L7EdgeList::new(loader.ebpf_mut()) {
        Ok(list) => svc.set_edge_port(Box::new(list)),
        Err(e) => {
            svc.clear_edge_port();
            warn!(
                "L7 first-segment list not available, L7 verdicts are made after the request reaches the server: {e}"
            );
        }
    }
    l7_svc.store(Arc::new(svc));
}

/// Hand a freshly loaded tc-ids object's scope tables to the scope service,
/// or tell it there are none, before the pattern map is handed over: the
/// pattern sync is what decides whether a scoped rule can be installed.
pub(crate) fn install_ids_workload_scope(
    scope: &application::ids_workload_scope_service::IdsWorkloadScopeService,
    loader: &mut EbpfLoader,
) {
    match adapters::ebpf::IdsWorkloadScopeMaps::new(loader.ebpf_mut()) {
        Ok(maps) => scope.set_maps(Box::new(maps)),
        Err(e) => {
            scope.clear_maps();
            warn!(
                "IDS workload scope tables not available, rules scoped to a workload are left out: {e}"
            );
        }
    }
}

/// How often each load balancer backend's open-connection count is rebuilt
/// from the kernel's flow table.
const LB_CONNECTION_RECOUNT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run the agent startup sequence and block until shutdown.
///
/// `log_level_override` and `log_format_override` take precedence over config file values.
#[allow(clippy::too_many_lines, clippy::similar_names)] // startup is inherently sequential and long
pub async fn run(
    config_path: &str,
    log_level_override: Option<LogLevel>,
    log_format_override: Option<LogFormat>,
) -> anyhow::Result<()> {
    // ── 0. Restrict file creation permissions ─────────────────────
    adapters::system::set_restrictive_umask();

    // ── 1. Load config ──────────────────────────────────────────────
    let (config, digest) = AgentConfig::load_with_digest(Path::new(config_path)).map_err(|e| {
        domain::error_code::CodedMessage::new(
            e.code(),
            format!("configuration {config_path} refused: {e}"),
        )
    })?;
    infrastructure::config::provenance::record_load(digest);

    // ── 2. Initialize logging ───────────────────────────────────────
    // CLI flags take precedence over config file
    let log_level = log_level_override.unwrap_or(config.agent.log_level);
    let log_format = log_format_override.unwrap_or(config.agent.log_format);
    init_logging(log_level, log_format)?;

    // Service root span - fields appear in every subsequent log entry
    let _root_span = tracing::span!(
        tracing::Level::INFO,
        "service",
        service.name = "ebpfsentinel",
        service.version = env!("CARGO_PKG_VERSION"),
    )
    .entered();

    info!(
        config_path,
        log_level = log_level.as_str(),
        log_format = log_format.as_str(),
        xdp_mode = config.agent.xdp_mode.as_str(),
        interfaces = ?config.agent.interfaces,
        "eBPFsentinel agent starting"
    );

    // ── 2a. Room for every program, map and link descriptor ─────────
    match adapters::system::raise_open_file_limit() {
        Ok(limit) if limit.before < limit.after => info!(
            from = limit.before,
            to = limit.after,
            "open-file limit raised to the hard limit"
        ),
        Ok(_) => {}
        Err(e) => warn!(
            error = %e,
            "open-file limit left as started: programs past it load degraded"
        ),
    }

    // ── 2b. Refuse to be the second agent on this state directory ────
    // Startup wipes the pins it finds and opens the redb stores for writing,
    // so a second process here does not share the node with the first one: it
    // unpins the maps the first is still serving from. The lock is released by
    // the kernel when this process ends, so a crash leaves nothing behind for
    // the next start to clean up or guess at.
    let lock_path = Path::new(&config.audit.storage_path).with_file_name("agent.lock");
    let _instance_lock = match adapters::system::acquire_instance_lock(&lock_path) {
        Ok(lock) => {
            debug!(path = %lock.path().display(), "state directory claimed");
            lock
        }
        Err(e) => {
            let code = domain::error_code::KRN_STATE_DIRECTORY_HELD;
            error!(
                path = %lock_path.display(),
                error.code = %code,
                error.doc = %code.doc_url(),
                error.message = %e,
                "refusing to start: stop the running agent or point this one at its own state directory"
            );
            return Err(domain::error_code::CodedMessage::new(
                code,
                format!("{e}; stop the running agent or point this one at its own state directory"),
            )
            .into());
        }
    };
    // Opened once the state directory is ours, so a refused second process
    // never overwrites the record of the one it found running.
    let (run_journal, previous_run) = crate::lifecycle::open_journal(&config.audit.storage_path);
    let _run_guard = crate::lifecycle::RunGuard(Arc::clone(&run_journal));
    // What the control API wrote and the file does not carry, laid over the
    // file once the state directory is ours, before anything reads a rule.
    let config = crate::config_overlay::at_start(config);

    // ── 2c. Load what reads the kernel before any input ──────────────
    // Everything below may read input from the network or from the host, so
    // the token, the pins and, under a warden, the kernel-reading programs
    // come first: those the warden attaches by name are handed over before
    // the first byte is read, and the agent keeps none it could aim.
    let warden_sock = warden_sock_from_env();
    // Reading a TCX chain back needs a capability this namespace lacks; the
    // warden answers for it, so every TC attach can verify where it landed.
    if let Some(sock) = &warden_sock {
        adapters::ebpf::tcx_order::use_warden(sock.clone());
    }
    install_link_pins(&config);

    check_kernel_version()?;

    // Ask the running kernel what it actually offers, once, before anything
    // loads. The version check above is a proxy for capability: vendors
    // backport helpers into older trees and distributions compile features
    // out, so version and truth drift apart. A gap found here names the
    // helper, the object and the program type; the same gap found at load
    // time is an opaque verifier rejection.
    //
    // The probe itself needs CAP_BPF, which the token-only loading path does
    // not hold, so on the normal path this reports "not probed" and changes
    // nothing. That is the intended outcome: an unknown must never read as a
    // missing helper.
    let helper_report = adapters::ebpf::init_kernel_helpers();
    info!("{}", helper_report.summary());
    for gap in &helper_report.missing_required {
        warn!(%gap, "required BPF helper unavailable on this kernel");
    }

    let ebpf_dir = resolve_ebpf_program_dir(&config);

    // Measuring is decided before the first object is read, so every program
    // loaded from here on, preloaded ones included, has its line.
    install_load_measurement(&config, warden_sock.as_deref());

    // Bootstrap the BPF token before any program load, so the loader can
    // attach the token fd and the Prometheus gauge is set before eBPF
    // attachment races with the metrics scrape.
    let bpf_handle = establish_bpf_token(&config, warden_sock.is_some());
    let ebpf_capable = bpf_handle.is_some();
    if ebpf_capable {
        // Pins from a previous generation cannot be inspected - the kernel
        // offers no way to ask whether one is still held - so startup wipes
        // rather than adopts. Links are the other half of that state and are
        // handled the opposite way: they are inspected, and an attach that
        // finds its own program already in place readopts it.
        EbpfLoader::cleanup_pin_path_because(
            adapters::ebpf::DEFAULT_BPF_PIN_PATH,
            "startup: previous generation's pins are not introspectable",
        );
        // The links the previous run pinned are a directory apart and are
        // adopted, not wiped: they keep the previous program enforcing until
        // this run has written its rules and swaps its own program in.
        adapters::ebpf::link_pin::adopt();
        EbpfLoader::cleanup_pin_path_because(
            DLP_PIN_PATH,
            "startup: previous generation's pins are not introspectable",
        );

        // The kernel-filled tables take their capacity from the configuration
        // at create time, so the plan has to be in force before the first
        // object is loaded. This is the path every agent takes at start; the
        // HA activate path installs the same plan, and whichever runs first
        // wins, because a map keeps the capacity it was created with.
        let sizing = adapters::ebpf::map_sizing::MapSizing::from_config(&config);
        match adapters::ebpf::map_sizing::install(&sizing) {
            Ok(()) => info!(plan = %sizing.describe(), "eBPF table capacities"),
            Err(in_force) => warn!(
                in_force = %in_force.describe(),
                configured = %sizing.describe(),
                "eBPF table capacities changed in the configuration; they apply at the next \
                 agent start"
            ),
        }
        if let Some(sock) = &warden_sock {
            preload_before_input(&ebpf_dir, sock);
        }
    }

    // ── 3. Convert and load firewall rules ──────────────────────────
    let firewall_mode = config.firewall_mode()?;
    let domain_rules = config.firewall_rules()?;
    // Read off the same rules, before they move into the engine: a workload
    // rule is a firewall rule with a selector on it, and the kernel object
    // that carries it out is loaded only when the document holds one.
    let workload_policy = domain::firewall::workload::WorkloadPolicy::from_rules(&domain_rules)?
        .with_dns(config.workload_dns()?)?;
    crate::runtime::publish_dns_rule(&config)?;

    // ── 3b. Convert and load IDS rules ──────────────────────────────
    let ids_mode = config.ids_mode()?;
    let ids_domain_rules = config.ids_rules()?;
    let mut ids_engine = IdsEngine::new();
    if config.ids.enabled {
        ids_engine.reload(ids_domain_rules)?;
    }
    info!(
        rule_count = ids_engine.rule_count(),
        mode = ids_mode.as_str(),
        enabled = config.ids.enabled,
        "IDS engine initialized"
    );

    // ── 4. Initialize metrics ─────────────────────────────────────
    let metrics = Arc::new(AgentMetrics::new());
    metrics.set_rules_loaded("ids", ids_engine.rule_count() as u64);
    crate::config_overlay::install_metrics(
        Arc::clone(&metrics) as Arc<dyn ports::secondary::metrics_port::ConfigMetrics>
    );

    // ── 5. Build shared application state ─────────────────────────
    let ebpf_loaded = Arc::new(AtomicBool::new(false));
    // The rules go in through the service rather than straight into the
    // engine, because the service is what adds the anti-lockout rules.
    let mut svc = FirewallAppService::new(
        FirewallEngine::new(),
        None,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    svc.set_mode(firewall_mode);
    svc.set_interface_scope(firewall_interface_scope(&config));
    svc.set_anti_lockout(firewall_anti_lockout(&config));
    svc.reload_rules(domain_rules)?;
    info!(
        rule_count = svc.list_rules().len(),
        default_policy = ?config.firewall.default_policy,
        mode = firewall_mode.as_str(),
        "firewall engine initialized"
    );
    // Wire kernel-conntrack teardown so a deny rule added mid-flow evicts
    // already-established connections (the XDP drop runs before netfilter and
    // cannot remove an existing conntrack entry on its own).
    svc.set_kill_port(Box::new(
        adapters::netfilter::conntrack::ProcNetfilterConntrackPort::new(),
    ));
    let firewall_svc = Arc::new(RwLock::new(svc));

    let ids_workload_scope = ids_workload_scope_service(&config);
    let l7_flow_refusals =
        Arc::new(application::l7_flow_refusal_service::L7FlowRefusalService::new());
    let mut ids_svc = IdsAppService::new(
        ids_engine,
        None,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    ids_svc.set_workload_scope(Arc::clone(&ids_workload_scope));
    ids_svc.set_mode(ids_mode);
    ids_svc.set_enabled(config.ids.enabled);
    ids_svc.set_sampling(config.ids_sampling()?);
    if config.ids.enabled {
        ids_svc.set_suricata_imports(config.ids_suricata_reports());
    }
    let ids_svc = Arc::new(ArcSwap::from_pointee(ids_svc));

    let ips_mode = config.ips_mode()?;
    let ips_policy = config.ips_policy();
    let ips_whitelist = config.ips_whitelist()?;
    let ips_rules = config.ips_rules()?;
    let mut ips_svc = IpsAppService::new(
        IpsEngine::new(ips_policy),
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    ips_svc.set_mode(ips_mode);
    ips_svc.set_enabled(config.ips.enabled);
    ips_svc.set_sampling(config.ips_sampling()?);
    ips_svc.reload_whitelist(ips_whitelist);
    ips_svc.reload_rules(ips_rules.clone())?;
    let ips_svc = Arc::new(ArcSwap::from_pointee(ips_svc));

    // IPS rules are matched by the same kernel program as the IDS rules, so
    // the service that owns the pattern maps carries both sets.
    application::ids_service_impl::install_prevention_rules(&ids_svc, ips_rules)?;

    // ── 5b. Build L7 service ────────────────────────────────────────
    let l7_domain_rules = config.l7_rules()?;
    let mut l7_engine = L7Engine::new();
    if config.l7.enabled {
        l7_engine.reload(l7_domain_rules.clone())?;
    }
    let mut l7_svc = L7AppService::new(l7_engine, Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    l7_svc.set_enabled(config.l7.enabled);
    let l7_svc = Arc::new(ArcSwap::from_pointee(l7_svc));
    info!(
        rule_count = l7_domain_rules.len(),
        enabled = config.l7.enabled,
        "L7 engine initialized"
    );

    // ── 5c. Build ratelimit service ─────────────────────────────────
    let rl_policies = config.ratelimit_policies()?;
    let mut rl_engine = RateLimitEngine::new();
    if config.ratelimit.enabled {
        rl_engine.reload(rl_policies.clone())?;
    }
    let mut rl_svc =
        RateLimitAppService::new(rl_engine, Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    rl_svc.set_enabled(config.ratelimit.enabled);
    let rl_svc = Arc::new(RwLock::new(rl_svc));
    info!(
        policy_count = rl_policies.len(),
        enabled = config.ratelimit.enabled,
        "ratelimit engine initialized"
    );

    // ── 5c½. Build DDoS service ──────────────────────────────────────
    let ddos_policies = config.ddos_policies()?;
    let mut ddos_engine = domain::ddos::engine::DdosEngine::new();
    if config.ddos.enabled {
        ddos_engine.reload(ddos_policies.clone())?;
    }
    let mut ddos_svc = application::ddos_service_impl::DdosAppService::new(
        ddos_engine,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    ddos_svc.set_enabled(config.ddos.enabled);
    let ddos_svc = Arc::new(ArcSwap::from_pointee(ddos_svc));
    info!(
        policy_count = ddos_policies.len(),
        enabled = config.ddos.enabled,
        "DDoS engine initialized"
    );

    // The engine counts events as they arrive and judges an attack once a
    // second: confirmed, mitigated, expired. Without this tick an attack
    // never left the active list and its rate froze at its last event.
    crate::runtime::spawn_ddos_tick(&ddos_svc);

    // ── 5c⅝. Build Load Balancer service ────────────────────────────
    let lb_services_cfg = config.lb_services()?;
    let mut lb_engine = domain::loadbalancer::engine::LbEngine::new();
    if config.loadbalancer.enabled {
        lb_engine.reload(lb_services_cfg.clone())?;
    }
    let mut lb_svc = application::lb_service_impl::LbAppService::new(
        lb_engine,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    lb_svc.set_enabled(config.loadbalancer.enabled);
    let lb_svc = Arc::new(RwLock::new(lb_svc));
    info!(
        service_count = lb_services_cfg.len(),
        enabled = config.loadbalancer.enabled,
        "Load balancer engine initialized"
    );

    // ── 5c⅝¾. Build L2 VIP announcer service ────────────────────────
    let vip_announce_cfg = config.lb_announce()?;
    let vip_bgp_cfg = config.lb_announce_bgp()?;
    let vip_svc = vip_announcer_service(&config, &metrics);
    info!(
        role = vip_announce_cfg.role.as_str(),
        vips = vip_announce_cfg.vips.len(),
        "L2 VIP announcer service initialized"
    );

    // ── 5c⅝½. Build QoS service ──────────────────────────────────────
    // The shaper is built first: a pipe that paces asks it for the
    // interfaces whose qdisc honours a departure time.
    let cgroup_shaping = cgroup_shaping_service(&config, &metrics)?;
    let qos_svc = {
        let mut svc = application::qos_service_impl::QosAppService::new(
            Arc::clone(&metrics) as Arc<dyn MetricsPort>
        );
        svc.set_shaping_service(Arc::clone(&cgroup_shaping));
        svc.set_enabled(config.qos.enabled);
        Arc::new(RwLock::new(svc))
    };
    info!(enabled = config.qos.enabled, "QoS service initialized");

    // ── 5c¾. Build DLP service ──────────────────────────────────────
    let mut dlp_engine = DlpEngine::new();
    // The built-in patterns, with whatever the config restates folded in.
    let patterns = config.dlp_patterns()?;
    let dlp_pattern_count = patterns.len();
    if config.dlp.enabled {
        dlp_engine.reload(patterns)?;
    }
    let mut dlp_svc = DlpAppService::new(dlp_engine, Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    // Block mode is paid-tier only and the config validator has already
    // refused it, so this only ever sets alert on an OSS agent.
    dlp_svc.set_mode(config.dlp_mode()?)?;
    dlp_svc.set_enabled(config.dlp.enabled);
    let dlp_svc = Arc::new(ArcSwap::from_pointee(dlp_svc));
    // Before the eBPF load, because the load is what installs the maps it
    // writes: a probe armed before the scope exists reads the whole node.
    let dlp_scope_svc = crate::runtime::build_dlp_scope_service(&config)?;
    info!(
        pattern_count = dlp_pattern_count,
        enabled = config.dlp.enabled,
        "DLP engine initialized"
    );

    // ── 5c⅘. Build ConnTrack service ────────────────────────────────
    let ct_settings = config.conntrack_settings();
    let mut ct_svc = ConnTrackAppService::new(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    ct_svc.set_enabled(config.conntrack.enabled);
    wire_kernel_conntrack(&mut ct_svc, &config);
    let nf_ct_available = adapters::netfilter::conntrack::is_conntrack_readable();
    let conntrack_event_tx = if nf_ct_available {
        info!(
            proc_interface = adapters::netfilter::conntrack::is_proc_conntrack_available(),
            "kernel netfilter conntrack reader injected"
        );
        // Broadcast channel created now; poller spawned later after
        // cancel_token exists (see section 6c below).
        let (tx, _) =
            tokio::sync::broadcast::channel::<domain::conntrack::entity::ConntrackEvent>(256);
        Some(tx)
    } else {
        // Say so rather than leaving the endpoint's 404 as the only evidence:
        // the stream going missing is a host capability gap, and an operator
        // reading the boot log should not have to probe an endpoint to find it.
        warn!(
            "conntrack table unreadable (no /proc/net/nf_conntrack and \
             ctnetlink refused the dump): event stream disabled"
        );
        None
    };
    if config.conntrack.enabled
        && let Err(e) = ct_svc.reload_settings(ct_settings)
    {
        warn!("conntrack settings reload failed (non-fatal): {e}");
    }
    let conntrack_svc = Arc::new(RwLock::new(ct_svc));
    info!(
        enabled = config.conntrack.enabled,
        "ConnTrack service initialized"
    );

    // ── 5c⅚. Build NAT service ──────────────────────────────────────
    let mut nat_svc = NatAppService::new(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    nat_svc.set_enabled(config.nat.enabled);
    if config.nat.enabled {
        let dnat_rules = config.nat_dnat_rules()?;
        let snat_rules = config.nat_snat_rules()?;
        if let Err(e) = nat_svc.reload_dnat_rules(dnat_rules) {
            warn!("NAT DNAT rules reload failed (non-fatal): {e}");
        }
        if let Err(e) = nat_svc.reload_snat_rules(snat_rules) {
            warn!("NAT SNAT rules reload failed (non-fatal): {e}");
        }
        let nptv6_rules = config.nat_nptv6_rules()?;
        if let Err(e) = nat_svc.reload_nptv6_rules(nptv6_rules) {
            warn!("NAT NPTv6 rules reload failed (non-fatal): {e}");
        }
        match config.nat_hairpin_parsed() {
            Ok((subnet, mask, snat_ip)) => {
                let hp = ebpf_common::nat::HairpinConfig {
                    internal_subnet: subnet,
                    internal_mask: mask,
                    hairpin_snat_ip: snat_ip,
                    enabled: u8::from(config.nat.hairpin.enabled),
                    _pad: [0; 3],
                };
                if let Err(e) = nat_svc.load_hairpin_config(&hp) {
                    warn!("hairpin NAT config load failed: {e}");
                }
            }
            Err(e) => warn!("hairpin NAT config invalid, not loaded: {e}"),
        }
    }
    let nat_svc = Arc::new(RwLock::new(nat_svc));
    info!(enabled = config.nat.enabled, "NAT service initialized");

    // ── 5c⅞a. Build Zone service ───────────────────────────────────
    let mut zone_svc = ZoneAppService::new();
    zone_svc.set_metrics(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    zone_svc.set_enabled(config.zones.enabled);
    if config.zones.enabled
        && let Ok(zone_cfg) = config.zone_config()
        && let Err(e) = zone_svc.reload(zone_cfg)
    {
        warn!("Zone config reload failed (non-fatal): {e}");
    }
    let zone_svc = Arc::new(RwLock::new(zone_svc));
    info!(enabled = config.zones.enabled, "Zone service initialized");

    // ── 5c⅞. Build GeoIP adapter (early, needed for alias + alert enrichment) ──
    let geoip_adapter: Option<Arc<adapters::geoip::MaxMindGeoIpAdapter>> =
        if let Some(ref geoip_cfg) = config.geoip {
            if geoip_cfg.enabled {
                match build_geoip_adapter(geoip_cfg).await {
                    Ok((adapter, download)) => {
                        info!("GeoIP adapter initialized");
                        let adapter = Arc::new(
                            adapter.with_metrics(Arc::clone(&metrics) as Arc<dyn MetricsPort>),
                        );
                        if let Some(download) = download {
                            spawn_geoip_refresh(
                                Arc::clone(&adapter),
                                download,
                                PathBuf::from(&geoip_cfg.database_dir),
                                geoip_cfg.refresh_interval_hours,
                            );
                        }
                        Some(adapter)
                    }
                    Err(e) => {
                        warn!("GeoIP adapter initialization failed (degraded mode): {e}");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

    // ── 5c⅞. Build Alias service ────────────────────────────────────
    let mut alias_svc = AliasAppService::new(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    // Wire alias resolution adapter for URL table, DNS, and GeoIP lookups
    let mut alias_resolver =
        adapters::alias::alias_resolution_adapter::AliasResolutionAdapter::new();
    if let Some(ref adapter) = geoip_adapter {
        alias_resolver.set_geoip_adapter(Arc::clone(adapter));
        info!("GeoIP wired into alias resolution adapter");
    }
    let alias_resolver: Arc<dyn ports::secondary::alias_resolution_port::AliasResolutionPort> =
        Arc::new(alias_resolver);
    alias_svc.set_resolution_port(Arc::clone(&alias_resolver));
    let aliases = config.aliases()?;
    if !aliases.is_empty()
        && let Err(e) = alias_svc.reload_aliases(aliases)
    {
        warn!("alias reload failed (non-fatal): {e}");
    }
    // The IPS whitelist was installed above with its literal entries only: the
    // aliases it can also name are unknown until the alias service has loaded.
    application::ips_whitelist::apply_whitelist_aliases(
        &ips_svc,
        config.ips_whitelist()?,
        &config.ips.whitelist_aliases,
        &alias_svc,
    );
    // NAT rules were loaded above with their alias references intact, for the
    // same reason: the data plane matches CIDRs, so they are resolved here.
    if config.nat.enabled {
        application::nat_aliases::apply_rule_aliases(&mut *nat_svc.write().await, &alias_svc);
    }
    // And L7 rules, which is the same problem one layer up: a rule whose only
    // source restriction is an alias name carries no criterion at all until
    // that name is resolved, so it matches every address there is.
    if config.l7.enabled {
        let mut svc = (**l7_svc.load()).clone();
        application::l7_aliases::apply_rule_aliases(&mut svc, &alias_svc);
        l7_svc.store(Arc::new(svc));
    }
    let alias_svc = Arc::new(RwLock::new(alias_svc));
    info!("alias service initialized");

    // ── 5c⅞½. Build Routing service ─────────────────────────────────
    let mut routing_svc = RoutingAppService::new();
    routing_svc.set_metrics(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    routing_svc.set_enabled(config.routing.enabled);
    if config.routing.enabled {
        // Election only becomes failover once the kernel forwards through the
        // elected gateway, so give the service the port that writes the route.
        routing_svc.set_route_port(Arc::new(adapters::net::IpDefaultRoute::new())
            as Arc<dyn ports::secondary::default_route_port::DefaultRoutePort>);
        let gateways: Vec<_> = config
            .routing
            .gateways
            .iter()
            .map(infrastructure::config::GatewayConfig::to_domain)
            .collect();
        if let Err(e) = routing_svc.reload_gateways(gateways) {
            warn!("routing gateways reload failed (non-fatal): {e}");
        }
        apply_routing_policies(&mut routing_svc, &config);
    }
    let routing_svc = Arc::new(RwLock::new(routing_svc));
    info!(
        gateway_count = config.routing.gateways.len(),
        enabled = config.routing.enabled,
        "routing service initialized"
    );

    // ── 5c⅞¾. Build Schedule service ────────────────────────────────
    let mut schedule_svc = ScheduleService::new();
    schedule_svc.set_metrics(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    if !config.firewall.schedules.is_empty() {
        use application::schedule_service_impl::{
            Schedule, ScheduleEntry, parse_day, parse_time_range,
        };
        use std::collections::HashMap;

        let mut schedules = HashMap::new();
        let mut rule_schedule = HashMap::new();

        for (id, sched_cfg) in &config.firewall.schedules {
            let entries: Vec<ScheduleEntry> = sched_cfg
                .entries
                .iter()
                .filter_map(|e| {
                    let days: Vec<_> = e.days.iter().filter_map(|d| parse_day(d)).collect();
                    let (start, end) = parse_time_range(&e.time)?;
                    Some(ScheduleEntry {
                        days,
                        start_minutes: start,
                        end_minutes: end,
                    })
                })
                .collect();
            schedules.insert(
                id.clone(),
                Schedule {
                    id: id.clone(),
                    entries,
                },
            );
        }

        // Wire rule → schedule mappings from firewall rules
        for rule_cfg in &config.firewall.rules {
            if let Some(ref sched_id) = rule_cfg.schedule {
                rule_schedule.insert(rule_cfg.id.clone(), sched_id.clone());
            }
        }

        schedule_svc.reload(schedules, rule_schedule);
        info!(
            schedule_count = config.firewall.schedules.len(),
            "schedule service initialized"
        );
    }
    let schedule_svc = Arc::new(RwLock::new(schedule_svc));

    // ── 5d. Build threat intel service ────────────────────────────────
    let ti_mode = config.threatintel_mode()?;
    let ti_feeds = config.threatintel_feeds()?;
    // The engine holds what the kernel tables hold, so a feed set larger
    // than them is refused in userspace, named, before a reload is tried.
    let ti_engine = ThreatIntelEngine::new(config.threatintel.capacity() as usize);
    let mut ti_svc = ThreatIntelAppService::new(
        ti_engine,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        ti_feeds,
    );
    ti_svc.set_mode(ti_mode);
    ti_svc.set_enabled(config.threatintel.enabled);
    let ti_svc = Arc::new(ArcSwap::from_pointee(ti_svc));
    info!(
        enabled = config.threatintel.enabled,
        mode = ti_mode.as_str(),
        "threat intel engine initialized"
    );

    // ── 5e. Build audit service ───────────────────────────────────────
    let audit_sink: Arc<dyn AuditSink> = Arc::new(LogAuditSink);
    let mut audit_svc = AuditAppService::new(audit_sink);
    audit_svc.set_metrics(Arc::clone(&metrics) as Arc<dyn MetricsPort>);
    audit_svc.set_enabled(config.audit.enabled);

    // Attach persistent audit store (redb) - graceful degradation on failure
    let storage_path = Path::new(&config.audit.storage_path);
    // Kept beside the service because the process-signal service writes its
    // own records: a kill that an operator cannot find afterwards is a kill
    // nobody can answer for.
    let mut audit_store_handle: Option<Arc<dyn AuditStore>> = None;
    match RedbAuditStore::open(storage_path, config.audit.buffer_size) {
        Ok(store) => {
            let store: Arc<dyn AuditStore> = Arc::new(store);
            audit_store_handle = Some(Arc::clone(&store));
            audit_svc = audit_svc.with_store(store);
            info!(
                path = %config.audit.storage_path,
                buffer_size = config.audit.buffer_size,
                retention_days = config.audit.retention_days,
                "audit store initialized (redb)"
            );
        }
        Err(e) => {
            warn!(
                error = %e,
                path = %config.audit.storage_path,
                "audit store unavailable, running without persistent audit log"
            );
        }
    }

    // Attach rule change store (redb) - graceful degradation on failure
    let rule_change_path = storage_path.with_file_name("rule_changes.redb");
    match RedbRuleChangeStore::open(&rule_change_path) {
        Ok(store) => {
            let store: Arc<dyn RuleChangeStore> = Arc::new(store);
            audit_svc = audit_svc.with_rule_change_store(store);
            info!(
                path = %rule_change_path.display(),
                "rule change store initialized (redb)"
            );
        }
        Err(e) => {
            warn!(
                error = %e,
                path = %rule_change_path.display(),
                "rule change store unavailable, running without rule version history"
            );
        }
    }

    let audit_svc = Arc::new(audit_svc);
    info!(enabled = config.audit.enabled, "audit service initialized");

    // Attach alert store (redb) - graceful degradation on failure
    let alert_store_path = storage_path.with_file_name("alerts.redb");
    let redb_alerts: Option<Arc<RedbAlertStore>> = match RedbAlertStore::open(&alert_store_path) {
        Ok(store) => {
            info!(path = %alert_store_path.display(), "alert store initialized (redb)");
            Some(Arc::new(store))
        }
        Err(e) => {
            warn!(
                error = %e,
                path = %alert_store_path.display(),
                "alert store unavailable, running without alert persistence"
            );
            None
        }
    };
    if let Some(store) = &redb_alerts {
        RedbAlertStore::spawn_periodic_sync(store);
    }
    let alert_store: Option<Arc<dyn AlertStore>> = redb_alerts
        .as_ref()
        .map(|s| Arc::clone(s) as Arc<dyn AlertStore>);
    let alert_triage: Option<Arc<dyn AlertTriageStore>> = redb_alerts
        .as_ref()
        .map(|s| Arc::clone(s) as Arc<dyn AlertTriageStore>);

    // Attach the mitigation store (redb) - graceful degradation on failure.
    // This is what keeps a blocked source blocked across a restart.
    let mitigation_store = crate::runtime::open_mitigation_store(&config, &ips_svc);

    // ── 5f. Initialize auth provider (JWT, OIDC, and/or API keys) ────
    let crate::auth_bootstrap::AuthStack {
        handle: auth_handle,
        provider: auth_provider,
    } = crate::auth_bootstrap::build_auth_stack(&config.auth).await?;

    // Shared config, reload trigger, and eBPF program status for ops endpoints
    let shared_config = Arc::new(RwLock::new(config.clone()));
    let (reload_trigger_tx, reload_trigger_rx) = mpsc::channel::<()>(1);
    // Signalled by the reload task once a reload finishes, so the
    // /config/reload endpoint can wait for completion before returning.
    let reload_complete = Arc::new(tokio::sync::Notify::new());
    // Each reload counted as it starts and as it ends, with the reason a
    // refused one gives, so the endpoint answers whether the agent runs the
    // file.
    let (reload_outcome_tx, reload_outcome_rx) =
        tokio::sync::watch::channel(crate::reload::ReloadOutcome::default());
    // Manual threat-intel feed re-fetch channel. Only wired into AppState
    // when the feed fetcher task actually runs (threat intel enabled with
    // at least one feed); otherwise the refresh endpoint reports the feature
    // off.
    let (feed_trigger, mut feed_fetcher) = match crate::feed_fetch::channel(&config) {
        Some((trigger, fetcher)) => (Some(trigger), Some(fetcher)),
        None => (None, None),
    };
    let ebpf_program_status: Arc<RwLock<std::collections::HashMap<String, bool>>> =
        Arc::new(RwLock::new(std::collections::HashMap::new()));

    // What recent TLS handshakes negotiated, written by the dispatcher and
    // read by the API.
    let handshake_log = Arc::new(domain::l7::handshake::HandshakeLog::new(
        application::packet_pipeline::HANDSHAKE_LOG_CAPACITY,
    ));

    let ja4_cache = crate::runtime::build_fingerprint_cache(&config);

    let mut app_state = AppState::new(
        Arc::clone(&metrics),
        Arc::clone(&ebpf_loaded),
        Arc::clone(&firewall_svc),
        Arc::clone(&ips_svc),
        Arc::clone(&l7_svc),
        Arc::clone(&rl_svc),
        Arc::clone(&ti_svc),
        Arc::clone(&audit_svc),
        Arc::clone(&shared_config),
        reload_trigger_tx,
        Arc::clone(&ebpf_program_status),
    );
    app_state.config_path = Some(Arc::from(config_path));
    app_state.reload_complete = Some(Arc::clone(&reload_complete));
    app_state.reload_outcome = Some(reload_outcome_rx);
    app_state.boot_config = Some(Arc::new(config.clone()));
    if let Some(trigger) = feed_trigger {
        app_state = app_state.with_feed_refresh_trigger(trigger.tx, trigger.in_flight);
    }
    if let Some(ref store) = alert_store {
        app_state = app_state.with_alert_store(Arc::clone(store));
    }
    if let Some(triage) = alert_triage {
        app_state = app_state.with_alert_triage(triage);
    }
    if let Some(provider) = auth_provider {
        app_state = app_state.with_auth_provider(provider, config.auth.metrics_auth_required);
    }

    // The TPM evidence a remote verifier reads, asked of the warden.
    if let Some(source) = tpm_evidence_source(&config, warden_sock_from_env().as_deref()) {
        app_state = app_state.with_tpm_evidence(source);
    }

    // Wire capture engine for manual packet capture, with what the last run
    // left in the capture directory adopted and swept.
    let capture_engine = crate::runtime::open_capture_engine(&config).await;
    app_state = app_state.with_capture_engine(Arc::clone(&capture_engine));

    // Adopt the AF_PACKET sockets the privileged launcher pre-opened for
    // rootless packet capture (advertised via EBPFSENTINEL_PCAP_FDS). Absent in
    // a non-launcher run - fall back to the warden (rootless warden-client mode),
    // which performs the privileged socket() and hands the fd over SCM_RIGHTS;
    // capture degrades gracefully when neither source provisions a socket.
    let pcap_pool = crate::runtime::capture_socket_pool(&config);
    if let Some(ref pool) = pcap_pool {
        // The pool is a fixed budget handed to this process, so how much of it
        // is borrowed is worth a gauge: a capture that refuses to start because
        // every socket is out reads as a full pool rather than as a broken one.
        pool.attach_metrics(
            Arc::clone(&metrics) as Arc<dyn ports::secondary::metrics_port::MetricsPort>
        );
        app_state = app_state.with_pcap_pool(Arc::clone(pool));
    }

    // Wire response engine for manual TTL actions, and the sweeper that lifts
    // each off the data plane when its TTL runs out.
    let response_engine = crate::runtime::start_response_engine(
        &config,
        &ips_svc,
        &rl_svc,
        &audit_svc,
        mitigation_store.as_ref(),
    );
    app_state = app_state.with_response_engine(Arc::clone(&response_engine));
    if let Some(ref store) = mitigation_store {
        app_state = app_state.with_mitigation_store(Arc::clone(store));
    }

    // Wire the JA4 cache built earlier so handlers can report counts
    app_state = app_state
        .with_fingerprint_cache(Arc::clone(&ja4_cache))
        .with_handshake_log(Arc::clone(&handshake_log));

    // Real-time alert plumbing (broadcast + replay buffer). Created here
    // so AppState can hand them to the SSE handler and the agent can
    // hand the same broadcast clone to the gRPC streaming server below.
    let (alert_stream_tx, _) = broadcast::channel::<Alert>(ALERT_CHANNEL_CAPACITY);
    let alert_replay_buffer = Arc::new(application::alert_replay::AlertReplayBuffer::default());
    app_state = app_state
        .with_alert_stream_tx(alert_stream_tx.clone())
        .with_alert_replay_buffer(Arc::clone(&alert_replay_buffer));

    // Create alert channel early so DNS services can emit alerts
    let (alert_tx, alert_rx) =
        mpsc::channel::<application::alert_event::AlertEvent>(ALERT_CHANNEL_CAPACITY);
    crate::lifecycle::report_previous(&previous_run, &alert_tx).await;

    // ── Multi-WAN and load-balancer health probes ───────────────────
    spawn_health_probes(&config, &routing_svc, &lb_svc, &alert_tx);

    // ── 5b. Wire DNS intelligence and domain reputation services ────
    let mut dns_blocklist_ref: Option<Arc<DnsBlocklistAppService>> = None;
    let mut dns_cache_svc_concrete: Option<Arc<DnsCacheAppService>> = None;
    let dns_cache_for_ids: Option<Arc<dyn ports::secondary::dns_cache_port::DnsCachePort>> =
        if config.dns.enabled {
            let cache_config = config.dns_cache_config();
            let dns_cache_svc = Arc::new(DnsCacheAppService::new(
                cache_config,
                Arc::clone(&metrics) as Arc<dyn MetricsPort>,
            ));
            dns_cache_svc_concrete = Some(Arc::clone(&dns_cache_svc));

            let blocklist_config = config.dns_blocklist_config().unwrap_or_else(|e| {
                tracing::warn!("DNS blocklist config error, using defaults: {e}");
                domain::dns::entity::DomainBlocklistConfig::default()
            });
            let dns_blocklist_svc = DnsBlocklistAppService::new(
                blocklist_config,
                None, // eBPF map writer - wired after tc-threatintel loads
                Arc::clone(&metrics) as Arc<dyn MetricsPort>,
            )
            .with_alert_tx(alert_tx.clone());
            // Wire IPS blacklist adapter when inject_target is "ips"
            let dns_blocklist_svc = if config.dns.blocklist.inject_target == "ips" {
                let adapter = Arc::new(IpsBlacklistAdapter::new(Arc::clone(&ips_svc)));
                dns_blocklist_svc.with_ips_port(
                    adapter as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>,
                )
            } else {
                dns_blocklist_svc
            };
            let dns_blocklist_svc = Arc::new(dns_blocklist_svc);
            dns_blocklist_ref = Some(Arc::clone(&dns_blocklist_svc));

            app_state = app_state
                .with_dns_services(Arc::clone(&dns_cache_svc), Arc::clone(&dns_blocklist_svc));

            if config.dns.reputation.enabled {
                let rep_config = config.dns.reputation.to_domain_config();
                let mut rep_svc = DomainReputationAppService::new(
                    rep_config.clone(),
                    Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                );

                // Wire reputation enforcement when auto-blocking is enabled
                if rep_config.auto_block_enabled {
                    let ips_adapter = Arc::new(IpsBlacklistAdapter::new(Arc::clone(&ips_svc)));
                    let enforcement = Arc::new(
                        application::reputation_enforcement::ReputationEnforcementService::new(
                            &rep_config,
                            Arc::clone(&dns_cache_svc)
                                as Arc<dyn ports::secondary::dns_cache_port::DnsCachePort>,
                            ips_adapter
                                as Arc<dyn ports::secondary::ips_blacklist_port::IpsBlacklistPort>,
                            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                        )
                        .with_alert_tx(alert_tx.clone()),
                    );
                    rep_svc = rep_svc.with_enforcement(enforcement);
                    tracing::info!(
                        threshold = rep_config.auto_block_threshold,
                        ttl_secs = rep_config.auto_block_ttl_secs,
                        "reputation auto-blocking enabled"
                    );
                }

                let rep_svc = Arc::new(rep_svc);
                // Every resolution feeds the reputation, GeoIP or not; the
                // country factor alone waits for a GeoIP database.
                dns_blocklist_svc.set_reputation_port(Arc::clone(&rep_svc)
                    as Arc<dyn ports::secondary::domain_reputation_port::DomainReputationPort>);
                app_state = app_state.with_domain_reputation_service(rep_svc);
            }

            Some(dns_cache_svc as Arc<dyn ports::secondary::dns_cache_port::DnsCachePort>)
        } else {
            None
        };

    let mut app_state = app_state
        .with_ids_service(Arc::clone(&ids_svc))
        .with_ddos_service(Arc::clone(&ddos_svc))
        .with_dlp_service(Arc::clone(&dlp_svc))
        .with_conntrack_service(Arc::clone(&conntrack_svc));
    if let Some(ref tx) = conntrack_event_tx {
        app_state = app_state.with_conntrack_event_tx(tx.clone());
    }
    let mut app_state = app_state
        .with_nat_service(Arc::clone(&nat_svc))
        .with_alias_service(Arc::clone(&alias_svc))
        .with_routing_service(Arc::clone(&routing_svc))
        .with_loadbalancer_service(Arc::clone(&lb_svc))
        .with_vip_announcer_service(Arc::clone(&vip_svc))
        .with_qos_service(Arc::clone(&qos_svc))
        .with_cgroup_shaping(Arc::clone(&cgroup_shaping))
        .with_zone_service(Arc::clone(&zone_svc));
    if config.container.docker.enabled {
        // Asked only when somebody renders a segmentation document, so a
        // socket that is missing now answers then, with the reason.
        app_state =
            app_state.with_bridge_networks(Arc::new(adapters::container::DockerClient::docker(
                &config.container.docker.socket,
                config.container.docker.timeout_ms,
            )));
    }
    if let Some(ref adapter) = geoip_adapter {
        app_state = app_state.with_geoip_port(
            Arc::clone(adapter) as Arc<dyn ports::secondary::geoip_port::GeoIpPort>
        );
    }
    // ── 6. Create cancellation token ────────────────────────────────
    // Before the state is shared: the stop command ends the run through it.
    let cancel_token = crate::shutdown::create_shutdown_token();
    let app_state = app_state.with_local_stop(Arc::new(crate::lifecycle::LocalStop::new(
        Arc::clone(&run_journal),
        cancel_token.clone(),
    )));
    crate::lifecycle::spawn_unit_watch(alert_tx.clone(), cancel_token.clone());
    let app_state = Arc::new(app_state);
    // Filled once the resolver and the enrichers have decided, below. A status
    // read before that answers `starting` rather than a setting read back.
    let container_coverage = Arc::clone(&app_state.container_coverage);

    // ── 6. DNS allow-list resolver ───────────────────────────────────
    if config.dns.allowlist.enabled {
        spawn_dns_allowlist_resolver(&config, &metrics, &alert_tx, cancel_token.clone()).await?;
    }

    // ── 6a. Spawn system metrics collection loop ────────────────────
    let _system_metrics_handle = system_metrics::spawn_collection_loop(
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        Duration::from_secs(5),
        cancel_token.clone(),
    );

    // ── 6b. Spawn conntrack event poller ─────────────────────────────
    if let Some(ref tx) = conntrack_event_tx {
        let nf_port = adapters::netfilter::conntrack::ProcNetfilterConntrackPort::new();
        let poller_tx = tx.clone();
        let poller_cancel = cancel_token.clone();
        tokio::spawn(async move {
            adapters::netfilter::event_stream::run_conntrack_event_poller(
                nf_port,
                poller_tx,
                std::time::Duration::from_secs(2),
                poller_cancel,
            )
            .await;
        });
        info!("conntrack event poller started (2s interval)");
    }

    // ── 6b. Load TLS configuration ─────────────────────────────────
    // Install the PQ-aware CryptoProvider for all outbound TLS (reqwest)
    // even when server-side TLS is disabled.
    crate::http::tls::install_pq_provider(config.agent.tls.effective_outbound_pq_mode());
    // The links with a client of their own are dialled once here, so a peer
    // `require` would turn away stops the start rather than an export later.
    crate::runtime::check_outbound_links(&config).await?;

    let tls_config = if config.agent.tls.enabled {
        let rustls_cfg = load_rustls_config(
            Path::new(&config.agent.tls.cert_path),
            Path::new(&config.agent.tls.key_path),
            config.agent.tls.pq_mode,
            config.agent.tls.allow_tls12,
        )?;
        info!(
            cert_path = %config.agent.tls.cert_path,
            key_path = %config.agent.tls.key_path,
            pq_mode = ?config.agent.tls.pq_mode,
            "TLS enabled for HTTP and gRPC servers"
        );
        Some(rustls_cfg)
    } else {
        None
    };

    // ── 6d. Netkit hot-plug watcher is spawned after eBPF loading (section 10½) ──
    // so program FDs are available for dynamic attachment.

    // Install the SIGHUP handler before the HTTP server advertises readiness.
    // `tokio::signal::unix::signal` replaces the default (process-terminating)
    // disposition the instant it is called, so a SIGHUP racing startup is
    // captured instead of killing the agent. The reload task (spawned much
    // later, after eBPF loading) installs its own receiver for operational
    // reloads; this guard only closes the early window between readiness and
    // that task being live.
    #[cfg(unix)]
    let _sighup_guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("failed to install SIGHUP handler");

    // ── 7. Spawn HTTP API server ──────────────────────────────────
    let http_port = config.agent.http_port;
    let http_bind = config.agent.bind_address.clone();
    let http_swagger_ui = config.agent.swagger_ui;
    let http_rate_limit = config.agent.api_rate_limit;

    // Loud startup warning when the control plane is served unauthenticated on a
    // network-reachable address. Config validation already refuses this unless
    // the operator opted in with `allow_unauthenticated_api=true`; that escape
    // hatch is preserved, but the exposure must not be silent.
    let bind_is_loopback = http_bind
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if !config.auth.enabled && !bind_is_loopback {
        tracing::warn!(
            bind_address = %http_bind,
            "control plane is UNAUTHENTICATED on a non-loopback address \
             (auth.enabled=false, allow_unauthenticated_api=true): firewall, \
             IPS and config-reload APIs are reachable without credentials - \
             ensure the port is fenced off by other means"
        );
    }

    // The same courtesy for the other half of the fence: validation refuses a
    // plaintext non-loopback listener unless the operator opted in, and the
    // opt-in must not be silent either - every call to this port carries a
    // credential readable by anything on the path.
    if !config.agent.tls.enabled && !bind_is_loopback {
        tracing::warn!(
            bind_address = %http_bind,
            "control plane is served in the CLEAR on a non-loopback address \
             (agent.tls.enabled=false, allow_plaintext_api=true): API keys and \
             configuration cross the network readable by anything on the path - \
             set agent.tls with a certificate and key"
        );
    }

    let state_for_server = Arc::clone(&app_state);
    let http_shutdown = cancel_token.clone();
    let http_tls = tls_config.clone();
    let http_handle = tokio::spawn(async move {
        if let Err(e) = run_http_server(
            state_for_server,
            &http_bind,
            http_port,
            http_swagger_ui,
            http_tls,
            http_rate_limit,
            http_shutdown.cancelled_owned(),
        )
        .await
        {
            tracing::error!(error = %e, "HTTP API server failed");
        }
    });

    // ── 7b. Spawn dedicated metrics server on `agent.metrics_port` ─────
    // A separate listener so the metrics port can be exposed to a scraper
    // (Prometheus) while the control-API port is firewalled off.
    let metrics_state = Arc::clone(&app_state);
    let metrics_bind = config.agent.bind_address.clone();
    let metrics_port = config.agent.metrics_port;
    let metrics_shutdown = cancel_token.clone();
    let metrics_tls = tls_config.clone();
    let metrics_handle = tokio::spawn(async move {
        if let Err(e) = run_metrics_server(
            metrics_state,
            &metrics_bind,
            metrics_port,
            metrics_tls,
            metrics_shutdown.cancelled_owned(),
        )
        .await
        {
            tracing::error!(error = %e, "metrics server failed");
        }
    });

    // ── 8. Spawn config hot-reload task ──────────────────────────────
    let mut reload_service = ConfigReloadService::new(
        Arc::clone(&firewall_svc),
        Arc::clone(&ids_svc),
        Arc::clone(&ips_svc),
        Arc::clone(&l7_svc),
        Arc::clone(&rl_svc),
        Arc::clone(&ddos_svc),
        Arc::clone(&ti_svc),
        Arc::clone(&audit_svc),
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
    );
    reload_service.set_conntrack_service(Arc::clone(&conntrack_svc));
    reload_service.set_dlp_service(Arc::clone(&dlp_svc));
    reload_service.set_nat_service(Arc::clone(&nat_svc));
    reload_service.set_alias_service(Arc::clone(&alias_svc));
    reload_service.set_routing_service(Arc::clone(&routing_svc));
    reload_service.set_loadbalancer_service(Arc::clone(&lb_svc));
    reload_service.set_vip_announcer_service(Arc::clone(&vip_svc));
    reload_service.set_qos_service(Arc::clone(&qos_svc));
    reload_service.set_cgroup_shaping_service(Arc::clone(&cgroup_shaping));
    reload_service.set_zone_service(Arc::clone(&zone_svc));
    reload_service.set_schedule_service(Arc::clone(&schedule_svc));
    // Clone auth provider for gRPC from the app state
    let grpc_auth: Option<Arc<dyn AuthProvider>> = app_state.auth_provider.clone();

    // reload_handle is spawned after eBPF loading (step 10) to include EbpfMapHolder

    // ── 8a. Report the agent's own blocks to a CrowdSec local API ─────
    let crowdsec = &config.threatintel.crowdsec;
    if config.threatintel.enabled && crowdsec.enabled && crowdsec.report.enabled {
        let reporter = adapters::threatintel::LapiSignalReporter::new(
            &crowdsec.lapi_url,
            crowdsec.report.machine_id.clone(),
            crowdsec.report.password.clone(),
            crowdsec.report.decision_duration.clone(),
        )?;
        info!(
            interval_secs = crowdsec.report.interval_secs,
            decides = crowdsec.report.decision_duration.is_some(),
            "CrowdSec signal reporter starting"
        );
        tokio::spawn(application::crowdsec_signal_report::run_signal_reporter(
            alert_stream_tx.subscribe(),
            Arc::new(reporter),
            Duration::from_secs(crowdsec.report.interval_secs),
            cancel_token.clone(),
        ));
    }

    // ── 8b. Spawn gRPC alert streaming server ─────────────────────────
    let grpc_port = config.agent.grpc_port;
    let grpc_bind = config.agent.bind_address.clone();
    let grpc_stream_tx = alert_stream_tx.clone();
    let grpc_metrics = Arc::clone(&metrics) as Arc<dyn MetricsPort>;
    let grpc_shutdown = cancel_token.clone();
    let grpc_tls = if config.agent.tls.enabled {
        let cert_pem = std::fs::read(&config.agent.tls.cert_path)?;
        let key_pem = std::fs::read(&config.agent.tls.key_path)?;
        Some(GrpcTlsConfig {
            cert_pem,
            key_pem,
            pq_mode: config.agent.tls.pq_mode,
            allow_tls12: config.agent.tls.allow_tls12,
        })
    } else {
        None
    };
    let grpc_reflection = config.agent.grpc_reflection;
    let grpc_handle = tokio::spawn(async move {
        if let Err(e) = run_grpc_server(
            grpc_stream_tx,
            grpc_metrics,
            &grpc_bind,
            grpc_port,
            grpc_auth,
            grpc_tls,
            grpc_reflection,
            grpc_shutdown.cancelled_owned(),
        )
        .await
        {
            tracing::error!(error = %e, "gRPC server failed");
        }
    });

    // ── 9. Create event channel ─────────────────────────────────────
    let (event_tx, event_rx) = mpsc::channel::<AgentEvent>(EVENT_CHANNEL_CAPACITY);

    // ── 10. Load eBPF programs ─────────────────────────────────────
    //
    // Kernel version is MANDATORY: 6.18+ is required unconditionally.
    // No "API-only" fallback when the kernel is too old - every eBPF
    // program depends on kfuncs introduced from 5.18 to 6.18 and the
    // verifier rejects them at load time on older kernels. The
    // correct remediation is upgrading the host kernel; running the
    // agent as a pure HTTP frontend on a 6.8 host gives operators a
    // false sense of coverage, so we refuse to boot.
    //
    // eBPF is loaded EXCLUSIVELY through a BPF token. The
    // agent never loads programs with CAP_BPF / CAP_NET_ADMIN: the
    // self-bootstrap has had the warden delegate a bpffs and mounted it
    // before this runtime started, and the agent - which may run fully
    // unprivileged - creates the token against it. If the
    // token cannot be created the agent stays up in API-only mode
    // (REST/gRPC live, no eBPF attach); there is deliberately no
    // capability-based fallback.
    // Rootless split: the agent loads its OWN programs against the delegated
    // bpffs the warden mounted for it (the self-bootstrap trampoline created the
    // user namespace, had the warden delegate the bpffs, and mounted it before
    // this runtime started). `EBPFSENTINEL_WARDEN_SOCK` no longer means "load
    // nothing" - the agent still loads here; it only proxies the host-network ops
    // it cannot perform from its user namespace (conntrack teardown, routes,
    // gratuitous ARP, packet capture) to the warden over that socket.
    metrics.set_bpf_token_used(ebpf_capable);
    if !ebpf_capable && let Some(refusal) = enforcement_without_ebpf(&config, &workload_policy)? {
        return Err(domain::error_code::CodedMessage::new(
            domain::error_code::KRN_BPF_TOKEN_UNAVAILABLE,
            refusal,
        )
        .into());
    }

    let mut ebpf_state = EbpfState::new();
    // Every task spawned below outlives the loaders unless something stops
    // it, and each one holds a map taken out of this generation. Hand them
    // the state's token so a detach closes their descriptors with it.
    let readers = ebpf_state.readers.clone();
    if let Some(handle) = bpf_handle {
        ebpf_state.attach_bpf_handle(handle);
    }
    let mut ebpf_map_holder = crate::reload::EbpfMapHolder::new();
    let mut metrics_readers: Vec<MetricsReader> = Vec::new();
    let mut iface_groups_mgr = InterfaceGroupsManager::new();

    // These flags track which eBPF programs loaded successfully.
    // Default to false when eBPF is unavailable (API-only mode).
    let (mut fw_ok, mut rl_ok, mut lb_pre_loaded) = (false, false, false);
    let (mut ids_ok, mut ti_ok, mut dns_ok, mut dlp_ok) = (false, false, false, false);
    let (mut ct_ok, mut nat_ok, mut scrub_ok, mut lb_ok) = (false, false, false, false);
    let mut qos_ok = false;
    let mut vip_announcer_ok = false;
    let mut vip_load_error: Option<String> = None;
    // The two tail-call targets: loaded beside their parent and reached only
    // through its program array, so neither has an attach of its own to
    // answer for it, and a parent in force says nothing about whether its
    // REJECT or SYN cookie path is.
    let (mut reject_ok, mut syncookie_ok) = (false, false);
    let mut attribution_ok = false;
    // One resolver, shared by everything that names a workload: the alert
    // pipeline, the conntrack listing and the reload manager all hold a
    // clone, and both halves are installed into it as they come up. A clone
    // taken before the hooks attach starts answering the moment they do.
    let workloads = application::workload_resolver::WorkloadResolver::new();
    // The cgroup links live here until the manager takes them over: dropping
    // the attacher detaches every hook, so it must outlive the load.
    let mut attribution_attacher: Option<adapters::ebpf::AttributionAttacher> = None;
    let mut process_tracing_ok = false;
    // The workload firewall's links, kept the same way the attribution ones
    // are, and the service the process table names each exec to.
    let mut workload_firewall_attacher: Option<
        adapters::ebpf::workload_firewall_attach::WorkloadFirewallAttacher,
    > = None;
    let mut netpol_replay: Option<Arc<application::netpol_replay_service::NetpolReplayService>> =
        None;
    // The cluster address hooks' links, held for the life of the agent: the
    // hooks go with them, and every connection back to kube-proxy.
    let mut cluster_ip_attacher: Option<adapters::ebpf::clusterip::ClusterIpAttacher> = None;
    let mut workload_policy_service: Option<
        Arc<application::workload_policy_service::WorkloadPolicyService>,
    > = None;
    // The addresses of the other nodes, as a console hands them. Made here
    // rather than with the other handles because the workload firewall reads
    // it from the moment it loads.
    let remote_identities =
        Arc::new(application::remote_identity_store::RemoteIdentityStore::new());
    // The same list names the other end of a flow on every block the
    // resolver builds.
    workloads.install_remote(Arc::clone(&remote_identities));
    // The tracepoint links live here until the manager takes them over.
    let mut process_attacher: Option<adapters::ebpf::ProcessTracingAttacher> = None;
    // The signal link and the service that arms through it. The attacher is
    // held for the life of the agent rather than handed to the lifecycle
    // manager: the capability is decided at start-up, because a reload that
    // turned it on would be a reload that granted the right to kill.
    let mut signal_attacher: Option<adapters::ebpf::SignalAttacher> = None;
    // The two LSM links of the network executables list, held for the life of
    // the agent for the same reason: a reload that turned an enforcing list
    // on would be a reload able to cut the node off.
    let mut exec_network_attacher: Option<adapters::ebpf::exec_network::ExecNetworkAttacher> = None;
    let mut host_refuse_attacher: Option<adapters::ebpf::host_refuse::HostRefuseAttacher> = None;
    let mut bpf_guard_attacher: Option<adapters::ebpf::bpf_guard::BpfGuardAttacher> = None;
    let mut write_refusal_running: Option<WriteRefusalRunning> = None;
    let mut process_signal_svc: Option<
        Arc<application::process_signal_service::ProcessSignalService>,
    > = None;
    // The quarantine service, which arms through maps in the workload
    // firewall's own object rather than one of its own: the hooks that answer
    // a `connect()` are the ones already attached there.
    let mut quarantine_svc: Option<Arc<application::quarantine_service::QuarantineService>> = None;
    // What the startup firewall handed over, for the reload path to keep.
    let mut fw_lpm_coordinator: Option<
        Arc<dyn ports::secondary::lpm_coordinator_port::LpmCoordinatorPort>,
    > = None;
    let mut fw_ipset_wired = false;
    let mut fw_loader: Option<EbpfLoader> = None;
    // Loaders the lifecycle manager takes over once it exists, each with the
    // token its readers run under, so a reload that disables one program
    // detaches that program and stops only its readers.
    let mut managed: Vec<(&'static str, EbpfLoader, CancellationToken)> = Vec::new();
    let fw_cancel = readers.child_token();
    let rl_cancel = readers.child_token();
    let lb_cancel = readers.child_token();
    let ids_cancel = readers.child_token();
    let ti_cancel = readers.child_token();
    let dns_cancel = readers.child_token();
    let dlp_cancel = readers.child_token();
    let ct_cancel = readers.child_token();
    let attribution_cancel = readers.child_token();
    let process_cancel = readers.child_token();
    let workload_cancel = readers.child_token();
    // Decided before the programs load, because the workload firewall reads
    // it through the same proc root the container resolver does and both are
    // built from it further down.
    let coverage_proc = resolver_proc_path(&config.container.resolver.proc_path, &host_proc_root());
    // The process table's digester, taken from the kernel at exec where the
    // eBPF start-up below can arm it, the agent's own read otherwise.
    let mut executable_digester: Option<
        Arc<dyn ports::secondary::executable_digest_port::ExecutableDigester>,
    > = None;
    // The exec and exit events cross from the ring-buffer reader to the table
    // here. The table is built further down, once the container resolver and
    // the enrichers exist, so the buffer is what holds the first execs of the
    // node until it does.
    let (process_tx, process_rx) =
        tokio::sync::mpsc::channel::<domain::process::entity::ProcessLifecycleEvent>(4096);

    if ebpf_capable {
        // 10a. XDP Firewall
        fw_ok = if config.firewall.enabled {
            match try_load_xdp_firewall(&ebpf_dir, &config) {
                Ok((loader, map_manager, fw_metrics_rdr, reader, zone_mgr, zone_rdrs)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "xdp-firewall",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_1 = fw_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(event_tx_clone, task_cancel_1, rb_obs).await;
                    });
                    let mut svc = firewall_svc.write().await;
                    svc.set_map_port(Box::new(map_manager));
                    // The loader wrote the catch-all byte into the map; the
                    // service records it too, so what it reports, what a
                    // reload changes and what the deny-all posture puts back
                    // is the configured policy, not its own default.
                    svc.set_default_policy(firewall_policy_byte(config.firewall.default_policy));
                    if let Some(rdr) = fw_metrics_rdr {
                        metrics_readers.push(rdr);
                    }
                    if let Some(mgr) = zone_mgr {
                        // Programs the zones loaded above and every later change.
                        zone_svc.write().await.set_map_port(Box::new(mgr));
                    }
                    if let Some((passed, dropped)) = zone_rdrs {
                        // Stops with this load: a reload that unloads the
                        // firewall starts a loop of its own over the new maps.
                        let zm_cancel = fw_cancel.clone();
                        let zm_metrics = Arc::clone(&metrics) as Arc<dyn MetricsPort>;
                        let zm_svc = Arc::clone(&zone_svc);
                        info!("per-zone datapath counters exported");
                        tokio::spawn(async move {
                            crate::ebpf_metrics::run_zone_metrics_loop(
                                passed,
                                dropped,
                                zm_svc,
                                zm_metrics,
                                Duration::from_secs(10),
                                zm_cancel,
                            )
                            .await;
                        });
                    }
                    metrics.set_ebpf_program_status("xdp_firewall", true);
                    ebpf_loaded.store(true, Ordering::Relaxed);
                    info!(
                        interfaces = ?config.agent.interfaces,
                        mode = firewall_mode.as_str(),
                        "eBPF xdp-firewall active"
                    );
                    fw_loader = Some(loader);
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("xdp-firewall", "degraded mode", &e);
                    metrics.set_ebpf_program_status("xdp_firewall", false);
                    false
                }
            }
        } else {
            // Cleared rather than published as zero: zero is a program this
            // build asked the kernel for and did not get, which is an
            // incident, and a feature nobody turned on is not one. The status
            // map below keeps every program, so the endpoint and the
            // heartbeat still answer for this one.
            metrics.clear_ebpf_program_status("xdp_firewall");
            false
        };

        // 10b. XDP Rate Limiter
        rl_ok = if config.ratelimit.enabled {
            match try_load_xdp_ratelimit(&ebpf_dir, &config, fw_ok) {
                Ok((mut rl_loader, rl_mgr_opt, rl_lpm_opt, rl_rdrs, reader, guards)) => {
                    ebpf_map_holder.ddos_guards = Some(guards);
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "xdp-ratelimit",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_2 = rl_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(event_tx_clone, task_cancel_2, rb_obs).await;
                    });
                    metrics_readers.extend(rl_rdrs);
                    if let Some(rl_mgr) = rl_mgr_opt {
                        let mut svc = rl_svc.write().await;
                        let default_algo =
                            parse_algorithm_byte(&config.ratelimit.default_algorithm);
                        svc.set_defaults(
                            config.ratelimit.default_rate,
                            config.ratelimit.default_burst,
                            default_algo,
                        );
                        svc.set_map_port(Box::new(rl_mgr));
                    }
                    if let Some(rl_lpm) = rl_lpm_opt {
                        let mut svc = rl_svc.write().await;
                        svc.set_lpm_port(Box::new(rl_lpm));
                        svc.set_alias_resolution(Arc::clone(&alias_resolver));
                        // Load initial country tiers
                        match config.ratelimit_country_tiers() {
                            Ok(tiers) if !tiers.is_empty() => {
                                if let Err(e) = svc.reload_country_tiers(&tiers) {
                                    warn!("initial country tier load failed (non-fatal): {e}");
                                } else {
                                    info!(
                                        count = tiers.len(),
                                        "initial country-tier rate limits loaded"
                                    );
                                }
                            }
                            Ok(_) => {}
                            Err(e) => warn!("country tiers unreadable: {e}"),
                        }
                    }
                    // Wire tail-call: firewall → ratelimit (if both loaded).
                    // Behind the firewall the slot is the only way in, so a
                    // slot left empty is a rate limiter no packet reaches,
                    // and the status says so.
                    let rl_reached = match fw_loader.as_mut() {
                        None => true,
                        Some(fw) => match rl_loader.program_raw_fd("xdp_ratelimit") {
                            Ok(rl_fd) => match fw.set_tail_call_raw("XDP_PROG_ARRAY", 0, rl_fd) {
                                Ok(()) => {
                                    info!("XDP tail-call: firewall → ratelimit wired");
                                    true
                                }
                                Err(e) => {
                                    warn!(
                                        "firewall → ratelimit tail-call wiring failed, rate limiting is not applied: {e}"
                                    );
                                    false
                                }
                            },
                            Err(e) => {
                                warn!(
                                    "ratelimit fd retrieval failed, rate limiting is not applied: {e}"
                                );
                                false
                            }
                        },
                    };
                    iface_groups_mgr.add_map(rl_loader.ebpf_mut());
                    // Wire tail-call: ratelimit → syncookie (slot 0). Best-effort.
                    match try_load_xdp_ratelimit_syncookie(&ebpf_dir, &mut rl_loader) {
                        Ok(sc_loader) => {
                            managed.push((
                                "xdp_ratelimit_syncookie",
                                sc_loader,
                                readers.child_token(),
                            ));
                            syncookie_ok = true;
                            info!("XDP tail-call: ratelimit → syncookie wired (slot 0)");
                        }
                        Err(e) => {
                            adapters::ebpf::load_failure::report(
                                "xdp-ratelimit-syncookie",
                                "syncookie falls back to DROP",
                                &e,
                            );
                        }
                    }
                    // Wire tail-call: ratelimit → loadbalancer (slot 1). Best-effort.
                    // Must happen before rl_loader is moved into ebpf_state.
                    // When ratelimit returns XDP_PASS, it tail-calls to the LB so
                    // the LB can DNAT service traffic. Without this, PASS goes
                    // directly to the kernel, bypassing the LB entirely.
                    if config.loadbalancer.enabled {
                        match try_load_xdp_loadbalancer(&ebpf_dir, &config, true) {
                            Ok((lb_loader_early, lb_mgr, lb_metrics_rdr, lb_reader)) => {
                                let event_tx_clone = event_tx.clone();
                                let rb_obs = RingBufObserver::new(
                                    "xdp-loadbalancer",
                                    Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                                );
                                let task_cancel_3 = lb_cancel.clone();
                                tokio::spawn(async move {
                                    lb_reader.run(event_tx_clone, task_cancel_3, rb_obs).await;
                                });
                                lb_svc.write().await.set_map_port(Box::new(lb_mgr));
                                if let Some(rdr) = lb_metrics_rdr {
                                    metrics_readers.push(rdr);
                                }
                                // The balancer is reached through the rate
                                // limiter's slot 1, or through the firewall's
                                // slot 2 where no rate limiter passes it on. A
                                // balancer neither slot holds runs for nobody.
                                let mut lb_reached = false;
                                match lb_loader_early.program_raw_fd("xdp_loadbalancer") {
                                    Ok(lb_fd) => {
                                        match rl_loader.set_tail_call_raw("RL_PROG_ARRAY", 1, lb_fd)
                                        {
                                            Ok(()) => {
                                                info!(
                                                    "XDP tail-call: ratelimit → loadbalancer wired (RL slot 1)"
                                                );
                                                lb_reached |= rl_reached;
                                            }
                                            Err(e) => {
                                                warn!(
                                                    "ratelimit → LB tail-call wiring failed: {e}"
                                                );
                                            }
                                        }
                                        if let Some(ref mut fw) = fw_loader {
                                            match fw.set_tail_call_raw("XDP_PROG_ARRAY", 2, lb_fd) {
                                                Ok(()) => lb_reached = true,
                                                Err(e) => warn!(
                                                    "firewall → LB tail-call wiring failed: {e}"
                                                ),
                                            }
                                        }
                                    }
                                    Err(e) => warn!("loadbalancer fd retrieval failed: {e}"),
                                }
                                managed.push((
                                    "xdp_loadbalancer",
                                    lb_loader_early,
                                    lb_cancel.clone(),
                                ));
                                metrics.set_ebpf_program_status("xdp_loadbalancer", lb_reached);
                                if lb_reached {
                                    info!("eBPF xdp-loadbalancer active (via ratelimit chain)");
                                } else {
                                    warn!(
                                        "eBPF xdp-loadbalancer loaded but no tail-call slot reaches it: load balancing is not applied"
                                    );
                                }
                                lb_pre_loaded = true;
                            }
                            Err(e) => {
                                warn!("LB pre-load for RL chain failed (non-fatal): {e}");
                            }
                        }
                    }
                    managed.push(("xdp_ratelimit", rl_loader, rl_cancel.clone()));
                    metrics.set_ebpf_program_status("xdp_ratelimit", rl_reached);
                    if rl_reached {
                        info!("eBPF xdp-ratelimit active");
                    }
                    rl_reached
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("xdp-ratelimit", "degraded mode", &e);
                    metrics.set_ebpf_program_status("xdp_ratelimit", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("xdp_ratelimit");
            false
        };

        // Wire tail-call: firewall → reject (slot 1). Best-effort: if the reject
        // program fails to load, REJECT rules fall back to DROP silently (the
        // ProgramArray slot stays empty and tail_call is a no-op).
        if let Some(ref mut fw) = fw_loader {
            match try_load_xdp_firewall_reject(&ebpf_dir, fw) {
                Ok(reject_loader) => {
                    managed.push(("xdp_firewall_reject", reject_loader, readers.child_token()));
                    reject_ok = true;
                    info!("XDP tail-call: firewall → reject wired (slot 1)");
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report(
                        "xdp-firewall-reject",
                        "REJECT falls back to DROP",
                        &e,
                    );
                }
            }
        }

        // Wire LpmCoordinator from xdp-firewall to alias, ddos, ips services (take LPM maps BEFORE others)
        // Not gated on GeoIP: the IPS blacklist and the DDoS auto-block install
        // LPM entries of their own, which have nothing to do with country data.
        if let Some(ref mut loader) = fw_loader {
            match LpmCoordinator::new(loader.ebpf_mut()) {
                Ok(coordinator) => {
                    let coordinator: Arc<
                        dyn ports::secondary::lpm_coordinator_port::LpmCoordinatorPort,
                    > = Arc::new(coordinator);
                    alias_svc
                        .write()
                        .await
                        .set_lpm_coordinator(Arc::clone(&coordinator));
                    {
                        let mut svc = (**ddos_svc.load()).clone();
                        svc.set_lpm_coordinator(Arc::clone(&coordinator));
                        svc.set_alias_resolution(Arc::clone(&alias_resolver));
                        ddos_svc.store(Arc::new(svc));
                    }
                    {
                        let mut svc = (**ips_svc.load()).clone();
                        svc.set_lpm_coordinator(Arc::clone(&coordinator));
                        ips_svc.store(Arc::new(svc));
                    }
                    if let Some(ref blocklist) = dns_blocklist_ref {
                        blocklist.set_lpm_coordinator(Arc::clone(&coordinator));
                    }
                    fw_lpm_coordinator = Some(coordinator);
                    info!("LPM coordinator wired to alias, DDoS, IPS, DNS blocklist services");
                }
                Err(e) => {
                    warn!("LPM coordinator maps not available (non-fatal): {e}");
                }
            }
        }

        // Wire IpSetMapManager from xdp-firewall to alias service (best-effort, before move)
        if let Some(ref mut loader) = fw_loader
            && let Ok(ipset_mgr) = IpSetMapManager::new(loader.ebpf_mut())
        {
            alias_svc.write().await.set_ipset_port(Box::new(ipset_mgr));
            fw_ipset_wired = true;
            info!("alias IP set map wired from xdp-firewall");
        }

        // Take INTERFACE_GROUPS map from xdp-firewall (before loader is moved)
        if let Some(ref mut loader) = fw_loader {
            iface_groups_mgr.add_map(loader.ebpf_mut());
        }

        // Initial dynamic alias refresh (loads GeoIP CIDRs into LPM maps at startup)
        match alias_svc.write().await.refresh_dynamic() {
            Ok(n) if n > 0 => info!(count = n, "initial dynamic alias refresh completed"),
            Ok(_) => {}
            Err(e) => warn!("initial dynamic alias refresh failed: {e}"),
        }

        // Firewall rules name aliases, which the kernel cannot look up: the
        // service is told what each name covers so those rules match on
        // addresses, ports and MACs instead of being left unrestricted.
        {
            let bindings =
                application::firewall_aliases::collect_bindings(&*alias_svc.read().await);
            firewall_svc.write().await.set_alias_bindings(bindings);
        }

        // Wire FW → LB (slot 2) when ratelimit is NOT active but LB + FW are.
        // When ratelimit IS active, the RL→LB wiring was already done above.
        if fw_ok
            && !rl_ok
            && config.loadbalancer.enabled
            && !lb_pre_loaded
            && let Some(ref mut fw) = fw_loader
        {
            match try_load_xdp_loadbalancer(&ebpf_dir, &config, true) {
                Ok((lb_loader, lb_mgr, lb_metrics_rdr, lb_reader)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "xdp-loadbalancer",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_4 = lb_cancel.clone();
                    tokio::spawn(async move {
                        lb_reader.run(event_tx_clone, task_cancel_4, rb_obs).await;
                    });
                    lb_svc.write().await.set_map_port(Box::new(lb_mgr));
                    if let Some(rdr) = lb_metrics_rdr {
                        metrics_readers.push(rdr);
                    }
                    if let Ok(lb_fd) = lb_loader.program_raw_fd("xdp_loadbalancer") {
                        if let Err(e) = fw.set_tail_call_raw("XDP_PROG_ARRAY", 2, lb_fd) {
                            warn!("firewall → LB tail-call wiring failed: {e}");
                        } else {
                            info!("XDP tail-call: firewall → loadbalancer wired (FW slot 2)");
                        }
                    }
                    managed.push(("xdp_loadbalancer", lb_loader, lb_cancel.clone()));
                    metrics.set_ebpf_program_status("xdp_loadbalancer", true);
                    lb_pre_loaded = true;
                    info!("eBPF xdp-loadbalancer active (via firewall chain)");
                }
                Err(e) => warn!("LB load for FW chain failed: {e}"),
            }
        }

        // Wire FW → VIP announcer (slot 3) when the announcer is enabled
        // and the firewall XDP entry point is active.
        if fw_ok
            && vip_announce_cfg.role != domain::loadbalancer::vip::AnnounceRole::Disabled
            && let Some(ref mut fw) = fw_loader
        {
            match start_vip_announcer(
                &ebpf_dir,
                fw,
                &vip_svc,
                vip_announce_cfg.clone(),
                vip_bgp_cfg.clone(),
            )
            .await
            {
                Ok(vip_loader) => {
                    managed.push(("xdp_vip_announcer", vip_loader, readers.child_token()));
                    metrics.set_ebpf_program_status("xdp_vip_announcer", true);
                    vip_announcer_ok = true;
                    info!(
                        role = vip_announce_cfg.role.as_str(),
                        vips = vip_announce_cfg.vips.len(),
                        "eBPF xdp-vip-announcer active (via firewall chain)"
                    );
                }
                Err(e) => {
                    vip_load_error = Some(e.to_string());
                }
            }
        } else {
            metrics.clear_ebpf_program_status("xdp_vip_announcer");
        }

        // Move firewall loader into eBPF state (after tail-call wiring)
        if let Some(loader) = fw_loader {
            managed.push(("xdp_firewall", loader, fw_cancel.clone()));
        }

        // 10c. TC IDS - also the L7 capture vehicle (TLS ClientHello / HTTP
        // pre-classification feeds the L7 parser and encrypted-DNS detector).
        // L7 payload emission is gated on the L7_PORTS map, not the IDS config
        // flag, so the program must load whenever IDS *or* L7 is enabled.
        ids_ok = if config.ids.enabled || config.l7.enabled {
            match try_load_tc_ids(&ebpf_dir, &config) {
                Ok((mut loader, ids_mgr_opt, l7_mgr_opt, ids_rdr, reader, capture_reader)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "tc-ids",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_5 = ids_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(event_tx_clone, task_cancel_5, rb_obs).await;
                    });
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "tc-ids-capture",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_5 = ids_cancel.clone();
                    tokio::spawn(async move {
                        capture_reader
                            .run(event_tx_clone, task_cancel_5, rb_obs)
                            .await;
                    });
                    install_ids_workload_scope(&ids_workload_scope, &mut loader);
                    install_l7_flow_refusals(&l7_flow_refusals, &mut loader);
                    install_l7_edge_list(&l7_svc, &mut loader);
                    if let Some(ids_mgr) = ids_mgr_opt {
                        {
                            let mut svc = (**ids_svc.load()).clone();
                            svc.set_map_port(Box::new(ids_mgr));
                            ids_svc.store(Arc::new(svc));
                        }
                    }
                    if let Some(l7_mgr) = l7_mgr_opt {
                        ebpf_map_holder.l7_ports = Some(l7_mgr);
                    }
                    metrics_readers.extend(ids_rdr);
                    iface_groups_mgr.add_map(loader.ebpf_mut());
                    managed.push(("tc_ids", loader, ids_cancel.clone()));
                    metrics.set_ebpf_program_status("tc_ids", true);
                    info!("eBPF tc-ids active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-ids", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_ids", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_ids");
            false
        };

        // 10d. TC Threat Intel
        ti_ok =
            if config.threatintel.enabled {
                match try_load_tc_threatintel(&ebpf_dir, &config) {
                    Ok((loader, ti_mgr_opt, cfg_mgr_opt, ti_rdr, reader)) => {
                        let event_tx_clone = event_tx.clone();
                        let rb_obs = RingBufObserver::new(
                            "tc-threatintel",
                            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                        );
                        let task_cancel_6 = ti_cancel.clone();
                        tokio::spawn(async move {
                            reader.run(event_tx_clone, task_cancel_6, rb_obs).await;
                        });
                        if let Some(rdr) = ti_rdr {
                            metrics_readers.push(rdr);
                        }
                        if let Some(ti_mgr) = ti_mgr_opt {
                            // The tables are shared before the manager moves into the service
                            let ti_tables = ti_mgr.shared_tables();
                            {
                                let mut svc = (**ti_svc.load()).clone();
                                svc.set_map_port(Box::new(ti_mgr));
                                ti_svc.store(Arc::new(svc));
                            }

                            // Wire EbpfMapWriteAdapter to DNS blocklist service
                            if let Some(ref blocklist) = dns_blocklist_ref {
                                let writer = Arc::new(EbpfMapWriteAdapter::new(ti_tables));
                                blocklist.set_map_writer(
                            writer
                                as Arc<dyn ports::secondary::ebpf_map_write_port::EbpfMapWritePort>,
                        );
                                info!("EbpfMapWriteAdapter wired to DNS blocklist service");
                            }
                        }
                        if let Some(cfg_mgr) = cfg_mgr_opt {
                            ebpf_map_holder
                                .config_flags
                                .push(("tc_threatintel", cfg_mgr));
                        }
                        managed.push(("tc_threatintel", loader, ti_cancel.clone()));
                        metrics.set_ebpf_program_status("tc_threatintel", true);
                        info!("eBPF tc-threatintel active");
                        true
                    }
                    Err(e) => {
                        adapters::ebpf::load_failure::report("tc-threatintel", "degraded mode", &e);
                        metrics.set_ebpf_program_status("tc_threatintel", false);
                        false
                    }
                }
            } else {
                metrics.clear_ebpf_program_status("tc_threatintel");
                false
            };

        // 10e. TC DNS
        dns_ok = if config.dns.enabled {
            match try_load_tc_dns(&ebpf_dir, &config) {
                Ok((loader, dns_rdr, reader)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "tc-dns",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_7 = dns_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(event_tx_clone, task_cancel_7, rb_obs).await;
                    });
                    if let Some(rdr) = dns_rdr {
                        metrics_readers.push(rdr);
                    }
                    managed.push(("tc_dns", loader, dns_cancel.clone()));
                    metrics.set_ebpf_program_status("tc_dns", true);
                    info!("eBPF tc-dns active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-dns", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_dns", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_dns");
            false
        };

        // 10f. Uprobe DLP
        dlp_ok = if config.dlp.enabled {
            match try_load_uprobe_dlp(&ebpf_dir, &config, DLP_PIN_PATH, dlp_scope_svc.as_ref()) {
                // No extended-TLS consumer on this path; see the hot-reload
                // path for why dropping an attacher that never attached is safe.
                Ok((loader, dlp_rdr, reader, attacher, _extended)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "uprobe-dlp",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_8 = dlp_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(event_tx_clone, task_cancel_8, rb_obs).await;
                    });
                    // Lifecycle watcher: attach SSL uprobes to containers as they
                    // appear and detach them on teardown.
                    let task_cancel_9 = dlp_cancel.clone();
                    tokio::spawn(async move {
                        attacher
                            .watch(adapters::ebpf::DLP_ATTACH_POLL_INTERVAL, task_cancel_9)
                            .await;
                    });
                    if let Some(rdr) = dlp_rdr {
                        metrics_readers.push(rdr);
                    }
                    managed.push(("uprobe_dlp", loader, dlp_cancel.clone()));
                    metrics.set_ebpf_program_status("uprobe_dlp", true);
                    info!("eBPF uprobe-dlp active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("uprobe-dlp", "degraded mode", &e);
                    metrics.set_ebpf_program_status("uprobe_dlp", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("uprobe_dlp");
            false
        };

        // 10f-bis. Socket attribution (cgroup hooks)
        attribution_ok = if config.attribution.enabled {
            match try_load_cgroup_attribution(&ebpf_dir, &config) {
                Ok((loader, metrics_rdr, socket_reader, attacher, status)) => {
                    let attached = status.attached;
                    if attached {
                        attribution_attacher = Some(attacher);
                        if let Some(rdr) = metrics_rdr {
                            metrics_readers.push(rdr);
                        }
                        if let Some(reader) = socket_reader {
                            workloads.install_sockets(Box::new(reader));
                        }
                        managed.push(("cgroup_attribution", loader, attribution_cancel.clone()));
                        metrics.set_ebpf_program_status("cgroup_attribution", true);
                        info!("eBPF cgroup-attribution active");
                    } else {
                        // The object loaded and the kernel refused the attach.
                        // Dropping both leaves the agent with no socket table
                        // and no half-attached hooks, which is the degraded
                        // posture the status now describes.
                        metrics.set_ebpf_program_status("cgroup_attribution", false);
                    }
                    attached
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("cgroup-attribution", "degraded mode", &e);
                    adapters::ebpf::attribution_attach::publish_status(
                        adapters::ebpf::AttributionStatus {
                            attached: false,
                            cgroup: config.attribution.cgroup_root.clone(),
                            hooks: Vec::new(),
                            reason: Some(e.to_string()),
                            brokered: false,
                        },
                    );
                    metrics.set_ebpf_program_status("cgroup_attribution", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("cgroup_attribution");
            adapters::ebpf::attribution_attach::publish_status(
                adapters::ebpf::AttributionStatus::default(),
            );
            false
        };

        // 10f-bis-b. The workload firewall (cgroup bind and connect hooks)
        //
        // Driven by the rules rather than by a key of its own: a document
        // with no workload rule loads nothing, and one that carries a rule
        // that refuses means it. That is also why a kernel refusing the
        // attach is survivable for a policy that only observes and fatal for
        // one that does not - an agent reporting healthy while the rule in
        // the file enforces nothing is the outcome worth refusing to start
        // over.
        //
        // The quarantine rides in the same object, so an operator who turned
        // it on gets it loaded whether or not the document carries a workload
        // rule: the hooks that answer a `connect()` are these, and a node with
        // no rules has nothing else to attach them for.
        //
        // `NetworkPolicy` rides in it too, on the packet hooks of the same
        // cgroup, so turning it on loads the object on its own as well.
        let netpol_mode = config.container.kubernetes.network_policy.mode;
        let netpol_on = netpol_mode != infrastructure::config::NetworkPolicyMode::Off;
        // So do a container's labels and a learning window: the whole list is
        // `workload_firewall_idle`.
        // When it is idle the object is loaded all the same and its hooks are
        // kept for the first rule a reload brings, so that rule is enforced
        // without a restart.
        let idle = workload_firewall_idle(&config, &workload_policy);
        if idle {
            adapters::ebpf::quarantine_map_manager::publish_status(
                adapters::ebpf::QuarantineStatus {
                    reason: Some("quarantining a workload is off in the configuration".to_string()),
                    ..adapters::ebpf::QuarantineStatus::default()
                },
            );
        }
        {
            let outcome = try_load_cgroup_workload_firewall(&ebpf_dir, &config, !idle);
            let refused = match outcome {
                Ok((mut loader, metrics_rdr, manager, reader, attacher, status))
                    if status.attached || idle =>
                {
                    workload_firewall_attacher = attacher;
                    if let Some(rdr) = metrics_rdr {
                        metrics_readers.push(rdr);
                    }
                    let service = Arc::new(
                        application::workload_policy_service::WorkloadPolicyService::new(
                            workload_policy.clone(),
                        )
                        .with_maps(Box::new(manager))
                        .with_cgroups(Arc::new(adapters::container::ProcContainerResolver::new(
                            &coverage_proc,
                        )))
                        .with_executables(Arc::new(
                            adapters::container::ProcExecutableResolver::new(&coverage_proc),
                        ))
                        .with_cgroup_tree(Arc::new(
                            adapters::container::CgroupfsResolver::new(
                                &config.container.resolver.cgroup_root,
                            ),
                        )),
                    );
                    // The rules go in before the table starts naming tasks,
                    // so no task is resolved against an empty rule array.
                    service.apply(workload_policy.clone())?;

                    crate::runtime::spawn_workload_firewall_tasks(
                        &service,
                        &mut loader,
                        reader,
                        &metrics,
                        alert_tx.clone(),
                        &remote_identities,
                        &workload_cancel,
                    );

                    // The quarantine's own two maps, taken from the same
                    // object.
                    let (armed, quarantine_metrics) = arm_quarantine(
                        &mut loader,
                        &config,
                        audit_store_handle.clone(),
                        &workloads,
                        &workload_cancel,
                    );
                    if let Some(rdr) = quarantine_metrics {
                        metrics_readers.push(rdr);
                    }
                    if armed.is_some() {
                        quarantine_svc = armed;
                    }

                    if netpol_on {
                        netpol_replay = start_network_policy(
                            &mut loader,
                            &config,
                            &mut metrics_readers,
                            workload_cancel.clone(),
                        )
                        .await?;
                    }

                    workload_policy_service = Some(service);
                    managed.push(("cgroup_workload_firewall", loader, workload_cancel.clone()));
                    metrics.set_ebpf_program_status("cgroup_workload_firewall", true);
                    if idle {
                        info!(
                            "eBPF cgroup-workload-firewall loaded, its hooks attach with the \
                             first workload rule a reload brings"
                        );
                    } else {
                        info!(
                            rules = workload_policy.rules().len(),
                            enforcing = workload_policy.enforces(),
                            "eBPF cgroup-workload-firewall active"
                        );
                    }
                    None
                }
                Ok((_, _, _, _, _, status)) => Some(
                    status
                        .reason
                        .unwrap_or_else(|| "the kernel refused the attach".to_string()),
                ),
                Err(e) => Some(e.to_string()),
            };
            if let Some(reason) = refused.as_deref().filter(|_| idle) {
                // Nothing in force needed the hooks, so nothing is refused:
                // only a rule added later is, until a restart, and the status
                // says so.
                metrics.clear_ebpf_program_status("cgroup_workload_firewall");
                adapters::ebpf::workload_firewall_attach::publish_status(
                    workload_firewall_idle_status(reason),
                );
                info!("workload firewall not loaded, no workload rule needs it: {reason}");
            } else if let Some(reason) = refused {
                metrics.set_ebpf_program_status("cgroup_workload_firewall", false);
                adapters::ebpf::workload_firewall_attach::publish_status(
                    adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus {
                        attached: false,
                        cgroup: config.attribution.cgroup_root.clone(),
                        hooks: Vec::new(),
                        reason: Some(reason.clone()),
                        brokered: false,
                    },
                );
                if config.response.quarantine.enabled {
                    // Said in the quarantine's own words rather than left to
                    // be inferred from the firewall block: an operator who
                    // armed a quarantine and reads "not attached" against the
                    // rules has no reason to think it covers them too.
                    adapters::ebpf::quarantine_map_manager::publish_status(
                        adapters::ebpf::QuarantineStatus {
                            reason: Some(format!(
                                "the hooks a quarantine refuses at are not attached: {reason}"
                            )),
                            ..adapters::ebpf::QuarantineStatus::default()
                        },
                    );
                }
                if workload_policy.enforces() {
                    return Err(anyhow::anyhow!(
                        adapters::ebpf::workload_firewall_attach::enforcement_unavailable(&reason)
                    ));
                }
                if netpol_mode == infrastructure::config::NetworkPolicyMode::Enforce {
                    return Err(anyhow::anyhow!(network_policy_unavailable(&reason)));
                }
                if config.container.docker.label_policy {
                    // A label may say enforce on any container started later,
                    // and nothing at that point could refuse it.
                    return Err(anyhow::anyhow!(
                        "container.docker.label_policy is on and the cgroup hooks that would \
                         carry a container's labels did not attach: {reason}"
                    ));
                }
                if netpol_on {
                    warn!(
                        "network policy observes nothing, the cgroup hooks did not attach: {reason}"
                    );
                }
                warn!(
                    "workload firewall not loaded, the rules that observe observe nothing: {reason}"
                );
            }
        }

        // 10f-quater. Cluster addresses resolved at connect() for the
        // workloads the configuration names, and for no other.
        if config.container.kubernetes.cluster_ip.enabled {
            let cancel = readers.child_token();
            match start_cluster_ip(&ebpf_dir, &config, &mut metrics_readers, cancel.clone()).await {
                Ok((loader, attacher)) => {
                    cluster_ip_attacher = Some(attacher);
                    managed.push(("cgroup_clusterip", loader, cancel));
                    metrics.set_ebpf_program_status("cgroup_clusterip", true);
                }
                Err(e) => {
                    metrics.set_ebpf_program_status("cgroup_clusterip", false);
                    publish_cluster_ip_refusal(&config, &e);
                }
            }
        } else {
            metrics.clear_ebpf_program_status("cgroup_clusterip");
            adapters::ebpf::clusterip::publish_status(
                adapters::ebpf::clusterip::ClusterIpStatus::default(),
            );
        }

        // 10f-ter. Process tracing (exec and exit tracepoints)
        process_tracing_ok = if config.process_table.enabled {
            match try_load_process_tracing(&ebpf_dir, &config) {
                Ok((loader, metrics_rdr, reader, attacher, status)) => {
                    let attached = status.attached;
                    if attached {
                        process_attacher = Some(attacher);
                        if let Some(rdr) = metrics_rdr {
                            metrics_readers.push(rdr);
                        }
                        let tx = process_tx.clone();
                        let rb_obs = RingBufObserver::new(
                            "tracepoint-process",
                            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                        );
                        let task_cancel = process_cancel.clone();
                        tokio::spawn(async move {
                            reader.run(tx, task_cancel, rb_obs).await;
                        });
                        managed.push(("tracepoint_process", loader, process_cancel.clone()));
                        metrics.set_ebpf_program_status("tracepoint_process", true);
                        info!("eBPF process tracing active");
                    } else {
                        // The object loaded and the kernel refused the attach,
                        // so the table would fill from one tracepoint or from
                        // neither. Both go, and the status carries the reason.
                        metrics.set_ebpf_program_status("tracepoint_process", false);
                    }
                    attached
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tracepoint-process", "degraded mode", &e);
                    adapters::ebpf::process_attach::publish_status(
                        adapters::ebpf::ProcessTracingStatus {
                            attached: false,
                            tracepoints: Vec::new(),
                            reason: Some(e.to_string()),
                            command_line: config.process_table.capture_command_line,
                            command_line_kernel: false,
                            command_line_reason: None,
                            lineage: false,
                            lineage_reason: None,
                        },
                    );
                    metrics.set_ebpf_program_status("tracepoint_process", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tracepoint_process");
            adapters::ebpf::process_attach::publish_status(adapters::ebpf::ProcessTracingStatus {
                attached: false,
                tracepoints: Vec::new(),
                reason: Some("the process table is turned off in the configuration".to_string()),
                command_line: false,
                command_line_kernel: false,
                command_line_reason: None,
                lineage: false,
                lineage_reason: None,
            });
            false
        };

        // 10f-quinquies. Stopping the process behind a flow
        if let Some(armed) = arm_process_kill(
            &config,
            &ebpf_dir,
            &coverage_proc,
            audit_store_handle.clone(),
            &metrics,
        )
        .await
        {
            process_signal_svc = Some(armed.service);
            signal_attacher = Some(armed.attacher);
            if let Some(rdr) = armed.metrics {
                metrics_readers.push(rdr);
            }
            ebpf_state.add_loader(armed.loader);
        }

        // 10f-quinquies-b. Why the kernel drops packets
        if let Some((service, loader)) = start_kernel_drops(
            &config.kernel_drops,
            &ebpf_dir,
            &metrics,
            cancel_token.clone(),
        ) {
            app_state.install_kernel_drops(service);
            ebpf_state.add_loader(loader);
        }

        // 10f-quinquies-c. TCP health per edge
        let reset_line: Arc<dyn ports::secondary::tcp_health_port::ResetRateJudge> = Arc::new(
            application::tcp_health_service::FixedResetLine(config.tcp_health.reset_scan.resets),
        );
        if let Some((service, loader)) = start_tcp_health(
            &config.tcp_health,
            &config.attribution.cgroup_root,
            &ebpf_dir,
            &metrics,
            workloads.clone(),
            reset_line,
            cancel_token.clone(),
        ) {
            service.set_alerts(alert_tx.clone());
            app_state.install_tcp_health(service);
            ebpf_state.add_loader(loader);
        }

        // 10f-sexies. The executables allowed to reach the network
        if let Some(list) = config.network_executables()? {
            let enforce = list.mode == domain::firewall::workload::WorkloadMode::Enforce;
            match start_exec_network(&ebpf_dir, &list, enforce) {
                Ok(started) => {
                    let ExecNetworkStarted {
                        loader,
                        metrics_rdr,
                        maps,
                        attacher,
                        reader,
                    } = started;
                    exec_network_attacher = Some(attacher);
                    if let Some(rdr) = metrics_rdr {
                        metrics_readers.push(rdr);
                    }
                    metrics.set_ebpf_program_status("lsm_exec_network", true);

                    let (record_tx, mut record_rx) =
                        mpsc::channel::<domain::firewall::exec_network::ExecNetworkRecord>(
                            WORKLOAD_DENIAL_CHANNEL_CAPACITY,
                        );
                    let rb_obs = RingBufObserver::new(
                        adapters::ebpf::exec_network::EXEC_NETWORK_OBJECT,
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let reader_cancel = workload_cancel.clone();
                    tokio::spawn(async move {
                        reader.run(record_tx, reader_cancel, rb_obs).await;
                    });
                    let exec_alert_tx = alert_tx.clone();
                    tokio::spawn(async move {
                        while let Some(record) = record_rx.recv().await {
                            // Named by the pipeline off the thread group,
                            // like a workload refusal: the hook has no
                            // flow to look the workload up by.
                            let alert = domain::alert::entity::Alert::from_exec_network(&record);
                            if exec_alert_tx
                                .send(application::alert_event::AlertEvent::WorkloadDenial(
                                    Box::new(alert),
                                ))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    tokio::spawn(refresh_exec_network(
                        maps,
                        list.executables.clone(),
                        enforce,
                        workload_cancel.clone(),
                    ));
                    ebpf_state.add_loader(loader);
                    if enforce {
                        warn!(
                            executables = list.executables.len(),
                            "network executables enforce: an executable outside the list is refused an internet socket"
                        );
                    } else {
                        info!(
                            executables = list.executables.len(),
                            "network executables observe: an executable outside the list is reported, not refused"
                        );
                    }
                }
                Err(reason) => {
                    metrics.set_ebpf_program_status("lsm_exec_network", false);
                    adapters::ebpf::exec_network::publish_status(
                        adapters::ebpf::exec_network::ExecNetworkStatus {
                            reason: Some(reason.clone()),
                            ..adapters::ebpf::exec_network::ExecNetworkStatus::default()
                        },
                    );
                    if enforce {
                        // An enforcing list that is not in force is a
                        // promise the node does not keep, so the agent
                        // refuses to start rather than run without it.
                        anyhow::bail!(
                            "firewall.network_executables is set to enforce and cannot be applied here: {reason}"
                        );
                    }
                    warn!("network executables unavailable, nothing is observed: {reason}");
                }
            }
        } else {
            metrics.clear_ebpf_program_status("lsm_exec_network");
            adapters::ebpf::exec_network::publish_status(
                adapters::ebpf::exec_network::ExecNetworkStatus {
                    reason: Some(
                        "the network executables list is turned off in the configuration"
                            .to_string(),
                    ),
                    ..adapters::ebpf::exec_network::ExecNetworkStatus::default()
                },
            );
        }

        // 10f-sexies-b. The executable's digest taken at the exec
        let digests = executable_digests(&config, &ebpf_dir, &coverage_proc, &metrics);
        if let Some(rdr) = digests.metrics_rdr {
            metrics_readers.push(rdr);
        }
        if let Some(loader) = digests.loader {
            ebpf_state.add_loader(loader);
        }
        executable_digester = Some(digests.digester);

        // 10f-septies. Write-opens refused past a count under the watched
        // directories
        write_refusal_running = wire_write_refusal(&mut WriteRefusalWiring {
            ebpf_dir: &ebpf_dir,
            config: &config.file_watch.write_refusal,
            metrics: &metrics,
            alert_tx: &alert_tx,
            metrics_readers: &mut metrics_readers,
            cancel: &workload_cancel,
            app_state: &app_state,
        });

        // 10g. TC ConnTrack
        ct_ok = if config.conntrack.enabled {
            match try_load_tc_conntrack(&ebpf_dir, &config) {
                Ok((loader, ct_mgr, ct_rdr, opt_reader)) => {
                    if let Some(reader) = opt_reader {
                        let event_tx_clone = event_tx.clone();
                        let rb_obs = RingBufObserver::new(
                            "tc-conntrack",
                            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                        );
                        let task_cancel_10 = ct_cancel.clone();
                        tokio::spawn(async move {
                            reader.run(event_tx_clone, task_cancel_10, rb_obs).await;
                        });
                    }
                    conntrack_svc.write().await.set_map_port(Box::new(ct_mgr));
                    if let Some(rdr) = ct_rdr {
                        metrics_readers.push(rdr);
                    }
                    managed.push(("tc_conntrack", loader, ct_cancel.clone()));
                    metrics.set_ebpf_program_status("tc_conntrack", true);
                    info!("eBPF tc-conntrack active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-conntrack", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_conntrack", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_conntrack");
            false
        };

        // 10h. TC NAT (ingress + egress)
        nat_ok = if config.nat.enabled {
            match try_load_tc_nat(&ebpf_dir, &config) {
                Ok((mut ingress_loader, mut egress_loader, nat_mgr, nat_rdrs)) => {
                    metrics_readers.extend(nat_rdrs);
                    {
                        // Pushes the rules the service holds, which are
                        // alias-expanded, and the hairpin configuration.
                        nat_svc.write().await.set_map_port(Box::new(nat_mgr));
                    }
                    iface_groups_mgr.add_map(ingress_loader.ebpf_mut());
                    iface_groups_mgr.add_map(egress_loader.ebpf_mut());
                    // Ingress and egress are one program to the lifecycle
                    // manager: disabling "tc_nat" removes both.
                    let nat_cancel = readers.child_token();
                    managed.push(("tc_nat", ingress_loader, nat_cancel.clone()));
                    managed.push(("tc_nat_egress", egress_loader, nat_cancel));
                    metrics.set_ebpf_program_status("tc_nat_ingress", true);
                    metrics.set_ebpf_program_status("tc_nat_egress", true);
                    info!("eBPF tc-nat-ingress + tc-nat-egress active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-nat", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_nat_ingress", false);
                    metrics.set_ebpf_program_status("tc_nat_egress", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_nat_ingress");
            metrics.clear_ebpf_program_status("tc_nat_egress");
            false
        };

        // 10i. TC Scrub
        scrub_ok = if config.firewall.scrub.enabled {
            match try_load_tc_scrub(&ebpf_dir, &config) {
                Ok((loader, scrub_rdr, scrub_mgr)) => {
                    ebpf_map_holder.scrub = scrub_mgr;
                    if let Some(rdr) = scrub_rdr {
                        metrics_readers.push(rdr);
                    }
                    managed.push(("tc_scrub", loader, readers.child_token()));
                    metrics.set_ebpf_program_status("tc_scrub", true);
                    info!("eBPF tc-scrub active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-scrub", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_scrub", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_scrub");
            false
        };

        // 10j. TC QoS
        qos_ok = if config.qos.enabled {
            match try_load_tc_qos(&ebpf_dir, &config) {
                Ok((mut loader, qos_mgr, qos_rdr)) => {
                    {
                        let mut svc = qos_svc.write().await;
                        // Bind the eBPF maps, then resync config so the just-wired
                        // maps reflect the pipes/queues/classifiers from config.
                        svc.set_map_port(Box::new(qos_mgr));
                        sync_qos_from_config(&mut svc, &config);
                    }
                    if let Some(rdr) = qos_rdr {
                        metrics_readers.push(rdr);
                    }
                    install_cgroup_shaping(&cgroup_shaping, &mut loader);
                    iface_groups_mgr.add_map(loader.ebpf_mut());
                    ebpf_state.add_loader(loader);
                    metrics.set_ebpf_program_status("tc_qos", true);
                    info!("eBPF tc-qos active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("tc-qos", "degraded mode", &e);
                    metrics.set_ebpf_program_status("tc_qos", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("tc_qos");
            false
        };
        if qos_ok && cgroup_shaping.supported() {
            // The achieved rate is the bytes counted between two reads over
            // the time between them, on the agent's own monotonic clock.
            let polling = Arc::clone(&cgroup_shaping);
            let poll_cancel = readers.clone();
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let mut ticker = tokio::time::interval(CGROUP_SHAPING_READ_INTERVAL);
                loop {
                    tokio::select! {
                        () = poll_cancel.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    let now_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    polling.poll(now_ns);
                }
            });
        }

        // 10k. XDP Load Balancer
        // The LB can run standalone (attached to interface) or as a tail-call
        // target in the chain: firewall → ratelimit → loadbalancer.
        // When firewall is active, LB is wired at FW slot 2 (fallback when
        // ratelimit is absent) AND the ratelimit chain also tail-calls LB on PASS.
        let xdp_chain_active = fw_ok || rl_ok;
        lb_ok = if lb_pre_loaded {
            // LB was already loaded and wired during the ratelimit block.
            true
        } else if config.loadbalancer.enabled {
            match try_load_xdp_loadbalancer(&ebpf_dir, &config, xdp_chain_active) {
                Ok((lb_loader, lb_mgr, lb_metrics_rdr, lb_reader)) => {
                    let event_tx_clone = event_tx.clone();
                    let rb_obs = RingBufObserver::new(
                        "xdp-loadbalancer",
                        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
                    );
                    let task_cancel_12 = lb_cancel.clone();
                    tokio::spawn(async move {
                        lb_reader.run(event_tx_clone, task_cancel_12, rb_obs).await;
                    });
                    lb_svc.write().await.set_map_port(Box::new(lb_mgr));
                    if let Some(rdr) = lb_metrics_rdr {
                        metrics_readers.push(rdr);
                    }
                    // FW→LB wiring (slot 2) already done during pre-load or not needed.
                    managed.push(("xdp_loadbalancer", lb_loader, lb_cancel.clone()));
                    metrics.set_ebpf_program_status("xdp_loadbalancer", true);
                    info!("eBPF xdp-loadbalancer active");
                    true
                }
                Err(e) => {
                    adapters::ebpf::load_failure::report("xdp-loadbalancer", "degraded mode", &e);
                    metrics.set_ebpf_program_status("xdp_loadbalancer", false);
                    false
                }
            }
        } else {
            metrics.clear_ebpf_program_status("xdp_loadbalancer");
            false
        };

        // ── 10z. Populate INTERFACE_GROUPS maps across all loaded programs ──
        {
            let membership = config.kernel_interface_membership();
            let memberships: Vec<(u32, u32)> = config
                .agent
                .interfaces
                .iter()
                .filter_map(|iface| {
                    let ifindex = get_ifindex(iface).ok()?;
                    let groups = membership.get(iface).copied().unwrap_or(0);
                    Some((ifindex, groups))
                })
                .collect();
            if let Err(e) = iface_groups_mgr.set_interface_groups(&memberships) {
                warn!("INTERFACE_GROUPS population failed (non-fatal): {e}");
            } else if !memberships.is_empty() {
                info!(
                    iface_count = memberships.len(),
                    map_count = iface_groups_mgr.map_count(),
                    "interface group memberships loaded into eBPF maps"
                );
            }
        }
        // Store the manager for config reload
        ebpf_map_holder.iface_groups = Some(iface_groups_mgr);

        // 10zz. The guard on the agent's own maps and links, loaded last so
        // that the first reading of the agent's descriptors already names
        // every object the start-up loaded.
        match start_bpf_guard(&ebpf_dir) {
            Ok(started) => {
                let BpfGuardStarted {
                    loader,
                    metrics_rdr,
                    maps,
                    attacher,
                    tasks,
                } = started;
                bpf_guard_attacher = Some(attacher);
                if let Some(rdr) = metrics_rdr {
                    metrics_readers.push(rdr);
                }
                metrics.set_ebpf_program_status("lsm_bpf_guard", true);
                tokio::spawn(refresh_bpf_guard(maps, tasks, readers.child_token()));
                ebpf_state.add_loader(loader);
            }
            Err(reason) => {
                metrics.set_ebpf_program_status("lsm_bpf_guard", false);
                warn!(
                    "the agent's maps and links are unprotected: any task holding CAP_SYS_ADMIN can detach or rewrite them; {reason}"
                );
                adapters::ebpf::bpf_guard::publish_status(
                    adapters::ebpf::bpf_guard::BpfGuardStatus {
                        reason: Some(reason),
                        ..adapters::ebpf::bpf_guard::BpfGuardStatus::default()
                    },
                );
            }
        }
    } // end if ebpf_capable

    // The announce policy does not wait for its kernel responder: a role
    // set on a node whose firewall is off, or whose responder did not load,
    // still announces by gratuitous ARP on takeover and over BGP, and the
    // status and /api/v1/lb/vips say why no ARP request is answered.
    if vip_announce_cfg.role != domain::loadbalancer::vip::AnnounceRole::Disabled
        && !vip_announcer_ok
    {
        let reason = vip_responder_absent_reason(
            config.firewall.enabled,
            ebpf_capable,
            vip_load_error.as_deref(),
        );
        warn!("VIP announcer runs without its ARP responder: {reason}");
        metrics.set_ebpf_program_status("xdp_vip_announcer", false);
        apply_vip_policy_without_responder(
            &vip_svc,
            vip_announce_cfg.clone(),
            vip_bgp_cfg.clone(),
            reason,
        )
        .await;
    }
    // Grant expiry, BGP supervision and the reply counters, for the agent's
    // life: a responder loaded later by a reload reuses this tick.
    tokio::spawn(crate::ebpf_lifecycle::vip_announcer_tick(
        Arc::clone(&vip_svc),
        readers.child_token(),
    ));

    // Populate eBPF program status for the ops endpoint and the heartbeat.
    //
    // Both of those are read outside the agent, so the names here are the
    // published ones rather than the symbols the loader is asked for: an
    // operator reading `/api/v1/ebpf/status` and an operator reading `/metrics`
    // have to be looking at the same word for the same program.
    {
        let mut status = ebpf_program_status.write().await;
        status.insert("xdp-firewall".to_string(), fw_ok);
        status.insert("xdp-ratelimit".to_string(), rl_ok);
        // A tail-call target is answered for only where its parent was asked
        // for: a firewall nobody turned on has no REJECT path to be missing,
        // so the gauge drops the series while the map, which answers for
        // every program the build has, says false.
        for (program, parent, loaded) in [
            ("xdp_firewall_reject", fw_ok, reject_ok),
            ("xdp_ratelimit_syncookie", rl_ok, syncookie_ok),
        ] {
            if parent {
                metrics.set_ebpf_program_status(program, loaded);
            } else {
                metrics.clear_ebpf_program_status(program);
            }
            status.insert(
                adapters::ebpf::published_program_name(program),
                parent && loaded,
            );
        }
        status.insert("tc-ids".to_string(), ids_ok);
        status.insert("tc-threatintel".to_string(), ti_ok);
        status.insert("tc-dns".to_string(), dns_ok);
        status.insert("uprobe-dlp".to_string(), dlp_ok);
        status.insert("tc-conntrack".to_string(), ct_ok);
        status.insert("tc-nat-ingress".to_string(), nat_ok);
        status.insert("tc-nat-egress".to_string(), nat_ok);
        status.insert("tc-scrub".to_string(), scrub_ok);
        status.insert("tc-qos".to_string(), qos_ok);
        status.insert("xdp-loadbalancer".to_string(), lb_ok);
        status.insert("xdp-vip-announcer".to_string(), vip_announcer_ok);
        status.insert("cgroup-attribution".to_string(), attribution_ok);
        status.insert("tracepoint-process".to_string(), process_tracing_ok);
        status.insert(
            "tracepoint-signal".to_string(),
            adapters::ebpf::signal_attach::status().attached,
        );
        status.insert(
            "tracepoint-drop-reason".to_string(),
            adapters::ebpf::drop_reason::status().attached,
        );
        status.insert(
            "tracepoint-tcp-health".to_string(),
            adapters::ebpf::tcp_health::status().attached,
        );
        status.insert(
            "lsm-exec-network".to_string(),
            adapters::ebpf::exec_network::status().attached,
        );
        status.insert(
            "lsm-exec-digest".to_string(),
            adapters::ebpf::exec_digest::status().attached,
        );
        status.insert(
            "lsm-write-refusal".to_string(),
            adapters::ebpf::write_refusal::status().attached,
        );
        status.insert(
            "lsm-bpf-guard".to_string(),
            adapters::ebpf::bpf_guard::status().protected,
        );
        status.insert(
            "lsm-tamper-guard".to_string(),
            adapters::ebpf::tamper_guard::status().protected,
        );
        // The guard on program loads is the warden's program, not this
        // process's: its state is what the warden said when it handed over the
        // token, and an agent running without a warden has no guard to report.
        let load_guard = load_guard_attached();
        match load_guard {
            None => metrics.clear_ebpf_program_status("lsm_bpf_load_guard"),
            Some(attached) => metrics.set_ebpf_program_status("lsm_bpf_load_guard", attached),
        }
        status.insert(
            "lsm-bpf-load-guard".to_string(),
            load_guard.unwrap_or(false),
        );
        status.insert(
            "cgroup-workload-firewall".to_string(),
            adapters::ebpf::workload_firewall_attach::status().attached,
        );
        status.insert(
            "cgroup-clusterip".to_string(),
            adapters::ebpf::clusterip::status().attached,
        );
        // Readiness asks whether this agent runs anything in the kernel, and
        // an agent configured without the firewall (one kept inside selected
        // pods, or one that only detects) runs other programs and is ready.
        if status.values().any(|loaded| *loaded) {
            ebpf_loaded.store(true, Ordering::Relaxed);
        }
    }

    // ── Anonymous usage telemetry ───────────────────────────────
    //
    // Spawned here rather than earlier because it reports which programs are
    // loaded, and the map above is the only place that answer exists. A build
    // carrying no endpoint has nowhere to report, which is what a community
    // build of these sources is.
    if config.telemetry.is_active() {
        match adapters::telemetry::beacon_http::HttpTelemetryBeacon::from_build() {
            Ok(beacon) => {
                let service = application::telemetry_service::TelemetryService::new(
                    Arc::new(beacon),
                    Arc::new(
                        adapters::telemetry::installation_file::FileInstallationStore::new(
                            &config.telemetry.state_path,
                        )
                        .with_machine_id(
                            config.telemetry.machine_id().map(std::path::PathBuf::from),
                        ),
                    ),
                    Arc::new(
                        adapters::telemetry::program_inventory::SharedProgramInventory::new(
                            Arc::clone(&ebpf_program_status),
                        ),
                    ),
                    env!("CARGO_PKG_VERSION"),
                );
                let telemetry_cancel = cancel_token.clone();
                tokio::spawn(service.run(telemetry_cancel));
            }
            Err(e) => debug!("telemetry not enabled in this build: {e}"),
        }
    }

    // The TC programs the link hot-plug watcher attaches on each workload
    // link, or a pod profile inside each selected pod, with the fds they name
    // held for as long as a task attaches with them.
    let mut tc_chain = TcChain::default();

    // ── Build link hot-plug registry + spawn watcher ─────────
    if ebpf_capable {
        use adapters::ebpf::link_watcher::HookSide;

        // Each side in the order the chain runs on a configured interface:
        // programs on one hook run in the order they were attached.
        let ids_egress = config.ids_on_egress();
        let wanted = [
            ("tc_ids", ids_ok, HookSide::Ingress),
            ("tc_threatintel", ti_ok, HookSide::Ingress),
            ("tc_dns", dns_ok, HookSide::Ingress),
            ("tc_conntrack", ct_ok, HookSide::Ingress),
            ("tc_nat_ingress", nat_ok, HookSide::Ingress),
            ("tc_scrub", scrub_ok, HookSide::Ingress),
            ("tc_qos_ingress", qos_ok, HookSide::Ingress),
            ("tc_ids", ids_ok && ids_egress, HookSide::Egress),
            ("tc_dns", dns_ok, HookSide::Egress),
            ("tc_nat_egress", nat_ok, HookSide::Egress),
            ("tc_qos", qos_ok, HookSide::Egress),
        ];
        // Every program but tc-qos is handed to the lifecycle manager below,
        // and a reload may swap its loader out, so the watcher holds its own
        // duplicate of each fd rather than one a swap would close under it.
        tc_chain = TcChain::collect(
            &wanted,
            managed
                .iter()
                .map(|(_, loader, _)| loader)
                .chain(ebpf_state.loaders.iter()),
        );
        if config.agent.profile == infrastructure::config::AgentProfile::Pod {
            // The host side of every workload link belongs to the node agent
            // this one runs beside; attaching there too would see each packet
            // twice. The chain goes inside each selected pod instead, once the
            // pod inventory is up.
            info!("link hot-plug watcher skipped (profile: pod attaches inside the selected pods)");
        } else {
            let guests = guest_inventory_service(&config, &ids_workload_scope);
            app_state.install_guest_inventory(Arc::clone(&guests));
            start_link_watcher(
                &config,
                &tc_chain,
                LinkSinks {
                    ids_workload_scope: &ids_workload_scope,
                    cgroup_shaping: &cgroup_shaping,
                    pod_coverage: &app_state.pod_coverage,
                    guests: &guests,
                    processes: config.process_table.enabled.then(|| process_tx.clone()),
                },
                &metrics,
                &cancel_token,
            );
        }
    }

    // ── 10½b. Build EbpfProgramManager from loaded state ──────────────
    let ebpf_manager = {
        let mut mgr = crate::ebpf_lifecycle::EbpfProgramManager::new(
            event_tx.clone(),
            Arc::new(crate::runtime::ServiceHandles {
                firewall_svc: Arc::clone(&firewall_svc),
                ids_svc: Arc::clone(&ids_svc),
                ids_workload_scope: Arc::clone(&ids_workload_scope),
                l7_flow_refusals: Arc::clone(&l7_flow_refusals),
                ips_svc: Arc::clone(&ips_svc),
                rl_svc: Arc::clone(&rl_svc),
                ti_svc: Arc::clone(&ti_svc),
                dns_blocklist_svc: dns_blocklist_ref.clone(),
                l7_svc: Arc::clone(&l7_svc),
                ddos_svc: Arc::clone(&ddos_svc),
                dlp_svc: Arc::clone(&dlp_svc),
                dlp_scope_svc: dlp_scope_svc.clone(),
                conntrack_svc: Arc::clone(&conntrack_svc),
                nat_svc: Arc::clone(&nat_svc),
                lb_svc: Arc::clone(&lb_svc),
                qos_svc: Arc::clone(&qos_svc),
                cgroup_shaping: Arc::clone(&cgroup_shaping),
                vip_svc: Arc::clone(&vip_svc),
                pod_coverage: Arc::clone(&app_state.pod_coverage),
                guests: guest_inventory_service(&config, &ids_workload_scope),
                link_processes: Arc::new(crate::runtime::ProcessRelay::new()),
                zone_svc: Arc::clone(&zone_svc),
                alias_svc: Arc::clone(&alias_svc),
                alias_resolver: Arc::clone(&alias_resolver),
                geoip: Arc::new(
                    geoip_adapter
                        .clone()
                        .map_or_else(std::sync::OnceLock::new, std::sync::OnceLock::from),
                ),
                routing_svc: Arc::clone(&routing_svc),
                schedule_svc: Arc::clone(&schedule_svc),
                audit_svc: Arc::clone(&audit_svc),
                dns_cache_svc: dns_cache_svc_concrete.clone(),
                process_signal_svc: process_signal_svc.clone(),
                quarantine_svc: quarantine_svc.clone(),
                workloads: workloads.clone(),
                metrics: Arc::clone(&metrics),
                ebpf_loaded: Arc::clone(&ebpf_loaded),
                remote_identities: Arc::clone(&remote_identities),
            }),
            ebpf_dir.clone(),
        );
        // Every program with a lifecycle is handed over with its loader, so a
        // reload can detach it and move the XDP root. tc-qos has none: it is
        // loaded here or not at all, and its loader stays in `ebpf_state`.
        for (name, loader, cancel) in managed {
            mgr.register_program(name, loader, cancel);
        }
        // The kernel metrics loop reads the manager's list, so a program
        // enabled by a reload is counted and one disabled stops being read.
        mgr.metrics_readers = Arc::new(RwLock::new(metrics_readers));
        // The status endpoint reads the same map the manager updates, so a
        // program a reload loads or unloads is reported as it now is.
        mgr.program_status = Arc::clone(&ebpf_program_status);
        // A firewall a reload loads needs both to put back what the startup
        // load wired: country blocks resolve through aliases, and the VIP
        // announcer is reached through the firewall's ARP path.
        mgr.vip_svc = Some(Arc::clone(&vip_svc));
        // The firewall's shared maps are pinned: a firewall a reload loads
        // again reuses them, so the managers handed over here stay valid.
        mgr.lpm_coordinator = fw_lpm_coordinator;
        mgr.ipset_wired = fw_ipset_wired;
        // The cgroup links come across with the loader that owns the
        // programs, so a reload that turns attribution off detaches them.
        mgr.attribution = attribution_attacher;
        // The workload firewall's links travel the same way, so they outlive
        // start-up and a reload that unloads the object takes them with it.
        mgr.workload_firewall = workload_firewall_attacher;
        // The cluster address hooks' links, for the same reason.
        mgr.cluster_ip = cluster_ip_attacher;
        // A reload that loads the hooks again hands the new tables to the
        // same resolver, and one that unloads them takes the old tables away
        // from every reader in the same instant.
        mgr.workloads = workloads.clone();
        // Same for the tracepoint links, with the channel the reader a
        // reload spawns writes into: the table itself keeps draining it
        // across a program that goes away and comes back.
        mgr.process_tracing = process_attacher;
        mgr.process_events = Some(process_tx.clone());
        // Move map holder fields into the manager
        mgr.config_flags = ebpf_map_holder.config_flags;
        mgr.l7_ports = ebpf_map_holder.l7_ports;
        mgr.ddos_guards = ebpf_map_holder.ddos_guards;
        mgr.scrub = ebpf_map_holder.scrub;
        if let Some(ig) = ebpf_map_holder.iface_groups {
            mgr.iface_groups = ig;
        }
        // tc-qos stays in `ebpf_state`, so a trace reaches it through a
        // duplicate of its fds rather than through the manager's loaders.
        for (name, hook) in [
            ("tc_qos_ingress", domain::trace::TraceHook::TcIngress),
            ("tc_qos", domain::trace::TraceHook::TcEgress),
        ] {
            if let Some(fd) = ebpf_state
                .loaders
                .iter()
                .find_map(|loader| loader.program_fd_owned(name))
            {
                mgr.qos_trace.push((name, hook, fd));
            }
        }
        Arc::new(tokio::sync::Mutex::new(mgr))
    };

    // A trace runs whatever the manager holds when it is asked, so a program
    // a reload loads or unloads is traced as it now is. It is asked from a
    // blocking task, which is what lets it take the manager's lock and read
    // the configuration without awaiting either.
    {
        let manager = Arc::clone(&ebpf_manager);
        let traced_config = Arc::clone(&shared_config);
        let tracer =
            adapters::ebpf::datapath_trace::EbpfDatapathTracer::new(Box::new(move |direction| {
                let ids_egress = {
                    let config = traced_config.blocking_read();
                    config.ids_on_egress()
                };
                manager.blocking_lock().trace_plan(direction, ids_egress)
            }));
        app_state.install_datapath_trace(Arc::new(
            application::datapath_trace_service::DatapathTraceService::new(
                Arc::new(tracer),
                netpol_replay.as_ref().map(|replay| replay.cluster()),
            ),
        ));
    }

    // The screen and the command answering "what may this workload reach"
    // read the policy in force rather than the document, because a rule the
    // kernel refused to take is a rule that answers nothing.
    if let Some(replay) = netpol_replay {
        app_state.install_netpol_replay(replay);
    }
    if let Some(ref workload) = workload_policy_service {
        app_state.install_workload_policy_service(Arc::clone(workload));
    }

    // The workload policy goes through the same reload path as every other
    // rule set, and only where the object loaded: its hooks are attached, or
    // kept for the first rule a reload brings. A reload on a host that
    // refused the object has nothing to write to, and the reload path
    // refuses a file that would need it.
    if let Some(ref workload) = workload_policy_service {
        reload_service.set_workload_service(Arc::clone(workload));
    }
    let reload_service = Arc::new(reload_service);

    // Spawn config hot-reload task
    let reload_handle = crate::reload::spawn_reload_task(
        config_path.to_string(),
        reload_service,
        auth_handle,
        cancel_token.clone(),
        reload_trigger_rx,
        Arc::clone(&shared_config),
        Arc::clone(&ebpf_manager),
        Arc::clone(&reload_complete),
        reload_outcome_tx,
    );

    // ── 10d. Build container resolver ───────────────────────────────
    let container_resolver = container_resolver(&config, &coverage_proc);

    // ── 10e. Build Docker metadata enricher (optional) ──────────────
    let mut docker_state = EnricherState::OffByConfiguration;
    let docker_enricher: Option<
        Arc<dyn ports::secondary::metadata_enricher_port::MetadataEnricher>,
    > = if config.container.docker.enabled {
        let client = adapters::container::DockerClient::docker(
            &config.container.docker.socket,
            config.container.docker.timeout_ms,
        );
        if client.may_reach() {
            let cache = Arc::new(adapters::container::DockerCache::new(
                config.container.docker.cache_size,
                Duration::from_secs(config.container.docker.cache_ttl_seconds),
            ));
            // The watcher writes the same cache the enricher reads, so a
            // container is named on the first packet of its life rather than
            // on the first inspect. It lives as long as the agent does.
            let labels = if config.container.docker.label_policy {
                workload_policy_service
                    .as_ref()
                    .map(follow_container_labels)
            } else {
                None
            };
            let _watcher = adapters::container::DockerEventWatcher::spawn_with_labels(
                &config.container.docker.socket,
                Arc::clone(&cache),
                labels,
            );
            let enricher = adapters::container::DockerEnricher::new(client, cache);
            info!(
                socket = %config.container.docker.socket,
                cache_size = config.container.docker.cache_size,
                cache_ttl_seconds = config.container.docker.cache_ttl_seconds,
                "Docker metadata enricher initialized, reading the Docker event stream"
            );
            docker_state = EnricherState::On;
            Some(Arc::new(enricher) as _)
        } else {
            // Said once, at startup, rather than discovered later from alerts
            // that carry no container name.
            warn!(
                socket = %config.container.docker.socket,
                "Docker container enrichment is off: the socket is not there. \
                 Alerts keep their container id and lose the container name, \
                 image and labels. Mount the socket read-only, or set \
                 container.docker.enabled to false to stop asking for it"
            );
            if config.container.docker.label_policy {
                warn!(
                    socket = %config.container.docker.socket,
                    "container.docker.label_policy is on and no container label is read: \
                     the socket is not there"
                );
            }
            docker_state = EnricherState::OffNoSocket;
            None
        }
    } else {
        info!(
            "Docker container enrichment is off by configuration: alerts keep \
             their container id and lose the container name, image and labels"
        );
        None
    };

    // ── 10e-bis. Build Podman metadata enricher (optional) ──────────
    let (podman_state, podman_enricher) = crate::runtime::build_podman_enricher(&config);
    if let Some(ref podman) = podman_enricher {
        app_state.podman_enricher.store(Some(Arc::clone(podman)));
    }
    let podman_enricher: Option<
        Arc<dyn ports::secondary::metadata_enricher_port::MetadataEnricher>,
    > = podman_enricher.map(|podman| podman as _);
    let (lxc_state, lxc_enricher) = crate::runtime::build_lxc_enricher(&config);
    let lxc_enricher: Option<Arc<dyn ports::secondary::metadata_enricher_port::MetadataEnricher>> =
        lxc_enricher.map(|lxc| lxc as _);

    // ── 10f. Build Kubernetes enricher (optional, auto-detected) ────
    #[cfg(feature = "kubernetes")]
    let mut kubernetes_state = EnricherState::OffByConfiguration;
    // Moves each time a pod or a namespace the enricher answers from
    // changes, so the process table can resolve its running containers again.
    #[cfg(feature = "kubernetes")]
    let mut kubernetes_changes: Option<tokio::sync::watch::Receiver<u64>> = None;
    #[cfg(feature = "kubernetes")]
    let kubernetes_enricher: Option<
        Arc<dyn ports::secondary::metadata_enricher_port::MetadataEnricher>,
    > = if config.container.kubernetes.enabled {
        if !adapters::container::is_running_in_kubernetes() {
            info!("kubernetes.enabled=true but no KUBERNETES_SERVICE_HOST - enricher disabled");
            kubernetes_state = EnricherState::OffNotInCluster;
            None
        } else if let Some(client) = adapters::container::try_build_client().await {
            let cache = Arc::new(adapters::container::PodCache::new());
            kubernetes_changes = Some(cache.changes());
            app_state.pod_coverage.install_inventory(Arc::clone(&cache)
                as Arc<dyn ports::secondary::pod_coverage_port::PodInventoryPort>);
            let enricher = adapters::container::KubernetesEnricher::with_cache(Arc::clone(&cache));
            let metrics_handle = enricher.metrics();
            let node_name = if config.container.kubernetes.node_name.is_empty() {
                adapters::container::resolve_node_name()
            } else {
                config.container.kubernetes.node_name.clone()
            };
            // The watcher takes the selector the API server understands: the
            // configured `k=v` pairs joined by commas, empty for every pod.
            let label_selector = config.container.kubernetes.label_filter.join(",");
            let _namespaces = adapters::container::spawn_namespace_watcher(
                client.clone(),
                Arc::clone(&cache),
                Arc::clone(&metrics_handle),
            );
            let _watcher = adapters::container::spawn_pod_watcher(
                client,
                node_name.clone(),
                label_selector.clone(),
                cache,
                metrics_handle,
            );
            info!(
                node = %node_name,
                labels = %label_selector,
                "Kubernetes metadata enricher initialized"
            );
            kubernetes_state = EnricherState::On;
            Some(Arc::new(enricher) as _)
        } else {
            warn!("kubernetes enricher failed to build kube client - disabled");
            kubernetes_state = EnricherState::OffUnavailable;
            None
        }
    } else {
        None
    };
    #[cfg(not(feature = "kubernetes"))]
    let kubernetes_state = EnricherState::OffNotBuilt;
    #[cfg(not(feature = "kubernetes"))]
    let kubernetes_changes: Option<tokio::sync::watch::Receiver<u64>> = None;
    #[cfg(not(feature = "kubernetes"))]
    let kubernetes_enricher: Option<
        Arc<dyn ports::secondary::metadata_enricher_port::MetadataEnricher>,
    > = None;

    if config.agent.profile == infrastructure::config::AgentProfile::Pod {
        spawn_pod_tc_attacher(
            &config,
            &app_state.pod_coverage,
            &tc_chain,
            cancel_token.clone(),
        );
    }

    // A workload rule naming pods, namespaces or a service account is
    // decided against what the Kubernetes enricher read. Without it the rule
    // loads and matches nothing, which is the safe failure for an allow and a
    // silent one for a deny, so the reason is said once, here.
    if !matches!(kubernetes_state, EnricherState::On) {
        let naming: Vec<&str> = config
            .firewall
            .rules
            .iter()
            .filter(|rule| {
                rule.workload.as_ref().is_some_and(|workload| {
                    workload.pods.is_some()
                        || workload.namespaces.is_some()
                        || workload.service_account.is_some()
                })
            })
            .map(|rule| rule.id.as_str())
            .collect();
        if !naming.is_empty() {
            warn!(
                rules = %naming.join(","),
                enricher = ?kubernetes_state,
                "workload rules name pods, namespaces or service accounts and the Kubernetes \
                 enricher is not running on this node: they match no task until it is"
            );
        }
    }

    // What the deployment matrix claims about this node, answered by the node.
    container_coverage.store(Arc::new(ContainerCoverage {
        proc_root: coverage_proc.display().to_string(),
        host_proc: coverage_proc != std::path::Path::new("/proc"),
        resolver: container_resolver.is_some(),
        docker: docker_state,
        podman: podman_state,
        lxc: lxc_state,
        kubernetes: kubernetes_state,
        podman_runtimes: Vec::new(),
    }));

    // ── 10f-bis. The process table ──────────────────────────────────
    //
    // Built here rather than beside the tracepoints, because what a process
    // is includes the container it runs in, and the resolver and enrichers
    // that answer that have only just been decided. The events the reader
    // produced in between waited in the channel.
    // Kept for the learning collector and the file watch, which name a pid
    // the same way, and the host rules for the file watch, which feeds them
    // the file intentions.
    let mut process_table_for_learning: Option<
        Arc<application::process_table_service::ProcessTableService>,
    > = None;
    let mut host_rules_for_files: Option<Arc<application::host_rule_service::HostRuleService>> =
        None;
    // Mass encryption is counted where the writer is named, which is the
    // process table, and fed from two sides: the file watch hands it each
    // change, the table each exec whose command line destroys backups.
    let mut ransom_for_files: Option<Arc<application::ransom_service::RansomService>> = None;
    if config.process_table.enabled {
        let mut svc = application::process_table_service::ProcessTableService::new(
            config.process_table.capacity,
            config.process_table.capture_command_line,
        )
        .with_executables(Arc::new(adapters::container::ProcExecutableResolver::new(
            &coverage_proc,
        )))
        .with_digester(executable_digester.take().unwrap_or_else(|| {
            Arc::new(adapters::container::ProcExecutableDigester::new(
                &coverage_proc,
            ))
        }))
        .with_details(Arc::new(adapters::container::ProcDetailsResolver::new(
            &coverage_proc,
        )));
        if let Some(ref resolver) = container_resolver {
            svc = svc
                .with_containers(Arc::clone(resolver))
                .with_container_metrics(Arc::clone(&metrics) as Arc<dyn ContainerMetrics>);
        }
        if let Some(ref enricher) = docker_enricher {
            svc = svc.with_metadata_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = podman_enricher {
            svc = svc.with_metadata_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = lxc_enricher {
            svc = svc.with_metadata_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = kubernetes_enricher {
            svc = svc.with_metadata_enricher(Arc::clone(enricher));
        }
        // A pod is labelled, relabelled and its namespace changed while its
        // processes run, and a selector naming labels must follow it.
        if let Some(changes) = kubernetes_changes {
            svc = svc.with_metadata_changes(changes);
        }
        // The table is where an exec is learned of, so it is where the
        // kernel's idea of which workload a task is gets written.
        if let Some(ref workload) = workload_policy_service {
            svc = svc.with_workload_policy(Arc::clone(workload));
        }
        svc = svc.with_ids_workload_scope(Arc::clone(&ids_workload_scope));
        svc = svc.with_cgroup_shaping(Arc::clone(&cgroup_shaping));
        // Only when a rule names an executable: an exec event carries the
        // binary and nothing else the scope needs, so a scope with no such
        // rule has no reason to hear about every exec on the node.
        if let Some(ref scope) = dlp_scope_svc
            && scope.needs_executables()
        {
            svc = svc.with_dlp_scope(Arc::clone(scope));
        }
        // Host rules are evaluated on what the table learns, so they hang
        // off it. The set was compiled once when the file was validated;
        // compiling it again here cannot fail on the same input.
        let host_rules = Arc::new(
            application::host_rule_service::HostRuleService::new(
                config.host_rules.compile()?,
                alert_tx.clone(),
            )
            .with_facts(Arc::new(adapters::container::ProcFactsReader::new(
                &coverage_proc,
            )))
            .with_kill_fallback(config.response.kill_process.enabled)
            .with_metrics(
                Arc::clone(&metrics) as Arc<dyn ports::secondary::metrics_port::AlertMetrics>
            ),
        );
        if !host_rules.rules().is_empty() {
            tracing::info!(
                rules = host_rules.rules().rules().len(),
                "host rules loaded"
            );
            svc = svc.with_host_rules(Arc::clone(&host_rules));
        }
        host_rules_for_files = Some(Arc::clone(&host_rules));
        if config.file_watch.enabled {
            let ransom = mass_encryption_service(&config, alert_tx.clone());
            svc = svc.with_ransom(Arc::clone(&ransom));
            ransom_for_files = Some(ransom);
        }
        app_state.install_host_rule_service(host_rules);
        if let Some(ref ransom) = ransom_for_files {
            app_state.install_ransom_service(Arc::clone(ransom));
        }
        let svc = Arc::new(svc);
        if let Some(ref ransom) = ransom_for_files {
            install_mass_encryption_stop(&config, ransom, process_signal_svc.as_ref(), &svc);
        }
        // The rules a hook decides: loaded wherever eBPF loads, so a reload
        // that adds the first such rule finds the hooks already there.
        if ebpf_capable && let Some(ref host_rules) = host_rules_for_files {
            let loader = wire_host_refuse(&HostRefuseWiring {
                ebpf_dir: &ebpf_dir,
                metrics: &metrics,
                rules: host_rules,
                processes: &svc,
                cancel: cancel_token.clone(),
            });
            // Written after the table rather than with the other programs,
            // since the hooks load only once the rules have a table to name
            // processes with.
            ebpf_program_status
                .write()
                .await
                .insert("lsm-host-refuse".to_string(), loader.is_some());
            if let Some(started) = loader {
                if let Some(rdr) = started.metrics_rdr {
                    ebpf_manager
                        .lock()
                        .await
                        .shared_metrics_readers()
                        .write()
                        .await
                        .push(rdr);
                }
                host_refuse_attacher = started.attacher;
                ebpf_state.add_loader(started.loader);
            }
        }
        // The calls into the crypto libraries are read against the same
        // table, so they are counted only where mass encryption is, and
        // only where the operator has not turned the counter off: it probes
        // every process mapping libcrypto, not only the ones watched.
        if let Some(ref ransom) = ransom_for_files
            && !config.file_watch.mass_encryption.crypto_calls
        {
            crypto_calls_turned_off(ransom);
        } else if ebpf_capable && let Some(ref ransom) = ransom_for_files {
            let loader = start_crypto_calls(
                &ebpf_dir,
                &host_proc_root(),
                &metrics,
                Arc::clone(ransom),
                Arc::clone(&svc),
                cancel_token.clone(),
            );
            ebpf_program_status
                .write()
                .await
                .insert("uprobe-crypto".to_string(), loader.is_some());
            if let Some(loader) = loader {
                ebpf_state.add_loader(loader);
            }
        }
        // And the other way for a reload: a new policy renumbers the bits,
        // so it is replayed over the tasks already running rather than
        // waiting for each of them to exec again.
        if let Some(ref workload) = workload_policy_service {
            workload.watch_processes(&svc);
        }
        app_state.install_process_table_service(Arc::clone(&svc));
        // The table is what turns a pid into a path, a container and a pod,
        // so the resolver gains the second half here.
        workloads.install_processes(Arc::clone(&svc));
        process_table_for_learning = Some(Arc::clone(&svc));
        let table_cancel = cancel_token.clone();
        tokio::spawn(async move {
            svc.run(process_rx, table_cancel).await;
        });
        info!(
            capacity = config.process_table.capacity,
            command_line = config.process_table.capture_command_line,
            "process table running"
        );
    } else {
        // Nothing writes into the channel when the table is off, and the
        // receiver going out of scope here is what makes that explicit.
        drop(process_rx);
    }

    // ── 10f-quater. The DLP scope refresh ───────────────────────────
    //
    // Here rather than beside the load, because a selector naming a pod or a
    // container is only decidable once the resolver and the enrichers that
    // answer those questions exist, and they have only just been decided.
    // Until this runs the probes read the configured cgroups alone.
    if let Some(ref scope) = dlp_scope_svc {
        let mut scanner =
            adapters::container::CgroupWorkloadScanner::new(&config.container.resolver.cgroup_root);
        if let Some(ref enricher) = docker_enricher {
            scanner = scanner.with_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = podman_enricher {
            scanner = scanner.with_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = lxc_enricher {
            scanner = scanner.with_enricher(Arc::clone(enricher));
        }
        if let Some(ref enricher) = kubernetes_enricher {
            scanner = scanner.with_enricher(Arc::clone(enricher));
        }
        scope.set_source(Arc::new(scanner));
        // The route reports what the resolver decided, so it is handed over
        // here and not at the load: before the source exists the answer would
        // be the configured cgroups presented as the whole scope.
        app_state.install_dlp_scope_service(Arc::clone(scope));
        let scope_cancel = cancel_token.clone();
        let refresh = Duration::from_secs(config.dlp.scope.refresh_seconds);
        let scope_task = Arc::clone(scope);
        tokio::spawn(async move {
            scope_task.watch(refresh, scope_cancel).await;
        });
    }

    // ── 10f-ter. Learning mode ──────────────────────────────────────
    //
    // Built after the process table because an edge is only worth writing
    // down once a pid can be turned into a workload, and before the
    // dispatcher because a window taken back from disk must be open again
    // before the first sample runs. Nothing is observed until an operator
    // opens a window, so the collector is spawned whether or not one is.
    if config.learning.enabled {
        let mut svc = application::learning_service::LearningAppService::new(
            config.learning.max_edges,
            Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        );
        // Graceful degradation, the way every other store here degrades: a
        // window that cannot be written down is a window that does not
        // survive a restart, which the progress report states as a gap
        // rather than hiding.
        if let Some(learning_path) = config.learning.store_path(&config.audit.storage_path) {
            match adapters::storage::redb_learning_store::RedbLearningStore::open(&learning_path) {
                Ok(store) => {
                    svc = svc.with_store(Arc::new(store)
                        as Arc<dyn ports::secondary::learning_store_port::LearningStorePort>);
                    info!(
                        path = %learning_path.display(),
                        "learning store initialized (redb)"
                    );
                }
                Err(e) => warn!(
                    error = %e,
                    path = %learning_path.display(),
                    "learning store unavailable, a window will not survive a restart"
                ),
            }
        }
        let svc = Arc::new(svc);
        svc.restore(application::learning_service::now_ns());
        app_state.install_learning_service(Arc::clone(&svc));
        let collector = Arc::new(application::learning_collector::LearningCollector::new(
            Arc::clone(&svc),
            Arc::clone(&conntrack_svc),
            workloads.clone(),
        ));
        if let Some(ref table) = process_table_for_learning {
            collector.install_processes(Arc::clone(table));
        }
        let interval = Duration::from_secs(config.learning.sample_interval_secs);
        let learning_cancel = cancel_token.clone();
        tokio::spawn(async move {
            collector.run(interval, learning_cancel).await;
        });
        info!(
            max_edges = config.learning.max_edges,
            sample_interval_secs = config.learning.sample_interval_secs,
            "learning mode available"
        );
    }

    // The three process detections, started as the enterprise agent starts them.
    if crate::runtime::start_process_detections(
        &config,
        &conntrack_svc,
        &workloads,
        process_table_for_learning.as_ref(),
        &alert_tx,
        &cancel_token,
    ) {
        app_state
            .process_detections
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    // Pids that answer a null signal and that /proc does not list, swept
    // from the host's pid namespace through the warden when there is one.
    if config.hidden_checks.processes.enabled {
        let reader = Arc::new(
            adapters::warden::hidden_processes::WardenHiddenProcessReader::new(
                ebpfsentinel_warden::hidden_processes::scan,
                coverage_proc.clone(),
                config.hidden_checks.processes.pids_per_second,
            ),
        );
        let sweep = application::hidden_process_service::HiddenProcessWatcher::new(
            reader,
            config.hidden_checks.processes.pids_per_second,
            alert_tx.clone(),
        );
        let sweep = match &host_rules_for_files {
            Some(rules) => sweep.with_host_rules(Arc::clone(rules)),
            None => sweep,
        };
        let sweep = Arc::new(sweep);
        app_state.install_hidden_processes(Arc::clone(&sweep));
        let interval = Duration::from_secs(config.hidden_checks.processes.interval_secs);
        let sweep_cancel = cancel_token.clone();
        info!(
            interval_secs = config.hidden_checks.processes.interval_secs,
            pids_per_second = sweep.rate(),
            source = sweep.source(),
            "hidden process sweep running"
        );
        tokio::spawn(async move {
            sweep.run(interval, sweep_cancel).await;
        });
    }

    // What the package managers say is installed, in the host's root and in
    // every container's, read through the warden when there is one.
    if let Some(inventory) = crate::runtime::start_package_inventory(&config, &cancel_token) {
        app_state.install_package_inventory(inventory);
    }

    // Ports a bind finds held and no socket listing shows, in every
    // namespace, read through the warden like the packet sockets. It runs on
    // its own switch, whether or not the packet socket inventory does.
    if config.hidden_checks.ports.enabled {
        let reader = Arc::new(adapters::warden::hidden_ports::WardenHiddenPortReader::new(
            ebpfsentinel_warden::hidden_ports::scan,
            coverage_proc.clone(),
        ));
        let sweep = application::hidden_port_service::HiddenPortWatcher::new(
            reader,
            config.hidden_checks.ports.probed_ports(),
            alert_tx.clone(),
        );
        let sweep = match &host_rules_for_files {
            Some(rules) => sweep.with_host_rules(Arc::clone(rules)),
            None => sweep,
        };
        let sweep = Arc::new(sweep);
        app_state.install_hidden_ports(Arc::clone(&sweep));
        let interval = Duration::from_secs(config.hidden_checks.ports.interval_secs);
        let sweep_cancel = cancel_token.clone();
        info!(
            interval_secs = config.hidden_checks.ports.interval_secs,
            probed_ports = sweep.probed_ports(),
            source = sweep.source(),
            "hidden port sweep running"
        );
        tokio::spawn(async move {
            sweep.run(interval, sweep_cancel).await;
        });
    }

    // Who else reads the node's traffic: the packet sockets open on it, read
    // through the warden when there is one and from the host's /proc
    // otherwise.
    if config.network_inventory.enabled {
        let reader = Arc::new(adapters::warden::packet_sockets::PacketSocketReader::new(
            ebpfsentinel_warden::packet_sockets::scan,
            coverage_proc.clone(),
        ));
        let watcher = Arc::new(application::raw_socket_service::RawSocketWatcher::new(
            reader,
            workloads.clone(),
            alert_tx.clone(),
        ));
        app_state.install_raw_sockets(Arc::clone(&watcher));
        let interval = Duration::from_secs(config.network_inventory.interval_secs);
        let inventory_cancel = cancel_token.clone();
        info!(
            interval_secs = config.network_inventory.interval_secs,
            source = watcher.source(),
            "packet socket inventory running"
        );
        tokio::spawn(async move {
            watcher.run(interval, inventory_cancel).await;
        });

        // The other eBPF programs on the network path, read the same way
        // and on the same interval; a change bearing on the agent's own
        // programs is an alert.
        let scanner = Arc::new(
            adapters::warden::network_programs::NetworkProgramScanner::new(
                ebpfsentinel_warden::bpf_inventory::scan,
                ebpfsentinel_warden::bpf_inventory::held_by,
                coverage_proc.clone(),
            ),
        );
        let programs = Arc::new(
            application::network_program_service::NetworkProgramWatcher::new(
                scanner,
                workloads.clone(),
                alert_tx.clone(),
            ),
        );
        app_state.install_network_programs(Arc::clone(&programs));
        let programs_cancel = cancel_token.clone();
        info!(
            source = programs.source(),
            "network eBPF program inventory running"
        );
        tokio::spawn(async move {
            programs.run(interval, programs_cancel).await;
        });
    }

    // Changes to whole filesystems and the process behind each, watched by
    // the warden when there is one and in-process otherwise.
    // A watch whose baselines cannot be kept would compare nothing, so it
    // is not opened.
    start_file_watch(FileWatchStart {
        config: &config,
        config_path,
        metrics: Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        alerts: alert_tx.clone(),
        workloads: workloads.clone(),
        host_rules: host_rules_for_files.clone(),
        ransom: ransom_for_files.clone(),
        processes: process_table_for_learning.clone(),
        cancel: cancel_token.clone(),
    });

    // ── 11. Spawn event dispatcher (replaces flat event consumer) ───
    let dispatcher = EventDispatcher::new(
        Arc::clone(&ids_svc),
        Arc::clone(&l7_svc),
        Arc::clone(&ti_svc),
        Arc::clone(&audit_svc),
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        alert_tx.clone(),
        dns_cache_for_ids,
    )
    .with_workload_resolver(workloads.clone())
    .with_port_promise(config.l7.port_mismatch.to_domain())
    .with_firewall_rules(firewall_svc.read().await.trace_index_handle())
    .with_ratelimit_rules(rl_svc.read().await.loaded_rules_handle())
    .with_ips_service(Arc::clone(&ips_svc))
    .with_ddos_service(Arc::clone(&ddos_svc))
    .with_dlp_service(Arc::clone(&dlp_svc))
    .with_doh_resolvers(&config.dns.doh_resolvers)
    .with_fingerprint_cache(Arc::clone(&ja4_cache))
    .with_handshake_log(Arc::clone(&handshake_log))
    .with_l7_flow_refusals(Arc::clone(&l7_flow_refusals));
    // Wire DNS services into the dispatcher for DNS response processing
    let dispatcher = if let Some(ref svc) = dns_cache_svc_concrete {
        dispatcher.with_dns_cache_svc(Arc::clone(svc))
    } else {
        dispatcher
    };
    let dispatcher = if let Some(ref svc) = dns_blocklist_ref {
        dispatcher.with_dns_blocklist_svc(Arc::clone(svc))
    } else {
        dispatcher
    };
    let dispatcher = if let Some(ref resolver) = container_resolver {
        dispatcher.with_container_resolver(Arc::clone(resolver))
    } else {
        dispatcher
    };
    // The same procfs the container resolver walks, so an agent holding the
    // host's `/proc` names the node's binaries rather than its own.
    let dispatcher = dispatcher.with_executable_reader(Arc::new(
        adapters::container::ProcExecutableResolver::new(&coverage_proc),
    )
        as Arc<dyn ports::secondary::process_executable_port::ProcessExecutableReader>);
    app_state.install_service_graph(dispatcher.red_meter());
    app_state.install_crypto_posture(dispatcher.crypto_posture());
    app_state.install_exposure(Arc::new(
        application::exposure_service::ExposureService::new(workloads.clone()),
    ));

    let dispatcher = crate::runtime::with_stream_reassembly(&config, dispatcher, &cancel_token);

    let dispatcher_cancel = cancel_token.clone();
    let event_workers = config.agent.event_workers;
    let dispatcher_handle = tokio::spawn(async move {
        dispatcher
            .run_parallel(event_workers, event_rx, dispatcher_cancel)
            .await;
    });

    // ── 11b. Build AlertRouter and spawn AlertPipeline ──────────────
    let routing_rules = config.alerting_routes()?;
    let alert_router = AlertRouter::new(
        routing_rules,
        Duration::from_secs(config.alerting.dedup_window_secs),
        Duration::from_secs(config.alerting.throttle_window_secs),
        config.alerting.throttle_max,
    );
    let mut alert_pipeline = AlertPipeline::new(
        alert_router,
        Arc::clone(&metrics) as Arc<dyn MetricsPort>,
        Arc::clone(&audit_svc),
    )
    .with_stream_sender(alert_stream_tx)
    .with_replay_buffer(Arc::clone(&alert_replay_buffer))
    .with_workload_resolver(workloads.clone());
    if let Some(ref svc) = process_signal_svc {
        alert_pipeline = alert_pipeline.with_process_kill(Arc::clone(svc));
    } else if config.ips.rules.iter().any(|r| r.kill_process) {
        // Validation already refused a rule asking for it while the kill is
        // off, so this is the kernel program having failed to attach.
        tracing::warn!(
            "IPS rules ask for the process behind a blocked flow to be stopped, and process \
             kill is not running: those flows are blocked and no process is stopped"
        );
    }
    // The same resolver behind the connection listing, so a flow an operator
    // reads in `conntrack` and the alert raised on it name the same process.
    conntrack_svc
        .write()
        .await
        .set_workload_resolver(workloads.clone());

    match crate::runtime::start_flow_export(
        &config,
        &workloads,
        &metrics,
        conntrack_event_tx.as_ref(),
        &cancel_token,
    )
    .await
    {
        Ok(Some(handle)) => app_state.flow_export.store(Some(Arc::new(handle))),
        Ok(None) => {}
        Err(error) => anyhow::bail!(error),
    }
    crate::runtime::start_share_writes(
        &config,
        &workloads,
        &metrics,
        conntrack_event_tx.as_ref(),
        &alert_tx,
        &cancel_token,
    );
    if let Some(store) = alert_store {
        alert_pipeline = alert_pipeline.with_alert_store(store);
    }
    if let Some(enricher) = kubernetes_enricher.clone() {
        alert_pipeline = alert_pipeline.with_metadata_enricher(enricher);
    }
    if let Some(enricher) = docker_enricher.clone() {
        alert_pipeline = alert_pipeline.with_metadata_enricher(enricher);
    }
    if let Some(enricher) = podman_enricher.clone() {
        alert_pipeline = alert_pipeline.with_metadata_enricher(enricher);
    }
    if let Some(enricher) = lxc_enricher.clone() {
        alert_pipeline = alert_pipeline.with_metadata_enricher(enricher);
    }

    // Cast the already-built GeoIP adapter to the GeoIpPort trait for alert enrichment
    let geoip_port: Option<Arc<dyn ports::secondary::geoip_port::GeoIpPort>> = geoip_adapter
        .as_ref()
        .map(|a| Arc::clone(a) as Arc<dyn ports::secondary::geoip_port::GeoIpPort>);

    // Wire DNS alert enricher (best-effort: only if DNS cache is available)
    if let Some(ref dns_cache) = app_state.dns_cache_service {
        let mut enricher = application::alert_enrichment::DnsAlertEnricher::new(
            Arc::clone(dns_cache) as Arc<dyn ports::secondary::dns_cache_port::DnsCachePort>,
            app_state.domain_reputation_service.as_ref().map(|svc| {
                Arc::clone(svc)
                    as Arc<dyn ports::secondary::domain_reputation_port::DomainReputationPort>
            }),
        );
        if let Some(ref geoip) = geoip_port {
            enricher = enricher.with_geoip(Arc::clone(geoip));
            info!("GeoIP alert enrichment enabled");
        }
        alert_pipeline = alert_pipeline.with_enricher(Arc::new(enricher));
        info!("DNS alert enricher initialized");
    }

    // Wire simple auto-response (OSS)
    let policies = crate::runtime::auto_response_policies(&config);
    if !policies.is_empty() {
        info!(
            policy_count = policies.len(),
            "auto-response policies loaded"
        );
        alert_pipeline =
            alert_pipeline.with_auto_response(policies, Arc::clone(&ips_svc), Arc::clone(&rl_svc));
    }

    // Wire simple auto-capture (OSS)
    alert_pipeline = crate::runtime::with_auto_capture(
        &config,
        alert_pipeline,
        &capture_engine,
        pcap_pool.clone(),
    );

    // Wire GeoIP to domain services
    if let Some(ref geoip) = geoip_port {
        {
            let mut svc = (**ddos_svc.load()).clone();
            svc.set_geoip_port(Arc::clone(geoip));
            ddos_svc.store(Arc::new(svc));
        }
        {
            let mut svc = (**ips_svc.load()).clone();
            svc.set_geoip_port(Arc::clone(geoip));
            ips_svc.store(Arc::new(svc));
        }
        {
            let mut svc = (**ids_svc.load()).clone();
            svc.set_geoip_port(Arc::clone(geoip));
            ids_svc.store(Arc::new(svc));
        }
        {
            let mut svc = (**l7_svc.load()).clone();
            svc.set_geoip_port(Arc::clone(geoip));
            l7_svc.store(Arc::new(svc));
        }
        {
            let mut svc = (**ti_svc.load()).clone();
            svc.set_geoip_port(Arc::clone(geoip));
            ti_svc.store(Arc::new(svc));
        }
        rl_svc.write().await.set_geoip_port(Arc::clone(geoip));
        info!("GeoIP wired to DDoS, IPS, IDS, L7, ThreatIntel, RateLimit");
    }

    // Wire ThreatIntel country confidence boost from config
    if let Some(ref boost) = config.threatintel.country_confidence_boost {
        let mut svc = (**ti_svc.load()).clone();
        svc.engine_mut().set_country_confidence_boost(boost.clone());
        ti_svc.store(Arc::new(svc));
    }

    // The country factor of the DNS reputation, read through GeoIP.
    if let Some(ref geoip) = geoip_port
        && let Some(ref dns_bl) = dns_blocklist_ref
    {
        dns_bl.set_geoip_port(Arc::clone(geoip));
        dns_bl.set_high_risk_countries(config.dns.reputation.high_risk_countries.clone());
    }

    // Log and OTLP senders, as the enterprise agent wires them before adding its own.
    alert_pipeline = crate::runtime::with_alert_senders(
        &config,
        &(Arc::clone(&metrics) as Arc<dyn MetricsPort>),
        alert_pipeline,
    )?;

    info!(
        route_count = config.alerting.routes.len(),
        dedup_window_secs = config.alerting.dedup_window_secs,
        throttle_max = config.alerting.throttle_max,
        "alert pipeline initialized"
    );
    let alert_cancel = cancel_token.clone();
    let alert_handle = tokio::spawn(async move {
        alert_pipeline.run(alert_rx, alert_cancel).await;
    });

    // ── 11c. Spawn threat intel feed fetcher (periodic) ───────────────
    // Held to the egress policy and proxy; the loader has refused an entry
    // or a proxy the policy cannot take, so this fails only on a TLS backend
    // that will not start.
    let feed_http = if feed_fetcher.is_some() {
        Some(Arc::new(crate::runtime::feed_fetcher(&config.egress)?))
    } else {
        None
    };
    let _feed_fetch_handle = feed_fetcher.take().zip(feed_http).map(|(fetcher, http)| {
        let refresh_secs = crate::feed_fetch::refresh_interval_secs(&config);
        info!(
            refresh_interval_secs = refresh_secs,
            feed_count = config.threatintel.feeds.len(),
            crowdsec = config.threatintel.crowdsec.enabled,
            "threat intel feed fetcher starting"
        );
        fetcher.spawn(
            http,
            crate::feed_fetch::FeedSinks {
                ti_svc: Arc::clone(&ti_svc),
                dns_blocklist: dns_blocklist_ref.clone(),
                metrics: Arc::clone(&metrics) as Arc<dyn MetricsPort>,
            },
            refresh_secs,
            cancel_token.clone(),
        )
    });

    // ── 11c¼. Spawn DNS blocklist feed fetcher (periodic) ─────────────
    let _dns_feed_handle = crate::runtime::spawn_dns_blocklist_feeds(
        &config.dns.blocklist.feeds,
        &config.egress,
        dns_blocklist_ref.clone(),
        cancel_token.clone(),
    );

    // ── 11c½. Spawn eBPF kernel metrics reader (periodic, every 10s) ──
    // Wherever eBPF can load at all, even with nothing loaded yet: a reload
    // may enable a program, and its readers join the list this loop reads.
    if ebpf_capable {
        let shared_readers = ebpf_manager.lock().await.shared_metrics_readers();
        {
            let current = shared_readers.read().await;
            info!(
                reader_count = current.len(),
                maps = ?current.iter().map(MetricsReader::map_name).collect::<Vec<_>>(),
                "eBPF kernel metrics reader starting"
            );
        }
        let kr_cancel = cancel_token.clone();
        let kr_metrics = Arc::clone(&metrics) as Arc<dyn MetricsPort>;
        tokio::spawn(async move {
            crate::ebpf_metrics::run_kernel_metrics_loop(
                shared_readers,
                kr_metrics,
                infrastructure::constants::KERNEL_METRICS_INTERVAL,
                kr_cancel,
            )
            .await;
        });
    }

    // ── 11c¾. Spawn datapath state reader (periodic, every 30s) ──────
    // What the kernel granted, rather than what the configuration asked for:
    // programs that loaded and were refused an attachment, and the XDP mode
    // each interface ended up in. Only where eBPF is in play at all, because on
    // a build running without it every answer would be "nothing attached",
    // which is configuration rather than a measurement.
    if ebpf_loaded.load(Ordering::Relaxed) {
        let ds_cancel = cancel_token.clone();
        let ds_metrics = Arc::clone(&metrics) as Arc<dyn MetricsPort>;
        let ds_interfaces = config.agent.interfaces.clone();
        info!(
            interfaces = ?ds_interfaces,
            "datapath state reader starting (30s interval)"
        );
        tokio::spawn(async move {
            crate::ebpf_metrics::run_datapath_state_loop(
                ds_interfaces,
                ds_metrics,
                Duration::from_secs(30),
                ds_cancel,
            )
            .await;
        });
    }

    // ── 11d. Spawn schedule evaluator (periodic, every 60s) ──────────
    let _schedule_handle = crate::runtime::spawn_schedule_evaluator(
        config.firewall.schedules.len(),
        &schedule_svc,
        &firewall_svc,
        cancel_token.clone(),
    );

    // ── 11d½. Put back what was in force before the restart ─────────
    //
    // Here rather than where the store is opened, because a block is only in
    // force once the firewall's LPM tries exist and a throttle only once the
    // rate limiter holds its map: restored earlier, both would be in a
    // service's memory and in no kernel map.
    if let Some(ref store) = mitigation_store {
        crate::mitigation_restore::restore_mitigations(
            store,
            &ips_svc,
            &rl_svc,
            &response_engine,
            &audit_svc,
            std::time::SystemTime::now(),
        )
        .await;
    }

    // ── 11d¾. Feed the service watchdog, if there is one ─────────────
    //
    // After the readers are spawned, so the first ping is sent against a
    // datapath that is already passing. Nothing is spawned when the
    // environment carries no NOTIFY_SOCKET, which is every deployment but a
    // systemd unit with WatchdogSec.
    if let Some(watchdog) = crate::watchdog::Watchdog::from_env() {
        let watchdog_cancel = cancel_token.clone();
        tokio::spawn(async move { watchdog.run(watchdog_cancel).await });
    }

    // ── 11e. Spawn IPS/IDS cleanup task (every 60s) ──────────────────
    crate::runtime::spawn_ips_ids_cleanup(&ips_svc, &ids_svc, cancel_token.clone());

    // ── 11e'. URL tables and DNS names, each on its own interval ──
    spawn_timed_alias_refresh(
        Arc::clone(&alias_svc),
        Arc::clone(&firewall_svc),
        cancel_token.clone(),
    );

    // ── 11f. GeoIP, ASN and interface aliases, on the database period ──
    spawn_database_alias_refresh(
        Arc::clone(&alias_svc),
        Arc::clone(&firewall_svc),
        config.geoip.as_ref(),
        cancel_token.clone(),
    );

    // The rules are in the new maps: the links adopted from the previous run
    // move onto this run's programs, and the ones nothing claimed come off.
    adapters::ebpf::link_pin::complete_adoption();

    // Every probe and every attach has answered by now, the host refusal's
    // hooks included, which load only once the process table exists: say
    // once which capability above the floor is active here and why each
    // other one is not. Built any earlier, the log would call inactive an
    // entry the route, read live, already answers as active.
    metrics.set_kernel_capabilities(adapters::ebpf::capability_report::init_cached());

    // ── 12. Ready - wait for cancellation ───────────────────────────
    info!("agent ready, waiting for shutdown signal");
    cancel_token.cancelled().await;

    // ── 13. Ordered shutdown sequence ───────────────────────────────
    info!("shutdown phase 1: cancelling tasks");
    // Token is already cancelled - all tasks received the signal.

    info!("shutdown phase 2: draining HTTP and gRPC connections");
    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, http_handle).await;
    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, metrics_handle).await;
    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, grpc_handle).await;

    info!("shutdown phase 3: stopping config watcher");
    let _ = tokio::time::timeout(Duration::from_secs(1), reload_handle).await;

    // Captures are stopped before the programs are detached, so a file never
    // records a window nothing was watching.
    info!("shutdown phase 4: stopping packet captures");
    crate::runtime::stop_captures(&capture_engine, CAPTURE_STOP_TIMEOUT).await;

    // Under `on_exit: keep` the XDP, TC and cgroup links stay pinned and
    // enforcing: dropping the loaders below then leaves them attached.
    let keep = config.agent.on_exit == infrastructure::config::OnExit::Keep;
    adapters::ebpf::link_pin::exit();
    if keep {
        info!("shutdown phase 5: releasing eBPF programs, pinned links stay enforcing");
    } else {
        info!("shutdown phase 5: detaching eBPF programs");
    }
    if let Some(mut attacher) = signal_attacher.take() {
        // Taken down first: once the link is gone no armed target can be
        // signalled, whatever is still in the map on the way out.
        attacher.detach();
    }
    // Dropping the LSM links, and closing the write refusal's fanotify
    // group where that is the route, lets every call through again before the
    // rest of the datapath goes, so an agent on its way out never leaves an
    // enforcing list behind with nobody to rewrite it.
    drop(exec_network_attacher.take());
    drop(host_refuse_attacher.take());
    drop(write_refusal_running.take());
    ebpf_manager.lock().await.detach_all().await;
    drop(ebpf_state); // Drop startup loaders (detaches legacy programs)
    // The guard goes last: until here every descriptor to the agent's
    // objects is still refused to anybody else.
    drop(bpf_guard_attacher.take());

    info!("shutdown phase 6: draining events and alerts");
    drop(event_tx); // close event channel so dispatcher sees channel closed
    let _ = tokio::time::timeout(Duration::from_secs(2), dispatcher_handle).await;
    drop(alert_tx); // close alert channel so alert consumer sees channel closed
    let _ = tokio::time::timeout(Duration::from_secs(1), alert_handle).await;

    crate::lifecycle::record_end(&run_journal);
    info!("agent stopped");
    Ok(())
}

/// Holds eBPF resources that must live for the duration of the agent.
///
/// When dropped, all loaders are dropped. Their XDP, TC and cgroup links are
/// pinned on the host bpffs and stay attached unless the pin is removed, which
/// a drop does except on the way out under `agent.on_exit: keep`; a crash or a
/// kill leaves them pinned too. Pinned maps are cleaned up as defense-in-depth.
pub struct EbpfState {
    pub loaders: Vec<EbpfLoader>,
    /// BPF token + bpffs fds kept alive for the lifetime of the
    /// process. Dropping them would invalidate any programs loaded
    /// through the token.
    pub bpf_handle: Option<adapters::ebpf::BpfLoadingHandle>,
    /// Cancels every task this generation spawned: ring-buffer readers and
    /// the DLP uprobe watcher.
    ///
    /// Those tasks own map handles taken out of the loaders, so dropping the
    /// loaders alone does not close the descriptors - the reader keeps polling
    /// a ring buffer whose programs are gone. In a long-lived process that
    /// re-attaches (HA promotion, config reload), each generation would leave
    /// its readers behind and the map descriptors would pile up for the
    /// lifetime of the agent.
    pub readers: CancellationToken,
    /// The cgroup links of the attribution hooks, when this generation
    /// attached them. Dropped with the state, which detaches them.
    pub attribution: Option<adapters::ebpf::AttributionAttacher>,
    /// The resolver this generation handed its socket tables to. Emptied when
    /// the state goes, because those tables die with the loaders.
    pub workloads: Option<application::workload_resolver::WorkloadResolver>,
}

impl Default for EbpfState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EbpfState {
    fn drop(&mut self) {
        // Readers first: they hold map handles this generation handed them, and
        // a still-running reader keeps those descriptors open past the detach.
        self.readers.cancel();
        // Nobody may read the socket tables past this point, and the cgroup
        // links go before the programs they point at.
        if let Some(workloads) = self.workloads.take() {
            workloads.clear_sockets();
        }
        self.attribution = None;
        // Loaders are dropped next (aya detaches programs via link FDs).
        // Then clean up any pinned maps left on the BPF filesystem.
        self.loaders.clear();
        EbpfLoader::cleanup_pin_path_because(
            adapters::ebpf::DEFAULT_BPF_PIN_PATH,
            "eBPF state dropped",
        );
    }
}

impl EbpfState {
    pub fn new() -> Self {
        Self {
            loaders: Vec::new(),
            bpf_handle: None,
            readers: CancellationToken::new(),
            attribution: None,
            workloads: None,
        }
    }

    pub fn add_loader(&mut self, loader: EbpfLoader) {
        self.loaders.push(loader);
    }

    pub fn attach_bpf_handle(&mut self, handle: adapters::ebpf::BpfLoadingHandle) {
        self.bpf_handle = Some(handle);
    }
}

/// One ICMP echo to a load-balancer backend, true when it answered. A
/// rootless agent hands it to its warden, which sends it out of whichever
/// interface the route to the backend picks and only to a backend its
/// policy names; an agent holding its own privileges runs `ping`.
async fn lb_backend_echo(
    warden: Option<&Arc<adapters::warden::icmp_probe::WardenIcmpProbe>>,
    addr: std::net::IpAddr,
    timeout: Duration,
    service_id: &str,
    backend_id: &str,
) -> bool {
    let target = addr.to_string();
    if let Some(warden) = warden {
        let warden = Arc::clone(warden);
        return match crate::brokered::brokered_within(
            "load balancer ICMP probe",
            timeout + Duration::from_secs(3),
            move || warden.probe("", &target, timeout),
        )
        .await
        {
            Ok(Ok(())) => true,
            // A missing reply is what a probe is for; a refusal by the
            // warden's policy is a configuration to fix, and says so.
            Ok(Err(e)) if e.to_string().contains("no echo reply") => {
                tracing::debug!(error = %e, service = service_id, backend = backend_id, "load balancer ICMP probe unanswered");
                false
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, service = service_id, backend = backend_id, "load balancer ICMP probe failed");
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, service = service_id, backend = backend_id, "load balancer ICMP probe not answered");
                false
            }
        };
    }
    let secs = timeout.as_secs().max(1).to_string();
    // `--` terminates option parsing; the target is a parsed IP either way.
    let mut probe = tokio::process::Command::new("ping");
    probe
        .args(["-c", "1", "-W", &secs, "--", &target])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // Same two reasons as the WAN probe: `-W` does not bound the process,
        // and a dropped handle leaves the child running unless this is set.
        // One backend per interval is one orphan per interval.
        .kill_on_drop(true);
    matches!(
        tokio::time::timeout(timeout + Duration::from_secs(1), probe.status()).await,
        Ok(Ok(status)) if status.success()
    )
}

/// Hand the routing service the zones' interfaces and the routing policies,
/// then the port that writes them. The port comes last so the first write is
/// the whole plan rather than the plan of a partial load.
pub fn apply_routing_policies(routing_svc: &mut RoutingAppService, config: &AgentConfig) {
    let zones: std::collections::HashMap<String, Vec<String>> = config
        .zones
        .zones
        .iter()
        .map(|z| (z.id.clone(), z.interfaces.clone()))
        .collect();
    routing_svc.set_zone_interfaces(zones);
    match config.routing.domain_policies() {
        Ok(policies) => {
            if let Err(e) = routing_svc.reload_policies(policies) {
                warn!("routing policies not applied: {e}");
            }
        }
        Err(e) => warn!("routing policies not applied: {e}"),
    }
    // Installed even without a policy, so one added by a reload is written;
    // an empty plan never reaches the kernel.
    routing_svc.set_policy_route_port(Arc::new(adapters::net::IpPolicyRoutes::new())
        as Arc<dyn ports::secondary::policy_route_port::PolicyRoutePort>);
}

/// Start the probes that keep the health the routing and load-balancer
/// services report true: each WAN gateway with a health check is probed on
/// its own interval, and a critical `WAN_ALL_DOWN` alert is raised into
/// `alert_tx` the first time every enabled gateway is down; each load-balancer
/// backend under a service with a health check is probed and dropped from the
/// balancing set past its failure threshold, and connection counts are
/// recounted from the flow table. Nothing starts where a section is off.
///
/// The community agent calls this from its own start-up; a build composing its
/// own boot over [`crate::runtime::ServiceHandles`] calls it once, with a
/// sender that lives as long as the process.
#[allow(clippy::too_many_lines)] // one probe loop per section, in the order the sections start
pub fn spawn_health_probes(
    config: &AgentConfig,
    routing_svc: &Arc<RwLock<RoutingAppService>>,
    lb_svc: &Arc<RwLock<application::lb_service_impl::LbAppService>>,
    alert_tx: &mpsc::Sender<application::alert_event::AlertEvent>,
) {
    // ── Multi-WAN active health-probe loop ──────────────────────────
    // Probe each gateway's configured health-check target, drive the routing
    // service's consecutive failure/success counters (which flip a gateway to
    // Down past its failure_threshold), and raise a single critical
    // WAN_ALL_DOWN alert the first time every enabled gateway is down.
    //
    // The gateway list is read afresh on every tick rather than snapshotted at
    // boot, because a gateway added through the HTTP API carries a health check
    // of its own: a snapshot left it reporting healthy for ever with nothing
    // probing it, went on probing one that had been removed, and never started
    // at all when no gateway in the file carried a check.
    if config.routing.enabled {
        let probe_routing = Arc::clone(routing_svc);
        let probe_alert_tx = alert_tx.clone();
        tokio::spawn(async move {
            use domain::routing::entity::HealthCheckProto;
            use std::collections::HashMap;
            // One tick a second, with each gateway probed on the interval it
            // was configured with: a tick shared across the estate charged the
            // shortest interval in it to every other gateway.
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut was_all_down = false;
            let mut due: HashMap<u8, tokio::time::Instant> = HashMap::new();
            // A rootless agent can neither open a raw socket nor, on a host
            // whose ping_group_range leaves it out, a ping socket over the
            // host network namespace: `ping` run from it fails before it
            // sends, and every gateway reads down. Its warden sends the echo.
            let warden_probe = warden_sock_from_env()
                .map(|sock| Arc::new(adapters::warden::icmp_probe::WardenIcmpProbe::new(sock)));
            loop {
                tick.tick().await;
                let probe_specs: Vec<(u8, String, domain::routing::entity::HealthCheck)> = {
                    let svc = probe_routing.read().await;
                    svc.list_gateways()
                        .into_iter()
                        .filter(|s| s.gateway.enabled)
                        .filter_map(|s| {
                            s.gateway
                                .health_check
                                .clone()
                                .map(|hc| (s.gateway.id, s.gateway.interface.clone(), hc))
                        })
                        .collect()
                };
                due.retain(|id, _| probe_specs.iter().any(|(spec_id, _, _)| spec_id == id));
                for (id, interface, hc) in &probe_specs {
                    let now = tokio::time::Instant::now();
                    let next = due.entry(*id).or_insert(now);
                    if *next > now {
                        continue;
                    }
                    *next = now + Duration::from_secs(u64::from(hc.interval_secs).max(1));
                    let timeout = Duration::from_secs(u64::from(hc.timeout_secs).max(1));
                    let ok = match hc.protocol {
                        HealthCheckProto::Tcp { port } => {
                            let addr = format!("{}:{port}", hc.target);
                            matches!(
                                tokio::time::timeout(
                                    timeout,
                                    tokio::net::TcpStream::connect(&addr)
                                )
                                .await,
                                Ok(Ok(_))
                            )
                        }
                        HealthCheckProto::Icmp => {
                            if let Some(warden) = &warden_probe {
                                let warden = Arc::clone(warden);
                                let iface = interface.clone();
                                let target = hc.target.clone();
                                let gateway = *id;
                                match crate::brokered::brokered_within(
                                    "gateway ICMP probe",
                                    timeout + Duration::from_secs(3),
                                    move || warden.probe(&iface, &target, timeout),
                                )
                                .await
                                {
                                    Ok(Ok(())) => true,
                                    // A missing reply is what a probe is for;
                                    // anything else (a refusal by the warden's
                                    // policy, an interface that does not exist)
                                    // is a configuration to fix, and says so.
                                    Ok(Err(e)) if e.to_string().contains("no echo reply") => {
                                        tracing::debug!(error = %e, gateway, "gateway ICMP probe unanswered");
                                        false
                                    }
                                    Ok(Err(e)) => {
                                        tracing::warn!(error = %e, gateway, "gateway ICMP probe failed");
                                        false
                                    }
                                    Err(e) => {
                                        tracing::warn!(error = %e, gateway, "gateway ICMP probe not answered");
                                        false
                                    }
                                }
                            } else if is_safe_probe_target(&hc.target) {
                                let secs = timeout.as_secs().max(1).to_string();
                                let mut probe = tokio::process::Command::new("ping");
                                probe.args(["-c", "1", "-W", &secs]);
                                // Tokio leaves a child running when its handle
                                // is dropped. This await is inside a task that
                                // a shutdown cancels and inside the timeout
                                // below, and either path drops the handle: with
                                // nothing here, a `ping` that outlived its own
                                // -W bound would stay on the process table with
                                // nobody left to reap it, one per probe
                                // interval per WAN.
                                probe.kill_on_drop(true);
                                // A probe leaving by whatever path the default
                                // route currently takes measures the elected
                                // gateway rather than this one, so every WAN
                                // reads healthy until the last of them drops.
                                if is_safe_interface_name(interface) {
                                    probe.args(["-I", interface]);
                                }
                                // `--` terminates option parsing so a target
                                // beginning with `-` can never be read as a flag.
                                probe
                                    .args(["--", &hc.target])
                                    .stdout(std::process::Stdio::null())
                                    .stderr(std::process::Stdio::null());
                                // `-W` bounds how long ping waits for a reply,
                                // not how long the process can take: a probe on
                                // an interface that stops answering ioctls
                                // hangs before it ever sends. The TCP arm above
                                // is bounded by its own timeout, so this one is
                                // too, and the child is killed by the drop
                                // rather than left behind.
                                matches!(
                                    tokio::time::timeout(
                                        timeout + std::time::Duration::from_secs(1),
                                        probe.status()
                                    )
                                    .await,
                                    Ok(Ok(status)) if status.success()
                                )
                            } else {
                                tracing::warn!(
                                    target = %hc.target,
                                    "skipping ICMP health probe: invalid target"
                                );
                                false
                            }
                        }
                    };
                    // Recording a probe can elect another gateway, and that
                    // writes the default route - through the warden in a
                    // rootless deployment, so blocking and the slowest thing
                    // this loop does. It runs off the worker and under a bound,
                    // or a warden that stopped answering would stop every
                    // gateway in the estate from being probed at all.
                    let routing = Arc::clone(&probe_routing);
                    let gateway_id = *id;
                    if let Err(e) = crate::brokered::brokered("gateway probe record", move || {
                        let mut svc = routing.blocking_write();
                        let _ = if ok {
                            svc.record_probe_success(gateway_id)
                        } else {
                            svc.record_probe_failure(gateway_id)
                        };
                    })
                    .await
                    {
                        tracing::warn!(error = %e, gateway = gateway_id, "gateway probe result not recorded");
                    }
                }

                // Edge-detect the all-down transition under one lock.
                let down_names: Vec<String> = {
                    let svc = probe_routing.read().await;
                    let gws = svc.list_gateways();
                    let enabled: Vec<_> = gws.iter().filter(|s| s.gateway.enabled).collect();
                    let all_down = !enabled.is_empty()
                        && enabled
                            .iter()
                            .all(|s| s.status == domain::routing::entity::GatewayStatus::Down);
                    if all_down {
                        enabled.iter().map(|s| s.gateway.name.clone()).collect()
                    } else {
                        Vec::new()
                    }
                };

                if !down_names.is_empty() && !was_all_down {
                    was_all_down = true;
                    let now_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                        .try_into()
                        .unwrap_or(u64::MAX);
                    let alert = domain::alert::entity::Alert::wan_all_down(&down_names, now_ns);
                    let _ = probe_alert_tx
                        .send(application::alert_event::AlertEvent::System(Box::new(
                            alert,
                        )))
                        .await;
                    tracing::warn!(gateways = ?down_names, "multi-WAN all gateways down");
                } else if down_names.is_empty() {
                    was_all_down = false;
                }
            }
        });
        info!("multi-WAN health-probe loop started");
    }

    // ── Load-balancer backend health-probe loop ─────────────────────
    // Probe every enabled backend of every service that configures a
    // health check, and drive the LB engine's consecutive failure /
    // success counters. The engine drops a backend past its failure
    // threshold out of the balancing set and the map port mirrors the
    // flag into eBPF, so an unreachable backend stops receiving traffic
    // without an operator editing anything.
    //
    // The service list is read afresh on every tick, as for the WAN gateways:
    // a service created through the HTTP API carries a health check of its
    // own, and one removed must stop being probed.
    if config.loadbalancer.enabled {
        type LbBackendProbe = (String, std::net::IpAddr, u16);
        type LbProbeSpec = (
            String,
            domain::routing::entity::HealthCheck,
            Vec<LbBackendProbe>,
        );

        // Least-connections reads per-backend counts the data plane moves as
        // connections open and close. A connection the flow table forgot
        // before it closed would count forever; recounting from the table
        // puts each backend back to what it holds.
        let recount_lb = Arc::clone(lb_svc);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(LB_CONNECTION_RECOUNT);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                recount_lb.write().await.recount_connections();
            }
        });

        let probe_lb = Arc::clone(lb_svc);
        // Same reason as the WAN probe: a rootless agent cannot send an
        // echo, its warden does, out of whichever interface the route to
        // the backend picks.
        let warden_probe = warden_sock_from_env()
            .map(|sock| Arc::new(adapters::warden::icmp_probe::WardenIcmpProbe::new(sock)));
        tokio::spawn(async move {
            use domain::routing::entity::HealthCheckProto;
            use std::collections::HashMap;
            // One tick a second, with each service probed on the interval it
            // carries.
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut due: HashMap<String, tokio::time::Instant> = HashMap::new();
            loop {
                tick.tick().await;
                let probe_specs: Vec<LbProbeSpec> = {
                    let svc = probe_lb.read().await;
                    svc.services()
                        .into_iter()
                        .filter(|s| s.enabled)
                        .filter_map(|s| {
                            let hc = s.health_check.clone()?;
                            let backends: Vec<LbBackendProbe> = s
                                .backends
                                .iter()
                                .filter(|b| b.enabled)
                                .map(|b| (b.id.clone(), b.addr, b.port))
                                .collect();
                            (!backends.is_empty()).then(|| (s.id.to_string(), hc, backends))
                        })
                        .collect()
                };
                due.retain(|id, _| probe_specs.iter().any(|(spec_id, _, _)| spec_id == id));
                for (service_id, hc, backends) in &probe_specs {
                    let now = tokio::time::Instant::now();
                    let next = due.entry(service_id.clone()).or_insert(now);
                    if *next > now {
                        continue;
                    }
                    *next = now + Duration::from_secs(u64::from(hc.interval_secs).max(1));
                    let timeout = Duration::from_secs(u64::from(hc.timeout_secs).max(1));
                    for (backend_id, addr, port) in backends {
                        let ok = match hc.protocol {
                            // The health check carries no target of its
                            // own: each backend is probed on the address
                            // and port it serves on.
                            HealthCheckProto::Tcp { .. } => {
                                let target = std::net::SocketAddr::new(*addr, *port);
                                matches!(
                                    tokio::time::timeout(
                                        timeout,
                                        tokio::net::TcpStream::connect(target)
                                    )
                                    .await,
                                    Ok(Ok(_))
                                )
                            }
                            HealthCheckProto::Icmp => {
                                lb_backend_echo(
                                    warden_probe.as_ref(),
                                    *addr,
                                    timeout,
                                    service_id,
                                    backend_id,
                                )
                                .await
                            }
                        };

                        let threshold = if ok {
                            hc.recovery_threshold
                        } else {
                            hc.failure_threshold
                        };
                        let mut svc = probe_lb.write().await;
                        if let Err(e) =
                            svc.update_backend_health(service_id, backend_id, ok, threshold.max(1))
                        {
                            tracing::debug!(
                                service = %service_id,
                                backend = %backend_id,
                                "load balancer backend health update skipped: {e}"
                            );
                        }
                    }
                }
            }
        });
        info!("load balancer backend health-probe loop started");
    }
}

/// Validate a health-check probe target before passing it to `ping`.
///
/// The target is config/API-sourced and lands in a `Command` argument
/// array (no shell), so the only risk is argument injection - a value
/// beginning with `-` being parsed as a `ping` flag. We pair `--` at the
/// call site with this allow-list (valid IPv4/IPv6/hostname characters,
/// never leading `-`) for defense in depth.
/// Whether a name is one the kernel could carry on an interface.
///
/// The health probe binds to it, so an empty or malformed name leaves the
/// probe unbound rather than failing every gateway that carries one.
fn is_safe_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
}

fn is_safe_probe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 253 || target.starts_with('-') {
        return false;
    }
    target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Verify the kernel version is **>= 6.18**.
///
/// The 6.18 floor is mandatory - there is **no graceful fallback on
/// older kernels**. The agent relies on the following kernel features
/// across every eBPF program:
///
/// - `BPF_TOKEN_CREATE` + `BPF_F_TOKEN_FD` (6.9) - container-aware
///   least-privilege loading
/// - `bpf_task_get_cgroup1` kfunc (6.8) - cgroup1 inode enrichment
/// - `bpf_xdp_metadata_rx_vlan_tag` / `bpf_iter_css_task` kfuncs
///   (6.7 / 6.8)
/// - netfilter conntrack lookup / alloc / NAT delegation kfuncs
///   (5.18 / 6.0 / 6.1) consumed via `ebpf_helpers::kfuncs`
/// - dynptr skb / xdp slice helpers (6.4 / 6.5)
///
/// A kernel that fails this check **cannot** run the agent in a
/// degraded mode - the eBPF verifier rejects every program at load
/// time because the kfuncs are not present in `vmlinux` BTF. The
/// correct response is to upgrade the kernel, and the refusal names how
/// for the distribution the release string belongs to. `BPF_TOKEN_CREATE` -
/// the agent's only eBPF loading path - needs 6.9, and the floor is the
/// 6.18 long-term kernel, the first that verifies a signed BPF program.
fn check_kernel_version() -> anyhow::Result<()> {
    check_kernel_version_from(std::path::Path::new("/proc/sys/kernel/osrelease"))
}

fn check_kernel_version_from(path: &std::path::Path) -> anyhow::Result<()> {
    use adapters::ebpf::{MIN_KERNEL_MAJOR, MIN_KERNEL_MINOR, probe_kernel_features_from};

    // The version floor + parsing live in `adapters::ebpf::kernel_probe`,
    // the single source of truth.
    probe_kernel_features_from(path).map_err(|e| {
        let rendered = e.to_string();
        let (reason, _) = domain::error_code::split_link(&rendered);
        domain::error_code::CodedMessage::new(
            e.code(),
            format!(
                "eBPFsentinel refuses to start: {reason} The agent needs Linux \
                 {MIN_KERNEL_MAJOR}.{MIN_KERNEL_MINOR} or later and has no degraded mode below \
                 it; restart it once the host runs the new kernel."
            ),
        )
    })?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod ebpf_state_tests {
    use super::*;

    /// The ring-buffer readers and the DLP watcher own map handles taken out of
    /// the loaders, so detaching without stopping them leaves the descriptors
    /// open. A process that re-attaches - HA promotion, config reload - would
    /// then accumulate one set of map fds per generation.
    #[test]
    fn dropping_the_state_stops_the_tasks_it_spawned() {
        let state = EbpfState::new();
        let readers = state.readers.clone();

        assert!(!readers.is_cancelled());
        drop(state);
        assert!(readers.is_cancelled());
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod kernel_version_tests {
    use super::*;
    use std::io::Write;

    fn write_osrelease(dir: &tempfile::TempDir, contents: &str) -> std::path::PathBuf {
        let p = dir.path().join("osrelease");
        let mut f = std::fs::File::create(&p).expect("create osrelease stub");
        f.write_all(contents.as_bytes()).expect("write osrelease");
        p
    }

    #[test]
    fn accepts_kernel_6_18_exact() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "6.18.0-061800-generic\n");
        assert!(check_kernel_version_from(&p).is_ok());
    }

    #[test]
    fn accepts_kernel_6_19() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "6.19.0-5-generic\n");
        assert!(check_kernel_version_from(&p).is_ok());
    }

    #[test]
    fn accepts_kernel_7_0() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "7.0.0-experimental\n");
        assert!(check_kernel_version_from(&p).is_ok());
    }

    #[test]
    fn rejects_kernel_6_17_naming_running_required_and_the_way_up() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "6.17.0-14-generic\n");
        let err = check_kernel_version_from(&p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("kernel 6.17 is below the required minimum 6.18"));
        assert!(msg.contains("linux-generic-hwe-24.04"));
        assert!(msg.contains("no degraded mode"));
    }

    #[test]
    fn rejects_kernel_6_9() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "6.9.0-060900-generic\n");
        assert!(check_kernel_version_from(&p).is_err());
    }

    #[test]
    fn rejects_kernel_6_6() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "6.6.0\n");
        assert!(check_kernel_version_from(&p).is_err());
    }

    #[test]
    fn rejects_kernel_5_15() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "5.15.149-generic\n");
        assert!(check_kernel_version_from(&p).is_err());
    }

    #[test]
    fn rejects_missing_osrelease_path() {
        let bogus = std::path::Path::new("/nonexistent/kernel/osrelease");
        assert!(check_kernel_version_from(bogus).is_err());
    }

    #[test]
    fn rejects_malformed_content() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_osrelease(&tmp, "not-a-version\n");
        // parse yields (0, 0) → below minimum → Err
        assert!(check_kernel_version_from(&p).is_err());
    }

    #[test]
    fn probe_target_accepts_ip_and_hostname() {
        assert!(is_safe_probe_target("8.8.8.8"));
        assert!(is_safe_probe_target("2001:db8::1"));
        assert!(is_safe_probe_target("gw.internal.example.com"));
        assert!(is_safe_probe_target("router-1"));
    }

    #[test]
    fn probe_target_rejects_option_injection() {
        // A leading '-' would be parsed by ping as a flag.
        assert!(!is_safe_probe_target("-O"));
        assert!(!is_safe_probe_target("--flood"));
    }

    #[test]
    fn probe_target_rejects_shell_and_empty() {
        assert!(!is_safe_probe_target(""));
        assert!(!is_safe_probe_target("8.8.8.8; rm -rf /"));
        assert!(!is_safe_probe_target("$(whoami)"));
        assert!(!is_safe_probe_target("a b"));
        assert!(!is_safe_probe_target(&"a".repeat(254)));
    }

    #[test]
    fn probe_binds_to_a_real_interface_name_only() {
        assert!(is_safe_interface_name("eth0"));
        assert!(is_safe_interface_name("wan-1"));
        assert!(is_safe_interface_name("eth0.100"));
        assert!(is_safe_interface_name("br_lan"));
        // An empty name is the API default, meaning the agent's own path.
        assert!(!is_safe_interface_name(""));
        // Longer than IFNAMSIZ, so no interface could carry it.
        assert!(!is_safe_interface_name("aaaaaaaaaaaaaaaa"));
        assert!(!is_safe_interface_name("eth0; rm -rf /"));
        assert!(!is_safe_interface_name("eth 0"));
    }

    #[test]
    fn the_agents_files_are_named_by_absolute_path() {
        use domain::file_watch::OwnFileRole;
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let objects = root.join("objects");
        std::fs::create_dir(&objects).unwrap();
        std::fs::write(objects.join("tc-ids"), b"o").unwrap();
        std::fs::create_dir(objects.join("nested")).unwrap();
        std::fs::write(root.join("agent.yaml"), b"c").unwrap();
        std::fs::write(root.join("file_baselines.redb"), b"s").unwrap();
        let files = agent_files(
            &root.join("objects/../agent.yaml").to_string_lossy(),
            &objects.to_string_lossy(),
            &root.join("file_baselines.redb"),
        );
        let at = |p: &str| root.join(p).to_string_lossy().into_owned();
        assert_eq!(
            files.role(&at("agent.yaml")),
            Some(OwnFileRole::Configuration)
        );
        assert_eq!(
            files.role(&at("objects/tc-ids")),
            Some(OwnFileRole::Program)
        );
        assert_eq!(files.role(&at("objects/nested")), None);
        assert_eq!(
            files.role(&at("file_baselines.redb")),
            Some(OwnFileRole::BaselineStore)
        );
        assert!(
            files
                .paths()
                .any(|p| files.role(p) == Some(OwnFileRole::Binary))
        );
        assert_eq!(files.len(), 4);
    }
}

/// What the file watch starts with, for the agent and for a binary that does
/// not run the agent's own start-up path.
pub struct FileWatchStart<'a> {
    pub config: &'a AgentConfig,
    /// The configuration file the agent was started with, watched as one of
    /// its own files.
    pub config_path: &'a str,
    pub metrics: Arc<dyn MetricsPort>,
    pub alerts: tokio::sync::mpsc::Sender<application::alert_event::AlertEvent>,
    pub workloads: application::workload_resolver::WorkloadResolver,
    /// The host rules a file change feeds, with the process table naming
    /// the writer. Both live with the process table, so with the table off
    /// there is no rule set to feed.
    pub host_rules: Option<Arc<application::host_rule_service::HostRuleService>>,
    /// The mass encryption engine every change by a named writer counts
    /// toward, shared with the process table.
    pub ransom: Option<Arc<application::ransom_service::RansomService>>,
    pub processes: Option<Arc<application::process_table_service::ProcessTableService>>,
    pub cancel: CancellationToken,
}

/// What a running file watch hands back to whoever started it.
pub struct FileWatchHandle {
    /// The watched paths it follows, which the caller may replace.
    pub watched: Arc<application::file_watch_service::WatchedPathSet>,
    /// The baselines it keeps, readable while it runs.
    pub baselines: Arc<dyn ports::secondary::file_watch_port::FileBaselineStore>,
    /// The fleet's expected state, empty until the caller puts one in force.
    pub expected: Arc<application::file_watch_service::ExpectedBaselineSet>,
}

/// Start the file watch the configuration asks for, and hand back what the
/// caller may read or replace while it runs.
///
/// `None` when the watch is off, and when its baselines cannot be kept: a
/// watch that compares nothing is not opened.
pub fn start_file_watch(start: FileWatchStart<'_>) -> Option<FileWatchHandle> {
    use application::file_watch_service::{
        BaselinePolicy, ExpectedBaselineSet, FileRuleFeed, FileWatcher, OwnFileGuard,
        WatchedPathGuard, WatchedPathSet,
    };
    let config = start.config;
    if !config.file_watch.enabled {
        return None;
    }
    let baseline_path = Path::new(&config.audit.storage_path).with_file_name("file_baselines.redb");
    let store = match adapters::storage::redb_file_baseline_store::RedbFileBaselineStore::open(
        &baseline_path,
    ) {
        Ok(store) => store,
        Err(e) => {
            warn!(
                error = %e,
                path = %baseline_path.display(),
                "file baseline store unavailable, file watch not opened"
            );
            return None;
        }
    };
    let store: Arc<dyn ports::secondary::file_watch_port::FileBaselineStore> = Arc::new(store);
    let expected = Arc::new(ExpectedBaselineSet::new());
    let source = adapters::warden::file_watch::FileWatch::new(open_local_file_watch);
    let mut watcher = FileWatcher::new(
        Box::new(source),
        config.file_watch.filesystems.clone(),
        start.metrics,
        Arc::clone(&store),
        BaselinePolicy {
            max_hash_bytes: config.file_watch.max_hash_bytes,
            max_files: config.file_watch.max_baselines,
        },
    )
    .with_expected(Arc::clone(&expected));
    // The agent's own files are watched whatever the configuration names,
    // and a change another process makes to one is an alert.
    let ebpf_dir = resolve_ebpf_program_dir(config);
    let own = agent_files(start.config_path, &ebpf_dir, &baseline_path);
    info!(files = own.len(), "the agent's own files are watched");
    watcher = watcher.with_own_files(OwnFileGuard {
        files: own,
        own_pid: std::process::id(),
        alerts: start.alerts.clone(),
        workloads: start.workloads.clone(),
    });
    let watched = config.file_watch.watched_paths();
    info!(paths = watched.len(), "watched paths declared");
    let set = Arc::new(WatchedPathSet::new(watched));
    watcher = watcher.with_watched_paths(WatchedPathGuard {
        set: Arc::clone(&set),
        own_pid: std::process::id(),
        alerts: start.alerts,
        workloads: start.workloads,
    });
    let canaries = &config.file_watch.canaries;
    if canaries.enabled {
        let paths = canaries.paths();
        info!(
            canaries = paths.len(),
            exempt = canaries.exempt.len(),
            "canary files are planted"
        );
        watcher = watcher.with_canaries(application::file_watch_service::CanaryWatch {
            paths,
            exempt: canaries.exempt.clone(),
        });
    }
    if let Some(rules) = start.host_rules {
        let proc_root = resolver_proc_path(&config.container.resolver.proc_path, &host_proc_root());
        watcher = watcher.with_rules(FileRuleFeed {
            rules,
            processes: start.processes,
            roots: Some(Arc::new(adapters::container::ProcRootReader::new(
                &proc_root,
            ))),
            ransom: start.ransom,
        });
    }
    info!(
        source = watcher.source(),
        filesystems = config.file_watch.filesystems.len(),
        baselines = %baseline_path.display(),
        "file watch running"
    );
    let cancel = start.cancel;
    tokio::task::spawn_blocking(move || watcher.run_blocking(&cancel));
    Some(FileWatchHandle {
        watched: set,
        baselines: store,
        expected,
    })
}

/// The agent's own files, each by its absolute path: the executable, the
/// configuration, every eBPF object in `ebpf_dir` and the baseline store. A
/// path that cannot be resolved is left out rather than watched under a
/// name no change will ever carry.
fn agent_files(
    config_path: &str,
    ebpf_dir: &str,
    baseline_path: &Path,
) -> domain::file_watch::OwnFiles {
    use domain::file_watch::OwnFileRole;
    let absolute = |path: &Path| {
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    };
    let mut files = domain::file_watch::OwnFiles::new();
    if let Some(exe) = std::env::current_exe().ok().as_deref().and_then(absolute) {
        files.add(exe, OwnFileRole::Binary);
    }
    if let Some(config) = absolute(Path::new(config_path)) {
        files.add(config, OwnFileRole::Configuration);
    }
    if let Ok(entries) = std::fs::read_dir(ebpf_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file())
                && let Some(object) = absolute(&entry.path())
            {
                files.add(object, OwnFileRole::Program);
            }
        }
    }
    if let Some(store) = absolute(baseline_path) {
        files.add(store, OwnFileRole::BaselineStore);
    }
    files
}

/// Resolve the directory containing compiled eBPF program binaries.
///
/// Precedence: `EBPF_PROGRAM_DIR` env var > `agent.ebpf_program_dir` config
/// > the installed directories, in the order [`installed_program_dir`] states
/// > dev fallback (`target/bpfel-unknown-none/release`).
pub fn resolve_ebpf_program_dir(config: &AgentConfig) -> String {
    // 1. Env var (highest priority, set in Dockerfile / systemd unit)
    if let Ok(dir) = std::env::var("EBPF_PROGRAM_DIR") {
        return dir;
    }
    // Legacy single-file env var: derive directory from it
    if let Ok(path) = std::env::var("EBPF_PROGRAM_PATH")
        && let Some(parent) = Path::new(&path).parent()
    {
        return parent.to_string_lossy().into_owned();
    }
    // 2. Config file
    if let Some(ref dir) = config.agent.ebpf_program_dir {
        return dir.clone();
    }
    // 3. Whichever install form put the objects on this host, dev path last
    installed_program_dir(&|dir| Path::new(dir).is_dir()).to_string()
}

/// Pick the first installed object directory that exists on this host.
///
/// Two install forms put the objects in two places, and a host can carry
/// both: the tarball's `install.sh` writes `/usr/local/lib/ebpfsentinel`,
/// while a `.deb` or an `.rpm` may not write under `/usr/local` at all and
/// uses `/usr/lib/ebpfsentinel`. The tarball comes first because it is the
/// one an administrator put there by hand, so a manual install placed beside
/// a package is the one that wins rather than the one silently ignored.
fn installed_program_dir(exists: &dyn Fn(&str) -> bool) -> &'static str {
    use infrastructure::constants::{
        DEFAULT_EBPF_PROGRAM_DIR, DEFAULT_EBPF_PROGRAM_DIR_DEV, DEFAULT_EBPF_PROGRAM_DIR_PACKAGE,
    };

    [DEFAULT_EBPF_PROGRAM_DIR, DEFAULT_EBPF_PROGRAM_DIR_PACKAGE]
        .into_iter()
        .find(|dir| exists(dir))
        .unwrap_or(DEFAULT_EBPF_PROGRAM_DIR_DEV)
}

#[cfg(test)]
mod program_dir_tests {
    use super::installed_program_dir;
    use infrastructure::constants::{
        DEFAULT_EBPF_PROGRAM_DIR, DEFAULT_EBPF_PROGRAM_DIR_DEV, DEFAULT_EBPF_PROGRAM_DIR_PACKAGE,
    };

    #[test]
    fn a_manual_install_is_preferred_to_a_package() {
        let both = |_: &str| true;

        assert_eq!(installed_program_dir(&both), DEFAULT_EBPF_PROGRAM_DIR);
    }

    #[test]
    fn a_package_only_host_finds_the_objects_the_package_installed() {
        let package_only = |dir: &str| dir == DEFAULT_EBPF_PROGRAM_DIR_PACKAGE;

        assert_eq!(
            installed_program_dir(&package_only),
            DEFAULT_EBPF_PROGRAM_DIR_PACKAGE
        );
    }

    #[test]
    fn a_working_tree_with_no_install_falls_back_to_the_build_output() {
        let nothing_installed = |_: &str| false;

        assert_eq!(
            installed_program_dir(&nothing_installed),
            DEFAULT_EBPF_PROGRAM_DIR_DEV
        );
    }
}

/// Read a single eBPF program binary from the program directory.
///
/// The helper gate sits here because every loader funnels through this one
/// function with the object's name, so a single check covers all of them.
pub fn read_ebpf_program(dir: &str, name: &str) -> anyhow::Result<Vec<u8>> {
    check_required_helpers(name)?;
    let path = Path::new(dir).join(name);
    let bytes = std::fs::read(&path).map_err(|e| {
        adapters::ebpf::load_failure::Coded::object_unreadable(format!(
            "failed to read eBPF program '{}': {e}",
            path.display()
        ))
    })?;
    adapters::ebpf::load_measure::name_object(name, &bytes);
    Ok(bytes)
}

/// Refuse an object whose kernel-side helpers the probe reported missing.
///
/// Silent when the probe never ran. `NotProbed` means "unknown", and turning
/// an unknown into a refusal would keep the agent off kernels that load every
/// program perfectly well - which is every host on the token-only path, since
/// the probe needs a capability that path does not hold.
fn check_required_helpers(name: &str) -> anyhow::Result<()> {
    let Some(report) = adapters::ebpf::cached_kernel_helpers() else {
        return Ok(());
    };
    let gaps: Vec<String> = report.gaps_for(name).map(ToString::to_string).collect();
    if gaps.is_empty() {
        return Ok(());
    }
    Err(adapters::ebpf::load_failure::Coded::helper_missing(format!(
        "{}. Loading it would be rejected by the verifier with an opaque 'invalid func' error, \
         so it is refused up front. Upgrade the host kernel, or disable the feature that needs \
         this program.",
        gaps.join("; ")
    ))
    .into())
}

// ── Per-program load functions ───────────────────────────────────────

/// Load the XDP firewall program: attach XDP, populate rules, create event reader.
/// Per-zone passed/dropped counter readers. `None` when the maps are absent.
/// The zone names that label them are derived from the zone service at read
/// time, so a zone added after startup is labelled correctly.
pub type ZoneMetricsSource = (MetricsReader, MetricsReader);

/// Everything `try_load_xdp_firewall` hands back: the loader, the map
/// manager the firewall service writes through, the firewall counter reader,
/// the event reader, the zone map manager the zone service programs through,
/// and the per-zone counter readers.
pub type XdpFirewallLoad = (
    EbpfLoader,
    FirewallMapManager,
    Option<MetricsReader>,
    EventReader,
    Option<ZoneMapManager>,
    Option<ZoneMetricsSource>,
);

/// The datapath byte for the configured catch-all policy.
///
/// Read by the loader that writes it into the map and by the runtime that tells
/// the firewall service what to restore after a deny-all posture is lifted, so
/// the two cannot disagree about what "configured" means.
pub fn firewall_policy_byte(policy: infrastructure::config::DefaultPolicy) -> u8 {
    use ebpf_common::firewall::{DEFAULT_POLICY_DROP, DEFAULT_POLICY_PASS};
    use infrastructure::config::DefaultPolicy;

    match policy {
        DefaultPolicy::Drop => DEFAULT_POLICY_DROP,
        DefaultPolicy::Pass => DEFAULT_POLICY_PASS,
    }
}

/// The group bit each monitored interface carries in the kernel, for the
/// firewall service to narrow an interface-scoped rule with. It is read from
/// the same two tables the `INTERFACE_GROUPS` maps are written from, so the
/// bit a rule is installed with is the bit its interface was given.
pub fn firewall_interface_scope(config: &AgentConfig) -> InterfaceScopeBits {
    InterfaceScopeBits {
        bits: config.interface_scope_bits(),
        membership: config.kernel_interface_membership(),
    }
}

/// The anti-lockout settings `firewall.anti_lockout` configures, with the
/// agent's own REST and gRPC ports always among the ports kept open: an
/// agent moved off the default ports must not be able to lock its own API
/// out because the list was not edited to follow it.
pub fn firewall_anti_lockout(config: &AgentConfig) -> AntiLockoutSettings {
    let anti_lockout = &config.firewall.anti_lockout;
    let mut ports = anti_lockout.ports.clone();
    for port in [config.agent.http_port, config.agent.grpc_port] {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    AntiLockoutSettings {
        enabled: anti_lockout.enabled,
        interfaces: anti_lockout.interfaces.clone(),
        ports,
    }
}

pub fn try_load_xdp_firewall(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<XdpFirewallLoad> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-firewall")?;
    let mut loader = EbpfLoader::load_with_pin_path_dev_bound(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        metadata_dev_bound_ifindex(config),
    )?;

    let xdp_flags = adapters::ebpf::xdp_mode_to_flags(config.agent.xdp_mode);
    for iface in &config.agent.interfaces {
        loader.attach_xdp(iface, xdp_flags)?;
    }

    let mut map_manager = FirewallMapManager::new(loader.ebpf_mut())?;

    // Push nf_conn BTF offsets to xdp-firewall so it can read kernel
    // CT status via bpf_probe_read_kernel (replaces CT_TABLE shadow).
    if let Ok(offsets) = resolve_nf_conn_offsets()
        && let Err(e) =
            adapters::ebpf::conntrack_map_manager::push_nf_conn_offsets(loader.ebpf_mut(), offsets)
    {
        warn!("xdp-firewall: nf_conn offset push failed: {e}");
    }

    map_manager.set_default_policy(firewall_policy_byte(config.firewall.default_policy))?;

    map_manager.set_source_limits(source_limits_enforced(config));
    // Started whatever the configuration says now: a ceiling added by a later
    // reload counts from its first packet, and a pass with no hold is cheap.
    spawn_connection_limit_reconciler(loader.ebpf_mut(), config);

    // The rule arrays are written by the firewall service when it is handed
    // this manager, not here: a rule is only what the kernel should see once
    // its aliases are resolved and its interface scope is turned into a group
    // bit, and writing the configured rules raw would install an alias rule
    // unrestricted and an interface-scoped rule on every interface.

    let mut zone_metrics_readers: Option<ZoneMetricsSource> = None;
    let mut zone_map_manager: Option<ZoneMapManager> = None;

    // Hand the zone maps to a manager rather than writing them here: the zone
    // service reprograms them on every reload and API change, which a
    // one-shot population at startup could not do.
    if config.zones.enabled {
        match ZoneMapManager::new(loader.ebpf_mut()) {
            Ok(mgr) => zone_map_manager = Some(mgr),
            Err(e) => warn!("zone maps unavailable, zoning will not be enforced: {e}"),
        }

        // Mirror the datapath's per-zone counters into Prometheus.
        match (
            MetricsReader::new(loader.ebpf_mut(), "ZONE_METRICS_PASSED"),
            MetricsReader::new(loader.ebpf_mut(), "ZONE_METRICS_DROPPED"),
        ) {
            (Ok(passed), Ok(dropped)) => {
                zone_metrics_readers = Some((passed, dropped));
            }
            _ => {
                tracing::debug!("zone counter maps unavailable, per-zone metrics not exported");
            }
        }
    }

    if zone_map_manager.is_none() {
        // Nothing will ever assign an interface to a zone on this run, either
        // because zoning is off or because the maps could not be taken, so the
        // datapath reaches the same verdict without reading them.
        adapters::ebpf::feature_gates::publish(adapters::ebpf::FirewallFeature::Zones, true);
    }

    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "FIREWALL_METRICS").ok();

    let reader = EventReader::new(loader.ebpf_mut())?;

    Ok((
        loader,
        map_manager,
        metrics_rdr,
        reader,
        zone_map_manager,
        zone_metrics_readers,
    ))
}

/// Whether the per-source connection ceilings are in force: configured, and
/// conntrack on to tell a flow's first packet from the rest. Warns when they
/// are configured with conntrack off, since nothing then enforces them.
pub fn source_limits_enforced(config: &AgentConfig) -> bool {
    let configured = source_limits_configured(config);
    if configured && !config.conntrack.enabled {
        warn!(
            max_src_states = config.conntrack.max_src_states,
            max_src_conn_rate = config.conntrack.max_src_conn_rate,
            "per-source connection ceilings are configured with conntrack.enabled: false, \
             nothing enforces them"
        );
    }
    config.conntrack.enabled && configured
}

fn source_limits_configured(config: &AgentConfig) -> bool {
    config.conntrack.max_src_states > 0 || config.conntrack.max_src_conn_rate > 0
}

/// Keep the connection ceilings counting open connections: the datapath
/// counts a flow when it admits one and never sees one end, so without this a
/// source or a rule that reached its ceiling once stays refused.
///
/// One reconciler runs per agent: this one replaces the reconciler of any
/// earlier xdp-firewall load, whose pinned tables are the same.
fn spawn_connection_limit_reconciler(
    ebpf: &mut dyn adapters::ebpf::map_store::MapStore,
    config: &AgentConfig,
) {
    use adapters::ebpf::connection_limits::{
        ConnectionLimitMaps, start_connection_limit_reconciler,
    };

    if !adapters::netfilter::conntrack::is_conntrack_readable() {
        if source_limits_configured(config) || config.firewall.caps_connections() {
            warn!(
                "connection ceilings configured but the kernel conntrack table is unreadable: \
                 a connection counted against a ceiling is never released"
            );
        } else {
            info!(
                "kernel conntrack table unreadable: a connection ceiling added later by a \
                 reload would never release what it counts"
            );
        }
        return;
    }
    let Some(maps) = ConnectionLimitMaps::take(ebpf) else {
        warn!("xdp-firewall object carries no connection hold table, ceilings are not released");
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        warn!("no runtime to reconcile connection ceilings on, ceilings are not released");
        return;
    };
    let rate_window =
        std::time::Duration::from_secs(u64::from(config.conntrack.conn_rate_window_secs));
    start_connection_limit_reconciler(
        &runtime,
        maps,
        Box::new(adapters::netfilter::conntrack::ProcNetfilterConntrackPort::new()),
        rate_window,
    );
    info!("connection ceiling reconciler started");
}

/// Load the xdp-firewall-reject program and wire it as a tail-call target.
///
/// The reject program is loaded with the same pin path so that `PKT_CTX` and
/// `FIREWALL_METRICS` maps are shared with xdp-firewall. It is loaded but NOT
/// attached to any interface - it is invoked only via tail-call from
/// xdp-firewall (`ProgramArray` slot 1).
pub fn try_load_xdp_firewall_reject(
    ebpf_dir: &str,
    fw_loader: &mut EbpfLoader,
) -> anyhow::Result<EbpfLoader> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-firewall-reject")?;
    // Raw load so this tail-call target matches the kfunc-raw-loaded
    // xdp-firewall owner of XDP_PROG_ARRAY (see `load_xdp_raw_with_pin_path`).
    let mut reject_loader = EbpfLoader::load_xdp_raw_with_pin_path(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
    )?;

    // Load the XDP program (verifier check) but don't attach to an interface.
    reject_loader.load_xdp_program("xdp_firewall_reject")?;

    // Wire into firewall's ProgramArray at slot 1.
    let reject_fd = reject_loader.program_raw_fd("xdp_firewall_reject")?;
    fw_loader.set_tail_call_raw("XDP_PROG_ARRAY", 1, reject_fd)?;

    Ok(reject_loader)
}

/// Load result for xdp-ratelimit: loader, map manager, LPM manager, metrics
/// readers, event reader, anti-DDoS guard maps.
pub type XdpRatelimitResult = (
    EbpfLoader,
    Option<RateLimitMapManager>,
    Option<RateLimitLpmManager>,
    Vec<MetricsReader>,
    EventReader,
    DdosGuards,
);

/// Load the xdp-ratelimit-syncookie program and wire it as a tail-call target.
///
/// Shared maps: `SYNCOOKIE_CTX`, `DDOS_METRICS`.
/// Loaded but NOT attached - invoked via tail-call from xdp-ratelimit (`RL_PROG_ARRAY` slot 0).
pub fn try_load_xdp_ratelimit_syncookie(
    ebpf_dir: &str,
    rl_loader: &mut EbpfLoader,
) -> anyhow::Result<EbpfLoader> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-ratelimit-syncookie")?;
    // Raw load so this kfunc-free tail-call target matches the kfunc-loaded
    // (outside-aya) xdp-ratelimit owner of RL_PROG_ARRAY, exactly as the reject
    // target matches the firewall owner of XDP_PROG_ARRAY.
    let mut sc_loader = EbpfLoader::load_xdp_raw_with_pin_path(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
    )?;
    sc_loader.load_xdp_program("xdp_ratelimit_syncookie")?;
    let sc_fd = sc_loader.program_raw_fd("xdp_ratelimit_syncookie")?;
    rl_loader.set_tail_call_raw("RL_PROG_ARRAY", 0, sc_fd)?;
    Ok(sc_loader)
}

pub fn try_load_xdp_ratelimit(
    ebpf_dir: &str,
    config: &AgentConfig,
    firewall_active: bool,
) -> anyhow::Result<XdpRatelimitResult> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-ratelimit")?;
    // A tail-call target must match its caller's device-bound state. When the
    // firewall is active it owns XDP_PROG_ARRAY and is loaded raw (non
    // device-bound, since the non-kfunc reject/syncookie chain cannot be
    // device-bound), so a device-bound ratelimit fd is rejected with EINVAL
    // when wired into slot 0 - leaving the firewall→ratelimit hop dead and
    // every DDoS/syncookie check unreachable. Neutralize the dev-bind in the
    // chained form (mirrors `try_load_xdp_loadbalancer`); only device-bind in
    // standalone mode where ratelimit attaches to the interface directly.
    let dev_bound = if firewall_active {
        None
    } else {
        metadata_dev_bound_ifindex(config)
    };
    let mut loader = EbpfLoader::load_with_pin_path_dev_bound(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        dev_bound,
    )?;

    if firewall_active {
        // Firewall is active: load the program (verifier check) but do NOT
        // attach to any interface. The firewall tail-calls into ratelimit
        // via XDP_PROG_ARRAY slot 0.
        loader.load_xdp_program("xdp_ratelimit")?;
        info!("xdp-ratelimit loaded as tail-call target (firewall active)");
    } else {
        // Standalone mode: attach directly to the interface.
        let xdp_flags = adapters::ebpf::xdp_mode_to_flags(config.agent.xdp_mode);
        for iface in &config.agent.interfaces {
            loader.attach_xdp_program("xdp_ratelimit", iface, xdp_flags)?;
        }
    }

    let rl_mgr_opt = match RateLimitMapManager::new(loader.ebpf_mut()) {
        Ok(mut rl_mgr) => {
            let policies = config.ratelimit_policies()?;
            let default_algo = parse_algorithm_byte(&config.ratelimit.default_algorithm);
            rl_mgr.load_policies(
                &policies,
                config.ratelimit.default_rate,
                config.ratelimit.default_burst,
                default_algo,
            )?;
            Some(rl_mgr)
        }
        Err(e) => {
            warn!("RATELIMIT_CONFIG map not available: {e}");
            None
        }
    };

    let rl_lpm_opt = match RateLimitLpmManager::new(loader.ebpf_mut()) {
        Ok(lpm_mgr) => Some(lpm_mgr),
        Err(e) => {
            warn!("rate limit LPM maps not available: {e}");
            None
        }
    };

    // SYN cookies are now issued and validated by the kernel
    // `bpf_tcp_raw_*_syncookie` helpers, so there is no userspace secret to
    // seed - the kernel keeps its own cookie key.

    // Arm the xdp-ratelimit DDoS protections gated by zeroed config maps.
    // Without these writes the eBPF reads `enabled == 0` and each
    // protection is a silent no-op; the guards are kept so a reload can
    // rewrite them.
    let mut guards = DdosGuards::take(&mut loader);
    guards.write(config);

    let mut rdrs = Vec::new();
    if let Ok(r) = MetricsReader::new(loader.ebpf_mut(), "RATELIMIT_METRICS") {
        rdrs.push(r);
    }
    if let Ok(r) = MetricsReader::new(loader.ebpf_mut(), "DDOS_METRICS") {
        rdrs.push(r);
    }

    let reader = EventReader::new(loader.ebpf_mut())?;

    Ok((loader, rl_mgr_opt, rl_lpm_opt, rdrs, reader, guards))
}

/// IDS program load result: loader, IDS map manager, L7 ports manager,
/// metrics readers, the reader of the alert ring, and the reader of the
/// capture ring (L7 payloads and whole packets), each to be run on its own
/// task so a flood of captures never holds up an alert.
pub type TcIdsResult = (
    EbpfLoader,
    Option<IdsMapManager>,
    Option<L7PortsManager>,
    Vec<MetricsReader>,
    EventReader,
    EventReader,
);

/// Load the TC IDS program: attach TC ingress, set up maps, create event reader.
pub fn try_load_tc_ids(ebpf_dir: &str, config: &AgentConfig) -> anyhow::Result<TcIdsResult> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-ids")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(&mut loader, "tc_ids", iface, config.agent.attach_mode)?;
    }

    // Also attach tc-ids on egress so locally-originated (e.g. container
    // outbound) traffic is seen with the originating socket's cgroup available
    // via `bpf_skb_cgroup_id` - the ingress softirq path cannot recover it.
    // This is needed for container attribution, so it fires whenever the
    // container resolver is on; `inspect_egress` keeps it available even when
    // attribution is off. L7 filtering needs it too: a refused connection's
    // reply leaves a serving host through egress. NOTE: an egress-attached
    // tc-ids also enforces IDS verdicts on outbound traffic, not only ingress.
    if config.ids_on_egress() {
        for iface in &config.agent.interfaces {
            if let Err(e) = loader.attach_tc_egress("tc_ids", iface) {
                warn!("tc-ids egress attach on '{iface}' failed: {e}");
            }
        }
    }

    // IDS map manager (best-effort: non-fatal if maps not present)
    let ids_mgr_opt = match IdsMapManager::new(loader.ebpf_mut()) {
        Ok(ids_mgr) => {
            info!("tc-ids IDS_PATTERNS map initialized");
            Some(ids_mgr)
        }
        Err(e) => {
            warn!("IDS_PATTERNS map not available: {e}");
            None
        }
    };
    let l7_mgr_opt = match L7PortsManager::new(loader.ebpf_mut()) {
        Ok(mut l7_mgr) => {
            let ports = config.l7_ports();
            if let Err(e) = l7_mgr.set_ports(&ports) {
                warn!("failed to set L7 ports: {e}");
            }
            Some(l7_mgr)
        }
        Err(e) => {
            warn!("L7_PORTS map not available: {e}");
            None
        }
    };
    // The program's counters, and what it decided on a request's first
    // segment.
    let ids_metrics_rdr: Vec<MetricsReader> = [
        MetricsReader::new(loader.ebpf_mut(), "IDS_METRICS").ok(),
        MetricsReader::new(loader.ebpf_mut(), "L7_EDGE_STATS").ok(),
    ]
    .into_iter()
    .flatten()
    .collect();

    let reader = EventReader::new(loader.ebpf_mut())?;
    let capture_reader =
        EventReader::from_map(loader.ebpf_mut(), adapters::ebpf::CAPTURE_EVENTS_MAP)?;

    Ok((
        loader,
        ids_mgr_opt,
        l7_mgr_opt,
        ids_metrics_rdr,
        reader,
        capture_reader,
    ))
}

/// Load the TC threat intel program: attach TC ingress, set up maps, create event reader.
/// Threat intel program load result.
pub type TcThreatIntelResult = (
    EbpfLoader,
    Option<ThreatIntelMapManager>,
    Option<ConfigFlagsManager>,
    Option<MetricsReader>,
    EventReader,
);

pub fn try_load_tc_threatintel(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<TcThreatIntelResult> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-threatintel")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(
            &mut loader,
            "tc_threatintel",
            iface,
            config.agent.attach_mode,
        )?;
    }

    let ti_mgr_opt = match ThreatIntelMapManager::new(loader.ebpf_mut()) {
        Ok(ti_mgr) => {
            info!("tc-threatintel maps initialized");
            Some(ti_mgr)
        }
        Err(e) => {
            warn!("threat intel tables not available: {e}");
            None
        }
    };
    let cfg_mgr_opt = match ConfigFlagsManager::new(loader.ebpf_mut()) {
        Ok(mut cfg_mgr) => {
            let flags = build_config_flags(config);
            if let Err(e) = cfg_mgr.set_flags(&flags) {
                warn!("failed to set CONFIG_FLAGS: {e}");
            }
            Some(cfg_mgr)
        }
        Err(e) => {
            warn!("CONFIG_FLAGS map not available in tc-threatintel: {e}");
            None
        }
    };

    let ti_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "THREATINTEL_METRICS").ok();

    let reader = EventReader::new(loader.ebpf_mut())?;

    Ok((loader, ti_mgr_opt, cfg_mgr_opt, ti_metrics_rdr, reader))
}

/// Load the TC DNS program: attach it on both sides of every interface,
/// create the DNS event reader.
///
/// The ingress side reads the answers, the egress side sees the node's own
/// queries leave. Once both stand on every interface, the program is told to
/// flag only the responses that answer a query it saw; until then, or when
/// an egress attach is refused, every response is taken as one, since an
/// answer whose query could not be seen must not be lost.
pub fn try_load_tc_dns(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(EbpfLoader, Option<MetricsReader>, DnsEventReader)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-dns")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(&mut loader, "tc_dns", iface, config.agent.attach_mode)?;
    }
    let mut queries_seen = true;
    for iface in &config.agent.interfaces {
        if let Err(e) =
            attach_tc_egress_auto(&mut loader, "tc_dns", iface, config.agent.attach_mode)
        {
            warn!(
                iface, error = %e,
                "tc-dns not attached on egress: the node's queries go unseen, every DNS response is taken as answering one"
            );
            queries_seen = false;
        }
    }
    if queries_seen {
        adapters::ebpf::dns_event_reader::require_seen_queries(loader.ebpf_mut())?;
    }

    let dns_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "DNS_METRICS").ok();

    let reader = DnsEventReader::new(loader.ebpf_mut())?;

    Ok((loader, dns_metrics_rdr, reader))
}

/// What loading the socket-attribution object hands back: the loader keeping
/// the programs alive, the counters, the reader over the two tables, the
/// attacher holding the links, and what can be said about the attach.
pub type LoadedAttribution = (
    EbpfLoader,
    Option<MetricsReader>,
    Option<adapters::ebpf::EbpfSocketIdentityReader>,
    adapters::ebpf::AttributionAttacher,
    adapters::ebpf::AttributionStatus,
);

/// Load the socket-attribution object and attach its hooks to the cgroup.
///
/// Returns the loader, the attacher holding the links, and what can be said
/// about the result. A kernel that refuses the attach comes back as a status
/// carrying the reason rather than as an error: the agent runs on without a
/// workload block, which is a degradation and not a failure.
pub fn try_load_cgroup_attribution(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<LoadedAttribution> {
    let program_bytes = read_ebpf_program(ebpf_dir, "cgroup-attribution")?;
    // The join hook is loaded optionally: a kernel that refuses it still
    // takes the six hooks that name the socket, and the status says what the
    // refusal costs instead of the object failing whole.
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        DLP_PIN_PATH,
        &[adapters::ebpf::ATTRIBUTION_JOIN_HOOK],
    )?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "cgroup-attribution",
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "ATTRIBUTION_METRICS").ok();
    // The two tables leave the loader the way the counters do: the kernel
    // maps stay linked into the programs, so taking the userspace handles out
    // costs the hooks nothing and gives the reader something that outlives
    // the builder.
    let socket_reader = match adapters::ebpf::EbpfSocketIdentityReader::new(loader.ebpf_mut()) {
        Ok(reader) => Some(reader),
        Err(e) => {
            warn!("socket attribution tables unreadable, flows stay unattributed: {e}");
            None
        }
    };

    // Rootless posture: the agent dropped the capability the cgroup attach
    // needs, and the hierarchy it can see is not the host's, so the warden
    // resolves the path and creates the link.
    let mut attacher = adapters::ebpf::AttributionAttacher::new();
    if let Some(sock) = warden_sock_from_env() {
        attacher = attacher.with_warden_socket(sock);
    }
    let status = attacher.attach_all(&loader, &config.attribution.cgroup_root);
    Ok((loader, metrics_rdr, socket_reader, attacher, status))
}

/// Arm quarantining a workload off the workload firewall's own object, when
/// the configuration turns it on, and publish what the status route reads.
///
/// Turned off, the two maps are left in the object: an unused map costs its
/// own size and nothing else, and a manager nobody holds cannot arm anything.
/// Returns the service, and the counters to poll beside the object's own.
/// The sweep of lapsed quarantines runs until `cancel`.
pub fn arm_quarantine(
    loader: &mut EbpfLoader,
    config: &AgentConfig,
    audit: Option<Arc<dyn AuditStore>>,
    workloads: &application::workload_resolver::WorkloadResolver,
    cancel: &tokio_util::sync::CancellationToken,
) -> (
    Option<Arc<application::quarantine_service::QuarantineService>>,
    Option<MetricsReader>,
) {
    if !config.response.quarantine.enabled {
        adapters::ebpf::quarantine_map_manager::publish_status(adapters::ebpf::QuarantineStatus {
            reason: Some("quarantining a workload is off in the configuration".to_string()),
            ..adapters::ebpf::QuarantineStatus::default()
        });
        return (None, None);
    }
    let maps = match adapters::ebpf::QuarantineMapManager::new(loader.ebpf_mut()) {
        Ok(mut maps) => {
            // Not tearing flows down is a promise the packet hooks keep as
            // well: they would otherwise drop what conntrack was told to spare.
            maps.hold_existing_flows(!config.response.quarantine.tear_down_flows);
            maps
        }
        Err(e) => {
            // The rules still work: the object attached, and only the maps
            // this capability needs are absent. A rule asking for a
            // quarantine is then refused by a service nobody built.
            adapters::ebpf::quarantine_map_manager::publish_status(
                adapters::ebpf::QuarantineStatus {
                    reason: Some(format!(
                        "the workload firewall object carries no quarantine map: {e}"
                    )),
                    ..adapters::ebpf::QuarantineStatus::default()
                },
            );
            warn!("quarantine unavailable, its maps were not acquired: {e}");
            return (None, None);
        }
    };
    let metrics = MetricsReader::new(loader.ebpf_mut(), "QUARANTINE_METRICS").ok();
    let quarantine = &config.response.quarantine;
    let root = &config.attribution.cgroup_root;
    let guard = domain::response::quarantine::CgroupQuarantineGuard::new(
        adapters::container::self_cgroup_id(root).unwrap_or(0),
        adapters::container::root_cgroup_id(root).unwrap_or(0),
        &quarantine.protected_paths,
        &quarantine.protected_ids,
    );
    let settings = application::quarantine_service::QuarantineSettings {
        window: Duration::from_secs(quarantine.window_secs),
        max_window: Duration::from_secs(quarantine.max_window_secs),
        max_flows_scanned: quarantine.max_flows_scanned,
    };
    let mut svc = application::quarantine_service::QuarantineService::new(
        Arc::new(tokio::sync::Mutex::new(maps))
            as Arc<
                tokio::sync::Mutex<dyn ports::secondary::quarantine_map_port::QuarantineMapPort>,
            >,
        Arc::new(adapters::container::CgroupfsResolver::new(root.clone())),
        guard,
        settings,
    );
    if let Some(store) = audit {
        svc = svc.with_audit(store);
    }
    if quarantine.tear_down_flows {
        // One port for both halves: the table a teardown reads and the
        // delete it then issues are the same netfilter view, so a row that
        // was there to read is a row this can name.
        let nf = Arc::new(adapters::netfilter::conntrack::ProcNetfilterConntrackPort::new());
        svc = svc.with_flow_teardown(
            Arc::clone(&nf) as Arc<dyn ports::secondary::conntrack_map_port::ConnTrackMapPort>,
            nf as Arc<dyn ports::secondary::conntrack_kill_port::ConnTrackKillPort>,
            workloads.clone(),
        );
    }
    let svc = Arc::new(svc);

    // The kernel stops refusing at the deadline it was given whether or not
    // this runs, so the sweep is what keeps the map from filling and what
    // makes a listed quarantine a live one.
    let sweeper = Arc::clone(&svc);
    let sweep_cancel = cancel.clone();
    let sweep_interval = Duration::from_secs(quarantine.sweep_interval_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sweep_interval);
        loop {
            tokio::select! {
                () = sweep_cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            if let Err(e) = sweeper.sweep_expired("expiry").await {
                warn!("lapsed quarantines not swept: {e}");
            }
        }
    });

    let tears_down = svc.tears_flows_down();
    adapters::ebpf::quarantine_map_manager::publish_status(adapters::ebpf::QuarantineStatus {
        armed: true,
        reason: None,
        window_ms: quarantine.window_secs.saturating_mul(1_000),
        tears_down_flows: tears_down,
        protected: svc.protected_count(),
    });
    warn!(
        window_secs = quarantine.window_secs,
        tear_down_flows = tears_down,
        "quarantining a workload is armed: a matching rule can cut a running workload off the network"
    );
    (Some(svc), metrics)
}

/// Whether nothing needs the workload firewall's hooks attached at start.
///
/// The object is loaded either way. When nothing needs it the hooks are kept
/// unattached, and the first workload rule a reload brings attaches them, so
/// a rule added to a running agent is enforced without a restart and a host
/// with no rule runs no program on its sockets. A quarantine,
/// `NetworkPolicy` and a container's labels are policy without a line in the
/// rule list and attach at start, and so does a learning window on a node
/// whose Docker bridges are read, since it ends in a bridge's segmentation
/// written into this file.
pub fn workload_firewall_idle(
    config: &AgentConfig,
    policy: &domain::firewall::workload::WorkloadPolicy,
) -> bool {
    policy.is_empty()
        && !config.response.quarantine.enabled
        && config.container.kubernetes.network_policy.mode
            == infrastructure::config::NetworkPolicyMode::Off
        && !config.container.docker.label_policy
        && !(config.learning.enabled && config.container.docker.enabled)
}

/// The status an agent whose idle object did not load reports, saying why a
/// rule reloaded since start is refused rather than letting the hooks look
/// broken.
pub fn workload_firewall_idle_status(
    reason: &str,
) -> adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus {
    adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus {
        reason: Some(format!(
            "the configuration carried no workload rule at start and the object the hooks \
             attach from did not load, so a rule added since needs a restart: {reason}"
        )),
        ..adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus::default()
    }
}

/// What [`try_load_cgroup_workload_firewall`] hands back: the loader, the
/// counters, the map manager, the refusal reader, the attacher and the
/// status.
pub type LoadedWorkloadFirewall = (
    EbpfLoader,
    Option<MetricsReader>,
    adapters::ebpf::workload_policy_map_manager::WorkloadPolicyMapManager,
    adapters::ebpf::WorkloadEventReader,
    Option<adapters::ebpf::workload_firewall_attach::WorkloadFirewallAttacher>,
    adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus,
);

/// Load the workload firewall and attach its eight cgroup hooks.
///
/// Returns the loader, the counters, the map manager the policy is written
/// through, the reader draining the refusals, the attacher holding the links,
/// and what can be said about the result. A kernel that refuses the attach
/// comes back as a status carrying the reason rather than as an error,
/// because whether that is survivable is the policy's business and not this
/// function's: a policy that only observes runs on, and one that refuses
/// stops the agent at the caller.
///
/// With `attach` false the hooks are kept for the first rule a reload brings
/// rather than attached, and the attacher stays with them, so `None` comes
/// back in its place.
///
/// # Errors
///
/// Returns an error when the object cannot be read or loaded, when one of
/// its maps is missing, or, with `attach` false, when its hooks cannot be
/// kept for later.
pub fn try_load_cgroup_workload_firewall(
    ebpf_dir: &str,
    config: &AgentConfig,
    attach: bool,
) -> anyhow::Result<LoadedWorkloadFirewall> {
    use adapters::ebpf::workload_firewall_attach::{
        CgroupLabelProbe, LABELLED_PROGRAMS, label_offsets, publish_label_probe,
    };
    let program_bytes = read_ebpf_program(ebpf_dir, "cgroup-workload-firewall")?;
    // The labelled builds read two kernel struct fields whose offsets only
    // the running kernel's BTF gives. Without them the sentinels stay, the
    // verifier refuses those builds, and the plain ones attach instead.
    // A program loaded signed runs the instructions signed at build, so the
    // offsets cannot be written in: the plain builds attach and the agent
    // reads the labels, rather than the whole object going unsigned.
    let offsets = if adapters::ebpf::signed_loader::would_load_signed(&program_bytes) {
        Err(
            "the programs load signed, and a signed program carries the instructions of the \
             build, which cannot hold the offsets of the running kernel"
                .to_string(),
        )
    } else {
        label_offsets()
    };
    let program_bytes = match &offsets {
        Ok(pairs) => adapters::ebpf::kfunc_loader::patch_field_offsets(&program_bytes, pairs)?,
        Err(_) => program_bytes,
    };
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        LABELLED_PROGRAMS,
    )?;
    let label_probe = CgroupLabelProbe::of(&loader, offsets.map(drop));
    match &label_probe.reason {
        None => info!("workload labels are read off the cgroup in the kernel"),
        Some(reason) => info!(
            reason = reason.as_str(),
            "workload labels are read off the cgroup by the agent"
        ),
    }
    let labelled = label_probe.loaded;
    publish_label_probe(label_probe);
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "cgroup-workload-firewall",
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "WORKLOAD_METRICS").ok();
    // Taken before anything attaches: a hook deciding a syscall against a
    // table userspace never got hold of would refuse on an empty policy.
    let manager = adapters::ebpf::workload_policy_map_manager::WorkloadPolicyMapManager::new(
        loader.ebpf_mut(),
    )?;
    let reader = adapters::ebpf::WorkloadEventReader::new(loader.ebpf_mut())?;

    // Same posture as the attribution hooks: rootless, the agent dropped the
    // capability the cgroup attach needs and the warden resolves the path.
    let mut attacher = adapters::ebpf::workload_firewall_attach::WorkloadFirewallAttacher::new()
        .with_labelled_programs(labelled);
    if let Some(sock) = warden_sock_from_env() {
        attacher = attacher.with_warden_socket(sock);
    }
    if !attach {
        adapters::ebpf::workload_firewall_attach::defer_attach(
            attacher,
            &loader,
            &config.attribution.cgroup_root,
        )
        .map_err(anyhow::Error::msg)?;
        let status = adapters::ebpf::workload_firewall_attach::status();
        return Ok((loader, metrics_rdr, manager, reader, None, status));
    }
    let status = attacher.attach_all(&loader, &config.attribution.cgroup_root);
    Ok((loader, metrics_rdr, manager, reader, Some(attacher), status))
}

/// The connection redirect, loaded, configured and attached.
pub struct ConnectRedirect {
    /// Holds the programs and the maps for as long as the redirect runs.
    pub loader: EbpfLoader,
    /// The outcome counters, absent when the map did not resolve.
    pub metrics: Option<MetricsReader>,
    /// The selection, written by whoever resolves the workloads.
    pub maps: adapters::ebpf::connect_redirect::ConnectRedirectMaps,
    /// Where each redirected connection was going, read by the listener.
    pub origins: adapters::ebpf::connect_redirect::RedirectOriginTable,
    /// Holds the cgroup links; dropping it detaches every hook.
    pub attacher: adapters::ebpf::connect_redirect::ConnectRedirectAttacher,
    /// What can be said about the attach.
    pub status: adapters::ebpf::connect_redirect::ConnectRedirectStatus,
}

/// Load the connection redirect, write where connections go, and attach its
/// three cgroup hooks to `cgroup_root`.
///
/// Nothing is selected on return: the selection is written afterwards by the
/// caller's resolver, so a load that succeeds and is never given a workload
/// redirects nothing. The agent's own cgroup is exempted before the listener
/// is written, because the listener's onward connection to the real server
/// leaves from it, and a selection that happened to cover the agent would
/// otherwise send that connection back to the listener.
///
/// A refused attach comes back as a status carrying the reason; whether that
/// is survivable is the caller's decision.
///
/// # Errors
///
/// Returns an error when the object cannot be read or loaded, when a map is
/// missing, when the listener or the ports are refused, or when the agent's
/// own cgroup cannot be named, since a redirect that cannot exempt its own
/// listener is one that can loop.
pub fn try_load_cgroup_connect_redirect(
    ebpf_dir: &str,
    cgroup_root: &str,
    listener: adapters::ebpf::connect_redirect::RedirectListener,
    ports: &[u16],
) -> anyhow::Result<ConnectRedirect> {
    use adapters::ebpf::connect_redirect::{
        ConnectRedirectAttacher, ConnectRedirectMaps, RedirectOriginTable, own_cgroup_id,
        validate_listener,
    };

    validate_listener(listener, ports)?;
    let own = own_cgroup_id(Path::new(cgroup_root))
        .map_err(|e| anyhow::anyhow!("the agent's own cgroup cannot be exempted: {e}"))?;

    let program_bytes = read_ebpf_program(ebpf_dir, "cgroup-connect-redirect")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;
    let metrics = MetricsReader::new(loader.ebpf_mut(), "REDIRECT_METRICS").ok();
    let mut maps = ConnectRedirectMaps::new(loader.ebpf_mut())?;
    let origins = RedirectOriginTable::new(loader.ebpf_mut())?;
    maps.configure(listener, ports, &[own])?;

    let mut attacher = ConnectRedirectAttacher::new();
    if let Some(sock) = warden_sock_from_env() {
        attacher = attacher.with_warden_socket(sock);
    }
    let status = attacher.attach_all(&loader, cgroup_root);
    Ok(ConnectRedirect {
        loader,
        metrics,
        maps,
        origins,
        attacher,
        status,
    })
}

/// Forward what the Docker watcher learns of each container's labels into
/// the workload policy, and hand back the channel the watcher writes.
pub(crate) fn follow_container_labels(
    workload: &Arc<application::workload_policy_service::WorkloadPolicyService>,
) -> mpsc::Sender<adapters::container::LabelUpdate> {
    let (tx, mut rx) =
        mpsc::channel::<adapters::container::LabelUpdate>(CONTAINER_LABEL_CHANNEL_CAPACITY);
    let workload = Arc::clone(workload);
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            let outcome = match update {
                adapters::container::LabelUpdate::Seen { id, name, labels } => {
                    workload.observe_container(&id, &name, &labels)
                }
                adapters::container::LabelUpdate::Gone { id } => workload.forget_container(&id),
                adapters::container::LabelUpdate::Snapshot(containers) => {
                    workload.reconcile_containers(&containers)
                }
            };
            if let Err(e) = outcome {
                warn!("container label policy not applied: {e}");
            }
        }
    });
    info!("container label policy followed through the Docker event stream");
    tx
}

/// Why an agent told to enforce `NetworkPolicy` refuses to start.
pub(crate) fn network_policy_unavailable(reason: &str) -> String {
    format!(
        "container.kubernetes.network_policy.mode is enforce, and the agent cannot enforce it, so \
         it would run with every pod of this node open while the cluster believes otherwise: \
         {reason}"
    )
}

/// What the agent says when it has no BPF token, so nothing loads.
const NO_BPF_TOKEN: &str = "no BPF token could be created, so no eBPF program loads; the warden \
     delegates the bpffs: start the agent with EBPFSENTINEL_WARDEN_SOCK pointing at a running \
     warden";

/// Why an agent with no BPF token refuses to start, if its configuration
/// enforces something only an eBPF program carries out.
///
/// Without a token the agent serves its API and loads nothing. That is a
/// fair way to run for whatever only observes, and a promise the node does
/// not keep for a list, a rule or a policy in enforce: each refuses when its
/// own hooks fail to attach, and a missing token must not be the one way past
/// those refusals.
///
/// # Errors
///
/// Returns an error when the executables list cannot be read.
pub(crate) fn enforcement_without_ebpf(
    config: &AgentConfig,
    workload_policy: &domain::firewall::workload::WorkloadPolicy,
) -> anyhow::Result<Option<String>> {
    if let Some(list) = config.network_executables()?
        && list.mode == domain::firewall::workload::WorkloadMode::Enforce
    {
        return Ok(Some(format!(
            "firewall.network_executables is set to enforce and cannot be applied here: \
             {NO_BPF_TOKEN}"
        )));
    }
    if workload_policy.enforces() {
        return Ok(Some(
            adapters::ebpf::workload_firewall_attach::enforcement_unavailable(NO_BPF_TOKEN),
        ));
    }
    if config.container.kubernetes.network_policy.mode
        == infrastructure::config::NetworkPolicyMode::Enforce
    {
        return Ok(Some(network_policy_unavailable(NO_BPF_TOKEN)));
    }
    Ok(None)
}

/// Start compiling the cluster's `NetworkPolicy` into the workload firewall
/// object, once its hooks are attached.
///
/// The policy is read and compiled here, on the agent, rather than handed
/// down in the configuration: the pods a policy selects change with every
/// rollout, and a document that changed with them would restart every agent
/// of the cluster each time. In enforce mode every way of not getting there
/// stops the agent; in observe mode it is said and the agent runs on.
///
/// What comes back is the replay, which reads the same cluster cache, and
/// nothing when the cluster could not be read.
#[cfg(feature = "kubernetes")]
pub(crate) async fn start_network_policy(
    loader: &mut EbpfLoader,
    config: &AgentConfig,
    metrics_readers: &mut Vec<MetricsReader>,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<Option<Arc<application::netpol_replay_service::NetpolReplayService>>> {
    let enforce = config.container.kubernetes.network_policy.mode
        == infrastructure::config::NetworkPolicyMode::Enforce;
    let refuse = |reason: String| {
        if enforce {
            Err(anyhow::anyhow!(network_policy_unavailable(&reason)))
        } else {
            warn!("network policy observes nothing: {reason}");
            Ok(None)
        }
    };
    if !adapters::container::is_running_in_kubernetes() {
        return refuse("the agent is not running in a Kubernetes cluster".to_string());
    }
    let Some(client) = adapters::container::try_build_client().await else {
        return refuse("no Kubernetes client could be built".to_string());
    };
    let maps = match adapters::ebpf::NetpolMapManager::new(loader.ebpf_mut()) {
        Ok(maps) => maps,
        Err(e) => {
            return refuse(format!(
                "the workload firewall object carries no policy map: {e}"
            ));
        }
    };
    if let Ok(rdr) = MetricsReader::new(loader.ebpf_mut(), "NETPOL_METRICS") {
        metrics_readers.push(rdr);
    }

    let cache = shared_cluster_cache(&client);
    let changes = cache.subscribe();
    let replay = Arc::new(
        application::netpol_replay_service::NetpolReplayService::new(
            Arc::clone(&cache) as Arc<dyn ports::secondary::netpol_map_port::ClusterViewPort>,
            Box::new(adapters::container::NetworkPolicyManifests),
        ),
    );
    let service = application::netpol_service::NetpolService::new(
        cache,
        Arc::new(adapters::container::PodCgroupScanner::new(
            config.attribution.cgroup_root.clone(),
        )),
        Box::new(maps),
        enforce,
    );
    tokio::spawn(service.run(changes, cancel));
    Ok(Some(replay))
}

/// The one cache of the cluster's policies, namespaces, pods, services and
/// endpoints, read by network policy and by cluster address resolution
/// alike, so turning both on watches the API server once.
#[cfg(feature = "kubernetes")]
fn shared_cluster_cache(
    client: &adapters::container::KubeClient,
) -> Arc<adapters::container::NetpolClusterCache> {
    static CACHE: std::sync::OnceLock<Arc<adapters::container::NetpolClusterCache>> =
        std::sync::OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        let cache = Arc::new(adapters::container::NetpolClusterCache::default());
        // The watchers run for the life of the agent; their handles are
        // not needed to keep them running.
        drop(adapters::container::spawn_netpol_watchers(client, &cache));
        cache
    }))
}

/// Publish why the cluster address hooks are not attached, unless the attach
/// itself already said so, and warn that every workload stays on kube-proxy.
pub(crate) fn publish_cluster_ip_refusal(config: &AgentConfig, error: &anyhow::Error) {
    if adapters::ebpf::clusterip::status().reason.is_none() {
        adapters::ebpf::clusterip::publish_status(adapters::ebpf::clusterip::ClusterIpStatus {
            cgroup: config.attribution.cgroup_root.clone(),
            reason: Some(error.to_string()),
            ..adapters::ebpf::clusterip::ClusterIpStatus::default()
        });
    }
    warn!("cluster addresses stay with kube-proxy for every workload: {error}");
}

/// Load the cluster address object with maps of its own, attach its hooks
/// to the cgroup root, and start keeping its tables equal to the cluster.
///
/// # Errors
///
/// Returns an error when the agent is not in a cluster, no client can be
/// built, the object cannot be loaded or a hook is refused. Nothing is then
/// attached, and every connection keeps going through kube-proxy.
#[cfg(feature = "kubernetes")]
pub(crate) async fn start_cluster_ip(
    ebpf_dir: &str,
    config: &AgentConfig,
    metrics_readers: &mut Vec<MetricsReader>,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<(EbpfLoader, adapters::ebpf::clusterip::ClusterIpAttacher)> {
    use adapters::ebpf::clusterip::{ClusterIpAttacher, ClusterIpMaps};

    if !adapters::container::is_running_in_kubernetes() {
        anyhow::bail!("the agent is not running in a Kubernetes cluster");
    }
    let Some(client) = adapters::container::try_build_client().await else {
        anyhow::bail!("no Kubernetes client could be built");
    };
    let program_bytes = read_ebpf_program(ebpf_dir, "cgroup-clusterip")?;
    let mut loader = EbpfLoader::load_unpinned(&program_bytes)?;
    let maps = ClusterIpMaps::new(loader.ebpf_mut())?;
    let metrics = MetricsReader::new(loader.ebpf_mut(), "CLUSTERIP_METRICS").ok();

    let cache = shared_cluster_cache(&client);
    let changes = cache.subscribe();
    let mut service = application::clusterip_service::ClusterIpService::new(
        cache,
        Arc::new(adapters::container::PodCgroupScanner::new(
            config.attribution.cgroup_root.clone(),
        )),
        Box::new(maps),
        config.container.kubernetes.cluster_ip.workloads.clone(),
    );
    // The tables are filled before any hook attaches, so the first
    // connection a hook sees is already decided against the cluster.
    if let Err(e) = service.sync_once() {
        warn!("cluster address table not filled before the attach: {e}");
    }

    let mut attacher = ClusterIpAttacher::new();
    if let Some(sock) = warden_sock_from_env() {
        attacher = attacher.with_warden_socket(sock);
    }
    let status = attacher.attach_all(&loader, &config.attribution.cgroup_root);
    if !status.attached {
        anyhow::bail!(
            "{}",
            status
                .reason
                .unwrap_or_else(|| "the kernel refused the attach".to_string())
        );
    }
    if let Some(rdr) = metrics {
        metrics_readers.push(rdr);
    }
    tokio::spawn(service.run(changes, cancel));
    Ok((loader, attacher))
}

#[cfg(not(feature = "kubernetes"))]
pub(crate) async fn start_cluster_ip(
    _ebpf_dir: &str,
    _config: &AgentConfig,
    _metrics_readers: &mut Vec<MetricsReader>,
    _cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<(EbpfLoader, adapters::ebpf::clusterip::ClusterIpAttacher)> {
    anyhow::bail!("this agent was built without Kubernetes support")
}

#[cfg(not(feature = "kubernetes"))]
pub(crate) async fn start_network_policy(
    _loader: &mut EbpfLoader,
    config: &AgentConfig,
    _metrics_readers: &mut Vec<MetricsReader>,
    _cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<Option<Arc<application::netpol_replay_service::NetpolReplayService>>> {
    let reason = "this agent was built without Kubernetes support";
    if config.container.kubernetes.network_policy.mode
        == infrastructure::config::NetworkPolicyMode::Enforce
    {
        return Err(anyhow::anyhow!(network_policy_unavailable(reason)));
    }
    warn!("network policy observes nothing: {reason}");
    Ok(None)
}

/// Load the process-tracing object and attach its two tracepoints.
///
/// Returns the loader, the counters, the ring-buffer reader, the attacher
/// holding the links and what can be said about the result. A kernel that
/// refuses the attach comes back as a status carrying the reason: the table
/// stays empty and the agent runs on, which is a degradation and not a
/// failure.
pub fn try_load_process_tracing(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(
    EbpfLoader,
    Option<MetricsReader>,
    adapters::ebpf::ProcessEventReader,
    adapters::ebpf::ProcessTracingAttacher,
    adapters::ebpf::ProcessTracingStatus,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tracepoint-process")?;
    // The argument read at exec is a sleepable LSM program, which a kernel
    // without the BPF LSM refuses: the tracepoints load without it and the
    // table reads arguments from /proc instead.
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        adapters::ebpf::process_attach::PROCESS_OPTIONAL_PROGRAMS,
    )?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "tracepoint-process",
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "PROCESS_METRICS").ok();
    let reader = adapters::ebpf::ProcessEventReader::new(loader.ebpf_mut())?;

    // The parent walk's offsets come from the running kernel's BTF. A kernel
    // that does not describe them still gets the table, with the parent read
    // from /proc afterwards and forks not followed, and the status says so.
    let lineage_reason = match adapters::ebpf::process_attach::resolve_layout() {
        Ok(layout) => adapters::ebpf::process_attach::write_layout(loader.ebpf_mut(), &layout)
            .err()
            .map(|e| e.to_string()),
        Err(reason) => Some(reason),
    };
    if let Some(reason) = &lineage_reason {
        warn!(
            reason,
            "process lineage off: the parent is read from /proc instead"
        );
    }

    let capture = config.process_table.capture_command_line;
    let argv_refusal = if capture {
        adapters::ebpf::process_attach::prepare_argv(&mut loader)
    } else {
        None
    };

    // The tracepoints read tasks and nothing else, so no cgroup path is
    // resolved and the warden has nothing to broker: the BPF token the agent
    // loaded with is what the attach is checked against.
    let mut attacher = adapters::ebpf::ProcessTracingAttacher::new();
    let status = attacher.attach_all(&loader, capture, argv_refusal, lineage_reason);
    Ok((loader, metrics_rdr, reader, attacher, status))
}

/// The process kill once armed: the service rules stop a process through, and
/// the object and link it needs, which must live as long as the service does.
pub struct ArmedProcessKill {
    pub service: Arc<application::process_signal_service::ProcessSignalService>,
    pub loader: EbpfLoader,
    pub attacher: adapters::ebpf::SignalAttacher,
    pub metrics: Option<MetricsReader>,
}

/// Load the signal object, attach it and build the service that arms it.
///
/// `None` when the configuration turns the kill off or the kernel refuses any
/// step, with the reason published where the response routes read it: a rule
/// asking to stop a process is then refused by a service that was never
/// built, rather than accepted by one that cannot act.
pub async fn arm_process_kill(
    config: &AgentConfig,
    ebpf_dir: &str,
    proc_root: &Path,
    audit_store: Option<Arc<dyn AuditStore>>,
    metrics: &AgentMetrics,
) -> Option<ArmedProcessKill> {
    if !config.response.kill_process.enabled {
        metrics.clear_ebpf_program_status("tracepoint_signal");
        adapters::ebpf::signal_attach::publish_status(adapters::ebpf::SignalStatus {
            attached: false,
            reason: Some("stopping a process is turned off in the configuration".to_string()),
            ..adapters::ebpf::SignalStatus::default()
        });
        return None;
    }
    let (loader, metrics_rdr, maps, attacher, status) = match try_load_signal(ebpf_dir) {
        Ok(loaded) => loaded,
        Err(e) => {
            adapters::ebpf::load_failure::report(
                "tracepoint-signal",
                "stopping a process is unavailable",
                &e,
            );
            metrics.set_ebpf_program_status("tracepoint_signal", false);
            adapters::ebpf::signal_attach::publish_status(adapters::ebpf::SignalStatus {
                attached: false,
                reason: Some(format!("the object did not load: {e}")),
                ..adapters::ebpf::SignalStatus::default()
            });
            return None;
        }
    };
    if !status.attached {
        let reason = status
            .reason
            .unwrap_or_else(|| "the kernel refused the attach".to_string());
        warn!("process signalling unavailable: {reason}");
        metrics.set_ebpf_program_status("tracepoint_signal", false);
        return None;
    }
    let kill = &config.response.kill_process;
    let guard = domain::response::signal::ProcessSignalGuard::new(
        std::process::id(),
        &kill.protected_commands,
        &kill.protected_pids,
    );
    // Read before the guard is handed over, because the endpoint reports how
    // many ids the kernel refuses and the guard is the only thing that knows.
    let protected = guard.kernel_protected_pids().len();
    let immediate = maps.immediate().clone();
    let executables = Arc::new(adapters::container::ProcExecutableResolver::new(proc_root))
        as Arc<dyn ports::secondary::process_executable_port::ProcessExecutableReader>;
    let settings = application::process_signal_service::ProcessSignalSettings {
        signal: kill.signal,
        window: Duration::from_millis(kill.window_ms),
        poll_interval: Duration::from_millis((kill.window_ms / 20).clamp(5, 100)),
    };
    match application::process_signal_service::ProcessSignalService::new(
        Arc::new(tokio::sync::Mutex::new(maps))
            as Arc<
                tokio::sync::Mutex<
                    dyn ports::secondary::process_signal_map_port::ProcessSignalMapPort,
                >,
            >,
        executables,
        audit_store,
        guard,
        settings,
    )
    .await
    {
        Ok(svc) => {
            metrics.set_ebpf_program_status("tracepoint_signal", true);
            adapters::ebpf::signal_attach::publish_status(adapters::ebpf::SignalStatus {
                attached: true,
                reason: None,
                signal: kill.signal,
                window_ms: kill.window_ms,
                protected,
                immediate,
            });
            warn!(
                signal = kill.signal,
                window_ms = kill.window_ms,
                "stopping the process behind a flow is armed: a matching rule can terminate a running process"
            );
            Some(ArmedProcessKill {
                service: Arc::new(svc),
                loader,
                attacher,
                metrics: metrics_rdr,
            })
        }
        Err(e) => {
            // The protected set could not be written, so the kernel's own
            // fence is absent: the capability goes rather than running
            // without the one check configuration cannot remove.
            warn!("process signalling disabled, the protected set was refused: {e}");
            metrics.set_ebpf_program_status("tracepoint_signal", false);
            adapters::ebpf::signal_attach::publish_status(adapters::ebpf::SignalStatus {
                attached: false,
                reason: Some(format!("the kernel refused the protected set: {e}")),
                ..adapters::ebpf::SignalStatus::default()
            });
            None
        }
    }
}

/// Load the signal object, take its maps and attach its tracepoint.
///
/// Returns the loader, the maps the service arms through, the attacher
/// holding the link and what can be said about the attach. A kernel that
/// refuses it comes back as a status carrying the reason, and the capability
/// is then absent rather than silently inert: a rule asking to stop a process
/// is refused by a service that was never built.
pub fn try_load_signal(
    ebpf_dir: &str,
) -> anyhow::Result<(
    EbpfLoader,
    Option<MetricsReader>,
    adapters::ebpf::SignalMapManager,
    adapters::ebpf::SignalAttacher,
    adapters::ebpf::SignalStatus,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tracepoint-signal")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "tracepoint-signal",
    );
    // The manager reads the counters' descriptor before the metrics loop
    // takes the map: the program that signals at once counts in it too.
    let maps = adapters::ebpf::SignalMapManager::new(loader.ebpf_mut())?;
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "SIGNAL_METRICS").ok();
    let mut attacher = adapters::ebpf::SignalAttacher::new();
    let status = attacher.attach(&loader);
    Ok((loader, metrics_rdr, maps, attacher, status))
}

/// Load the drop reason object, write the layout it reads and take its maps.
///
/// The running kernel's BTF is read first: where `sk_buff` keeps its device,
/// where `net_device` keeps its name and which reason is the first drop. A
/// kernel that does not name its drop reasons is refused here, in one
/// sentence, before anything loads.
///
/// # Errors
///
/// Returns why the counter cannot run on this host.
pub fn try_load_drop_reasons(
    ebpf_dir: &str,
) -> anyhow::Result<(
    EbpfLoader,
    adapters::ebpf::drop_reason::DropReasonCounter,
    adapters::ebpf::drop_reason::DropReasonAttacher,
)> {
    let (layout, names) =
        adapters::ebpf::drop_reason::resolve_from_btf().map_err(|e| anyhow::anyhow!(e))?;
    let program_bytes = read_ebpf_program(ebpf_dir, "tracepoint-drop-reason")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;
    let counter =
        adapters::ebpf::drop_reason::DropReasonCounter::new(loader.ebpf_mut(), layout, names)?;
    Ok((
        loader,
        counter,
        adapters::ebpf::drop_reason::DropReasonAttacher::new(),
    ))
}

/// Count the packets the kernel drops, by the reason it gives, polled into
/// the metrics and the API until `cancel`. `None` when the configuration
/// turns it off or this host cannot run it, which is published either way.
/// The returned loader has to live as long as the count is read.
pub fn start_kernel_drops(
    config: &infrastructure::config::KernelDropsConfig,
    ebpf_dir: &str,
    metrics: &Arc<AgentMetrics>,
    cancel: CancellationToken,
) -> Option<(
    Arc<application::kernel_drop_service::KernelDropService>,
    EbpfLoader,
)> {
    if !config.enabled {
        metrics.clear_ebpf_program_status("tracepoint_drop_reason");
        adapters::ebpf::drop_reason::publish_status(
            adapters::ebpf::drop_reason::DropReasonStatus {
                attached: false,
                reason: Some(
                    "counting kernel drops is turned off in the configuration".to_string(),
                ),
            },
        );
        return None;
    }
    let (loader, counter, mut attacher) = match try_load_drop_reasons(ebpf_dir) {
        Ok(loaded) => loaded,
        Err(e) => {
            warn!("kernel drop reasons not counted: {e}");
            metrics.set_ebpf_program_status("tracepoint_drop_reason", false);
            adapters::ebpf::drop_reason::publish_status(
                adapters::ebpf::drop_reason::DropReasonStatus {
                    attached: false,
                    reason: Some(e.to_string()),
                },
            );
            return None;
        }
    };
    let status = attacher.attach(&loader);
    if !status.attached {
        metrics.set_ebpf_program_status("tracepoint_drop_reason", false);
        return None;
    }
    let service = Arc::new(application::kernel_drop_service::KernelDropService::new(
        Box::new(counter),
        Arc::clone(metrics) as Arc<dyn ports::secondary::metrics_port::PacketMetrics>,
    ));
    metrics.set_ebpf_program_status("tracepoint_drop_reason", true);
    let interval = Duration::from_secs(config.poll_interval_secs);
    let polled = Arc::clone(&service);
    tokio::spawn(async move {
        // The link lives as long as the loop reading what it counts.
        let _attacher = attacher;
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = tick.tick() => polled.poll(),
            }
        }
    });
    Some((service, loader))
}

/// Load the TCP health object and write the layout its programs read.
///
/// The running kernel's BTF is read first: where `sock_common` keeps the
/// family, the ports, the addresses and the state, where a socket keeps its
/// cgroup, and where `sk_buff` keeps its headers. A kernel missing one of
/// them is refused here, in one sentence, before anything loads. The program
/// timing writes is optional: a kernel refusing it leaves the counter whole,
/// and it times the writes of one established connection in `send_one_in`.
///
/// # Errors
///
/// Returns why the counter cannot run on this host.
pub fn try_load_tcp_health(
    ebpf_dir: &str,
    send_one_in: u32,
) -> anyhow::Result<(
    EbpfLoader,
    adapters::ebpf::tcp_health::TcpHealthCounter,
    adapters::ebpf::tcp_health::TcpHealthAttacher,
)> {
    let mut layout =
        adapters::ebpf::tcp_health::resolve_from_btf().map_err(|e| anyhow::anyhow!(e))?;
    layout.send_one_in = send_one_in;
    let program_bytes = read_ebpf_program(ebpf_dir, "tracepoint-tcp-health")?;
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        &adapters::ebpf::tcp_health::TCP_HEALTH_OPTIONAL,
    )?;
    let counter = adapters::ebpf::tcp_health::TcpHealthCounter::new(loader.ebpf_mut(), layout)?;
    Ok((
        loader,
        counter,
        adapters::ebpf::tcp_health::TcpHealthAttacher::new(),
    ))
}

/// Load the TCP health counter, attach it and spawn the loop reading it,
/// publishing why it does not run when it does not.
///
/// `reset_line` judges each source's resets over the window when the scan
/// alert is on; the alerts go wherever the caller points
/// [`TcpHealthService::set_alerts`](application::tcp_health_service::TcpHealthService::set_alerts).
/// The loader handed back holds the program: dropping it detaches it.
///
/// Writes are timed from the kernel's timestamps when `send_latency` is on,
/// on one connection in `send_latency_sample`, by a `sock_ops` program
/// attached to `cgroup_root`; its status is published on its own, and a
/// refusal there leaves the counter running.
pub fn start_tcp_health(
    config: &infrastructure::config::TcpHealthConfig,
    cgroup_root: &str,
    ebpf_dir: &str,
    metrics: &Arc<AgentMetrics>,
    workloads: application::workload_resolver::WorkloadResolver,
    reset_line: Arc<dyn ports::secondary::tcp_health_port::ResetRateJudge>,
    cancel: CancellationToken,
) -> Option<(
    Arc<application::tcp_health_service::TcpHealthService>,
    EbpfLoader,
)> {
    if !config.enabled {
        metrics.clear_ebpf_program_status("tracepoint_tcp_health");
        adapters::ebpf::tcp_health::publish_status(adapters::ebpf::tcp_health::TcpHealthStatus {
            attached: false,
            reason: Some("counting TCP health is turned off in the configuration".to_string()),
        });
        adapters::ebpf::tcp_health::publish_send_status(
            adapters::ebpf::tcp_health::send_off_with_counter("turned off in the configuration"),
        );
        return None;
    }
    let sample = config.send_latency_sample;
    let (loader, counter, mut attacher) = match try_load_tcp_health(ebpf_dir, sample) {
        Ok(loaded) => loaded,
        Err(e) => {
            warn!("TCP health not counted: {e}");
            metrics.set_ebpf_program_status("tracepoint_tcp_health", false);
            adapters::ebpf::tcp_health::publish_status(
                adapters::ebpf::tcp_health::TcpHealthStatus {
                    attached: false,
                    reason: Some(e.to_string()),
                },
            );
            adapters::ebpf::tcp_health::publish_send_status(
                adapters::ebpf::tcp_health::send_off_with_counter(&e.to_string()),
            );
            return None;
        }
    };
    let status = attacher.attach(&loader);
    if !status.attached {
        metrics.set_ebpf_program_status("tracepoint_tcp_health", false);
        adapters::ebpf::tcp_health::publish_send_status(
            adapters::ebpf::tcp_health::send_off_with_counter(
                status
                    .reason
                    .as_deref()
                    .unwrap_or("a tracepoint attach was refused"),
            ),
        );
        return None;
    }
    let mut send_attacher = adapters::ebpf::tcp_health::TcpSendAttacher::new();
    if config.send_latency {
        if let Some(sock) = warden_sock_from_env() {
            send_attacher = send_attacher.with_warden_socket(&sock);
        }
        send_attacher.attach(&loader, cgroup_root);
    } else {
        adapters::ebpf::tcp_health::publish_send_status(
            adapters::ebpf::tcp_health::TcpSendStatus {
                attached: false,
                cgroup: String::new(),
                reason: Some("timing writes is turned off in the configuration".to_string()),
            },
        );
    }
    let mut service = application::tcp_health_service::TcpHealthService::new(
        Box::new(counter),
        Arc::clone(metrics) as Arc<dyn ports::secondary::metrics_port::PacketMetrics>,
        workloads,
    );
    if config.reset_scan.enabled {
        service = service.with_reset_scan(config.reset_scan.window_secs, reset_line);
    }
    let service = Arc::new(service);
    metrics.set_ebpf_program_status("tracepoint_tcp_health", true);
    let interval = Duration::from_secs(config.poll_interval_secs);
    let polled = Arc::clone(&service);
    tokio::spawn(async move {
        // The links live as long as the loop reading what they count.
        let _attacher = attacher;
        let _send_attacher = send_attacher;
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = tick.tick() => polled.poll(
                    adapters::ebpf::ringbuf_observer::boottime_now_ns(),
                ),
            }
        }
    });
    Some((service, loader))
}

/// Load the crypto call counter and probe the crypto libraries this host
/// maps.
///
/// # Errors
///
/// Returns why the counter cannot run on this host.
pub fn try_load_crypto_calls(
    ebpf_dir: &str,
    proc_root: &std::path::Path,
) -> anyhow::Result<(
    EbpfLoader,
    adapters::ebpf::crypto_attach::CryptoCallCounter,
    adapters::ebpf::crypto_attach::CryptoAttacher,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "uprobe-crypto")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;
    adapters::ebpf::pidns::publish_or_warn(loader.ebpf_mut(), &host_proc_root(), "uprobe-crypto");
    let counter = adapters::ebpf::crypto_attach::CryptoCallCounter::new(loader.ebpf_mut())?;
    let mut attacher = adapters::ebpf::crypto_attach::CryptoAttacher::new(proc_root, &loader)?;
    if let Some(sock) = warden_sock_from_env() {
        attacher = attacher.with_warden_socket(&sock);
    }
    Ok((loader, counter, attacher))
}

/// How often the calls are read and handed to the mass encryption engine.
const CRYPTO_CALLS_POLL: Duration = Duration::from_secs(1);

/// How often the libraries running processes map are looked for again, so a
/// container started after the agent is counted too.
const CRYPTO_LIBRARIES_RESCAN: Duration = Duration::from_secs(30);

/// The mass encryption verdict as the configuration asks for it, raising
/// into `alerts`: the sources it names as unread are the ones this binary
/// does not run.
#[must_use]
pub fn mass_encryption_service(
    config: &AgentConfig,
    alerts: tokio::sync::mpsc::Sender<application::alert_event::AlertEvent>,
) -> Arc<application::ransom_service::RansomService> {
    let sources: application::ransom_service::HostSourcesReader = Arc::new(|| {
        crate::http::host_rule_handler::reported_sources(&std::collections::HashMap::new(), &[])
    });
    // A write a file service made is counted against the client it served,
    // named off the service process's own connection.
    let served = adapters::net::ProcServedPeer::new(host_proc_root());
    Arc::new(
        application::ransom_service::RansomService::new(alerts, sources)
            .with_command_lines(config.process_table.capture_command_line)
            .with_mode(config.file_watch.mass_encryption.mode)
            .with_served_peers(Arc::new(move |pid| served.read(pid))),
    )
}

/// Stop each run a mass encryption verdict in force names, where the
/// configuration asks for it. The signal service exists only where its
/// program loaded, so a stop asked for on a host that could not load it is
/// said once here rather than discovered at the first verdict.
pub fn install_mass_encryption_stop(
    config: &AgentConfig,
    ransom: &application::ransom_service::RansomService,
    signals: Option<&Arc<application::process_signal_service::ProcessSignalService>>,
    processes: &Arc<application::process_table_service::ProcessTableService>,
) {
    if !config.file_watch.mass_encryption.stop {
        return;
    }
    let Some(signals) = signals else {
        warn!(
            "file_watch.mass_encryption.stop is set and no run will be stopped: \
             the process signal program is not loaded"
        );
        return;
    };
    ransom.install_stop(
        Arc::clone(signals),
        processes,
        std::time::Duration::from_millis(domain::ransom::RANSOM_STOP_SETTLE_MS),
    );
    info!("mass encryption runs are stopped on a verdict in force");
}

/// Why the crypto rate is not read when the operator turned the counter off,
/// told where a refusal to load would be told: in the counter's status and in
/// every verdict the engine reaches. No program is loaded, so none is listed.
fn crypto_calls_turned_off(ransom: &application::ransom_service::RansomService) {
    let reason = "file_watch.mass_encryption.crypto_calls is off".to_string();
    info!("encryption calls not counted: {reason}");
    adapters::ebpf::crypto_attach::publish_status(adapters::ebpf::crypto_attach::CryptoStatus {
        attached: false,
        libraries: 0,
        reason: Some(reason.clone()),
    });
    ransom.set_crypto_calls(Some(reason));
}

/// Count the calls into the system crypto libraries and hand each process's
/// share to the mass encryption engine, which reads it beside the files the
/// same actor rewrites. Why it does not run is told to the engine, which
/// names it in every verdict. The loader handed back holds the program.
pub fn start_crypto_calls(
    ebpf_dir: &str,
    proc_root: &std::path::Path,
    metrics: &Arc<AgentMetrics>,
    ransom: Arc<application::ransom_service::RansomService>,
    processes: Arc<application::process_table_service::ProcessTableService>,
    cancel: CancellationToken,
) -> Option<EbpfLoader> {
    let refused = |reason: String| {
        warn!("encryption calls not counted: {reason}");
        metrics.set_ebpf_program_status("uprobe_crypto", false);
        adapters::ebpf::crypto_attach::publish_status(
            adapters::ebpf::crypto_attach::CryptoStatus {
                attached: false,
                libraries: 0,
                reason: Some(reason.clone()),
            },
        );
        ransom.set_crypto_calls(Some(reason));
    };
    let (loader, mut counter, mut attacher) = match try_load_crypto_calls(ebpf_dir, proc_root) {
        Ok(loaded) => loaded,
        Err(e) => {
            refused(e.to_string());
            return None;
        }
    };
    attacher.reconcile();
    if attacher.libraries() == 0 {
        refused(
            adapters::ebpf::crypto_attach::status()
                .reason
                .unwrap_or_else(|| "no crypto library is probed".to_string()),
        );
        return None;
    }
    metrics.set_ebpf_program_status("uprobe_crypto", true);
    ransom.set_crypto_calls(None);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CRYPTO_CALLS_POLL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rescan = tokio::time::interval(CRYPTO_LIBRARIES_RESCAN);
        rescan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = rescan.tick() => {
                    attacher.reconcile();
                }
                _ = tick.tick() => {
                    // The file watch stamps the rewrites on the wall clock,
                    // and the verdict compares the two inside one window.
                    let at_ns = adapters::ebpf::ringbuf_observer::boottime_to_epoch_ns(
                        adapters::ebpf::ringbuf_observer::boottime_now_ns(),
                    );
                    for (tgid, calls) in counter.deltas() {
                        // A caller the table never saw exec cannot be named,
                        // and an unnamed actor cannot be raised against.
                        let Some(caller) = processes.get(tgid) else {
                            continue;
                        };
                        let lineage = processes.lineage(tgid);
                        ransom.record_crypto_calls(&caller, &lineage, calls, at_ns);
                    }
                }
            }
        }
    });
    Some(loader)
}

/// What wiring the host refusal needs from start-up.
pub(crate) struct HostRefuseWiring<'a> {
    pub(crate) ebpf_dir: &'a str,
    pub(crate) metrics: &'a Arc<AgentMetrics>,
    pub(crate) rules: &'a Arc<application::host_rule_service::HostRuleService>,
    pub(crate) processes: &'a Arc<application::process_table_service::ProcessTableService>,
    pub(crate) cancel: tokio_util::sync::CancellationToken,
}

/// What a started host refusal hands back to start-up: the object, its
/// counters, and the LSM links where the BPF LSM decides.
pub(crate) struct HostRefuseStarted {
    pub(crate) loader: EbpfLoader,
    pub(crate) metrics_rdr: Option<MetricsReader>,
    pub(crate) attacher: Option<adapters::ebpf::host_refuse::HostRefuseAttacher>,
}

/// Load the host refusal, hand it the rules and read what it matched.
///
/// A host that cannot load it is not a failure to start: the rules a hook
/// would decide are then evaluated on the events the agent reads, which
/// sees no chroot and no `AF_ALG` bind, and why is published for the
/// refusals endpoint and the capability report.
pub(crate) fn wire_host_refuse(w: &HostRefuseWiring<'_>) -> Option<HostRefuseStarted> {
    use adapters::ebpf::host_refuse as hr;
    let started = match start_host_refuse(w.ebpf_dir) {
        Ok(started) => started,
        Err(reason) => {
            w.metrics.set_ebpf_program_status("lsm_host_refuse", false);
            warn!("host refusal unavailable, its rules are evaluated after the act: {reason}");
            hr::publish_status(hr::HostRefuseStatus {
                reason: Some(reason),
                ..hr::HostRefuseStatus::default()
            });
            return None;
        }
    };
    let HostRefuseStart {
        loader,
        metrics_rdr,
        maps,
        attacher,
        reader,
        reason,
    } = started;
    let maps = Arc::new(maps);
    let route = maps.route();
    let host_hooks = match &attacher {
        Some(attacher) => attacher.host_hooks(),
        None => Some(
            reason
                .clone()
                .unwrap_or_else(|| "the BPF LSM hooks are not attached".to_string()),
        ),
    };
    hr::publish_status(hr::HostRefuseStatus {
        attached: true,
        route,
        rules: 0,
        reason,
        host_hooks,
    });
    match w
        .rules
        .attach_refusal(Arc::clone(&maps) as Arc<dyn HostRefusalPort>)
    {
        Ok(missing) => {
            for entry in &missing {
                warn!("host refusal: {entry}, left out until it exists");
            }
        }
        Err(e) => {
            w.metrics.set_ebpf_program_status("lsm_host_refuse", false);
            warn!("host refusal unavailable, the kernel refused its rules: {e}");
            hr::publish_status(hr::HostRefuseStatus {
                reason: Some(format!("the kernel refused the rules: {e}")),
                ..hr::HostRefuseStatus::default()
            });
            return None;
        }
    }
    w.metrics.set_ebpf_program_status("lsm_host_refuse", true);
    let (record_tx, mut record_rx) =
        mpsc::channel::<domain::hostrule::HostRefusalRecord>(WORKLOAD_DENIAL_CHANNEL_CAPACITY);
    let observer = RingBufObserver::new(
        hr::HOST_REFUSE_OBJECT,
        Arc::clone(w.metrics) as Arc<dyn MetricsPort>,
    );
    let reader = match reader {
        Ok(reader) => reader,
        Err(e) => {
            warn!("host refusal records unreadable, matches are counted in the kernel only: {e}");
            return Some(HostRefuseStarted {
                loader,
                metrics_rdr,
                attacher,
            });
        }
    };
    let cancel = w.cancel.clone();
    tokio::spawn(async move {
        reader.run(record_tx, cancel, observer).await;
    });
    let rules = Arc::clone(w.rules);
    let processes = Arc::clone(w.processes);
    tokio::spawn(async move {
        while let Some(record) = record_rx.recv().await {
            // The table still holds a process refused its exec, and one
            // that has just exited for a while: the record names it.
            let process = processes.reported(record.tgid);
            rules.record_refusal(&record, process.as_ref().map(|(l, e)| (e, l)));
        }
    });
    if route == HostRefusalRoute::Lsm {
        info!("host rules decided before the act by the BPF LSM");
    } else {
        info!("host rules reported after the act by the sys_enter fallback");
    }
    Some(HostRefuseStarted {
        loader,
        metrics_rdr,
        attacher,
    })
}

/// A loaded host refusal, before it is handed the rules.
struct HostRefuseStart {
    loader: EbpfLoader,
    metrics_rdr: Option<MetricsReader>,
    maps: adapters::ebpf::host_refuse::HostRefuseMaps,
    attacher: Option<adapters::ebpf::host_refuse::HostRefuseAttacher>,
    /// The reader, or why the ring could not be read.
    reader: Result<adapters::ebpf::host_refuse::HostRefuseEventReader, String>,
    /// Why the kernel refuses nothing here, `None` where it decides.
    reason: Option<String>,
}

/// Load the host refusal object and arm it.
///
/// Where the BPF LSM is active its four hooks attach and a rule in force
/// refuses. Where it is not, the object loads without them and the raw
/// `sys_enter` fallback reports connect, bind and chroot after the act; it
/// attaches once a rule needs it.
///
/// # Errors
///
/// Returns why nothing can be decided or reported in the kernel here, in
/// one sentence.
fn start_host_refuse(ebpf_dir: &str) -> Result<HostRefuseStart, String> {
    use adapters::ebpf::host_refuse as hr;
    let host = adapters::ebpf::lsm_probe::status();
    let lsm = host.active;
    let fallback_reason = if lsm {
        None
    } else {
        let reason = host
            .reason
            .clone()
            .unwrap_or_else(|| "the BPF LSM is not active on this host".to_string());
        Some(match &host.remedy {
            Some(remedy) => format!("{reason}; {remedy}"),
            None => reason,
        })
    };
    if !lsm && hr::syscall_args().is_none() {
        return Err(format!(
            "{}, and this architecture has no sys_enter fallback",
            fallback_reason.unwrap_or_default()
        ));
    }
    let offsets = hr::resolve_offsets()?;
    let program_bytes = read_ebpf_program(ebpf_dir, hr::HOST_REFUSE_OBJECT)
        .map_err(|e| format!("the object is missing: {e}"))?;
    // The same optional list start-up preloaded the object with, whatever the
    // route: a load is answered from what was kept only on the same arguments.
    // Where the BPF LSM is active the attacher refuses a missing LSM program.
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        &hr::HOST_REFUSE_LSM_PROGRAMS,
    )
    .map_err(|e| format!("the kernel refused the object: {e}"))?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        hr::HOST_REFUSE_OBJECT,
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "HOST_REFUSE_METRICS").ok();
    let route = if lsm {
        HostRefusalRoute::Lsm
    } else {
        HostRefusalRoute::Tracepoint
    };
    let maps = hr::HostRefuseMaps::new(&mut loader, route).map_err(|e| e.to_string())?;
    let reader =
        hr::HostRefuseEventReader::new(loader.ebpf_mut(), maps.names()).map_err(|e| e.to_string());
    maps.arm(offsets, hr::warden_task())
        .map_err(|e| e.to_string())?;
    let attacher = if lsm {
        let mut attacher = hr::HostRefuseAttacher::new();
        attacher.attach(&loader)?;
        Some(attacher)
    } else {
        None
    };
    Ok(HostRefuseStart {
        loader,
        metrics_rdr,
        maps,
        attacher,
        reader,
        reason: fallback_reason,
    })
}

/// What a started network executables list hands back to start-up.
pub struct ExecNetworkStarted {
    pub(crate) loader: EbpfLoader,
    pub(crate) metrics_rdr: Option<MetricsReader>,
    pub(crate) maps: adapters::ebpf::exec_network::ExecNetworkMaps,
    pub(crate) attacher: adapters::ebpf::exec_network::ExecNetworkAttacher,
    pub(crate) reader: adapters::ebpf::exec_network::ExecNetworkEventReader,
}

/// Load the network executables object, write the set and the layout, then
/// attach both hooks.
///
/// The host is asked first, because an LSM program on a kernel not running the
/// BPF LSM loads and then never runs, and the one sentence that says so is the
/// probe's. The set and the layout are written before the hooks attach, so the
/// first call decided is decided against the list as configured.
///
/// # Errors
///
/// Returns why the list cannot be put in force here, in one sentence.
pub fn start_exec_network(
    ebpf_dir: &str,
    list: &domain::firewall::exec_network::NetworkExecutables,
    enforce: bool,
) -> Result<ExecNetworkStarted, String> {
    let host = adapters::ebpf::lsm_probe::status();
    if !host.active {
        let reason = host
            .reason
            .clone()
            .unwrap_or_else(|| "the BPF LSM is not active on this host".to_string());
        return Err(match &host.remedy {
            Some(remedy) => format!("{reason}; {remedy}"),
            None => reason,
        });
    }
    let offsets = adapters::ebpf::exec_network::resolve_offsets()?;
    let program_bytes =
        read_ebpf_program(ebpf_dir, adapters::ebpf::exec_network::EXEC_NETWORK_OBJECT)
            .map_err(|e| format!("the object is missing: {e}"))?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)
            .map_err(|e| format!("the kernel refused the object: {e}"))?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "lsm-exec-network",
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "EXEC_NET_METRICS").ok();
    let mut maps = adapters::ebpf::exec_network::ExecNetworkMaps::new(loader.ebpf_mut())
        .map_err(|e| e.to_string())?;
    let reader = adapters::ebpf::exec_network::ExecNetworkEventReader::new(loader.ebpf_mut())
        .map_err(|e| e.to_string())?;
    let (keys, missing) = adapters::ebpf::exec_network::allowed_keys(&list.executables);
    for entry in &missing {
        warn!("network executables: {entry}, left out of the set until it exists");
    }
    maps.replace(&keys).map_err(|e| e.to_string())?;
    maps.arm(offsets, enforce).map_err(|e| e.to_string())?;
    let mut attacher = adapters::ebpf::exec_network::ExecNetworkAttacher::new();
    attacher.attach(&loader)?;
    adapters::ebpf::exec_network::publish_status(adapters::ebpf::exec_network::ExecNetworkStatus {
        attached: true,
        enforcing: enforce,
        executables: maps.held(),
        reason: None,
    });
    Ok(ExecNetworkStarted {
        loader,
        metrics_rdr,
        maps,
        attacher,
        reader,
    })
}

/// Who digests what each process runs, and what to keep alive for it.
pub struct ExecutableDigests {
    /// Asked by the process table for each executable it learns of.
    pub digester: Arc<dyn ports::secondary::executable_digest_port::ExecutableDigester>,
    /// The object taking the digests at exec, absent when the agent's own
    /// read is the only one. The hooks stay attached while it lives.
    pub loader: Option<EbpfLoader>,
    /// The object's counters.
    pub metrics_rdr: Option<MetricsReader>,
}

impl ExecutableDigests {
    /// The agent's own read alone, with the reason the kernel takes none
    /// published where the kernel-features endpoint reads it.
    fn userspace_only(
        digester: Arc<dyn ports::secondary::executable_digest_port::ExecutableDigester>,
        reason: String,
    ) -> Self {
        adapters::ebpf::exec_digest::publish_status(
            adapters::ebpf::exec_digest::ExecDigestStatus {
                attached: false,
                reason: Some(reason),
            },
        );
        Self {
            digester,
            loader: None,
            metrics_rdr: None,
        }
    }
}

/// The digester the process table asks: the SHA-256 the kernel took at exec
/// where this host can take it, the agent's own read of the file for
/// everything else and wherever it cannot.
///
/// A host that cannot is not a failure to start: the digests are the same
/// SHA-256 either way, and why the kernel takes none is said once and
/// published for the kernel-features endpoint.
pub fn executable_digests(
    config: &AgentConfig,
    ebpf_dir: &str,
    proc_root: &Path,
    metrics: &AgentMetrics,
) -> ExecutableDigests {
    let userspace: Arc<dyn ports::secondary::executable_digest_port::ExecutableDigester> =
        Arc::new(adapters::container::ProcExecutableDigester::new(proc_root));
    if !config.process_table.enabled || !config.process_table.kernel_digest {
        metrics.clear_ebpf_program_status("lsm_exec_digest");
        let reason = if config.process_table.enabled {
            "the kernel digest is turned off in the configuration"
        } else {
            "the process table is turned off in the configuration"
        };
        return ExecutableDigests::userspace_only(userspace, reason.to_string());
    }
    match start_exec_digest(ebpf_dir, proc_root, Arc::clone(&userspace)) {
        Ok(started) => {
            metrics.set_ebpf_program_status("lsm_exec_digest", true);
            adapters::ebpf::exec_digest::publish_status(
                adapters::ebpf::exec_digest::ExecDigestStatus {
                    attached: true,
                    reason: None,
                },
            );
            info!(
                "executable digests taken by the kernel at exec, the agent's own read for the rest"
            );
            started
        }
        Err(reason) => {
            metrics.set_ebpf_program_status("lsm_exec_digest", false);
            warn!("executable digests taken by the agent's own read only: {reason}");
            ExecutableDigests::userspace_only(userspace, reason)
        }
    }
}

/// Load the exec digest object, write its layout and attach its three hooks.
///
/// The host is asked first: an LSM program on a kernel not running the BPF
/// LSM loads and then never runs, and one without IMA has nothing to hash
/// with. The layout is written before the hooks attach, and the hooks that
/// drop an entry attach before the one that takes it.
///
/// # Errors
///
/// Returns why the kernel cannot take the digests here, in one sentence.
fn start_exec_digest(
    ebpf_dir: &str,
    proc_root: &Path,
    userspace: Arc<dyn ports::secondary::executable_digest_port::ExecutableDigester>,
) -> Result<ExecutableDigests, String> {
    if let Some(refusal) = adapters::ebpf::exec_digest::host_refusal(
        adapters::ebpf::lsm_probe::status(),
        adapters::ebpf::file_kfunc_probe::init_cached(),
    ) {
        return Err(refusal);
    }
    let offsets = adapters::ebpf::exec_digest::resolve_offsets()?;
    let program_bytes =
        read_ebpf_program(ebpf_dir, adapters::ebpf::exec_digest::EXEC_DIGEST_OBJECT)
            .map_err(|e| format!("the object is missing: {e}"))?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)
            .map_err(|e| format!("the kernel refused the object: {e}"))?;
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "EXEC_DIGEST_METRICS").ok();
    let mut maps = adapters::ebpf::exec_digest::ExecDigestMaps::new(loader.ebpf_mut())
        .map_err(|e| e.to_string())?;
    maps.arm(offsets).map_err(|e| e.to_string())?;
    let mut attacher = adapters::ebpf::exec_digest::ExecDigestAttacher::new();
    attacher.attach(&loader)?;
    let digester = adapters::ebpf::exec_digest::KernelExecutableDigester::new(
        maps,
        attacher,
        Arc::new(adapters::container::ProcExecutableResolver::new(proc_root)),
        userspace,
    );
    Ok(ExecutableDigests {
        digester: Arc::new(digester),
        loader: Some(loader),
        metrics_rdr,
    })
}

/// How often the configured paths are stat-ed again.
///
/// A package upgrade replaces a binary with a new inode, and until the set is
/// rewritten the upgraded binary is outside it. Thirty seconds is the longest
/// an enforcing node refuses an upgraded daemon.
const EXEC_NETWORK_REFRESH: Duration = Duration::from_secs(30);

/// Keep the kernel's set on the files the paths name now.
pub(crate) async fn refresh_exec_network(
    mut maps: adapters::ebpf::exec_network::ExecNetworkMaps,
    paths: Vec<String>,
    enforce: bool,
    cancel: CancellationToken,
) {
    let mut tick = tokio::time::interval(EXEC_NETWORK_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = tick.tick() => {
                let (keys, missing) = adapters::ebpf::exec_network::allowed_keys(&paths);
                for entry in &missing {
                    debug!("network executables: {entry}");
                }
                if let Err(e) = maps.replace(&keys) {
                    warn!("network executables refresh failed, the previous set stays: {e}");
                    continue;
                }
                adapters::ebpf::exec_network::publish_status(
                    adapters::ebpf::exec_network::ExecNetworkStatus {
                        attached: true,
                        enforcing: enforce,
                        executables: maps.held(),
                        reason: None,
                    },
                );
            }
        }
    }
}

/// What start-up hands the write refusal wiring.
struct WriteRefusalWiring<'a> {
    ebpf_dir: &'a str,
    config: &'a infrastructure::config::WriteRefusalConfig,
    metrics: &'a Arc<AgentMetrics>,
    alert_tx: &'a mpsc::Sender<application::alert_event::AlertEvent>,
    metrics_readers: &'a mut Vec<MetricsReader>,
    cancel: &'a CancellationToken,
    app_state: &'a AppState,
}

/// Start the write refusal when the configuration turns it on, and say why
/// when it cannot be.
fn wire_write_refusal(w: &mut WriteRefusalWiring<'_>) -> Option<WriteRefusalRunning> {
    let handle = start_write_refusal_run(&WriteRefusalStart {
        ebpf_dir: w.ebpf_dir,
        config: w.config,
        metrics: w.metrics,
        alert_tx: w.alert_tx,
        cancel: w.cancel,
    })?;
    let WriteRefusalHandle {
        mut running,
        set: _,
        control,
    } = handle;
    w.app_state.install_write_refusal_control(control);
    if let Some(rdr) = running.take_metrics_reader() {
        w.metrics_readers.push(rdr);
    }
    Some(running)
}

/// What starting the write refusal needs.
pub struct WriteRefusalStart<'a> {
    /// Where the eBPF objects are read from.
    pub ebpf_dir: &'a str,
    /// The `file_watch.write_refusal` block.
    pub config: &'a infrastructure::config::WriteRefusalConfig,
    /// Where the program's status is recorded.
    pub metrics: &'a Arc<AgentMetrics>,
    /// Where a writer reported by the kernel becomes an alert.
    pub alert_tx: &'a mpsc::Sender<application::alert_event::AlertEvent>,
    /// Ends the readers and the refresh.
    pub cancel: &'a CancellationToken,
}

/// What holds a write refusal in force. Dropping it ends the refusal and
/// lets every write through, which is how it fails open.
pub enum WriteRefusalRunning {
    /// The BPF LSM route.
    Kernel {
        /// The two LSM links, declared first so they go before the object.
        attacher: adapters::ebpf::write_refusal::WriteRefusalAttacher,
        /// The loaded object.
        loader: Box<EbpfLoader>,
        /// The program's counters, for whoever polls them.
        metrics_reader: Option<MetricsReader>,
    },
    /// The fanotify route: a permission group on a bounded set of inodes,
    /// closed when this is dropped.
    Fanotify(adapters::write_refusal_fanotify::FanotifyRefusal),
}

impl WriteRefusalRunning {
    /// The program's counters, once, on the route that has a program.
    pub fn take_metrics_reader(&mut self) -> Option<MetricsReader> {
        match self {
            Self::Kernel { metrics_reader, .. } => metrics_reader.take(),
            Self::Fanotify(_) => None,
        }
    }
}

/// A running write refusal.
pub struct WriteRefusalHandle {
    /// What holds it in force.
    pub running: WriteRefusalRunning,
    /// The watched paths and expected writers, which the caller may replace;
    /// the refusal follows them at the next refresh.
    pub set: Arc<std::sync::RwLock<adapters::ebpf::write_refusal::WriteRefusalSet>>,
    /// Its mode and what it would have refused in shadow, read and promoted
    /// through the API.
    pub control: Arc<application::write_refusal_control::WriteRefusalControl>,
}

/// Start the write refusal the configuration asks for, on the route it
/// names: the BPF LSM, the fanotify fallback, or the first where the second
/// stands in for a kernel without the first.
///
/// `None` when it is turned off or cannot be put in force here, with the
/// reason published for the kernel-features endpoint.
pub fn start_write_refusal_run(start: &WriteRefusalStart<'_>) -> Option<WriteRefusalHandle> {
    use adapters::ebpf::write_refusal as wr;
    use domain::ransom::WriteRefusalRoute;
    if !start.config.enabled {
        start.metrics.clear_ebpf_program_status("lsm_write_refusal");
        wr::publish_status(wr::WriteRefusalStatus {
            reason: Some("the write refusal is turned off in the configuration".to_string()),
            ..wr::WriteRefusalStatus::default()
        });
        return None;
    }
    let policy = wr::WriteRefusalPolicy {
        enforce: start.config.mode == domain::firewall::entity::RuleMode::Enforce,
        threshold: start.config.threshold,
        window_ns: start.config.window_secs.saturating_mul(1_000_000_000),
        count_by: start.config.count_by,
    };
    let set = wr::WriteRefusalSet {
        data: start.config.paths.clone(),
        system: start.config.system_paths.clone(),
        writers: start.config.system_writers.clone(),
    };
    let control = Arc::new(
        application::write_refusal_control::WriteRefusalControl::new(
            policy.enforce,
            adapters::ebpf::ringbuf_observer::boottime_now_ns(),
        ),
    );
    let kernel = match start.config.route {
        WriteRefusalRoute::Fanotify => None,
        WriteRefusalRoute::Auto | WriteRefusalRoute::BpfLsm => {
            Some(start_write_refusal(start.ebpf_dir, &set, &policy))
        }
    };
    start
        .metrics
        .set_ebpf_program_status("lsm_write_refusal", matches!(kernel, Some(Ok(_))));
    match kernel {
        Some(Ok(started)) => Some(run_kernel_write_refusal(
            start, started, set, &policy, control,
        )),
        Some(Err(reason)) if start.config.route == WriteRefusalRoute::BpfLsm => {
            warn!(
                "write refusal unavailable, the detection still stops a run but the kernel refuses no write: {reason}"
            );
            wr::publish_status(wr::WriteRefusalStatus {
                reason: Some(reason),
                ..wr::WriteRefusalStatus::default()
            });
            None
        }
        Some(Err(reason)) => {
            info!(
                "write refusal: the BPF LSM route is unavailable, trying the fanotify fallback: {reason}"
            );
            run_fanotify_write_refusal(start, set, &policy, Some(reason), control)
        }
        None => run_fanotify_write_refusal(start, set, &policy, None, control),
    }
}

/// The workload a writer in shadow is counted under: its cgroup, read off
/// procfs while it runs, else the cgroup the kernel named.
fn shadow_workload(tgid: u32, cgroup_id: u64) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{tgid}/cgroup"))
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix("0::"))
                .map(str::to_string)
        })
        .or_else(|| (cgroup_id != 0).then(|| format!("cgroup {cgroup_id}")))
}

/// Turn the records of either route into alerts, or, for a write only
/// counted in shadow, into the shadow reading.
fn forward_write_refusal_records(
    start: &WriteRefusalStart<'_>,
    mut record_rx: mpsc::Receiver<domain::ransom::WriteRefusalRecord>,
    control: Arc<application::write_refusal_control::WriteRefusalControl>,
) {
    let alert_tx = start.alert_tx.clone();
    tokio::spawn(async move {
        while let Some(record) = record_rx.recv().await {
            // Named by the pipeline off the thread group: the decision
            // carries the file, not the workload.
            let alert = domain::alert::entity::Alert::from_write_refusal(&record);
            if !record.refused {
                control.record(domain::ransom::ShadowVerdict {
                    at_ns: record.at_ns,
                    pid: record.tgid,
                    exe: std::fs::read_link(format!("/proc/{}/exe", record.tgid))
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned()),
                    workload: shadow_workload(record.tgid, record.cgroup_id),
                    message: alert.message,
                });
                continue;
            }
            if alert_tx
                .send(application::alert_event::AlertEvent::WorkloadDenial(
                    Box::new(alert),
                ))
                .await
                .is_err()
            {
                break;
            }
        }
    });
}

/// Say what the refusal now does, once, at start.
fn log_write_refusal_started(
    set: &adapters::ebpf::write_refusal::WriteRefusalSet,
    policy: &adapters::ebpf::write_refusal::WriteRefusalPolicy,
    route: &str,
) {
    if policy.enforce {
        warn!(
            route,
            data_paths = set.data.len(),
            system_paths = set.system.len(),
            threshold = policy.threshold,
            "write refusal enforce: a writer past the threshold under a data path, or an unexpected writer under a system path, is refused its next write-open"
        );
    } else {
        info!(
            route,
            data_paths = set.data.len(),
            system_paths = set.system.len(),
            threshold = policy.threshold,
            "write refusal shadow: what would be refused is reported, not refused"
        );
    }
}

/// Keep a loaded and attached BPF LSM refusal: its reader, its alerts and
/// its refresh.
fn run_kernel_write_refusal(
    start: &WriteRefusalStart<'_>,
    started: WriteRefusalStarted,
    set: adapters::ebpf::write_refusal::WriteRefusalSet,
    policy: &adapters::ebpf::write_refusal::WriteRefusalPolicy,
    control: Arc<application::write_refusal_control::WriteRefusalControl>,
) -> WriteRefusalHandle {
    use adapters::ebpf::write_refusal as wr;
    let WriteRefusalStarted {
        loader,
        metrics_rdr,
        maps,
        attacher,
        reader,
    } = started;
    let (record_tx, record_rx) =
        mpsc::channel::<domain::ransom::WriteRefusalRecord>(WORKLOAD_DENIAL_CHANNEL_CAPACITY);
    let rb_obs = RingBufObserver::new(
        wr::WRITE_REFUSAL_OBJECT,
        Arc::clone(start.metrics) as Arc<dyn MetricsPort>,
    );
    let reader_cancel = start.cancel.clone();
    tokio::spawn(async move {
        reader.run(record_tx, reader_cancel, rb_obs).await;
    });
    forward_write_refusal_records(start, record_rx, Arc::clone(&control));
    log_write_refusal_started(&set, policy, "bpf_lsm");
    let shared = Arc::new(std::sync::RwLock::new(set));
    tokio::spawn(refresh_write_refusal(
        maps,
        Arc::clone(&shared),
        control.follow(),
        start.cancel.clone(),
    ));
    WriteRefusalHandle {
        running: WriteRefusalRunning::Kernel {
            attacher,
            loader: Box::new(loader),
            metrics_reader: metrics_rdr,
        },
        set: shared,
        control,
    }
}

/// The openers read in-process, from this host's procfs, when the agent
/// holds the privilege itself.
fn read_local_openers(tids: &[u32]) -> Vec<adapters::write_refusal_fanotify::OpenerReading> {
    ebpfsentinel_warden::write_refusal::read_openers(std::path::Path::new("/proc"), tids)
}

/// Start the fanotify fallback, `kernel` being why the BPF LSM route did
/// not, when it was tried.
fn run_fanotify_write_refusal(
    start: &WriteRefusalStart<'_>,
    set: adapters::ebpf::write_refusal::WriteRefusalSet,
    policy: &adapters::ebpf::write_refusal::WriteRefusalPolicy,
    kernel: Option<String>,
    control: Arc<application::write_refusal_control::WriteRefusalControl>,
) -> Option<WriteRefusalHandle> {
    use adapters::ebpf::write_refusal as wr;
    use adapters::write_refusal_fanotify as fan;
    let (record_tx, record_rx) =
        mpsc::channel::<domain::ransom::WriteRefusalRecord>(WORKLOAD_DENIAL_CHANNEL_CAPACITY);
    let mut placed = None;
    let started = fan::FallbackPlan::walk(&set, fan::mark_bound()).and_then(|plan| {
        for entry in &plan.missing {
            warn!("write refusal: {entry}, left out until it exists");
        }
        placed = Some(plan.clone());
        fan::FanotifyRefusal::start(
            plan,
            policy,
            fan::FallbackSinks {
                metrics: Arc::clone(start.metrics) as Arc<dyn MetricsPort>,
                records: record_tx,
                mode: control.follow(),
            },
            fan::LocalRefusal {
                group: ebpfsentinel_warden::write_refusal::permission_group,
                read: read_local_openers,
            },
        )
    });
    let refusal = match started {
        Ok(refusal) => refusal,
        Err(fallback) => {
            let reason = match kernel {
                Some(kernel) => {
                    format!("{kernel}; the fanotify fallback cannot run either: {fallback}")
                }
                None => fallback,
            };
            warn!(
                "write refusal unavailable, the detection still stops a run but no write is refused: {reason}"
            );
            wr::publish_status(wr::WriteRefusalStatus {
                reason: Some(reason),
                ..wr::WriteRefusalStatus::default()
            });
            return None;
        }
    };
    forward_write_refusal_records(start, record_rx, Arc::clone(&control));
    log_write_refusal_started(&set, policy, "fanotify");
    let shared = Arc::new(std::sync::RwLock::new(set));
    tokio::spawn(refresh_fanotify_write_refusal(
        refusal.plans(),
        placed,
        Arc::clone(&shared),
        start.cancel.clone(),
    ));
    Some(WriteRefusalHandle {
        running: WriteRefusalRunning::Fanotify(refusal),
        set: shared,
        control,
    })
}

/// What a started write refusal hands back to start-up.
pub struct WriteRefusalStarted {
    loader: EbpfLoader,
    metrics_rdr: Option<MetricsReader>,
    maps: adapters::ebpf::write_refusal::WriteRefusalMaps,
    attacher: adapters::ebpf::write_refusal::WriteRefusalAttacher,
    reader: adapters::ebpf::write_refusal::WriteRefusalEventReader,
}

/// Load the write refusal object, write the watched set, the expected
/// writers and the slot, then attach both hooks.
///
/// # Errors
///
/// Returns why the refusal cannot be put in force here, in one sentence.
pub fn start_write_refusal(
    ebpf_dir: &str,
    set: &adapters::ebpf::write_refusal::WriteRefusalSet,
    policy: &adapters::ebpf::write_refusal::WriteRefusalPolicy,
) -> Result<WriteRefusalStarted, String> {
    use adapters::ebpf::write_refusal as wr;
    let host = adapters::ebpf::lsm_probe::status();
    if !host.active {
        let reason = host
            .reason
            .clone()
            .unwrap_or_else(|| "the BPF LSM is not active on this host".to_string());
        return Err(match &host.remedy {
            Some(remedy) => format!("{reason}; {remedy}"),
            None => reason,
        });
    }
    let offsets = wr::resolve_offsets()?;
    let program_bytes = read_ebpf_program(ebpf_dir, wr::WRITE_REFUSAL_OBJECT)
        .map_err(|e| format!("the object is missing: {e}"))?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)
            .map_err(|e| format!("the kernel refused the object: {e}"))?;
    adapters::ebpf::pidns::publish_or_warn(
        loader.ebpf_mut(),
        &host_proc_root(),
        "lsm-write-refusal",
    );
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "WRITE_REFUSAL_METRICS").ok();
    let mut maps = wr::WriteRefusalMaps::new(loader.ebpf_mut()).map_err(|e| e.to_string())?;
    let reader = wr::WriteRefusalEventReader::new(loader.ebpf_mut(), maps.watched())
        .map_err(|e| e.to_string())?;
    let missing = maps.apply(set).map_err(|e| e.to_string())?;
    for entry in &missing {
        warn!("write refusal: {entry}, left out until it exists");
    }
    maps.arm(offsets, policy).map_err(|e| e.to_string())?;
    let mut attacher = wr::WriteRefusalAttacher::new();
    attacher.attach(&loader)?;
    let mut status = maps.status(policy.enforce);
    status.attached = attacher.attached();
    wr::publish_status(status);
    Ok(WriteRefusalStarted {
        loader,
        metrics_rdr,
        maps,
        attacher,
        reader,
    })
}

/// How often the watched paths and the expected writers are stat-ed again
/// and the counts of writers whose window has passed are removed.
const WRITE_REFUSAL_REFRESH: Duration = Duration::from_secs(30);

/// Keep the kernel's watched set on the paths the shared set names now, the
/// expected writers on the files they are now, and the counter map on the
/// writers of the current window.
async fn refresh_write_refusal(
    mut maps: adapters::ebpf::write_refusal::WriteRefusalMaps,
    set: Arc<std::sync::RwLock<adapters::ebpf::write_refusal::WriteRefusalSet>>,
    mut mode: tokio::sync::watch::Receiver<bool>,
    cancel: CancellationToken,
) {
    use adapters::ebpf::write_refusal as wr;
    let mut enforce = *mode.borrow_and_update();
    let mut tick = tokio::time::interval(WRITE_REFUSAL_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            Ok(()) = mode.changed() => {
                let next = *mode.borrow_and_update();
                match maps.set_enforce(next) {
                    Ok(()) => {
                        enforce = next;
                        warn!(enforce, "write refusal: the mode changed without a restart");
                        wr::publish_status(maps.status(enforce));
                    }
                    Err(e) => warn!("write refusal: the mode could not be changed, it stays: {e}"),
                }
            }
            _ = tick.tick() => {
                let removed = maps.sweep();
                if removed > 0 {
                    debug!(removed, "write refusal: expired writer counts removed");
                }
                let current = set
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                match maps.apply(&current) {
                    Ok(missing) => {
                        for entry in &missing {
                            debug!("write refusal: {entry}");
                        }
                    }
                    Err(e) => {
                        warn!("write refusal refresh failed, the previous set stays: {e}");
                        continue;
                    }
                }
                wr::publish_status(maps.status(enforce));
            }
        }
    }
}

/// Walk the shared set again at every refresh and hand the fanotify
/// handler the marks it needs now, only when they moved: replacing them
/// flushes the group, and an unchanged set is not worth that instant.
async fn refresh_fanotify_write_refusal(
    plans: std::sync::mpsc::Sender<adapters::write_refusal_fanotify::FallbackPlan>,
    mut held: Option<adapters::write_refusal_fanotify::FallbackPlan>,
    set: Arc<std::sync::RwLock<adapters::ebpf::write_refusal::WriteRefusalSet>>,
    cancel: CancellationToken,
) {
    use adapters::write_refusal_fanotify as fan;
    let mut tick = tokio::time::interval(WRITE_REFUSAL_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = tick.tick() => {
                let current = set
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let walked = tokio::task::spawn_blocking(move || {
                    fan::FallbackPlan::walk(&current, fan::mark_bound())
                })
                .await;
                let plan = match walked {
                    Ok(Ok(plan)) => plan,
                    Ok(Err(e)) => {
                        warn!("write refusal refresh failed, the previous marks stay: {e}");
                        continue;
                    }
                    Err(e) => {
                        warn!("write refusal refresh did not complete: {e}");
                        continue;
                    }
                };
                if held.as_ref() == Some(&plan) {
                    continue;
                }
                if plans.send(plan.clone()).is_err() {
                    warn!("write refusal: the fanotify handler is gone, the refresh stops");
                    break;
                }
                held = Some(plan);
            }
        }
    }
}

/// What a started guard hands back to start-up.
pub struct BpfGuardStarted {
    pub(crate) loader: EbpfLoader,
    pub(crate) metrics_rdr: Option<MetricsReader>,
    pub(crate) maps: adapters::ebpf::bpf_guard::BpfGuardMaps,
    pub(crate) attacher: adapters::ebpf::bpf_guard::BpfGuardAttacher,
    pub(crate) tasks: adapters::ebpf::bpf_guard::GuardTasks,
}

/// Load the guard, write the allowed tasks and the agent's own ids, arm it,
/// then attach both hooks.
///
/// # Errors
///
/// Returns why the node is unprotected, in one sentence.
pub fn start_bpf_guard(ebpf_dir: &str) -> Result<BpfGuardStarted, String> {
    let host = adapters::ebpf::lsm_probe::status();
    if !host.active {
        let reason = host
            .reason
            .clone()
            .unwrap_or_else(|| "the BPF LSM is not active on this host".to_string());
        return Err(match &host.remedy {
            Some(remedy) => format!("{reason}; {remedy}"),
            None => reason,
        });
    }
    let layout = adapters::ebpf::bpf_guard::resolve_layout()?;
    let program_bytes = read_ebpf_program(ebpf_dir, adapters::ebpf::bpf_guard::BPF_GUARD_OBJECT)
        .map_err(|e| format!("the object is missing: {e}"))?;
    // One of the two `bpf` programs reads past the arguments this kernel's
    // hook takes and is refused by the verifier, which is expected.
    let mut loader = EbpfLoader::load_with_pin_path_optional(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        &[
            adapters::ebpf::bpf_guard::BPF_GUARD_CMD_PROGRAM_3,
            adapters::ebpf::bpf_guard::BPF_GUARD_CMD_PROGRAM_4,
        ],
    )
    .map_err(|e| format!("the kernel refused the object: {e}"))?;
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "BPF_GUARD_METRICS").ok();
    let mut maps = adapters::ebpf::bpf_guard::BpfGuardMaps::new(loader.ebpf_mut())
        .map_err(|e| e.to_string())?;
    let mut tasks = adapters::ebpf::bpf_guard::GuardTasks::from_env();
    maps.set_tasks(&tasks.read()?).map_err(|e| e.to_string())?;
    let mut attacher = adapters::ebpf::bpf_guard::BpfGuardAttacher::new();
    attacher.attach(&loader, layout.cmd_program)?;
    // Read after the attach so the guard's own links are among the ids.
    maps.replace(&adapters::ebpf::bpf_guard::own_ids())
        .map_err(|e| e.to_string())?;
    maps.arm(layout.config).map_err(|e| e.to_string())?;
    publish_guard_status(&maps);
    Ok(BpfGuardStarted {
        loader,
        metrics_rdr,
        maps,
        attacher,
        tasks,
    })
}

fn publish_guard_status(maps: &adapters::ebpf::bpf_guard::BpfGuardMaps) {
    let (maps, links, tasks) = maps.counts();
    adapters::ebpf::bpf_guard::publish_status(adapters::ebpf::bpf_guard::BpfGuardStatus {
        protected: true,
        maps,
        links,
        tasks,
        reason: None,
    });
}

/// How often the agent's own descriptors and the warden's identity are read
/// again: a warden that restarted is unprotected for at most this long.
const BPF_GUARD_REFRESH: Duration = Duration::from_secs(30);

/// How long the guard waits after an object load before reading the
/// descriptors, so the links attached from that object right after its load
/// are read in the same pass.
const BPF_GUARD_SETTLE: Duration = Duration::from_millis(500);

/// Keep the guard on what the agent holds now and on the warden as it runs
/// now. An object loaded after start-up is read within [`BPF_GUARD_SETTLE`]
/// of its load, rather than at the next tick.
pub(crate) async fn refresh_bpf_guard(
    mut maps: adapters::ebpf::bpf_guard::BpfGuardMaps,
    mut tasks: adapters::ebpf::bpf_guard::GuardTasks,
    cancel: CancellationToken,
) {
    use adapters::ebpf::bpf_guard::next_object_loaded;
    let mut tick = tokio::time::interval(BPF_GUARD_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            () = next_object_loaded() => {
                // Loads come in bursts at start-up; read once the burst
                // settled rather than once per object.
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        () = next_object_loaded() => {}
                        () = tokio::time::sleep(BPF_GUARD_SETTLE) => break,
                    }
                }
                let ids = adapters::ebpf::bpf_guard::own_ids();
                if let Err(e) = maps.replace(&ids) {
                    warn!("guard refresh failed, the previous ids stay: {e}");
                }
                publish_guard_status(&maps);
            }
            _ = tick.tick() => {
                let ids = adapters::ebpf::bpf_guard::own_ids();
                if let Err(e) = maps.replace(&ids) {
                    warn!("guard refresh failed, the previous ids stay: {e}");
                    continue;
                }
                // The warden answers over a blocking socket, so it is asked
                // off the runtime's worker threads.
                let asked = tokio::task::spawn_blocking(move || {
                    let read = tasks.read();
                    (tasks, read)
                })
                .await;
                let Ok((back, read)) = asked else {
                    warn!("guard refresh lost the allowed tasks, the previous ones stay");
                    break;
                };
                tasks = back;
                match read {
                    Ok(read) => {
                        if let Err(e) = maps.set_tasks(&read) {
                            warn!("guard refresh could not write the allowed tasks: {e}");
                        }
                    }
                    Err(e) => warn!("guard refresh: {e}"),
                }
                publish_guard_status(&maps);
            }
        }
    }
}

/// What arming the tamper guard needs.
pub struct TamperGuardStart<'a> {
    /// Where the eBPF objects are read from.
    pub ebpf_dir: &'a str,
    /// What the guard protects.
    pub targets: adapters::ebpf::tamper_guard::TamperGuardTargets,
    /// The signals refused, one bit per signal number.
    pub signals: u64,
    /// Where the program's status and its ring are recorded.
    pub metrics: &'a Arc<AgentMetrics>,
    /// Where every refusal becomes an alert.
    pub alert_tx: &'a mpsc::Sender<application::alert_event::AlertEvent>,
    /// Ends the reader and the refresh.
    pub cancel: &'a CancellationToken,
}

/// A running tamper guard. Dropping it detaches the hooks, which is the only
/// way the guard ends short of the process ending.
pub struct TamperGuardHandle {
    /// The five LSM links, declared first so they go before the object.
    pub attacher: adapters::ebpf::tamper_guard::TamperGuardAttacher,
    /// The loaded object.
    pub loader: EbpfLoader,
    /// The program's counters, for whoever polls them.
    pub metrics_reader: Option<MetricsReader>,
    /// The maps the stop window is opened in.
    pub maps: Arc<tokio::sync::Mutex<adapters::ebpf::tamper_guard::TamperGuardMaps>>,
}

/// Load the tamper guard, protect the agent, the warden and the targets,
/// attach every hook, then arm it, so a hook never decides on a half-written
/// set.
///
/// The community agent never calls this: the object refuses nothing until
/// it is armed, and arming is for the build that holds the licence for it.
///
/// # Errors
///
/// Returns why the agent can be stopped like any process here, in one
/// sentence, also published for the kernel-features endpoint.
pub fn start_tamper_guard(start: TamperGuardStart<'_>) -> Result<TamperGuardHandle, String> {
    use adapters::ebpf::tamper_guard as tg;
    let started = load_tamper_guard(&start);
    start
        .metrics
        .set_ebpf_program_status("lsm_tamper_guard", started.is_ok());
    let (handle, reader) = match started {
        Ok(started) => started,
        Err(reason) => {
            tg::publish_status(tg::TamperGuardStatus {
                reason: Some(reason.clone()),
                ..tg::TamperGuardStatus::default()
            });
            return Err(reason);
        }
    };
    let (record_tx, mut record_rx) =
        mpsc::channel::<domain::tamper::TamperRefusal>(WORKLOAD_DENIAL_CHANNEL_CAPACITY);
    let observer = RingBufObserver::new(
        tg::TAMPER_GUARD_OBJECT,
        Arc::clone(start.metrics) as Arc<dyn MetricsPort>,
    );
    let reader_cancel = start.cancel.clone();
    tokio::spawn(async move {
        reader.run(record_tx, reader_cancel, observer).await;
    });
    let alert_tx = start.alert_tx.clone();
    tokio::spawn(async move {
        while let Some(refusal) = record_rx.recv().await {
            warn!(
                caller = refusal.caller_tgid,
                comm = %refusal.caller_comm,
                "{}",
                refusal.message()
            );
            let alert = domain::alert::entity::Alert::from_tamper_refusal(&refusal);
            if alert_tx
                .send(application::alert_event::AlertEvent::System(Box::new(
                    alert,
                )))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    tokio::spawn(refresh_tamper_guard(
        Arc::clone(&handle.maps),
        start.targets,
        adapters::ebpf::bpf_guard::GuardTasks::from_env(),
        start.cancel.clone(),
    ));
    Ok(handle)
}

fn load_tamper_guard(
    start: &TamperGuardStart<'_>,
) -> Result<
    (
        TamperGuardHandle,
        adapters::ebpf::tamper_guard::TamperGuardEventReader,
    ),
    String,
> {
    use adapters::ebpf::tamper_guard as tg;
    let host = adapters::ebpf::lsm_probe::status();
    if !host.active {
        let reason = host
            .reason
            .clone()
            .unwrap_or_else(|| "the BPF LSM is not active on this host".to_string());
        return Err(match &host.remedy {
            Some(remedy) => format!("{reason}; {remedy}"),
            None => reason,
        });
    }
    let layout = tg::resolve_layout()?;
    let program_bytes = read_ebpf_program(start.ebpf_dir, tg::TAMPER_GUARD_OBJECT)
        .map_err(|e| format!("the object is missing: {e}"))?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)
            .map_err(|e| format!("the kernel refused the object: {e}"))?;
    let metrics_reader = MetricsReader::new(loader.ebpf_mut(), "TAMPER_GUARD_METRICS").ok();
    let mut maps = tg::TamperGuardMaps::new(loader.ebpf_mut()).map_err(|e| e.to_string())?;
    let reader = tg::TamperGuardEventReader::new(loader.ebpf_mut(), maps.paths())
        .map_err(|e| e.to_string())?;
    let mut tasks = adapters::ebpf::bpf_guard::GuardTasks::from_env();
    maps.set_tasks(&tasks.read()?).map_err(|e| e.to_string())?;
    let (inodes, missing) = start.targets.resolve();
    for entry in &missing {
        info!("tamper guard: {entry}, protected once it exists");
    }
    maps.set_inodes(&inodes).map_err(|e| e.to_string())?;
    let mut attacher = tg::TamperGuardAttacher::new();
    attacher.attach(&loader)?;
    maps.arm(layout, start.signals).map_err(|e| e.to_string())?;
    let status = maps.status();
    warn!(
        tasks = status.tasks,
        inodes = status.inodes,
        "tamper guard armed: a signal, a trace or an unpin aimed at the agent is refused unless a signed stop opens the window"
    );
    tg::publish_status(status);
    Ok((
        TamperGuardHandle {
            attacher,
            loader,
            metrics_reader,
            maps: Arc::new(tokio::sync::Mutex::new(maps)),
        },
        reader,
    ))
}

/// How often the protected tasks and inodes are read again: a warden that
/// restarted is another thread group, and a pin written after start-up is
/// another inode.
const TAMPER_GUARD_REFRESH: Duration = Duration::from_secs(30);

async fn refresh_tamper_guard(
    maps: Arc<tokio::sync::Mutex<adapters::ebpf::tamper_guard::TamperGuardMaps>>,
    targets: adapters::ebpf::tamper_guard::TamperGuardTargets,
    mut tasks: adapters::ebpf::bpf_guard::GuardTasks,
    cancel: CancellationToken,
) {
    let mut tick = tokio::time::interval(TAMPER_GUARD_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = tick.tick() => {
                let asked = tokio::task::spawn_blocking(move || {
                    let read = tasks.read();
                    (tasks, read)
                })
                .await;
                let Ok((back, read)) = asked else {
                    warn!("tamper guard refresh lost the protected tasks, the previous ones stay");
                    break;
                };
                tasks = back;
                let (inodes, _) = targets.resolve();
                let mut held = maps.lock().await;
                match read {
                    Ok(read) => {
                        if let Err(e) = held.set_tasks(&read) {
                            warn!("tamper guard refresh could not write the protected tasks: {e}");
                        }
                    }
                    Err(e) => warn!("tamper guard refresh: {e}"),
                }
                if let Err(e) = held.set_inodes(&inodes) {
                    warn!("tamper guard refresh could not write the protected inodes: {e}");
                }
                adapters::ebpf::tamper_guard::publish_status(held.status());
            }
        }
    }
}

/// Load the uprobe DLP program: attach uprobes to SSL functions, start DLP event reader.
/// Known SSL/TLS library candidates for uprobe attachment.
/// Checked in order: OpenSSL 3, OpenSSL 1.1, generic libssl, `BoringSSL`.
const SSL_LIBRARY_CANDIDATES: &[&str] = &[
    "libssl.so.3",     // OpenSSL 3.x (Debian 12+, Ubuntu 22.04+, Fedora 36+)
    "libssl.so.1.1",   // OpenSSL 1.1.x (Debian 11, Ubuntu 20.04, CentOS 8)
    "libssl.so",       // Generic symlink (some distros)
    "libboringssl.so", // BoringSSL (Google services, Envoy proxy)
];

pub fn try_load_uprobe_dlp(
    ebpf_dir: &str,
    config: &AgentConfig,
    pin_path: &str,
    scope: Option<&Arc<application::dlp_scope_service::DlpScopeService>>,
) -> anyhow::Result<(
    EbpfLoader,
    Option<MetricsReader>,
    DlpEventReader,
    adapters::ebpf::DlpUprobeAttacher,
    adapters::ebpf::DlpUprobeAttacher,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "uprobe-dlp")?;
    let mut loader = EbpfLoader::load_with_pin_path(&program_bytes, pin_path)?;
    adapters::ebpf::pidns::publish_or_warn(loader.ebpf_mut(), &host_proc_root(), "uprobe-dlp");

    // The cgroup scope goes in before anything attaches. A probe armed first
    // and scoped afterwards reads every container on the node for the width of
    // that window, which on a shared node is a neighbour's plaintext in this
    // agent's ring buffer.
    push_dlp_cgroup_scope(&mut loader, config, scope)?;

    // How much of each TLS record one event carries. The size goes in only
    // where the loader kept the dynptr read; a probe it had to degrade copies
    // the bounded excerpt, and the size stays at zero so nothing asks it to.
    push_dlp_record_size(&mut loader, config);

    // How many events one process may emit per second, in before the first
    // probe fires so no process gets a window without it.
    push_dlp_process_budget(&mut loader, config);

    // Discover SSL libraries through the host proc root (`/host/proc` when the
    // host proc is bind-mounted into the agent), so the DLP uprobe sees
    // neighbouring containers' TLS, not only the agent's own. The same path is
    // valid in the warden's namespace when the host proc is mounted there too, so
    // a brokered attach needs no path translation.
    let proc_root = host_proc_root();
    // The scan attacher also owns the kernel TLS probes: they cover every
    // process at once, and its watcher retries them until the `tls` module is
    // loaded.
    let mut attacher =
        adapters::ebpf::DlpUprobeAttacher::with_programs(&proc_root, &loader)?.with_kernel_tls();
    // Second attacher over the same programs, for libraries the symbol scan
    // cannot find because they export neither `SSL_write` nor `SSL_read`. It
    // discovers nothing on its own: a caller hands it a path and the offsets it
    // resolved. Separate from the scan attacher so a reconcile pass, which
    // detaches whatever no live process maps, cannot tear down a probe placed
    // from a plan, and so each publishes its own half of the inventory.
    let mut extended = adapters::ebpf::DlpUprobeAttacher::with_programs(&proc_root, &loader)?
        .with_owner(adapters::ebpf::UPROBE_OWNER_EXTENDED_TLS);

    // Rootless posture: discovery (reading other processes' `/proc`) and the
    // privileged uprobe `BPF_LINK_CREATE` are both brokered to the warden. The
    // brokered `/proc` scan can be slow on a busy node, so it MUST NOT run on the
    // synchronous startup path - the lifecycle watcher (spawned by the caller)
    // performs the first scan and every attach asynchronously. Startup only arms
    // the module.
    if let Some(sock) = warden_sock_from_env() {
        extended = extended.with_warden_socket(sock.clone());
        attacher = attacher.with_warden_socket(sock);
    } else {
        // Direct posture: the agent scans `/proc` itself (fast, local). Attach to
        // every mapped SSL library now, and fall back to a system library so a
        // single host arms before any TLS workload appears.
        let mut attached = attacher.reconcile().attached;
        if attached == 0
            && let Some(ssl_path) = find_ssl_library_path(&proc_root)
        {
            info!(library = %ssl_path, "no mapped SSL library found; attaching to system library");
            attacher.attach_fallback_path(&ssl_path)?;
            attached = 1;
        }
        if attached == 0 {
            anyhow::bail!(
                "no SSL library found (no process maps one, and none on the system - tried: {}). \
                 DLP uprobe requires OpenSSL or BoringSSL. \
                 Install libssl-dev or equivalent package.",
                SSL_LIBRARY_CANDIDATES.join(", ")
            );
        }
    }

    // Kernel TLS plaintext sits behind a message iterator whose member offsets
    // the probe cannot resolve itself, so they go in before anything attaches.
    // A kernel with no `iov_iter` to describe is not a failure of the DLP
    // module: the uprobes carry on and only the kernel hook stays blind.
    match resolve_ktls_iter_offsets() {
        Ok(offsets) => {
            if let Err(e) = adapters::ebpf::push_ktls_iter_offsets(loader.ebpf_mut(), offsets) {
                warn!("failed to push kernel TLS iterator offsets to BPF: {e}");
            } else {
                info!(
                    msg_iter = offsets.msg_iter,
                    count = offsets.count,
                    "kernel TLS iterator BTF offsets resolved and pushed to BPF"
                );
            }
        }
        Err(e) => warn!("failed to resolve kernel TLS iterator BTF offsets: {e}"),
    }

    // The socket behind a kernel TLS call is what lets a DLP alert name a
    // destination. Same BTF reason as the iterator above, and the same
    // posture on failure: the probes keep reporting the leak and report no
    // flow, rather than reading a five-tuple out of the wrong offsets.
    match resolve_sock_offsets() {
        Ok(offsets) => {
            if let Err(e) = adapters::ebpf::push_sock_offsets(loader.ebpf_mut(), offsets) {
                warn!("failed to push socket BTF offsets to BPF: {e}");
            } else {
                info!(
                    skc_daddr = offsets.skc_daddr,
                    skc_dport = offsets.skc_dport,
                    "socket BTF offsets resolved and pushed to BPF"
                );
            }
        }
        Err(e) => {
            warn!("failed to resolve socket BTF offsets: {e}; DLP alerts will name no destination");
        }
    }

    let dlp_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "DLP_METRICS").ok();

    let reader = DlpEventReader::new(loader.ebpf_mut())?;

    info!("uprobe-dlp armed (discovery + attach run via the lifecycle watcher)");
    Ok((loader, dlp_metrics_rdr, reader, attacher, extended))
}

/// Resolve everything the kernel TLS probes need to walk a `struct msghdr`
/// from the running kernel's vmlinux BTF: the offset of the message iterator
/// inside the header, the iterator's own members, the `iovec` pair a vectored
/// iterator points at, and the two `enum iter_type` discriminants the probe
/// compares against.
///
/// The discriminants are read rather than written down because their order
/// changed between 6.4 and 6.5, so a constant compiled in here would describe
/// the wrong iterator kind on half the kernels this agent runs on.
///
/// # Errors
///
/// Returns an error if any member or enumerator is missing from the blob. A
/// partially-resolved layout is refused rather than pushed, because a probe
/// reading one wrong offset reports plaintext that was never sent.
/// Write the configured DLP cgroup scope into the datapath maps.
///
/// `all` keeps the mode the probes default to and touches the allow list not at
/// all. `workloads` resolves each configured cgroup path under the resolver's
/// cgroup root to its id and refuses to arm the probes when none of them exists
/// on this node, since an allow list that matches nothing captures nothing
/// while every counter says DLP is loaded.
fn push_dlp_record_size(loader: &mut EbpfLoader, config: &AgentConfig) {
    let mut status =
        adapters::ebpf::dlp_record::outcome(loader.degraded_programs(), config.dlp.record_bytes);
    if status.loaded {
        if let Err(e) = adapters::ebpf::dlp_record::push_dlp_record_bytes(
            loader.ebpf_mut(),
            status.record_bytes,
        ) {
            warn!("DLP whole-record size not written, the probes copy 4,096 bytes: {e}");
            status.loaded = false;
            status.reason = Some(format!("the record size could not be written: {e}"));
            status.record_bytes = 0;
        } else {
            info!(
                record_bytes = status.record_bytes,
                "DLP probes read whole TLS records"
            );
        }
    } else {
        warn!(
            reason = status.reason.as_deref().unwrap_or_default(),
            "DLP probes copy at most 4,096 bytes of each buffer"
        );
    }
    adapters::ebpf::dlp_record::publish_status(status);
}

/// Write `dlp.process_events_per_second` into the probes. A failed write
/// leaves the probes without a budget, which is what they did before one
/// existed, so it warns rather than refusing DLP.
fn push_dlp_process_budget(loader: &mut EbpfLoader, config: &AgentConfig) {
    let events = config.dlp.process_events_per_second;
    match adapters::ebpf::dlp_budget::push_dlp_process_budget(loader.ebpf_mut(), events) {
        Ok(()) if events == 0 => info!("DLP probes run without a per-process event budget"),
        Ok(()) => info!(
            events_per_second = events,
            "DLP probes hold each process to an event budget"
        ),
        Err(e) => warn!("DLP per-process event budget not written, no process is held to one: {e}"),
    }
}

fn push_dlp_cgroup_scope(
    loader: &mut EbpfLoader,
    config: &AgentConfig,
    service: Option<&Arc<application::dlp_scope_service::DlpScopeService>>,
) -> anyhow::Result<()> {
    if !config.dlp.scope.is_workload_scoped() {
        return Ok(());
    }

    // With a resolver, the maps become its own: it writes the configured
    // cgroups now and widens to the workloads the selectors name on its first
    // refresh. Narrowest first, because the window between the two is a
    // window in which the probes are armed.
    if let Some(service) = service {
        let maps = adapters::ebpf::DlpScopeMapManager::new(loader.ebpf_mut())?;
        service.install_maps(Box::new(maps))?;
        info!(
            "DLP plaintext capture scoped to the configured cgroups, pending selector resolution"
        );
        return Ok(());
    }

    let cgroup_root = Path::new(&config.container.resolver.cgroup_root);
    let scope = adapters::ebpf::resolve_cgroup_scope(cgroup_root, &config.dlp.scope.cgroups);
    if !scope.missing.is_empty() {
        warn!(
            missing = scope.missing.len(),
            "DLP scope names cgroups that do not exist on this node; those workloads are not read"
        );
    }
    adapters::ebpf::push_dlp_scope(loader.ebpf_mut(), &scope)?;
    info!(
        cgroups = scope.cgroups.len(),
        cgroup_root = %cgroup_root.display(),
        "DLP plaintext capture scoped to the configured cgroups"
    );
    Ok(())
}

fn resolve_ktls_iter_offsets() -> anyhow::Result<ebpf_common::dlp::KtlsIterOffsets> {
    use adapters::ebpf::kfunc::{vmlinux_enum_values, vmlinux_struct_member_offsets};

    fn member(
        offsets: &[Option<u32>],
        type_name: &str,
        names: &[&str],
        index: usize,
    ) -> anyhow::Result<u32> {
        offsets
            .get(index)
            .copied()
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("{type_name}.{} not found in BTF", names[index]))
    }

    const MSGHDR: [&str; 1] = ["msg_iter"];
    const ITER: [&str; 4] = ["iter_type", "iov_offset", "__ubuf_iovec", "count"];
    const IOVEC: [&str; 2] = ["iov_base", "iov_len"];
    const KINDS: [&str; 2] = ["ITER_UBUF", "ITER_IOVEC"];

    let msghdr = vmlinux_struct_member_offsets("msghdr", &MSGHDR)?;
    let iter = vmlinux_struct_member_offsets("iov_iter", &ITER)?;
    let iovec = vmlinux_struct_member_offsets("iovec", &IOVEC)?;
    let kinds = vmlinux_enum_values("iter_type", &KINDS)?;

    let kind = |index: usize| -> anyhow::Result<u8> {
        let value =
            kinds.get(index).copied().flatten().ok_or_else(|| {
                anyhow::anyhow!("enum iter_type::{} not found in BTF", KINDS[index])
            })?;
        u8::try_from(value).map_err(|_| {
            anyhow::anyhow!("enum iter_type::{} is {value}, outside a u8", KINDS[index])
        })
    };

    Ok(ebpf_common::dlp::KtlsIterOffsets {
        msg_iter: member(&msghdr, "msghdr", &MSGHDR, 0)?,
        iter_type: member(&iter, "iov_iter", &ITER, 0)?,
        iov_offset: member(&iter, "iov_iter", &ITER, 1)?,
        iov_union: member(&iter, "iov_iter", &ITER, 2)?,
        count: member(&iter, "iov_iter", &ITER, 3)?,
        iovec_base: member(&iovec, "iovec", &IOVEC, 0)?,
        iovec_len: member(&iovec, "iovec", &IOVEC, 1)?,
        iter_ubuf: kind(0)?,
        iter_iovec: kind(1)?,
        valid: 1,
        _pad: 0,
    })
}

/// Resolve the `struct sock` members the kernel TLS probes read to name a
/// destination: the embedded `sock_common`, its address pair in both families
/// and its port pair.
///
/// `sock_common` nests the addresses inside anonymous unions, which the BTF
/// walk descends into, so `skc_rcv_saddr` and `skc_daddr` are found at their
/// real offsets rather than at the union's.
///
/// # Errors
///
/// Returns an error if any member is missing from the blob. A partial layout
/// is refused rather than pushed: a probe reading one wrong offset reports a
/// destination the data never went to, which is worse than reporting none.
fn resolve_sock_offsets() -> anyhow::Result<ebpf_common::dlp::SockOffsets> {
    use adapters::ebpf::kfunc::vmlinux_struct_member_offsets;

    fn member(
        offsets: &[Option<u32>],
        type_name: &str,
        names: &[&str],
        index: usize,
    ) -> anyhow::Result<u32> {
        offsets
            .get(index)
            .copied()
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("{type_name}.{} not found in BTF", names[index]))
    }

    const SOCK: [&str; 1] = ["__sk_common"];
    const COMMON: [&str; 6] = [
        "skc_rcv_saddr",
        "skc_daddr",
        "skc_num",
        "skc_dport",
        "skc_family",
        "skc_v6_rcv_saddr",
    ];
    const COMMON_V6_DADDR: [&str; 1] = ["skc_v6_daddr"];

    let sock = vmlinux_struct_member_offsets("sock", &SOCK)?;
    let common = vmlinux_struct_member_offsets("sock_common", &COMMON)?;
    let v6_daddr = vmlinux_struct_member_offsets("sock_common", &COMMON_V6_DADDR)?;

    Ok(ebpf_common::dlp::SockOffsets {
        sk_common: member(&sock, "sock", &SOCK, 0)?,
        skc_rcv_saddr: member(&common, "sock_common", &COMMON, 0)?,
        skc_daddr: member(&common, "sock_common", &COMMON, 1)?,
        skc_num: member(&common, "sock_common", &COMMON, 2)?,
        skc_dport: member(&common, "sock_common", &COMMON, 3)?,
        skc_family: member(&common, "sock_common", &COMMON, 4)?,
        skc_v6_rcv_saddr: member(&common, "sock_common", &COMMON, 5)?,
        skc_v6_daddr: member(&v6_daddr, "sock_common", &COMMON_V6_DADDR, 0)?,
        valid: 1,
        _pad: [0; 3],
    })
}

/// Hand the conntrack service the kernel's own table.
///
/// The netfilter port owns both the authoritative read view (coherent with
/// the `conntrack` tool) and the kernel sysctl writes (timeouts and the `tcp_loose`
/// hardening), and it is the only source the connection list reads. It is
/// wired whenever conntrack is enabled, before the settings are reloaded, so
/// the settings sync actually reaches the kernel: those writes are no-ops
/// until the port is present. It is wired too when only learning mode is on,
/// because a learning window reads nothing else: without it every window
/// closes empty, indistinguishable from a node that opened no connection.
/// Wiring it writes nothing, the sysctls follow a settings reload, which
/// still runs only for an enabled conntrack. On kernels without
/// `CONFIG_NF_CONNTRACK_PROCFS` the sysctl knobs still exist but
/// `/proc/net/nf_conntrack` does not, and the port falls back to dumping
/// over ctnetlink, or through the warden in a rootless deployment.
pub(crate) fn wire_kernel_conntrack(ct_svc: &mut ConnTrackAppService, config: &AgentConfig) {
    if config.conntrack.enabled || config.learning.enabled {
        ct_svc.set_netfilter_port(Box::new(
            adapters::netfilter::conntrack::ProcNetfilterConntrackPort::new(),
        ));
    }
}

/// Create the BPF token against the bpffs the warden delegated, and make it
/// the authority every later eBPF syscall in this process runs under.
///
/// The token fd is registered process-wide before anything loads, so every
/// map, BTF and program syscall (aya and the kfunc loader alike) carries it;
/// the returned handle owns that fd and must outlive every loaded program. The
/// file kfuncs, the kfunc features and program signing are probed after the
/// registration, because the agent's own objects load through the token and
/// the probe must be asked the same way. The module BTF fds a privileged setup
/// component passed in are registered last, since a token cannot open them
/// itself.
///
/// `None` means no token: the caller decides whether that is API-only mode or
/// a refusal to start.
pub fn establish_bpf_token(
    config: &AgentConfig,
    warden: bool,
) -> Option<adapters::ebpf::BpfLoadingHandle> {
    let handle = establish_bpf_token_at(&config.agent.bpf_token.bpffs_path, warden);
    if handle.is_some() {
        install_signed_loaders(Path::new(&resolve_ebpf_program_dir(config)));
    }
    handle
}

/// Measure every program load into the TPM when `attestation.tpm.enabled`
/// asks for it and a warden holds the TPM; the agent never opens it itself.
/// Called once, before the first object is read. A TPM the warden cannot use
/// is said once and every program loads unmeasured.
pub fn install_load_measurement(config: &AgentConfig, warden_sock: Option<&Path>) {
    use adapters::warden::tpm_measure::{self, WardenProgramMeasurer};
    if !config.attestation.tpm.enabled {
        tpm_measure::record_not_asked("attestation.tpm.enabled is false");
        return;
    }
    let Some(sock) = warden_sock else {
        warn!(
            "attestation.tpm.enabled is set and no warden runs: the agent never opens the TPM \
             itself, programs load unmeasured"
        );
        tpm_measure::record_not_asked("no warden runs, and the agent never opens the TPM itself");
        return;
    };
    if let Some(measurer) = WardenProgramMeasurer::connect(sock) {
        adapters::ebpf::load_measure::install(Arc::new(measurer));
    }
}

/// Where the attestation routes read TPM evidence from: `None` when
/// `attestation.tpm.enabled` is off, so they answer that attestation is not
/// enabled; the warden when one runs; otherwise a source that answers the TPM
/// is not ready, since the agent never opens it itself.
#[must_use]
pub fn tpm_evidence_source(
    config: &AgentConfig,
    warden_sock: Option<&Path>,
) -> Option<Arc<dyn ports::secondary::tpm_evidence_port::TpmEvidenceSource>> {
    use adapters::warden::tpm_evidence::{NoWarden, WardenTpmEvidence};
    if !config.attestation.tpm.enabled {
        return None;
    }
    Some(match warden_sock {
        Some(sock) => Arc::new(WardenTpmEvidence::connect(sock)),
        None => Arc::new(NoWarden),
    })
}

/// Turn signed loads on where the kernel verifies program signatures and the
/// warden handed over its keyring, from the bundles beside the objects, and
/// say which way it went. Called once the signing probe has answered.
pub fn install_signed_loaders(program_dir: &Path) {
    use adapters::ebpf::signed_loader::{self, Install};
    let verifies = adapters::ebpf::prog_signing_probe::cached()
        .is_some_and(adapters::ebpf::prog_signing_probe::ProgSigningStatus::verifies);
    match signed_loader::install(program_dir, signed_loader::keyring_from_env(), verifies) {
        Install::KernelDoesNotVerify => {}
        Install::NoKeyring => info!(
            "the kernel verifies program signatures, but no loader keyring was handed over: \
             programs load unsigned"
        ),
        Install::Active {
            keyring,
            bundles,
            unreadable,
        } => {
            info!(
                keyring,
                bundles,
                dir = %program_dir.display(),
                "programs load through loaders signed at build"
            );
            if bundles == 0 {
                warn!(
                    dir = %program_dir.display(),
                    "no signed loader bundle beside the objects: every program loads unsigned, \
                     and is refused where the warden's guard on program loads is attached"
                );
            }
            for why in unreadable {
                warn!(reason = %why, "loader bundle unreadable, its object loads unsigned");
            }
        }
    }
    log_load_guard(&ebpfsentinel_warden::load_guard::report_from_env());
}

/// Whether the warden's guard on program loads is attached, as the warden
/// said when it handed the token over; `None` where no warden reported one,
/// which is an agent with no guard to answer for rather than a guard missing.
#[must_use]
pub fn load_guard_attached() -> Option<bool> {
    match ebpfsentinel_warden::load_guard::report_from_env() {
        domain::prog_signing::LoadGuardReport::NotReported => None,
        report => Some(report == domain::prog_signing::LoadGuardReport::Attached),
    }
}

/// Say whether the warden's guard on program loads holds this agent's loads
/// to its keyring, and why not where it does not.
fn log_load_guard(report: &domain::prog_signing::LoadGuardReport) {
    use domain::prog_signing::LoadGuardReport;
    match report {
        LoadGuardReport::Attached => info!(
            "the warden's guard on program loads is attached: a load through the BPF token \
             passes only signed against the warden's keyring"
        ),
        LoadGuardReport::Absent(reason) => info!(
            reason = %reason,
            "no guard on program loads: the kernel checks a signature a load names, and \
             nothing refuses a load that names none"
        ),
        LoadGuardReport::NotReported => {}
    }
}

/// [`establish_bpf_token`] against a bpffs named directly, for a process that
/// loads the agent's objects without carrying an agent configuration.
pub fn establish_bpf_token_at(
    bpffs_path: &str,
    warden: bool,
) -> Option<adapters::ebpf::BpfLoadingHandle> {
    let bpf_policy = adapters::ebpf::BpfTokenPolicy::new(bpffs_path);
    let bpf_handle = match adapters::ebpf::bootstrap_bpf(&bpf_policy) {
        Ok(h) => {
            info!(
                kernel = h.kernel.version_string(),
                reason = h.reason,
                warden,
                "eBPF loading via BPF token"
            );
            Some(h)
        }
        Err(e) => {
            let rendered = e.to_string();
            let (message, _) = domain::error_code::split_link(&rendered);
            error!(
                error.code = %e.code(),
                error.doc = %e.code().doc_url(),
                error.message = message,
                "BPF token unavailable - running in API-only mode (no eBPF). The warden \
                 delegates the bpffs: start the agent with EBPFSENTINEL_WARDEN_SOCK pointing \
                 at a running warden."
            );
            None
        }
    };
    if let Some(handle) = bpf_handle.as_ref() {
        adapters::ebpf::set_bpf_token_fd(handle.token_fd.as_raw_fd());
    }
    adapters::ebpf::file_kfunc_probe::init_cached();
    adapters::ebpf::kfunc_feature_probe::init_cached();
    let signing = adapters::ebpf::prog_signing_probe::init_cached();
    if !signing.verifies() {
        info!(
            reason = signing.reason.as_deref().unwrap_or(""),
            "the kernel does not check BPF program signatures here"
        );
    }
    let pull = adapters::ebpf::xdp_pull_probe::init_cached();
    if !pull.usable() {
        info!(
            reason = pull.reason.as_deref().unwrap_or(""),
            "bpf_xdp_pull_data is not usable here: XDP programs load without declaring \
             multi-buffer frames"
        );
    }
    register_module_btf_fds();
    bpf_handle
}

/// The objects holding programs that read the kernel, with the pin path and
/// the programs each may do without, exactly as their own loads below name
/// them: a load is answered from what start-up kept only when it asks the same.
fn kernel_reading_objects() -> [(&'static str, &'static str, &'static [&'static str]); 12] {
    use adapters::ebpf::DEFAULT_BPF_PIN_PATH as PINS;
    const GUARD_OPTIONAL: [&str; 2] = [
        adapters::ebpf::bpf_guard::BPF_GUARD_CMD_PROGRAM_3,
        adapters::ebpf::bpf_guard::BPF_GUARD_CMD_PROGRAM_4,
    ];
    [
        (
            "tracepoint-process",
            PINS,
            adapters::ebpf::process_attach::PROCESS_OPTIONAL_PROGRAMS,
        ),
        ("tracepoint-signal", PINS, &[]),
        ("tracepoint-drop-reason", PINS, &[]),
        (
            "tracepoint-tcp-health",
            PINS,
            &adapters::ebpf::tcp_health::TCP_HEALTH_OPTIONAL,
        ),
        ("uprobe-crypto", PINS, &[]),
        ("uprobe-dlp", DLP_PIN_PATH, &[]),
        (adapters::ebpf::exec_network::EXEC_NETWORK_OBJECT, PINS, &[]),
        (
            adapters::ebpf::write_refusal::WRITE_REFUSAL_OBJECT,
            PINS,
            &[],
        ),
        (
            adapters::ebpf::bpf_guard::BPF_GUARD_OBJECT,
            PINS,
            &GUARD_OPTIONAL,
        ),
        (adapters::ebpf::tamper_guard::TAMPER_GUARD_OBJECT, PINS, &[]),
        (adapters::ebpf::exec_digest::EXEC_DIGEST_OBJECT, PINS, &[]),
        // Its LSM programs load only where `bpf` is in `lsm=`; the sys_enter
        // fallback beside them loads everywhere.
        (
            adapters::ebpf::host_refuse::HOST_REFUSE_OBJECT,
            PINS,
            &adapters::ebpf::host_refuse::HOST_REFUSE_LSM_PROGRAMS,
        ),
    ]
}

/// Load every object holding a program that reads the kernel, hand the
/// programs whose hook is chosen at attach to the warden, and give up the
/// capabilities that load such programs, on every thread of the process.
///
/// Runs before the agent reads its first byte of input. Every later load of
/// these objects, at start-up or on a reload, is answered with what was
/// loaded here; a program the agent did not load here it cannot load at all.
/// LSM programs stay with the agent, since their hook is fixed when they load.
/// An object that is missing or that the kernel refuses is remembered as such,
/// and its own load further down reports it as it always did.
///
/// Public so a process building its own start-up on these crates hands over
/// the same way.
pub fn preload_before_input(ebpf_dir: &str, warden_sock: &std::path::Path) {
    use adapters::ebpf::preload;
    preload::begin();
    // Asked once and kept for the life of the process; the answer needs a
    // program the agent no longer holds once it has handed over.
    let _ = adapters::ebpf::pidns::decide(&host_proc_root());
    for (name, pin_path, optional) in kernel_reading_objects() {
        let Ok(bytes) = read_ebpf_program(ebpf_dir, name) else {
            continue;
        };
        let loaded = if optional.is_empty() {
            EbpfLoader::load_with_pin_path(&bytes, pin_path)
        } else {
            EbpfLoader::load_with_pin_path_optional(&bytes, pin_path, optional)
        };
        match loaded {
            // The program that signals at once is built against this object's
            // maps and kept beside it.
            Ok(mut loader) if name == "tracepoint-signal" => {
                if let Err(e) = adapters::ebpf::SignalMapManager::new(loader.ebpf_mut()) {
                    debug!(error = %e, "signal maps not read before input");
                }
            }
            Ok(_) => {}
            Err(e) => debug!(object = name, error = %e, "kept as refused before input"),
        }
    }
    let handed = preload::hand_over(warden_sock);
    info!(
        held = handed.held.len(),
        "kernel-reading programs loaded before input; the warden holds those it attaches by name"
    );
}

/// The BPF token for a process another binary started, when a warden is
/// configured: the warden is told to answer for the TCX chains this user
/// namespace cannot read back, and the token is established as the agent's
/// own startup does. Without a warden this does nothing and returns `None`,
/// because a process loading with its own capabilities needs no token.
///
/// With a token, the table capacities are put in force and the kernel-reading
/// programs are loaded and handed over as the agent's own start-up does
/// ([`preload_before_input`]), so this must run before the process reads any
/// input.
pub fn bpf_token_under_warden(config: &AgentConfig) -> Option<adapters::ebpf::BpfLoadingHandle> {
    let sock = warden_sock_from_env()?;
    adapters::ebpf::tcx_order::use_warden(sock.clone());
    let handle = establish_bpf_token(config, true);
    if handle.is_none() {
        warn!("a warden is configured but no BPF token could be created; eBPF will not load");
        return None;
    }
    let sizing = adapters::ebpf::map_sizing::MapSizing::from_config(config);
    if let Err(in_force) = adapters::ebpf::map_sizing::install(&sizing) {
        warn!(
            in_force = %in_force.describe(),
            configured = %sizing.describe(),
            "eBPF table capacities changed in the configuration; they apply at the next start"
        );
    }
    preload_before_input(&resolve_ebpf_program_dir(config), &sock);
    handle
}

/// Search for a usable SSL/TLS shared library on the system.
///
/// Parses `ldconfig -p` to extract the full path for each candidate,
/// then falls back to common library directories. Returns the absolute
/// path to the first library found, which aya needs for uprobe attach.
/// Parse `EBPF_MODULE_BTF_FDS` (a comma-separated `module=fd` list passed in by
/// a privileged setup component in BPF-token mode) and register each module BTF
/// object fd with the kfunc loader. A malformed entry is logged and skipped so
/// one bad pair never blocks the rest. Absent or empty env is the normal case
/// (privileged mode resolves the fds itself) and does nothing.
fn register_module_btf_fds() {
    let Ok(raw) = std::env::var("EBPF_MODULE_BTF_FDS") else {
        return;
    };
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((module, fd_str)) = entry.split_once('=') else {
            warn!(
                entry,
                "ignoring malformed EBPF_MODULE_BTF_FDS entry (no '=')"
            );
            continue;
        };
        match fd_str.trim().parse::<std::os::fd::RawFd>() {
            Ok(fd) if fd >= 0 => {
                adapters::ebpf::set_module_btf_fd(module.trim(), fd);
                info!(module = module.trim(), fd, "registered module BTF fd");
            }
            _ => warn!(
                entry,
                "ignoring malformed EBPF_MODULE_BTF_FDS entry (bad fd)"
            ),
        }
    }
}

fn find_ssl_library_path(proc_root: &std::path::Path) -> Option<String> {
    use std::process::Command;

    const SEARCH_DIRS: &[&str] = &[
        "usr/lib/x86_64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "usr/lib64",
        "usr/lib",
        "lib/x86_64-linux-gnu",
        "lib64",
        "lib",
    ];

    // First search under the host init's root (`{proc_root}/1/root`). When the
    // host proc is mounted, this is the host's library tree - and the same path
    // is valid in the warden's namespace, so a brokered attach reaches it. Skipped
    // silently when unreadable (e.g. no host proc, or insufficient access).
    let host_root = proc_root.join("1").join("root");
    for candidate in SSL_LIBRARY_CANDIDATES {
        for dir in SEARCH_DIRS {
            let path = host_root.join(dir).join(candidate);
            if path.exists() {
                return Some(path.to_string_lossy().into_owned());
            }
        }
    }

    // Then the agent's own rootfs: ldconfig (most reliable - gives full paths),
    // then the bare directories. Used in the direct (non-brokered) posture.
    if let Ok(output) = Command::new("ldconfig").arg("-p").output() {
        let cache = String::from_utf8_lossy(&output.stdout);
        for candidate in SSL_LIBRARY_CANDIDATES {
            // ldconfig format: "libssl.so.3 (libc6,x86-64) => /lib/x86_64-linux-gnu/libssl.so.3"
            for line in cache.lines() {
                if line.contains(candidate)
                    && let Some(path) = line.split("=> ").nth(1)
                {
                    let path = path.trim();
                    if std::path::Path::new(path).exists() {
                        return Some(path.to_string());
                    }
                }
            }
        }
    }

    for candidate in SSL_LIBRARY_CANDIDATES {
        for dir in SEARCH_DIRS {
            let path = format!("/{dir}/{candidate}");
            if std::path::Path::new(&path).exists() {
                return Some(path);
            }
        }
    }

    None
}

/// Build `ConfigFlags` from the agent config for eBPF programs.
pub fn build_config_flags(config: &AgentConfig) -> ebpf_common::config_flags::ConfigFlags {
    ebpf_common::config_flags::ConfigFlags {
        firewall_enabled: u8::from(config.firewall.enabled),
        ids_enabled: u8::from(config.ids.enabled),
        ips_enabled: u8::from(config.ips.enabled),
        dlp_enabled: u8::from(config.dlp.enabled),
        ratelimit_enabled: u8::from(config.ratelimit.enabled),
        threatintel_enabled: u8::from(config.threatintel.enabled),
        conntrack_enabled: u8::from(config.conntrack.enabled),
        nat_enabled: u8::from(config.nat.enabled),
    }
}

/// Resolve the ifindex of a network interface by reading from sysfs.
pub fn get_ifindex(iface: &str) -> Result<u32, anyhow::Error> {
    let path = format!("/sys/class/net/{iface}/ifindex");
    let s = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("failed to read ifindex for '{iface}': {e}"))?;
    s.trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid ifindex for '{iface}': {e}"))
}

/// Device-bound target ifindex for an XDP program that calls `bpf_xdp_metadata_rx_*`.
///
/// A device-bound load binds the program to ONE netdev so those kfuncs resolve
/// against its `xdp_metadata_ops`. That only fits when exactly one interface is
/// configured; with multiple (or none) we return `None` so the loader
/// neutralizes the metadata kfuncs and a single program fd attaches to every
/// interface. Returns `None` if the lone interface's ifindex can't be read
/// (the loader then neutralizes too).
///
/// Never while links are pinned: a device-bound program kept alive by a
/// pinned link after this process is gone faults the kernel when its netdev
/// is unregistered (`bpf_dev_bound_netdev_unregister`, seen on 7.0), so an
/// interface deleted after the agent stops would take the host down. The
/// metadata only enriches events; the host staying up is not optional.
fn metadata_dev_bound_ifindex(config: &AgentConfig) -> Option<u32> {
    if adapters::ebpf::link_pin::enabled() {
        return None;
    }
    match config.agent.interfaces.as_slice() {
        [iface] => get_ifindex(iface).ok(),
        _ => None,
    }
}

/// Convert ratelimit algorithm string to the eBPF u8 constant.
pub fn parse_algorithm_byte(algorithm: &str) -> u8 {
    match algorithm.to_lowercase().as_str() {
        "fixed_window" | "fixedwindow" => ebpf_common::ratelimit::ALGO_FIXED_WINDOW,
        "sliding_window" | "slidingwindow" => ebpf_common::ratelimit::ALGO_SLIDING_WINDOW,
        "leaky_bucket" | "leakybucket" => ebpf_common::ratelimit::ALGO_LEAKY_BUCKET,
        _ => ebpf_common::ratelimit::ALGO_TOKEN_BUCKET,
    }
}

/// Load the TC conntrack program: attach TC ingress, create map manager, create event reader.
pub fn try_load_tc_conntrack(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(
    EbpfLoader,
    ConnTrackMapManager,
    Option<MetricsReader>,
    Option<EventReader>,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-conntrack")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(&mut loader, "tc_conntrack", iface, config.agent.attach_mode)?;
    }

    let ct_mgr = ConnTrackMapManager::new(loader.ebpf_mut())?;
    let ct_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "CT_METRICS").ok();

    // Resolve nf_conn field offsets from vmlinux BTF and push to the
    // CT_NF_CONN_OFFSETS array map so tc-conntrack can read kernel CT
    // fields via bpf_probe_read_kernel at the correct offsets.
    if let Ok(offsets) = resolve_nf_conn_offsets() {
        if let Err(e) =
            adapters::ebpf::conntrack_map_manager::push_nf_conn_offsets(loader.ebpf_mut(), offsets)
        {
            warn!("failed to push nf_conn offsets to BPF: {e}");
        } else {
            info!(
                status_offset = offsets.status_offset,
                mark_offset = offsets.mark_offset,
                "nf_conn BTF offsets resolved and pushed to BPF"
            );
        }
    } else {
        warn!("failed to resolve nf_conn BTF offsets - kernel CT field reads disabled");
    }

    // tc-conntrack has no EVENTS RingBuf (pure state tracking, no events).
    // EventReader is optional - skip if the map doesn't exist.
    let opt_reader = EventReader::new(loader.ebpf_mut()).ok();

    Ok((loader, ct_mgr, ct_metrics_rdr, opt_reader))
}

/// Resolve `nf_conn.status` and `nf_conn.mark` field offsets from the
/// running kernel's vmlinux BTF, read off the sysfs blob by the same walker
/// that resolves kfuncs. No `bpftool` is spawned: the JSON dump this used to
/// parse cost the agent about 330 MB of heap it never gave back.
fn resolve_nf_conn_offsets() -> anyhow::Result<ebpf_common::conntrack::NfConnOffsets> {
    let offsets =
        adapters::ebpf::kfunc::vmlinux_struct_member_offsets("nf_conn", &["status", "mark"])?;
    let member = |index: usize, name: &str| {
        offsets
            .get(index)
            .copied()
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("nf_conn.{name} not found in BTF"))
    };
    Ok(ebpf_common::conntrack::NfConnOffsets {
        status_offset: member(0, "status")?,
        mark_offset: member(1, "mark")?,
        valid: 1,
        _pad: 0,
    })
}

/// Load the TC NAT programs (ingress + egress): attach TC, create map manager.
pub fn try_load_tc_nat(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(EbpfLoader, EbpfLoader, NatMapManager, Vec<MetricsReader>)> {
    let ingress_bytes = read_ebpf_program(ebpf_dir, "tc-nat-ingress")?;
    let mut ingress_loader =
        EbpfLoader::load_with_pin_path(&ingress_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(
            &mut ingress_loader,
            "tc_nat_ingress",
            iface,
            config.agent.attach_mode,
        )?;
    }

    let egress_bytes = read_ebpf_program(ebpf_dir, "tc-nat-egress")?;
    let mut egress_loader =
        EbpfLoader::load_with_pin_path(&egress_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    // Egress hook: the SNAT rewrite has to see the packet after routing, on
    // the device it leaves by. Attached on ingress it only ever met the
    // forwarded half of a flow and never a locally originated one.
    for iface in &config.agent.interfaces {
        attach_tc_egress_auto(
            &mut egress_loader,
            "tc_nat_egress",
            iface,
            config.agent.attach_mode,
        )?;
    }

    // Both loaders recorded what they came to; the rules weakened by it are
    // named in the log and on the kernel-features endpoint.
    report_nat_tunnel_rules(&config.nat);

    let nat_mgr =
        NatMapManager::from_ingress_egress(ingress_loader.ebpf_mut(), egress_loader.ebpf_mut())?;

    // NAT_METRICS from ingress loader (egress shares via pinning or separate map)
    let mut rdrs = Vec::new();
    if let Ok(r) = MetricsReader::new(ingress_loader.ebpf_mut(), "NAT_METRICS") {
        rdrs.push(r);
    }

    Ok((ingress_loader, egress_loader, nat_mgr, rdrs))
}

/// The two NAT programs, whose tunnel kfunc calls are optional.
const NAT_PROGRAMS: [&str; 2] = ["tc_nat_ingress", "tc_nat_egress"];

/// Name every enabled NAT rule whose tunnel the loaded NAT programs cannot
/// apply, in the log and on `/api/v1/ebpf/kernel-features`, and return the
/// lines. Run where the NAT programs load and where a reload re-applies the
/// rules, so a tunnel rule added later is named as well. Disabled NAT clears
/// the list.
pub fn report_nat_tunnel_rules(nat: &infrastructure::config::NatConfig) -> Vec<String> {
    let lines = if nat.enabled {
        tunnel_rules_without_kfuncs(
            &adapters::ebpf::degraded_kfuncs::programs_named(&NAT_PROGRAMS),
            nat,
        )
    } else {
        Vec::new()
    };
    for line in &lines {
        warn!("{line}");
    }
    adapters::ebpf::degraded_kfuncs::publish_weakened("nat", lines.clone());
    lines
}

/// The configured NAT rules that take no effect because the kernel lost the
/// tunnel kfuncs their programs call, one sentence each.
///
/// `xfrm_interface` and `fou` register those kfuncs when they are loaded, and
/// a stock image loads them only once a tunnel of that kind exists. The
/// translation loads without them, and the operator reads which rule loses
/// what rather than finding it out from the traffic. A source rule steering
/// into an `xfrmi` device drops what it translates rather than send it in
/// clear; a destination rule limited to an `xfrmi` device can no longer read
/// the device a packet came through and matches nothing; a FOU rule sends
/// its traffic without the header.
fn tunnel_rules_without_kfuncs(
    degraded: &[adapters::ebpf::kfunc_loader::DegradedProgram],
    nat: &infrastructure::config::NatConfig,
) -> Vec<String> {
    let lost = |kfunc: &str| degraded.iter().any(|d| d.kfuncs.iter().any(|k| k == kfunc));
    let xfrm_set_lost = lost("bpf_skb_set_xfrm_info");
    let xfrm_get_lost = lost("bpf_skb_get_xfrm_info");
    let fou_lost = lost("bpf_skb_set_fou_encap");
    let mut lines = Vec::new();
    for (rule, source) in nat
        .snat_rules
        .iter()
        .map(|r| (r, true))
        .chain(nat.dnat_rules.iter().map(|r| (r, false)))
    {
        if !rule.enabled {
            continue;
        }
        if rule.ipsec.is_some() && source && xfrm_set_lost {
            lines.push(format!(
                "NAT rule {} names an xfrmi device, but this kernel has no \
                 bpf_skb_set_xfrm_info (load the xfrm_interface module, then restart the \
                 agent): every packet the rule translates is dropped rather than sent \
                 outside the tunnel",
                rule.id
            ));
        }
        if rule.ipsec.is_some() && !source && xfrm_get_lost {
            lines.push(format!(
                "NAT rule {} names an xfrmi device, but this kernel has no \
                 bpf_skb_get_xfrm_info (load the xfrm_interface module, then restart the \
                 agent): the rule cannot see which device a packet came through and \
                 translates nothing",
                rule.id
            ));
        }
        if fou_lost && rule.fou.is_some() {
            lines.push(format!(
                "NAT rule {} adds a FOU header, but this kernel has no bpf_skb_set_fou_encap \
                 (load the fou module, then restart the agent): the rule translates without the \
                 encapsulation",
                rule.id
            ));
        }
    }
    lines
}

/// Load the TC scrub program: attach TC ingress, write scrub config to eBPF
/// map. The config manager is returned so a reload can rewrite it.
pub fn try_load_tc_scrub(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(
    EbpfLoader,
    Option<MetricsReader>,
    Option<ScrubConfigManager>,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-scrub")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    for iface in &config.agent.interfaces {
        attach_tc_auto(&mut loader, "tc_scrub", iface, config.agent.attach_mode)?;
    }

    // Write scrub config to the SCRUB_CONFIG eBPF Array map
    let scrub_mgr = match ScrubConfigManager::new(loader.ebpf_mut()) {
        Ok(mut scrub_mgr) => {
            if let Err(e) = scrub_mgr.set_flags(&build_scrub_flags(config)) {
                warn!("failed to set SCRUB_CONFIG: {e}");
            }
            Some(scrub_mgr)
        }
        Err(e) => {
            warn!("SCRUB_CONFIG map not available: {e}");
            None
        }
    };

    let scrub_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "SCRUB_METRICS").ok();

    Ok((loader, scrub_metrics_rdr, scrub_mgr))
}

/// Load the TC `QoS` program: attach TC, acquire the `QoS` maps, and create
/// the metrics reader. The caller binds the returned map manager to the `QoS`
/// service and syncs pipes/queues/classifiers from config.
///
/// No event reader: the shaper reports through `QOS_METRICS` alone. It acts
/// on every packet of a shaped link, and a record per packet on the channel
/// the firewall and IDS alerts share would push those alerts out when it
/// fills.
pub fn try_load_tc_qos(
    ebpf_dir: &str,
    config: &AgentConfig,
) -> anyhow::Result<(EbpfLoader, QosMapManager, Option<MetricsReader>)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "tc-qos")?;
    let mut loader =
        EbpfLoader::load_with_pin_path(&program_bytes, adapters::ebpf::DEFAULT_BPF_PIN_PATH)?;

    // Egress is the hook shaping belongs on: EDT pacing hands the packet to
    // the interface's fq qdisc, which only exists on the way out. Ingress
    // carries the same program under a second entry point so a pipe declared
    // `ingress` or `both` is enforced; each entry point only honours pipes
    // that name its own direction.
    for iface in &config.agent.interfaces {
        attach_tc_egress_auto(&mut loader, "tc_qos", iface, config.agent.attach_mode)?;
        attach_tc_auto(
            &mut loader,
            "tc_qos_ingress",
            iface,
            config.agent.attach_mode,
        )?;
    }

    let qos_mgr = QosMapManager::new(loader.ebpf_mut())?;
    let qos_metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "QOS_METRICS").ok();
    // The DSCP trust boundary is read here, when the program loads: an
    // interface left unresolved keeps its senders' marks, and says so.
    if let Err(e) = adapters::ebpf::write_dscp_untrusted(
        loader.ebpf_mut(),
        &config.qos.untrusted_dscp_interfaces,
    ) {
        warn!("QoS DSCP trust boundary incomplete: {e}");
    }

    Ok((loader, qos_mgr, qos_metrics_rdr))
}

/// Build `ScrubFlags` from the agent config's scrub section.
pub fn build_scrub_flags(config: &AgentConfig) -> ebpf_common::scrub::ScrubFlags {
    let scrub = &config.firewall.scrub;
    ebpf_common::scrub::ScrubFlags {
        enabled: u8::from(scrub.enabled),
        min_ttl: scrub.min_ttl.unwrap_or(0),
        clear_df: u8::from(scrub.clear_df),
        random_ip_id: u8::from(scrub.random_ip_id),
        max_mss: scrub.max_mss.unwrap_or(0),
        min_hop_limit: scrub.min_hop_limit.unwrap_or(0),
        scrub_tcp_flags: u8::from(scrub.scrub_tcp_flags),
        strip_ecn: u8::from(scrub.strip_ecn),
        normalize_tos: u8::from(scrub.normalize_tos),
        tos_value: scrub.tos_value.unwrap_or(0),
        strip_tcp_timestamps: u8::from(scrub.strip_tcp_timestamps),
        drop_fragments: u8::from(scrub.drop_fragments),
        _pad: [0; 1],
    }
}

/// Build a `GeoIP` adapter from the config's source mode.
///
/// `file` opens the files named. `url` and `maxmind_account` download into
/// `database_dir` before the first lookup; when that download fails, what a
/// previous run left in `database_dir` is served and the failure is logged,
/// and the source is returned so the caller keeps refreshing it.
///
/// # Errors
///
/// A file that exists and is not a database.
pub async fn build_geoip_adapter(
    cfg: &infrastructure::config::GeoIpConfig,
) -> anyhow::Result<(
    adapters::geoip::MaxMindGeoIpAdapter,
    Option<adapters::geoip::GeoIpDownload>,
)> {
    use adapters::geoip::{GeoIpDownload, MaxMindGeoIpAdapter};
    use infrastructure::config::GeoIpSource;

    let download = match &cfg.source {
        GeoIpSource::File {
            city_path,
            asn_path,
        } => {
            let adapter = MaxMindGeoIpAdapter::from_files(
                Path::new(city_path),
                asn_path.as_deref().map(Path::new),
            )?;
            return Ok((adapter, None));
        }
        GeoIpSource::Url { city_url, asn_url } => GeoIpDownload::Urls {
            city_url: city_url.clone(),
            asn_url: asn_url.clone(),
        },
        GeoIpSource::MaxMindAccount {
            account_id,
            license_key,
            edition_ids,
        } => GeoIpDownload::MaxMindAccount {
            account_id: account_id.clone(),
            license_key: license_key.clone(),
            edition_ids: edition_ids.clone(),
        },
    };
    let dir = Path::new(&cfg.database_dir);
    let paths = match download.fetch(dir).await {
        Ok(paths) => paths,
        Err(e) => {
            warn!(
                dir = %dir.display(),
                "GeoIP download failed, serving what the directory holds: {e}"
            );
            download.paths(dir)
        }
    };
    let adapter = MaxMindGeoIpAdapter::from_files(&paths.city, paths.asn.as_deref())?;
    Ok((adapter, Some(download)))
}

/// Download the databases again every `hours` and swap them in.
pub fn spawn_geoip_refresh(
    adapter: Arc<adapters::geoip::MaxMindGeoIpAdapter>,
    download: adapters::geoip::GeoIpDownload,
    dir: PathBuf,
    hours: u64,
) {
    let period = std::time::Duration::from_secs(hours.max(1).saturating_mul(3600));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            match download.fetch(&dir).await {
                Ok(paths) => {
                    if let Err(e) = adapter.reload(&paths.city, paths.asn.as_deref()) {
                        warn!("GeoIP refresh downloaded a database that does not open: {e}");
                    }
                }
                Err(e) => warn!("GeoIP refresh failed, keeping the databases loaded: {e}"),
            }
        }
    });
}

/// Load the XDP load balancer program.
///
/// When `xdp_chain_active` is true (firewall or ratelimit is on the same
/// interfaces), the LB is loaded without attaching - it will be invoked
/// via tail-call from the upstream program. When false, it attaches
/// directly to the interfaces (standalone mode).
pub fn try_load_xdp_loadbalancer(
    ebpf_dir: &str,
    config: &AgentConfig,
    xdp_chain_active: bool,
) -> anyhow::Result<(
    EbpfLoader,
    adapters::ebpf::LbMapManager,
    Option<MetricsReader>,
    EventReader,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-loadbalancer")?;
    // Device-bound only in standalone mode: a tail-call target must match its
    // caller's dev-bound state, and the non-kfunc reject/syncookie targets in
    // the XDP chain cannot be device-bound, so the chained form is neutralized.
    let dev_bound = if xdp_chain_active {
        None
    } else {
        metadata_dev_bound_ifindex(config)
    };
    let mut loader = EbpfLoader::load_with_pin_path_dev_bound(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
        dev_bound,
    )?;

    if xdp_chain_active {
        // Another XDP program owns the interface - load only (tail-call target).
        loader.load_xdp_program("xdp_loadbalancer")?;
        info!("xdp-loadbalancer loaded as tail-call target (XDP chain active)");
    } else {
        // Standalone mode - attach directly.
        let xdp_flags = adapters::ebpf::xdp_mode_to_flags(config.agent.xdp_mode);
        for iface in &config.agent.interfaces {
            loader.attach_xdp_program("xdp_loadbalancer", iface, xdp_flags)?;
        }
    }

    // A connection the XDP program rewrote towards a backend behind another
    // interface goes up to the host, where GRO merges it; the classifier at
    // the tail of the TCX ingress chain forwards it from there, past the
    // host's forwarding rules. Without it those packets are still delivered,
    // by the host's own routing, when forwarding is enabled.
    for iface in &config.agent.interfaces {
        if let Err(e) = loader.attach_tc_tail("tc_lb_forward", iface) {
            warn!(
                iface, error = %e,
                "load balancer forwarding after GRO not attached; a backend behind another \
                 interface is reached through the host's routing"
            );
        }
    }

    let lb_mgr = adapters::ebpf::LbMapManager::new(loader.ebpf_mut())?;

    // MetricsReader for LB per-CPU metrics
    let metrics_rdr = MetricsReader::new(loader.ebpf_mut(), "LB_METRICS").ok();

    // EventReader for LB events from RingBuf
    let reader = EventReader::new(loader.ebpf_mut())?;

    Ok((loader, lb_mgr, metrics_rdr, reader))
}

/// The L2 VIP announcer with the ports it speaks through. It announces
/// nothing until a load hands it the announcer's maps.
pub(crate) fn vip_announcer_service(
    config: &AgentConfig,
    metrics: &Arc<AgentMetrics>,
) -> Arc<RwLock<application::vip_announcer_service_impl::VipAnnouncerService>> {
    let mut svc = application::vip_announcer_service_impl::VipAnnouncerService::new(Arc::clone(
        metrics,
    )
        as Arc<dyn MetricsPort>);
    svc.set_mac_resolver(Arc::new(adapters::net::IoctlIfaceMacResolver));
    // Rootless warden-client mode cannot open an AF_PACKET socket to emit the
    // takeover ARP, so route it through the warden; otherwise broadcast it
    // directly from a raw socket.
    let arp_port: Arc<dyn ports::secondary::vip_announcer_port::GratuitousArpPort> =
        match warden_sock_from_env() {
            Some(sock) => Arc::new(adapters::warden::arp::WardenGratuitousArp::new(sock)),
            None => Arc::new(adapters::net::RawSocketGratuitousArp),
        };
    svc.set_gratuitous_arp(arp_port);
    let bgp = &config.loadbalancer.announce.bgp;
    svc.set_bgp_port(Arc::new(adapters::net::bird::BirdDaemon::new(
        &bgp.socket,
        &bgp.config_path,
    )));
    Arc::new(RwLock::new(svc))
}

/// Load the VIP announcer behind a loaded firewall, wire it into the
/// firewall's ARP slot, hand the service its maps and configuration and start
/// its tick under `cancel`. The returned loader has to live as long as the
/// firewall points at it.
///
/// The bounded ARP responder is a separate tail-call target from the LB hot
/// path; xdp-firewall dispatches to it only for ARP frames. Split-brain
/// safety lives in `VipAnnouncerService`: `VIP_SET` is populated only while
/// this node is the elected speaker.
pub(crate) async fn start_vip_announcer(
    ebpf_dir: &str,
    fw: &mut EbpfLoader,
    vip_svc: &Arc<RwLock<application::vip_announcer_service_impl::VipAnnouncerService>>,
    announce: domain::loadbalancer::vip::VipAnnounceConfig,
    bgp: domain::loadbalancer::bgp::BgpConfig,
) -> anyhow::Result<EbpfLoader> {
    let (vip_loader, vip_mgr, binding_mgr) = try_load_xdp_vip_announcer(ebpf_dir)?;
    if let Ok(vip_fd) = vip_loader.program_raw_fd("xdp_vip_announcer") {
        if let Err(e) = fw.set_tail_call_raw("XDP_PROG_ARRAY", 3, vip_fd) {
            warn!("firewall → VIP announcer tail-call wiring failed: {e}");
        } else {
            info!("XDP tail-call: firewall → vip-announcer wired (FW slot 3)");
        }
    }
    {
        let mut svc = vip_svc.write().await;
        // Binding port first: set_map_port triggers the reconcile that also
        // writes SELF_OWNED_BINDINGS.
        svc.set_binding_port(Box::new(binding_mgr));
        if let Err(e) = svc.set_map_port(Box::new(vip_mgr)) {
            warn!("vip announcer map port wiring failed: {e}");
        }
        if let Err(e) = svc.configure(announce) {
            warn!("vip announcer configure failed: {e}");
        }
        if let Err(e) = svc.configure_bgp(bgp) {
            warn!("vip announcer bgp configure failed: {e}");
        }
    }
    Ok(vip_loader)
}

/// Why the kernel ARP responder of the VIP announcer is not running while a
/// role is set, in the words the warning, the program status and
/// `/api/v1/lb/vips` carry.
pub(crate) fn vip_responder_absent_reason(
    firewall_enabled: bool,
    ebpf_capable: bool,
    load_error: Option<&str>,
) -> String {
    const WITHOUT: &str = "this node announces its VIPs by gratuitous ARP on takeover and \
                           over BGP, but answers no ARP request for them";
    if !firewall_enabled {
        format!(
            "firewall.enabled is false and the ARP responder is reached only as a tail call \
             of xdp-firewall: {WITHOUT}"
        )
    } else if let Some(e) = load_error {
        format!("xdp-vip-announcer did not load ({e}): {WITHOUT}")
    } else if !ebpf_capable {
        format!("eBPF is unavailable on this host: {WITHOUT}")
    } else {
        format!(
            "xdp-firewall did not load and the ARP responder is reached only as a tail call \
             of it: {WITHOUT}"
        )
    }
}

/// Apply the announce policy and the BGP export to the announcer with no
/// kernel ARP responder behind it, recording `reason`.
pub(crate) async fn apply_vip_policy_without_responder(
    vip_svc: &Arc<RwLock<application::vip_announcer_service_impl::VipAnnouncerService>>,
    announce: domain::loadbalancer::vip::VipAnnounceConfig,
    bgp: domain::loadbalancer::bgp::BgpConfig,
    reason: String,
) {
    let mut svc = vip_svc.write().await;
    svc.set_responder_absent(reason);
    if let Err(e) = svc.configure(announce) {
        warn!("vip announcer configure failed: {e}");
    }
    if let Err(e) = svc.configure_bgp(bgp) {
        warn!("vip announcer bgp configure failed: {e}");
    }
}

/// Load the bounded XDP VIP announcer program.
///
/// The announcer is never attached directly: it is always invoked via
/// tail-call from the `xdp-firewall` entry point (slot 3,
/// `PROG_IDX_VIP_ARP`) when an ARP frame is seen. It therefore only
/// makes sense when the firewall XDP chain is active; the caller gates
/// on that. Returns the loader (kept alive for the tail-call FD) and the
/// `VipMapManager` over `VIP_SET` / `IFACE_MAC` / `VIP_ARP_REPLIES`
/// plus the `SelfBindingManager` over `SELF_OWNED_BINDINGS`.
pub fn try_load_xdp_vip_announcer(
    ebpf_dir: &str,
) -> anyhow::Result<(
    EbpfLoader,
    adapters::ebpf::VipMapManager,
    adapters::ebpf::SelfBindingManager,
)> {
    let program_bytes = read_ebpf_program(ebpf_dir, "xdp-vip-announcer")?;
    // Raw load so this tail-call target matches the kfunc-raw-loaded
    // xdp-firewall owner of XDP_PROG_ARRAY (see `load_xdp_raw_with_pin_path`).
    let mut loader = EbpfLoader::load_xdp_raw_with_pin_path(
        &program_bytes,
        adapters::ebpf::DEFAULT_BPF_PIN_PATH,
    )?;
    loader.load_xdp_program("xdp_vip_announcer")?;
    info!("xdp-vip-announcer loaded as tail-call target (firewall ARP path)");
    let vip_mgr = adapters::ebpf::VipMapManager::new(loader.ebpf_mut())?;
    let binding_mgr = adapters::ebpf::SelfBindingManager::new(loader.ebpf_mut())?;
    Ok((loader, vip_mgr, binding_mgr))
}

/// Attach a TC program to an interface, dispatching based on
/// [`AttachMode`]. Auto mode tries netkit first for netkit devices,
/// falls back to TC clsact.
fn attach_tc_auto(
    loader: &mut adapters::ebpf::loader::EbpfLoader,
    program_name: &str,
    iface: &str,
    mode: infrastructure::config::AttachMode,
) -> anyhow::Result<()> {
    use infrastructure::config::AttachMode;

    match mode {
        AttachMode::Netkit => {
            loader.attach_tc_via_netkit(program_name, iface)?;
        }
        AttachMode::Tc => {
            loader.attach_tc_program(program_name, iface)?;
        }
        AttachMode::Auto => {
            if adapters::ebpf::netkit::is_netkit_device(iface) {
                match loader.attach_tc_via_netkit(program_name, iface) {
                    Ok(()) => {}
                    Err(e) => {
                        warn!(
                            program_name, iface, error = %e,
                            "netkit attach failed, falling back to TC"
                        );
                        loader.attach_tc_program(program_name, iface)?;
                    }
                }
            } else {
                loader.attach_tc_program(program_name, iface)?;
            }
        }
    }
    Ok(())
}

/// Attach a TC program to the EGRESS hook of an interface, dispatching on
/// [`AttachMode`] the same way [`attach_tc_auto`] does for ingress. Netkit
/// devices take the peer side of the pair; everything else takes TCX egress.
fn attach_tc_egress_auto(
    loader: &mut adapters::ebpf::loader::EbpfLoader,
    program_name: &str,
    iface: &str,
    mode: infrastructure::config::AttachMode,
) -> anyhow::Result<()> {
    use infrastructure::config::AttachMode;

    match mode {
        AttachMode::Netkit => {
            loader.attach_tc_egress_via_netkit(program_name, iface)?;
        }
        AttachMode::Tc => {
            loader.attach_tc_egress(program_name, iface)?;
        }
        AttachMode::Auto => {
            if adapters::ebpf::netkit::is_netkit_device(iface) {
                match loader.attach_tc_egress_via_netkit(program_name, iface) {
                    Ok(()) => {}
                    Err(e) => {
                        warn!(
                            program_name, iface, error = %e,
                            "netkit egress attach failed, falling back to TC"
                        );
                        loader.attach_tc_egress(program_name, iface)?;
                    }
                }
            } else {
                loader.attach_tc_egress(program_name, iface)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A role set with the firewall off names the firewall as the reason and
    /// says what still runs; a failed load names the error instead.
    #[test]
    fn vip_responder_reason_names_the_missing_firewall_or_the_load_error() {
        let off = vip_responder_absent_reason(false, true, None);
        assert!(off.starts_with("firewall.enabled is false"), "{off}");
        assert!(off.contains("gratuitous ARP on takeover"), "{off}");
        assert!(off.contains("over BGP"), "{off}");

        let failed = vip_responder_absent_reason(true, true, Some("ELF missing"));
        assert!(
            failed.contains("xdp-vip-announcer did not load (ELF missing)"),
            "{failed}"
        );

        let no_fw = vip_responder_absent_reason(true, true, None);
        assert!(no_fw.starts_with("xdp-firewall did not load"), "{no_fw}");

        let no_ebpf = vip_responder_absent_reason(true, false, None);
        assert!(no_ebpf.starts_with("eBPF is unavailable"), "{no_ebpf}");
    }

    /// An object holding an LSM, tracepoint or uprobe program that start-up
    /// does not load before the hand-over is refused on its own load later.
    #[test]
    fn every_kernel_reading_object_is_loaded_before_input() {
        let programs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ebpf-programs");
        let listed: Vec<&str> = kernel_reading_objects()
            .iter()
            .map(|(n, _, _)| *n)
            .collect();
        // Not the agent's to load: the warden loads its guard on program
        // loads itself, as root and without a token, before the agent starts.
        let not_the_agents = [ebpf_common::load_guard::LOAD_GUARD_OBJECT];
        let mut missing = Vec::new();
        for entry in std::fs::read_dir(programs).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            let reads_kernel = ["lsm-", "tracepoint-", "uprobe-"]
                .iter()
                .any(|prefix| name.starts_with(prefix));
            if reads_kernel
                && !listed.contains(&name.as_str())
                && !not_the_agents.contains(&name.as_str())
            {
                missing.push(name);
            }
        }
        assert!(missing.is_empty(), "not loaded before input: {missing:?}");
    }

    fn refusal_without_ebpf(yaml: &str) -> Option<String> {
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policy = domain::firewall::workload::WorkloadPolicy::from_rules(
            &config.firewall_rules().unwrap(),
        )
        .unwrap()
        .with_dns(config.workload_dns().unwrap())
        .unwrap();
        enforcement_without_ebpf(&config, &policy).unwrap()
    }

    fn nat_with_tunnels() -> infrastructure::config::NatConfig {
        AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nnat:\n  enabled: true\n  snat_rules:\n    \
             - id: via-ipsec\n      type: masquerade\n      interface: eth0\n      ipsec: { if_id: 7 }\n    \
             - id: via-fou\n      type: masquerade\n      interface: eth0\n      fou: { dport: 5555 }\n    \
             - id: plain\n      type: masquerade\n      interface: eth0\n  dnat_rules:\n    \
             - id: from-ipsec\n      type: dnat\n      translated_addr: \"10.0.1.10\"\n      \
             ipsec: { if_id: 7 }\n",
        )
        .unwrap()
        .nat
    }

    fn lost(kfuncs: &[&str]) -> Vec<adapters::ebpf::kfunc_loader::DegradedProgram> {
        vec![adapters::ebpf::kfunc_loader::DegradedProgram {
            name: "tc_nat_egress".to_string(),
            kfuncs: kfuncs.iter().map(ToString::to_string).collect(),
            declared: false,
            reason: "not declared".to_string(),
        }]
    }

    #[test]
    fn a_tunnel_rule_is_named_when_its_kfunc_is_gone() {
        let lines = tunnel_rules_without_kfuncs(
            &lost(&["bpf_skb_set_xfrm_info", "bpf_skb_set_fou_encap"]),
            &nat_with_tunnels(),
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("via-ipsec") && lines[0].contains("xfrm_interface"));
        assert!(lines[0].contains("dropped rather than sent outside the tunnel"));
        assert!(lines[1].contains("via-fou") && lines[1].contains("fou module"));
    }

    #[test]
    fn a_lost_xfrm_read_names_the_destination_rule_and_a_lost_write_the_source_rule() {
        let read =
            tunnel_rules_without_kfuncs(&lost(&["bpf_skb_get_xfrm_info"]), &nat_with_tunnels());
        assert_eq!(read.len(), 1);
        assert!(read[0].contains("from-ipsec") && read[0].contains("translates nothing"));

        let write =
            tunnel_rules_without_kfuncs(&lost(&["bpf_skb_set_xfrm_info"]), &nat_with_tunnels());
        assert_eq!(write.len(), 1);
        assert!(write[0].contains("via-ipsec") && write[0].contains("dropped"));
    }

    #[test]
    fn nothing_is_said_when_the_kfuncs_are_there_or_no_rule_needs_them() {
        assert!(tunnel_rules_without_kfuncs(&[], &nat_with_tunnels()).is_empty());
        let only_fou =
            tunnel_rules_without_kfuncs(&lost(&["bpf_skb_set_fou_encap"]), &nat_with_tunnels());
        assert_eq!(only_fou.len(), 1);
        assert!(only_fou[0].contains("via-fou"));
        let plain = infrastructure::config::NatConfig::default();
        assert!(tunnel_rules_without_kfuncs(&lost(&["bpf_skb_set_xfrm_info"]), &plain).is_empty());
    }

    #[test]
    fn a_lost_tunnel_kfunc_is_published_with_its_rule_and_says_to_restart() {
        adapters::ebpf::degraded_kfuncs::record_load(
            NAT_PROGRAMS,
            &lost(&["bpf_skb_set_fou_encap"]),
        );
        let mut nat = nat_with_tunnels();
        let lines = report_nat_tunnel_rules(&nat);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("via-fou") && lines[0].contains("then restart the agent"));
        let published: Vec<_> = adapters::ebpf::degraded_kfuncs::weakened()
            .into_iter()
            .filter(|w| w.area == "nat")
            .collect();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].detail, lines[0]);

        // NAT switched off by a reload: nothing is weakened any more.
        nat.enabled = false;
        assert!(report_nat_tunnel_rules(&nat).is_empty());
        assert!(
            adapters::ebpf::degraded_kfuncs::weakened()
                .iter()
                .all(|w| w.area != "nat")
        );

        // The module loaded and the programs reloaded clean.
        adapters::ebpf::degraded_kfuncs::record_load(NAT_PROGRAMS, &[]);
        nat.enabled = true;
        assert!(report_nat_tunnel_rules(&nat).is_empty());
    }

    /// An optional kfunc is loaded around rather than refused, so its loss
    /// must be said by whoever loses something by it. A kfunc added to the
    /// list with no such report fails here.
    #[test]
    fn every_optional_kfunc_has_a_report_of_what_its_loss_weakens() {
        for kfunc in adapters::ebpf::kfunc_loader::OPTIONAL_KFUNCS {
            let reported = if *kfunc == adapters::ebpf::dlp_record::RECORD_KFUNC {
                let mut uprobe = lost(&[*kfunc]);
                uprobe[0].name = "uprobe_dlp".to_string();
                adapters::ebpf::dlp_record::outcome(&uprobe, 0)
                    != adapters::ebpf::dlp_record::outcome(&[], 0)
            } else {
                !tunnel_rules_without_kfuncs(&lost(&[*kfunc]), &nat_with_tunnels()).is_empty()
            };
            assert!(reported, "the loss of {kfunc} is reported nowhere");
        }
    }

    const NO_ENFORCE: &str = "agent:\n  interfaces: [eth0]\n";

    #[test]
    fn an_agent_enforcing_nothing_runs_without_a_token() {
        assert_eq!(refusal_without_ebpf(NO_ENFORCE), None);
        let observing = "agent:\n  interfaces: [eth0]\nfirewall:\n  network_executables:\n    \
                         enabled: true\n    mode: observe\n    executables: [/usr/bin/curl]\n";
        assert_eq!(refusal_without_ebpf(observing), None);
    }

    #[test]
    fn an_enforcing_executables_list_refuses_without_a_token() {
        let yaml = "agent:\n  interfaces: [eth0]\nfirewall:\n  network_executables:\n    \
                    enabled: true\n    mode: enforce\n    executables: [/usr/bin/curl]\n";
        let refusal = refusal_without_ebpf(yaml).unwrap();
        assert!(refusal.starts_with("firewall.network_executables is set to enforce"));
        assert!(refusal.contains("EBPFSENTINEL_WARDEN_SOCK"));
    }

    #[test]
    fn an_enforcing_workload_rule_refuses_without_a_token() {
        let yaml = "agent:\n  interfaces: [eth0]\nfirewall:\n  rules:\n    - id: deny-curl\n      \
                    priority: 10\n      action: deny\n      workload:\n        exe: /usr/bin/curl\n        \
                    mode: enforce\n";
        let refusal = refusal_without_ebpf(yaml).unwrap();
        assert!(refusal.contains("workload rule that refuses"));
        assert!(refusal.contains("no BPF token"));
    }

    #[test]
    fn an_enforcing_network_policy_refuses_without_a_token() {
        let yaml = "agent:\n  interfaces: [eth0]\ncontainer:\n  kubernetes:\n    enabled: true\n    \
                    network_policy:\n      mode: enforce\n";
        let refusal = refusal_without_ebpf(yaml).unwrap();
        assert!(refusal.starts_with("container.kubernetes.network_policy.mode is enforce"));
        assert!(refusal.contains("no BPF token"));
    }

    #[test]
    fn the_agent_api_ports_are_always_kept_open() {
        let yaml = "agent:\n  interfaces: [eth0]\n  http_port: 9443\n  grpc_port: 9444\nfirewall:\n  anti_lockout:\n    ports: [22, 9443]\n";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(firewall_anti_lockout(&config).ports, [22, 9443, 9444]);
    }

    #[test]
    fn an_agent_learning_docker_bridges_loads_the_hooks_their_segmentation_needs() {
        let policy = domain::firewall::workload::WorkloadPolicy::from_rules(&[]).unwrap();
        let quiet = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        assert!(workload_firewall_idle(&quiet, &policy));
        let bridges = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\ncontainer:\n  docker:\n    enabled: true\n",
        )
        .unwrap();
        assert!(!workload_firewall_idle(&bridges, &policy));
        let not_learning = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nlearning:\n  enabled: false\n\
             container:\n  docker:\n    enabled: true\n",
        )
        .unwrap();
        assert!(workload_firewall_idle(&not_learning, &policy));
        assert!(
            workload_firewall_idle_status("no object")
                .reason
                .is_some_and(|r| r.contains("restart") && r.contains("no object"))
        );
    }

    #[test]
    fn the_default_keeps_ssh_and_the_default_api_ports() {
        let config = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        let settings = firewall_anti_lockout(&config);
        assert!(settings.enabled);
        assert_eq!(
            settings.ports,
            [22, config.agent.http_port, config.agent.grpc_port]
        );
    }

    #[test]
    fn an_unset_resolver_proc_path_follows_the_host_proc_mount() {
        assert_eq!(
            super::resolver_proc_path("/proc", std::path::Path::new("/host/proc")),
            std::path::PathBuf::from("/host/proc")
        );
    }

    #[test]
    fn a_configured_resolver_proc_path_wins_over_the_host_proc_mount() {
        assert_eq!(
            super::resolver_proc_path("/fixture/proc", std::path::Path::new("/host/proc")),
            std::path::PathBuf::from("/fixture/proc")
        );
    }

    #[test]
    fn a_host_without_a_mounted_proc_keeps_the_default() {
        assert_eq!(
            super::resolver_proc_path("/proc", std::path::Path::new("/proc")),
            std::path::PathBuf::from("/proc")
        );
    }
}

/// Bind the resolver the governed containers are pointed at and serve it.
/// Validation has already required the listen address, an upstream and the
/// Docker socket, so what can still fail here is the bind itself, which
/// stops the agent: a container told to use a resolver that is not there
/// resolves nothing at all.
/// The in-process file watch, for an agent holding the privilege itself.
/// The in-process file watch, run by the warden's own code.
struct LocalFileWatch(ebpfsentinel_warden::fim_watch::FimWatch);

impl adapters::warden::file_watch::LocalWatch for LocalFileWatch {
    fn read(
        &mut self,
        max_wait: Duration,
    ) -> Result<(Vec<adapters::warden::file_watch::FimEvent>, bool), String> {
        self.0.read(max_wait)
    }

    fn facts(
        &self,
        paths: &[String],
        max_hash_bytes: u64,
    ) -> Vec<adapters::warden::file_watch::FimFacts> {
        ebpfsentinel_warden::file_facts::read_facts(paths, max_hash_bytes, &|fsid| {
            self.0.covers(fsid)
        })
    }

    fn plant(&mut self, paths: &[String]) -> Vec<adapters::warden::file_watch::FimCanary> {
        self.0.plant(paths)
    }
}

fn open_local_file_watch(
    paths: &[String],
) -> (
    Option<Box<dyn adapters::warden::file_watch::LocalWatch>>,
    Vec<adapters::warden::file_watch::FimMark>,
) {
    let (watch, marks) = ebpfsentinel_warden::fim_watch::FimWatch::open(paths);
    let watch = watch
        .map(|w| Box::new(LocalFileWatch(w)) as Box<dyn adapters::warden::file_watch::LocalWatch>);
    (watch, marks)
}

/// Bind the DNS allow-list resolver on `dns.allowlist.listen` and answer
/// from it until `cancel`. The enterprise binary calls it too.
///
/// # Errors
///
/// A missing listen address, a list that does not parse, or a bind that
/// fails: the agent does not start without the resolver its containers
/// were pointed at.
pub async fn spawn_dns_allowlist_resolver(
    config: &AgentConfig,
    metrics: &Arc<AgentMetrics>,
    alert_tx: &tokio::sync::mpsc::Sender<application::alert_event::AlertEvent>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    use anyhow::Context as _;

    let section = &config.dns.allowlist;
    let listen = section
        .listen
        .context("dns.allowlist.listen is required when the allow-list is enabled")?;
    let list = section
        .to_domain_allowlist()
        .context("dns.allowlist.containers")?;
    let service = application::dns_allowlist_service::DnsAllowListService::new(
        list,
        Arc::new(adapters::container::DockerClient::docker(
            &config.container.docker.socket,
            config.container.docker.timeout_ms,
        )),
        Arc::new(adapters::net::dns_upstream::UpstreamResolver::new(
            section.upstream.clone(),
            Duration::from_secs(2),
        )),
        Arc::clone(metrics) as Arc<dyn MetricsPort>,
    )
    .with_alert_tx(alert_tx.clone());
    let (udp, tcp) = crate::dns_resolver::bind(listen).await?;
    info!(
        %listen,
        containers = service.governed(),
        "DNS allow-list resolver listening"
    );
    crate::dns_resolver::spawn(Arc::new(service), udp, tcp, cancel);
    Ok(())
}
