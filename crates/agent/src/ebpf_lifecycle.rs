use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use adapters::ebpf::datapath_trace::{TracePlan, TracedProgram};
use adapters::ebpf::{
    ConfigFlagsManager, EbpfLoader, InterfaceGroupsManager, L7PortsManager, MetricsReader,
    RingBufObserver, ScrubConfigManager, TenantCgroupMapManager, TenantIfindexMapManager,
    TenantSubnetMapManager, TenantVlanMapManager,
};
use application::packet_pipeline::AgentEvent;
use domain::trace::{TraceDirection, TraceHook};
use infrastructure::config::AgentConfig;
use ports::secondary::lpm_coordinator_port::LpmCoordinatorPort;
use ports::secondary::metrics_port::{FirewallMetrics, MetricsPort};
use tokio::sync::{RwLock, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::ddos_guards::DdosGuards;
use crate::runtime::ServiceHandles;
use crate::startup;

/// Resources belonging to a single loaded eBPF program.
pub struct ProgramHandle {
    pub name: String,
    pub loader: EbpfLoader,
    pub reader_cancel: CancellationToken,
    pub reader_handles: Vec<JoinHandle<()>>,
}

/// Manages the lifecycle of all eBPF programs at runtime.
///
/// Enables loading/unloading individual eBPF programs in response to
/// configuration changes without restarting the agent.
pub struct EbpfProgramManager {
    programs: HashMap<String, ProgramHandle>,
    event_tx: mpsc::Sender<AgentEvent>,
    services: Arc<ServiceHandles>,
    ebpf_dir: String,
    /// Config flags managers, each with the program whose map it holds
    /// (tc-threatintel), so unloading a program releases its own.
    pub config_flags: Vec<(&'static str, ConfigFlagsManager)>,
    /// L7 ports manager (from tc-ids).
    pub l7_ports: Option<L7PortsManager>,
    /// The anti-DDoS guard maps of the loaded xdp-ratelimit.
    pub ddos_guards: Option<DdosGuards>,
    /// The `SCRUB_CONFIG` map of the loaded tc-scrub.
    pub scrub: Option<ScrubConfigManager>,
    /// Cross-program interface groups manager.
    pub iface_groups: InterfaceGroupsManager,
    /// Cross-program tenant VLAN map manager.
    pub tenant_vlan: TenantVlanMapManager,
    /// Cross-program tenant interface map manager.
    pub tenant_ifindex: TenantIfindexMapManager,
    /// Cross-program tenant subnet map manager.
    pub tenant_subnet: TenantSubnetMapManager,
    /// Tenant cgroup map manager (from tc-ids, the only program that resolves
    /// a tenant from the originating cgroup).
    pub tenant_cgroup: TenantCgroupMapManager,
    /// Shared metrics readers - the kernel metrics loop reads from this.
    pub metrics_readers: Arc<RwLock<Vec<MetricsReader>>>,
    /// Load state per published program name, as `/api/v1/ebpf/status` and
    /// the anonymous heartbeat read it.
    pub program_status: Arc<RwLock<HashMap<String, bool>>>,
    /// VIP announcer service, configured when a firewall loaded by a reload
    /// is the first to carry the ARP path it is reached through.
    pub vip_svc: Option<Arc<RwLock<application::vip_announcer_service_impl::VipAnnouncerService>>>,
    /// Coordinator over the firewall LPM tries, once a firewall load has
    /// handed them over. The tries are pinned, so a firewall loaded again
    /// reuses the same kernel objects and this coordinator, with the entries
    /// it tracks, stays valid.
    pub lpm_coordinator: Option<Arc<dyn LpmCoordinatorPort>>,
    /// Whether a firewall load has handed the pinned IP set map to the alias
    /// service.
    pub ipset_wired: bool,
    /// The cgroup links of the socket-attribution hooks, where they attached.
    /// Dropping it detaches them, which is how a reload turns attribution off.
    pub attribution: Option<adapters::ebpf::AttributionAttacher>,
    /// The resolver every surface reads attribution through. A reload that
    /// loads the hooks installs the new tables into it, and one that unloads
    /// them clears it, so nothing is left reading a map whose program has
    /// gone.
    pub workloads: application::workload_resolver::WorkloadResolver,
    /// The cgroup links of the workload firewall, where they attached.
    /// Held here for the same reason as the attribution links: the agent
    /// would otherwise drop them at the end of start-up and the hooks would
    /// go with them, leaving a policy in force that decides nothing.
    pub workload_firewall:
        Option<adapters::ebpf::workload_firewall_attach::WorkloadFirewallAttacher>,
    /// The links of the exec and exit tracepoints, where they attached.
    /// Dropping it detaches them, which is how a reload turns the process
    /// table's source off.
    pub process_tracing: Option<adapters::ebpf::ProcessTracingAttacher>,
    /// The links of the cluster address hooks, where they attached. Held
    /// for the agent's life; dropping it sends every connection back to
    /// kube-proxy.
    pub cluster_ip: Option<adapters::ebpf::clusterip::ClusterIpAttacher>,
    /// Where a process event goes. The table drains this channel for the
    /// life of the agent, so a reload that loads the tracepoints again only
    /// has to hand the new reader a clone of this sender.
    pub process_events: Option<mpsc::Sender<domain::process::entity::ProcessLifecycleEvent>>,
    /// The traffic-shaping classifiers, which have no lifecycle of their own:
    /// their loader stays with start-up, so a trace runs them through these
    /// duplicates of their fds.
    pub qos_trace: Vec<(&'static str, TraceHook, OwnedFd)>,
}

/// The programs a trace can run, in the order the hooks run them: the
/// manager's key, the program's name inside its loader, and the hook.
pub(crate) const XDP_ROOTS: [&str; 3] = ["xdp_firewall", "xdp_ratelimit", "xdp_loadbalancer"];
pub(crate) const TC_INGRESS: [(&str, &str); 6] = [
    ("tc_ids", "tc_ids"),
    ("tc_threatintel", "tc_threatintel"),
    ("tc_dns", "tc_dns"),
    ("tc_conntrack", "tc_conntrack"),
    ("tc_nat", "tc_nat_ingress"),
    ("tc_scrub", "tc_scrub"),
];

impl EbpfProgramManager {
    pub fn new(
        event_tx: mpsc::Sender<AgentEvent>,
        services: Arc<ServiceHandles>,
        ebpf_dir: String,
    ) -> Self {
        Self {
            programs: HashMap::new(),
            event_tx,
            services,
            ebpf_dir,
            config_flags: Vec::new(),
            ddos_guards: None,
            scrub: None,
            l7_ports: None,
            iface_groups: InterfaceGroupsManager::new(),
            tenant_vlan: TenantVlanMapManager::new(),
            tenant_ifindex: TenantIfindexMapManager::new(),
            tenant_subnet: TenantSubnetMapManager::new(),
            tenant_cgroup: TenantCgroupMapManager::new(),
            metrics_readers: Arc::new(RwLock::new(Vec::new())),
            program_status: Arc::new(RwLock::new(HashMap::new())),
            vip_svc: None,
            lpm_coordinator: None,
            ipset_wired: false,
            attribution: None,
            workload_firewall: None,
            cluster_ip: None,
            workloads: application::workload_resolver::WorkloadResolver::new(),
            process_tracing: None,
            process_events: None,
            qos_trace: Vec::new(),
        }
    }

    /// What a trace in `direction` runs: duplicates of the loaded programs'
    /// fds, so the trace holds no lock while the kernel runs them, and the
    /// programs of that direction that are not loaded. `ids_egress` is
    /// whether the IDS classifier is attached on egress as well.
    pub fn trace_plan(&self, direction: TraceDirection, ids_egress: bool) -> TracePlan {
        let mut plan = TracePlan::default();
        let take = |key: &str, name: &str, hook: TraceHook, plan: &mut TracePlan| match self
            .programs
            .get(key)
            .and_then(|handle| handle.loader.program_fd_owned(name))
        {
            Some(fd) => plan.programs.push(TracedProgram {
                name: name.to_string(),
                hook,
                fd,
            }),
            None => plan.not_loaded.push(name.to_string()),
        };
        let qos_hook = match direction {
            TraceDirection::Ingress => {
                // The XDP entry program follows the tail calls itself, so
                // only the first one attached is run.
                match XDP_ROOTS
                    .iter()
                    .find(|key| self.programs.contains_key(**key))
                {
                    Some(root) => take(root, root, TraceHook::Xdp, &mut plan),
                    None => plan.not_loaded.push(XDP_ROOTS[0].to_string()),
                }
                for (key, name) in TC_INGRESS {
                    take(key, name, TraceHook::TcIngress, &mut plan);
                }
                TraceHook::TcIngress
            }
            TraceDirection::Egress => {
                if ids_egress {
                    take("tc_ids", "tc_ids", TraceHook::TcEgress, &mut plan);
                }
                take(
                    "tc_nat_egress",
                    "tc_nat_egress",
                    TraceHook::TcEgress,
                    &mut plan,
                );
                TraceHook::TcEgress
            }
        };
        let qos_name = if qos_hook == TraceHook::TcIngress {
            "tc_qos_ingress"
        } else {
            "tc_qos"
        };
        match self
            .qos_trace
            .iter()
            .find(|(name, hook, _)| *name == qos_name && *hook == qos_hook)
            .and_then(|(name, hook, fd)| Some((*name, *hook, fd.try_clone().ok()?)))
        {
            Some((name, hook, fd)) => plan.programs.push(TracedProgram {
                name: name.to_string(),
                hook,
                fd,
            }),
            None => plan.not_loaded.push(qos_name.to_string()),
        }
        plan
    }

    /// Record a program's load state everywhere it is published: the
    /// Prometheus gauge and the map the status endpoint reads.
    async fn set_status(&self, program: &str, loaded: bool) {
        self.services
            .metrics
            .set_ebpf_program_status(program, loaded);
        self.program_status
            .write()
            .await
            .insert(adapters::ebpf::published_program_name(program), loaded);
    }

    /// Record that a program is no longer asked for.
    ///
    /// The status map keeps it at false, since the endpoint and the heartbeat
    /// answer for every program the build has, while the gauge drops the
    /// series: zero there is a load this agent asked for and did not get, and
    /// a feature somebody turned off is not that.
    async fn clear_status(&self, program: &str) {
        self.services.metrics.clear_ebpf_program_status(program);
        self.program_status
            .write()
            .await
            .insert(adapters::ebpf::published_program_name(program), false);
    }

    /// Get a clone of the shared metrics readers handle (for the kernel metrics loop).
    pub fn shared_metrics_readers(&self) -> Arc<RwLock<Vec<MetricsReader>>> {
        Arc::clone(&self.metrics_readers)
    }

    /// Ring-buffer accounting for the reader a hot-reload is about to spawn,
    /// labelled by the program that feeds it.
    fn ringbuf_observer(&self, source: &'static str) -> RingBufObserver {
        RingBufObserver::new(
            source,
            Arc::clone(&self.services.metrics) as Arc<dyn MetricsPort>,
        )
    }

    /// Hold the `CONFIG_FLAGS` manager of a program just loaded, in place of
    /// any manager left from an earlier load of the same program.
    fn set_config_flags(&mut self, program: &'static str, manager: ConfigFlagsManager) {
        self.config_flags.retain(|(owner, _)| *owner != program);
        self.config_flags.push((program, manager));
    }

    /// Take over a program startup loaded, with the token its readers run under.
    pub fn register_program(&mut self, name: &str, loader: EbpfLoader, cancel: CancellationToken) {
        let handle = ProgramHandle {
            name: name.to_string(),
            loader,
            reader_cancel: cancel,
            reader_handles: Vec::new(),
        };
        self.programs.insert(name.to_string(), handle);
    }

    /// Check if a program is currently loaded.
    pub fn is_loaded(&self, name: &str) -> bool {
        self.programs.contains_key(name)
    }

    /// Stop reading the kernel counters of a program being unloaded.
    ///
    /// Counter maps are pinned by name, so a program loaded again shares the
    /// same map: a reader left behind would count every packet twice.
    async fn drop_metrics_readers(&self, program: &str) {
        let maps = metrics_maps(program);
        if maps.is_empty() {
            return;
        }
        self.metrics_readers
            .write()
            .await
            .retain(|r| !maps.contains(&r.map_name()));
    }

    /// Enable a Category A (independent TC/uprobe) program by name.
    ///
    /// Loads the eBPF program, attaches it to interfaces, creates map managers,
    /// wires them into services, and starts event readers.
    pub async fn enable_program(&mut self, name: &str, config: &AgentConfig) -> anyhow::Result<()> {
        if self.programs.contains_key(name) {
            info!(program = name, "program already loaded, skipping");
            return Ok(());
        }

        match name {
            "tc_ids" => self.enable_tc_ids(config).await,
            "tc_threatintel" => self.enable_tc_threatintel(config).await,
            "tc_dns" => self.enable_tc_dns(config).await,
            "tc_conntrack" => self.enable_tc_conntrack(config).await,
            "tc_nat" => self.enable_tc_nat(config).await,
            "tc_scrub" => self.enable_tc_scrub(config).await,
            "uprobe_dlp" => self.enable_uprobe_dlp(config).await,
            "cgroup_attribution" => self.enable_cgroup_attribution(config).await,
            "tracepoint_process" => self.enable_process_tracing(config).await,
            "cgroup_clusterip" => self.enable_cgroup_clusterip(config).await,
            // Every name `program_config_map` lists has an arm above; a name
            // added there without one is refused here, never reported loaded.
            _ => anyhow::bail!("no hot-load path for program '{name}'"),
        }
    }

    /// Disable a program by name: cancel readers, clear map ports, drop loader.
    pub async fn disable_program(&mut self, name: &str) -> anyhow::Result<()> {
        let Some(handle) = self.programs.remove(name) else {
            info!(program = name, "program not loaded, skipping disable");
            return Ok(());
        };

        // Cancel event readers
        handle.reader_cancel.cancel();
        for jh in &handle.reader_handles {
            jh.abort();
        }
        self.drop_metrics_readers(name).await;
        self.config_flags.retain(|(program, _)| *program != name);
        match name {
            "xdp_ratelimit" => self.ddos_guards = None,
            "tc_scrub" => self.scrub = None,
            _ => {}
        }

        // Clear map ports from services
        match name {
            "tc_ids" => {
                self.services.ids_workload_scope.clear_maps();
                self.services.l7_flow_refusals.clear_map();
                let mut l7 = (**self.services.l7_svc.load()).clone();
                l7.clear_edge_port();
                self.services.l7_svc.store(Arc::new(l7));
                let mut svc = (**self.services.ids_svc.load()).clone();
                svc.clear_map_port();
                self.services.ids_svc.store(Arc::new(svc));
            }
            "tc_threatintel" => {
                let mut svc = (**self.services.ti_svc.load()).clone();
                svc.clear_map_port();
                self.services.ti_svc.store(Arc::new(svc));
            }
            "tc_conntrack" => {
                self.services.conntrack_svc.write().await.clear_map_port();
            }
            "cgroup_attribution" => {
                // The links are held outside the handle, so the loader going
                // away would leave the programs attached to the cgroup with
                // nothing holding their object. Detaching first is what makes
                // the drop below complete.
                if let Some(mut attacher) = self.attribution.take() {
                    attacher.detach_all();
                }
                // Every holder of the resolver stops answering here rather
                // than when the loader is finally dropped, so no alert is
                // attributed from a table that is on its way out.
                self.workloads.clear_sockets();
            }
            "tracepoint_process" => {
                // Same shape as the cgroup hooks above: the tracepoint links
                // outlive the handle, so they come off before the loader does.
                // The table keeps whatever it already knows and stops learning,
                // which is why the published status says the source is off.
                if let Some(mut attacher) = self.process_tracing.take() {
                    attacher.detach_all();
                }
            }
            "cgroup_clusterip" => {
                // The links are held outside the handle too. Closing them
                // first is what returns every selected workload to
                // kube-proxy; the loader dropped below then takes the
                // unpinned tables with it, and the cancel above has already
                // stopped the task that kept them equal to the cluster.
                if let Some(mut attacher) = self.cluster_ip.take() {
                    attacher.detach_all();
                }
            }
            "tc_nat" => {
                self.services.nat_svc.write().await.clear_map_port();
                // The egress half shares the ingress half's lifecycle.
                self.programs.remove("tc_nat_egress");
                self.clear_status("tc_nat_ingress").await;
                self.clear_status("tc_nat_egress").await;
            }
            _ => {}
        }

        // Drop the loader - this detaches the eBPF program from interfaces
        drop(handle);

        // tc-nat is published as its two halves, set above.
        if name != "tc_nat" {
            self.clear_status(name).await;
        }
        info!(program = name, "eBPF program disabled and detached");
        Ok(())
    }

    /// Detach all programs (shutdown).
    pub async fn detach_all(&mut self) {
        let names: Vec<String> = self.programs.keys().cloned().collect();
        for name in &names {
            if let Some(handle) = self.programs.remove(name) {
                handle.reader_cancel.cancel();
                for jh in handle.reader_handles {
                    let _ = tokio::time::timeout(Duration::from_secs(1), jh).await;
                }
            }
        }
        EbpfLoader::cleanup_pin_path_because(
            adapters::ebpf::DEFAULT_BPF_PIN_PATH,
            "shutdown: all programs detached",
        );
        EbpfLoader::cleanup_pin_path_because(
            startup::DLP_PIN_PATH,
            "shutdown: all programs detached",
        );
        adapters::ebpf::clear_attach_blocks();
        adapters::ebpf::clear_map_fills();
        info!("all eBPF programs detached");
    }

    // ── Per-program enable implementations ─────────────────────────

    async fn enable_tc_ids(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut loader, ids_mgr_opt, l7_mgr_opt, ids_rdr, reader, capture_reader) =
            startup::try_load_tc_ids(&self.ebpf_dir, config)?;

        let cancel = CancellationToken::new();
        let tx = self.event_tx.clone();
        let c = cancel.clone();
        let obs = self.ringbuf_observer("tc-ids");
        let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });
        let tx = self.event_tx.clone();
        let c = cancel.clone();
        let obs = self.ringbuf_observer("tc-ids-capture");
        let capture_jh = tokio::spawn(async move { capture_reader.run(tx, c, obs).await });

        let reader_handles = vec![jh, capture_jh];

        startup::install_ids_workload_scope(&self.services.ids_workload_scope, &mut loader);
        startup::install_l7_flow_refusals(&self.services.l7_flow_refusals, &mut loader);
        startup::install_l7_edge_list(&self.services.l7_svc, &mut loader);
        if let Some(ids_mgr) = ids_mgr_opt {
            {
                let mut svc = (**self.services.ids_svc.load()).clone();
                svc.set_map_port(Box::new(ids_mgr));
                self.services.ids_svc.store(Arc::new(svc));
            }
        }
        if let Some(l7_mgr) = l7_mgr_opt {
            self.l7_ports = Some(l7_mgr);
        }
        self.metrics_readers.write().await.extend(ids_rdr);

        self.iface_groups.add_map(loader.ebpf_mut());
        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());
        self.tenant_subnet.add_map(loader.ebpf_mut());
        self.tenant_subnet.add_v6_map(loader.ebpf_mut());
        self.tenant_cgroup.add_map(loader.ebpf_mut());

        self.set_status("tc_ids", true).await;

        self.programs.insert(
            "tc_ids".to_string(),
            ProgramHandle {
                name: "tc_ids".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles,
            },
        );

        info!("tc-ids enabled via hot-reload");
        Ok(())
    }

    async fn enable_tc_threatintel(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut loader, ti_mgr_opt, cfg_mgr_opt, ti_rdr, reader) =
            startup::try_load_tc_threatintel(&self.ebpf_dir, config)?;

        let cancel = CancellationToken::new();
        let tx = self.event_tx.clone();
        let c = cancel.clone();
        let obs = self.ringbuf_observer("tc-threatintel");
        let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });

        if let Some(ti_mgr) = ti_mgr_opt {
            let mut svc = (**self.services.ti_svc.load()).clone();
            svc.set_map_port(Box::new(ti_mgr));
            self.services.ti_svc.store(Arc::new(svc));
        }
        if let Some(cfg_mgr) = cfg_mgr_opt {
            self.set_config_flags("tc_threatintel", cfg_mgr);
        }
        if let Some(rdr) = ti_rdr {
            self.metrics_readers.write().await.push(rdr);
        }

        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());

        self.set_status("tc_threatintel", true).await;

        self.programs.insert(
            "tc_threatintel".to_string(),
            ProgramHandle {
                name: "tc_threatintel".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles: vec![jh],
            },
        );

        info!("tc-threatintel enabled via hot-reload");
        Ok(())
    }

    async fn enable_tc_dns(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut loader, dns_rdr, reader) = startup::try_load_tc_dns(&self.ebpf_dir, config)?;

        let cancel = CancellationToken::new();
        let tx = self.event_tx.clone();
        let c = cancel.clone();
        let obs = self.ringbuf_observer("tc-dns");
        let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });

        let reader_handles = vec![jh];

        if let Some(rdr) = dns_rdr {
            self.metrics_readers.write().await.push(rdr);
        }

        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());

        self.set_status("tc_dns", true).await;

        self.programs.insert(
            "tc_dns".to_string(),
            ProgramHandle {
                name: "tc_dns".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles,
            },
        );

        info!("tc-dns enabled via hot-reload");
        Ok(())
    }

    async fn enable_tc_conntrack(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut loader, ct_mgr, ct_rdr, opt_reader) =
            startup::try_load_tc_conntrack(&self.ebpf_dir, config)?;

        let cancel = CancellationToken::new();
        let mut handles = Vec::new();
        if let Some(reader) = opt_reader {
            let tx = self.event_tx.clone();
            let c = cancel.clone();
            let obs = self.ringbuf_observer("tc-conntrack");
            handles.push(tokio::spawn(async move { reader.run(tx, c, obs).await }));
        }

        self.services
            .conntrack_svc
            .write()
            .await
            .set_map_port(Box::new(ct_mgr));
        if let Some(rdr) = ct_rdr {
            self.metrics_readers.write().await.push(rdr);
        }

        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());

        self.set_status("tc_conntrack", true).await;

        self.programs.insert(
            "tc_conntrack".to_string(),
            ProgramHandle {
                name: "tc_conntrack".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles: handles,
            },
        );

        info!("tc-conntrack enabled via hot-reload");
        Ok(())
    }

    async fn enable_tc_nat(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut ingress_loader, mut egress_loader, nat_mgr, nat_rdrs) =
            startup::try_load_tc_nat(&self.ebpf_dir, config)?;

        self.services
            .nat_svc
            .write()
            .await
            .set_map_port(Box::new(nat_mgr));

        {
            let mut lock = self.metrics_readers.write().await;
            lock.extend(nat_rdrs);
        }

        self.iface_groups.add_map(ingress_loader.ebpf_mut());
        self.iface_groups.add_map(egress_loader.ebpf_mut());
        self.tenant_vlan.add_map(ingress_loader.ebpf_mut());
        self.tenant_ifindex.add_map(ingress_loader.ebpf_mut());
        self.tenant_vlan.add_map(egress_loader.ebpf_mut());
        self.tenant_ifindex.add_map(egress_loader.ebpf_mut());
        self.tenant_subnet.add_map(ingress_loader.ebpf_mut());
        self.tenant_subnet.add_v6_map(ingress_loader.ebpf_mut());
        self.tenant_subnet.add_map(egress_loader.ebpf_mut());
        self.tenant_subnet.add_v6_map(egress_loader.ebpf_mut());

        self.set_status("tc_nat_ingress", true).await;
        self.set_status("tc_nat_egress", true).await;

        // NAT uses two loaders - store ingress as the primary handle, egress as a second.
        let cancel = CancellationToken::new();
        self.programs.insert(
            "tc_nat".to_string(),
            ProgramHandle {
                name: "tc_nat".to_string(),
                loader: ingress_loader,
                reader_cancel: cancel.clone(),
                reader_handles: Vec::new(),
            },
        );
        self.programs.insert(
            "tc_nat_egress".to_string(),
            ProgramHandle {
                name: "tc_nat_egress".to_string(),
                loader: egress_loader,
                reader_cancel: cancel,
                reader_handles: Vec::new(),
            },
        );

        info!("tc-nat enabled via hot-reload");
        Ok(())
    }

    async fn enable_tc_scrub(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (mut loader, scrub_rdr, scrub_mgr) =
            startup::try_load_tc_scrub(&self.ebpf_dir, config)?;
        self.scrub = scrub_mgr;

        if let Some(rdr) = scrub_rdr {
            self.metrics_readers.write().await.push(rdr);
        }

        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());

        self.set_status("tc_scrub", true).await;

        self.programs.insert(
            "tc_scrub".to_string(),
            ProgramHandle {
                name: "tc_scrub".to_string(),
                loader,
                reader_cancel: CancellationToken::new(),
                reader_handles: Vec::new(),
            },
        );

        info!("tc-scrub enabled via hot-reload");
        Ok(())
    }

    async fn enable_uprobe_dlp(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        // The offset-driven attacher is dropped here: nothing on the hot-reload
        // path feeds it plans, and an attacher that never attached holds no
        // links, so dropping it detaches nothing.
        let (mut loader, dlp_rdr, reader, attacher, _extended) = startup::try_load_uprobe_dlp(
            &self.ebpf_dir,
            config,
            startup::DLP_PIN_PATH,
            self.services.dlp_scope_svc.as_ref(),
        )?;

        let cancel = CancellationToken::new();
        let tx = self.event_tx.clone();
        let c = cancel.clone();
        let obs = self.ringbuf_observer("uprobe-dlp");
        let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });

        // Lifecycle watcher: attach SSL uprobes to containers as they appear and
        // detach them on teardown. Shares the reader's cancel so a hot-reload
        // disable stops it too.
        let watch_cancel = cancel.clone();
        let watch_jh = tokio::spawn(async move {
            attacher
                .watch(adapters::ebpf::DLP_ATTACH_POLL_INTERVAL, watch_cancel)
                .await;
        });

        let reader_handles = vec![jh, watch_jh];

        if let Some(rdr) = dlp_rdr {
            self.metrics_readers.write().await.push(rdr);
        }

        self.tenant_vlan.add_map(loader.ebpf_mut());
        self.tenant_ifindex.add_map(loader.ebpf_mut());

        self.set_status("uprobe_dlp", true).await;

        self.programs.insert(
            "uprobe_dlp".to_string(),
            ProgramHandle {
                name: "uprobe_dlp".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles,
            },
        );

        info!("uprobe-dlp enabled via hot-reload");
        Ok(())
    }

    async fn enable_cgroup_attribution(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let (loader, metrics_rdr, socket_reader, attacher, status) =
            startup::try_load_cgroup_attribution(&self.ebpf_dir, config)?;
        if !status.attached {
            // The object loaded and the kernel refused the hooks. Keeping the
            // loader would publish a program that attributes nothing, so both
            // go and the published status carries the reason.
            self.set_status("cgroup_attribution", false).await;
            return Ok(());
        }

        self.attribution = Some(attacher);
        if let Some(reader) = socket_reader {
            self.workloads.install_sockets(Box::new(reader));
        }
        if let Some(rdr) = metrics_rdr {
            self.metrics_readers.write().await.push(rdr);
        }
        self.set_status("cgroup_attribution", true).await;
        self.programs.insert(
            "cgroup_attribution".to_string(),
            ProgramHandle {
                name: "cgroup_attribution".to_string(),
                loader,
                reader_cancel: CancellationToken::new(),
                reader_handles: Vec::new(),
            },
        );

        info!("cgroup-attribution enabled via hot-reload");
        Ok(())
    }

    async fn enable_cgroup_clusterip(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let cancel = CancellationToken::new();
        let mut readers = Vec::new();
        match startup::start_cluster_ip(&self.ebpf_dir, config, &mut readers, cancel.clone()).await
        {
            Ok((loader, attacher)) => {
                self.cluster_ip = Some(attacher);
                self.metrics_readers.write().await.extend(readers);
                self.set_status("cgroup_clusterip", true).await;
                self.programs.insert(
                    "cgroup_clusterip".to_string(),
                    ProgramHandle {
                        name: "cgroup_clusterip".to_string(),
                        loader,
                        reader_cancel: cancel,
                        reader_handles: Vec::new(),
                    },
                );
                info!("cgroup-clusterip enabled via hot-reload");
            }
            Err(e) => {
                // Nothing was attached, so every workload is still on
                // kube-proxy; the published status carries the reason.
                self.set_status("cgroup_clusterip", false).await;
                startup::publish_cluster_ip_refusal(config, &e);
            }
        }
        Ok(())
    }

    async fn enable_process_tracing(&mut self, config: &AgentConfig) -> anyhow::Result<()> {
        let Some(tx) = self.process_events.clone() else {
            // No channel means no table drains it, so a loaded tracepoint
            // would write into nothing. Saying so is better than attaching.
            warn!("process tracing not enabled: the process table is not running");
            self.set_status("tracepoint_process", false).await;
            return Ok(());
        };
        let (loader, metrics_rdr, reader, attacher, status) =
            startup::try_load_process_tracing(&self.ebpf_dir, config)?;
        if !status.attached {
            // The object loaded and the kernel refused the tracepoints, so
            // both go and the published status carries the reason.
            self.set_status("tracepoint_process", false).await;
            return Ok(());
        }

        self.process_tracing = Some(attacher);
        if let Some(rdr) = metrics_rdr {
            self.metrics_readers.write().await.push(rdr);
        }
        let cancel = CancellationToken::new();
        let observer = self.ringbuf_observer("tracepoint-process");
        let reader_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            reader.run(tx, reader_cancel, observer).await;
        });
        self.set_status("tracepoint_process", true).await;
        self.programs.insert(
            "tracepoint_process".to_string(),
            ProgramHandle {
                name: "tracepoint_process".to_string(),
                loader,
                reader_cancel: cancel,
                reader_handles: vec![handle],
            },
        );

        info!("process tracing enabled via hot-reload");
        Ok(())
    }

    // ── XDP chain management (Phase 2) ─────────────────────────────

    /// Recalculate and rewire the entire XDP tail-call chain based on
    /// which XDP programs are currently loaded.
    ///
    /// # Topology
    ///
    /// ```text
    /// firewall (root) ─┬─ slot 0 → ratelimit ─┬─ slot 0 → syncookie
    ///                   │                       └─ slot 1 → loadbalancer
    ///                   ├─ slot 1 → reject
    ///                   └─ slot 2 → loadbalancer (fallback when RL absent)
    ///
    /// ratelimit (root, standalone) ─┬─ slot 0 → syncookie
    ///                               └─ slot 1 → loadbalancer
    ///
    /// loadbalancer (root, standalone)
    /// ```
    pub fn rewire_xdp_chain(&mut self, _config: &AgentConfig) -> anyhow::Result<()> {
        let fw_loaded = self.is_loaded("xdp_firewall");
        let rl_loaded = self.is_loaded("xdp_ratelimit");
        let lb_loaded = self.is_loaded("xdp_loadbalancer");

        // Wire firewall → ratelimit (slot 0)
        if fw_loaded && rl_loaded {
            let rl_fd = {
                let rl = self
                    .programs
                    .get("xdp_ratelimit")
                    .ok_or_else(|| anyhow::anyhow!("xdp_ratelimit not loaded"))?;
                rl.loader.program_raw_fd("xdp_ratelimit")?
            };
            if let Some(fw) = self.programs.get_mut("xdp_firewall") {
                fw.loader.set_tail_call_raw("XDP_PROG_ARRAY", 0, rl_fd)?;
                info!("XDP chain: firewall → ratelimit wired (slot 0)");
            }
        } else if fw_loaded {
            // Ratelimit absent - clear slot 0
            if let Some(fw) = self.programs.get_mut("xdp_firewall") {
                let _ = fw.loader.clear_tail_call_target("XDP_PROG_ARRAY", 0);
            }
        }

        // Wire firewall → loadbalancer (slot 2, fallback when RL absent)
        if fw_loaded && lb_loaded && !rl_loaded {
            let lb_fd = {
                let lb = self
                    .programs
                    .get("xdp_loadbalancer")
                    .ok_or_else(|| anyhow::anyhow!("xdp_loadbalancer not loaded"))?;
                lb.loader.program_raw_fd("xdp_loadbalancer")?
            };
            if let Some(fw) = self.programs.get_mut("xdp_firewall") {
                fw.loader.set_tail_call_raw("XDP_PROG_ARRAY", 2, lb_fd)?;
                info!("XDP chain: firewall → loadbalancer wired (slot 2)");
            }
        } else if fw_loaded && let Some(fw) = self.programs.get_mut("xdp_firewall") {
            let _ = fw.loader.clear_tail_call_target("XDP_PROG_ARRAY", 2);
        }

        // Wire ratelimit → loadbalancer (RL slot 1)
        if rl_loaded && lb_loaded {
            let lb_fd = {
                let lb = self
                    .programs
                    .get("xdp_loadbalancer")
                    .ok_or_else(|| anyhow::anyhow!("xdp_loadbalancer not loaded"))?;
                lb.loader.program_raw_fd("xdp_loadbalancer")?
            };
            if let Some(rl) = self.programs.get_mut("xdp_ratelimit") {
                rl.loader.set_tail_call_raw("RL_PROG_ARRAY", 1, lb_fd)?;
                info!("XDP chain: ratelimit → loadbalancer wired (RL slot 1)");
            }
        } else if rl_loaded && let Some(rl) = self.programs.get_mut("xdp_ratelimit") {
            let _ = rl.loader.clear_tail_call_target("RL_PROG_ARRAY", 1);
        }

        // Wire firewall → VIP announcer (slot 3). The announcer outlives a
        // firewall reload, so a firewall loaded again finds it here.
        if fw_loaded && let Some(vip) = self.programs.get("xdp_vip_announcer") {
            let vip_fd = vip.loader.program_raw_fd("xdp_vip_announcer")?;
            if let Some(fw) = self.programs.get_mut("xdp_firewall") {
                fw.loader.set_tail_call_raw("XDP_PROG_ARRAY", 3, vip_fd)?;
                info!("XDP chain: firewall → vip-announcer wired (slot 3)");
            }
        }

        Ok(())
    }

    /// Bring the loaded XDP programs in line with the configuration.
    ///
    /// Only the root of the chain is attached to the interfaces; the others
    /// are loaded as tail-call targets. When the root stays the same, the
    /// programs removed are detached and the ones added are loaded behind it.
    /// When the root changes, a program loaded as a target would have to be
    /// attached and the old root detached, so the chain is rebuilt: every XDP
    /// program is unloaded and the wanted ones loaded again, root first. The
    /// lookup maps are pinned, so the rules survive the rebuild.
    ///
    /// The interfaces are not left bare while it happens. The old root's
    /// links are parked before it goes, so its program keeps answering for
    /// every interface until the new root's attach takes the link over and
    /// the kernel swaps the program under it. Only a kernel or an attach type
    /// that refuses that swap falls back to the detach the agent did before,
    /// and the fallback is counted and logged with the program named.
    ///
    /// Returns whether anything changed.
    pub async fn reconcile_xdp(&mut self, config: &AgentConfig) -> bool {
        let wanted: Vec<&'static str> = xdp_config_map(config)
            .into_iter()
            .filter_map(|(name, enabled)| enabled.then_some(name))
            .collect();
        let loaded: Vec<&'static str> = XDP_CHAIN
            .iter()
            .copied()
            .filter(|name| self.is_loaded(name))
            .collect();
        if wanted == loaded {
            return false;
        }

        let (to_disable, to_enable) = plan_xdp(&wanted, &loaded);
        if let (Some(from), Some(to)) = (loaded.first(), wanted.first())
            && from != to
        {
            info!(
                from = *from,
                to = *to,
                "XDP chain root changes, rebuilding the chain"
            );
        }

        // The root is the only program on an interface, so it is the only one
        // whose links are worth keeping: the rest of the chain is reached by
        // tail call and holds no hook. Parking them hands the interfaces to
        // whatever attaches next instead of emptying them first.
        if let Some(old_root) = loaded.first()
            && wanted.first() != Some(old_root)
            && let Some(handle) = self.programs.get_mut(*old_root)
        {
            adapters::ebpf::link_handover::park(handle.loader.take_links());
        }

        // Leaves first, so no attached program tail-calls into one going away.
        for name in to_disable.iter().rev() {
            if let Err(e) = self.disable_xdp_program(name, config).await {
                warn!(program = name, "XDP program disable failed: {e}");
            }
        }
        // Root first, so the programs behind it load as targets.
        for name in &to_enable {
            if let Err(e) = self.enable_xdp_program(name, config).await {
                warn!(program = name, "XDP program enable failed: {e}");
            }
        }
        // Whatever no attach claimed is detached here: an interface the new
        // root does not cover, or a chain that ends with nothing attached.
        let released = adapters::ebpf::link_handover::release_parked();
        if released > 0 {
            info!(
                links = released,
                "XDP links released after the chain was rebuilt"
            );
        }
        true
    }

    /// Hand the firewall's shared maps to the services that write them, the
    /// first time a firewall is loaded.
    ///
    /// The LPM tries and the IP set map are pinned, so when a firewall was
    /// already loaded once the services still hold managers over the same
    /// kernel objects and nothing changes hands. When the agent started with
    /// the firewall off, nothing was ever handed over: the IPS service
    /// replays its blacklist, the anti-DDoS service its country blocks and
    /// the alias service its external sets, all of which they kept while the
    /// datapath had nowhere to put them.
    async fn wire_firewall_consumers(&mut self, loader: &mut EbpfLoader) {
        if self.lpm_coordinator.is_none() {
            match adapters::ebpf::LpmCoordinator::new(loader.ebpf_mut()) {
                Ok(coordinator) => {
                    let coordinator: Arc<dyn LpmCoordinatorPort> = Arc::new(coordinator);
                    self.services
                        .alias_svc
                        .write()
                        .await
                        .set_lpm_coordinator(Arc::clone(&coordinator));
                    {
                        let mut svc = (**self.services.ddos_svc.load()).clone();
                        svc.set_lpm_coordinator(Arc::clone(&coordinator));
                        svc.set_alias_resolution(Arc::clone(&self.services.alias_resolver));
                        svc.reinstall_country_blocks();
                        self.services.ddos_svc.store(Arc::new(svc));
                    }
                    {
                        let mut svc = (**self.services.ips_svc.load()).clone();
                        svc.set_lpm_coordinator(Arc::clone(&coordinator));
                        self.services.ips_svc.store(Arc::new(svc));
                    }
                    if let Some(ref blocklist) = self.services.dns_blocklist_svc {
                        blocklist.set_lpm_coordinator(Arc::clone(&coordinator));
                    }
                    self.lpm_coordinator = Some(coordinator);
                }
                Err(e) => warn!("LPM coordinator maps not available (non-fatal): {e}"),
            }
        }

        if !self.ipset_wired
            && let Ok(ipset_mgr) = adapters::ebpf::IpSetMapManager::new(loader.ebpf_mut())
        {
            self.services
                .alias_svc
                .write()
                .await
                .set_ipset_port(Box::new(ipset_mgr));
            self.ipset_wired = true;
        }

        let mut aliases = self.services.alias_svc.write().await;
        if let Err(e) = aliases.refresh_dynamic() {
            warn!("dynamic alias refresh after firewall load failed: {e}");
        }
        let bindings = application::firewall_aliases::collect_bindings(&aliases);
        drop(aliases);
        self.services
            .firewall_svc
            .write()
            .await
            .set_alias_bindings(bindings);
    }

    /// Load the VIP announcer behind the firewall when announcing is on and
    /// no firewall carried it yet. Once loaded it outlives any firewall
    /// reload, so [`Self::rewire_xdp_chain`] finds it and wires slot 3.
    async fn ensure_vip_announcer(&mut self, config: &AgentConfig) {
        if self.is_loaded("xdp_vip_announcer") {
            return;
        }
        let Some(vip_svc) = self.vip_svc.clone() else {
            return;
        };
        let announce = match config.lb_announce() {
            Ok(announce) => announce,
            Err(e) => {
                warn!("VIP announce configuration unreadable: {e}");
                return;
            }
        };
        if announce.role == domain::loadbalancer::vip::AnnounceRole::Disabled {
            return;
        }
        let (vip_loader, vip_mgr, binding_mgr) =
            match startup::try_load_xdp_vip_announcer(&self.ebpf_dir) {
                Ok(loaded) => loaded,
                Err(e) => {
                    adapters::ebpf::load_failure::report(
                        "xdp-vip-announcer",
                        "VIP announce disabled",
                        &e,
                    );
                    return;
                }
            };
        {
            let mut svc = vip_svc.write().await;
            // Binding port first: set_map_port triggers the reconcile that
            // also writes SELF_OWNED_BINDINGS.
            svc.set_binding_port(Box::new(binding_mgr));
            if let Err(e) = svc.set_map_port(Box::new(vip_mgr)) {
                warn!("vip announcer map port wiring failed: {e}");
            }
            if let Err(e) = svc.configure(announce) {
                warn!("vip announcer configure failed: {e}");
            }
        }
        // The announcer's tick (grant expiry, BGP supervision, counters)
        // runs for the agent's life from start-up, responder or not.
        self.programs.insert(
            "xdp_vip_announcer".to_string(),
            ProgramHandle {
                name: "xdp_vip_announcer".to_string(),
                loader: vip_loader,
                reader_cancel: CancellationToken::new(),
                reader_handles: Vec::new(),
            },
        );
        self.set_status("xdp_vip_announcer", true).await;
        info!("xdp-vip-announcer enabled via hot-reload");
    }

    /// Enable an XDP program and rewire the chain.
    #[allow(clippy::too_many_lines)]
    pub async fn enable_xdp_program(
        &mut self,
        name: &str,
        config: &AgentConfig,
    ) -> anyhow::Result<()> {
        if self.programs.contains_key(name) {
            return Ok(());
        }

        match name {
            "xdp_firewall" => {
                let (mut loader, map_manager, metrics_rdr, reader, zone_mgr, zone_rdrs) =
                    startup::try_load_xdp_firewall(&self.ebpf_dir, config)?;

                let cancel = CancellationToken::new();
                let tx = self.event_tx.clone();
                let c = cancel.clone();
                let obs = self.ringbuf_observer("xdp-firewall");
                let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });
                let mut handles = vec![jh];
                if let Some((passed, dropped)) = zone_rdrs {
                    // The zone counters live in the maps of this load, so the
                    // loop reading them stops with it.
                    let zones = Arc::clone(&self.services.zone_svc);
                    let metrics = Arc::clone(&self.services.metrics) as Arc<dyn MetricsPort>;
                    let c = cancel.clone();
                    handles.push(tokio::spawn(async move {
                        crate::ebpf_metrics::run_zone_metrics_loop(
                            passed,
                            dropped,
                            zones,
                            metrics,
                            Duration::from_secs(10),
                            c,
                        )
                        .await;
                    }));
                }

                {
                    // The loader wrote the catch-all byte into the map; the
                    // service records it too, for what it reports and what
                    // the deny-all posture puts back.
                    let mut svc = self.services.firewall_svc.write().await;
                    svc.set_map_port(Box::new(map_manager));
                    svc.set_default_policy(startup::firewall_policy_byte(
                        config.firewall.default_policy,
                    ));
                }
                if let Some(rdr) = metrics_rdr {
                    self.metrics_readers.write().await.push(rdr);
                }
                if let Some(mgr) = zone_mgr {
                    // The program is new, so its zone maps are empty: the
                    // service reprograms them from the config it still holds.
                    self.services
                        .zone_svc
                        .write()
                        .await
                        .set_map_port(Box::new(mgr));
                }

                self.iface_groups.add_map(loader.ebpf_mut());
                self.tenant_vlan.add_map(loader.ebpf_mut());
                self.tenant_ifindex.add_map(loader.ebpf_mut());
                self.tenant_subnet.add_map(loader.ebpf_mut());
                self.tenant_subnet.add_v6_map(loader.ebpf_mut());

                // Load reject helper as tail-call target (best-effort)
                match startup::try_load_xdp_firewall_reject(&self.ebpf_dir, &mut loader) {
                    Ok(reject_loader) => {
                        self.programs.insert(
                            "xdp_firewall_reject".to_string(),
                            ProgramHandle {
                                name: "xdp_firewall_reject".to_string(),
                                loader: reject_loader,
                                reader_cancel: CancellationToken::new(),
                                reader_handles: Vec::new(),
                            },
                        );
                        self.set_status("xdp_firewall_reject", true).await;
                    }
                    Err(e) => {
                        adapters::ebpf::load_failure::report(
                            "xdp-firewall-reject",
                            "REJECT falls back to DROP",
                            &e,
                        );
                        self.set_status("xdp_firewall_reject", false).await;
                    }
                }

                self.wire_firewall_consumers(&mut loader).await;
                self.ensure_vip_announcer(config).await;

                self.set_status("xdp_firewall", true).await;

                self.programs.insert(
                    "xdp_firewall".to_string(),
                    ProgramHandle {
                        name: "xdp_firewall".to_string(),
                        loader,
                        reader_cancel: cancel,
                        reader_handles: handles,
                    },
                );

                info!("xdp-firewall enabled via hot-reload");
            }
            "xdp_ratelimit" => {
                let fw_active = self.is_loaded("xdp_firewall");
                let (mut loader, rl_mgr_opt, rl_lpm_opt, rl_rdrs, reader, guards) =
                    startup::try_load_xdp_ratelimit(&self.ebpf_dir, config, fw_active)?;
                self.ddos_guards = Some(guards);

                let cancel = CancellationToken::new();
                let tx = self.event_tx.clone();
                let c = cancel.clone();
                let obs = self.ringbuf_observer("xdp-ratelimit");
                let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });

                if let Some(rl_mgr) = rl_mgr_opt {
                    let mut svc = self.services.rl_svc.write().await;
                    svc.set_defaults(
                        config.ratelimit.default_rate,
                        config.ratelimit.default_burst,
                        startup::parse_algorithm_byte(&config.ratelimit.default_algorithm),
                    );
                    svc.set_map_port(Box::new(rl_mgr));
                }
                if let Some(rl_lpm) = rl_lpm_opt {
                    // The country tiers resolve through aliases into the
                    // program's LPM tries; the reload that enabled the program
                    // pushed them while it had nowhere to write.
                    let mut svc = self.services.rl_svc.write().await;
                    svc.set_lpm_port(Box::new(rl_lpm));
                    svc.set_alias_resolution(Arc::clone(&self.services.alias_resolver));
                    match config.ratelimit_country_tiers() {
                        Ok(tiers) if !tiers.is_empty() => {
                            if let Err(e) = svc.reload_country_tiers(&tiers) {
                                warn!("country tier load after ratelimit enable failed: {e}");
                            }
                        }
                        Ok(_) => {}
                        Err(e) => warn!("country tiers unreadable: {e}"),
                    }
                }
                {
                    let mut lock = self.metrics_readers.write().await;
                    lock.extend(rl_rdrs);
                }

                self.iface_groups.add_map(loader.ebpf_mut());
                self.tenant_vlan.add_map(loader.ebpf_mut());
                self.tenant_ifindex.add_map(loader.ebpf_mut());
                self.tenant_subnet.add_map(loader.ebpf_mut());
                self.tenant_subnet.add_v6_map(loader.ebpf_mut());

                // Load syncookie tail-call target (best-effort)
                match startup::try_load_xdp_ratelimit_syncookie(&self.ebpf_dir, &mut loader) {
                    Ok(sc_loader) => {
                        self.programs.insert(
                            "xdp_ratelimit_syncookie".to_string(),
                            ProgramHandle {
                                name: "xdp_ratelimit_syncookie".to_string(),
                                loader: sc_loader,
                                reader_cancel: CancellationToken::new(),
                                reader_handles: Vec::new(),
                            },
                        );
                        self.set_status("xdp_ratelimit_syncookie", true).await;
                    }
                    Err(e) => {
                        adapters::ebpf::load_failure::report(
                            "xdp-ratelimit-syncookie",
                            "syncookie falls back to DROP",
                            &e,
                        );
                        self.set_status("xdp_ratelimit_syncookie", false).await;
                    }
                }

                self.set_status("xdp_ratelimit", true).await;

                self.programs.insert(
                    "xdp_ratelimit".to_string(),
                    ProgramHandle {
                        name: "xdp_ratelimit".to_string(),
                        loader,
                        reader_cancel: cancel,
                        reader_handles: vec![jh],
                    },
                );

                info!("xdp-ratelimit enabled via hot-reload");
            }
            "xdp_loadbalancer" => {
                let xdp_chain_active =
                    self.is_loaded("xdp_firewall") || self.is_loaded("xdp_ratelimit");
                let (mut loader, lb_mgr, lb_metrics_rdr, reader) =
                    startup::try_load_xdp_loadbalancer(&self.ebpf_dir, config, xdp_chain_active)?;

                let cancel = CancellationToken::new();
                let tx = self.event_tx.clone();
                let c = cancel.clone();
                let obs = self.ringbuf_observer("xdp-loadbalancer");
                let jh = tokio::spawn(async move { reader.run(tx, c, obs).await });

                self.services
                    .lb_svc
                    .write()
                    .await
                    .set_map_port(Box::new(lb_mgr));
                if let Some(rdr) = lb_metrics_rdr {
                    self.metrics_readers.write().await.push(rdr);
                }

                self.tenant_vlan.add_map(loader.ebpf_mut());
                self.tenant_ifindex.add_map(loader.ebpf_mut());

                self.set_status("xdp_loadbalancer", true).await;

                self.programs.insert(
                    "xdp_loadbalancer".to_string(),
                    ProgramHandle {
                        name: "xdp_loadbalancer".to_string(),
                        loader,
                        reader_cancel: cancel,
                        reader_handles: vec![jh],
                    },
                );

                info!("xdp-loadbalancer enabled via hot-reload");
            }
            _ => {
                warn!(program = name, "enable_xdp_program: unknown XDP program");
            }
        }

        // Rewire the tail-call chain after any XDP program change
        self.rewire_xdp_chain(config)?;
        Ok(())
    }

    /// Disable an XDP program and rewire the chain.
    pub async fn disable_xdp_program(
        &mut self,
        name: &str,
        config: &AgentConfig,
    ) -> anyhow::Result<()> {
        // Remove the program and its helpers
        match name {
            "xdp_firewall" => {
                self.programs.remove("xdp_firewall_reject");
                self.clear_status("xdp_firewall_reject").await;
                // The ARP responder is reached only through the firewall's
                // program array: it goes with it, and the announce policy
                // carries on without it, saying why.
                if self.programs.remove("xdp_vip_announcer").is_some()
                    && let Some(vip_svc) = self.vip_svc.clone()
                {
                    vip_svc.write().await.set_responder_absent(
                        startup::vip_responder_absent_reason(config.firewall.enabled, true, None),
                    );
                    self.set_status("xdp_vip_announcer", false).await;
                }
                if let Some(handle) = self.programs.remove("xdp_firewall") {
                    handle.reader_cancel.cancel();
                    for jh in &handle.reader_handles {
                        jh.abort();
                    }
                }
                self.services.firewall_svc.write().await.clear_map_port();
                // The counters outlive the program in their pins; the next
                // load starts its own reconciler once this one has returned.
                adapters::ebpf::connection_limits::stop_connection_limit_reconciler();
                self.drop_metrics_readers("xdp_firewall").await;
                self.clear_status("xdp_firewall").await;
            }
            "xdp_ratelimit" => {
                self.programs.remove("xdp_ratelimit_syncookie");
                self.clear_status("xdp_ratelimit_syncookie").await;
                if let Some(handle) = self.programs.remove("xdp_ratelimit") {
                    handle.reader_cancel.cancel();
                    for jh in &handle.reader_handles {
                        jh.abort();
                    }
                }
                self.services.rl_svc.write().await.clear_map_port();
                self.drop_metrics_readers("xdp_ratelimit").await;
                self.clear_status("xdp_ratelimit").await;
            }
            "xdp_loadbalancer" => {
                if let Some(handle) = self.programs.remove("xdp_loadbalancer") {
                    handle.reader_cancel.cancel();
                    for jh in &handle.reader_handles {
                        jh.abort();
                    }
                }
                self.services.lb_svc.write().await.clear_map_port();
                self.drop_metrics_readers("xdp_loadbalancer").await;
                self.clear_status("xdp_loadbalancer").await;
            }
            _ => {}
        }

        info!(program = name, "XDP program disabled");

        // Rewire the tail-call chain after removal
        self.rewire_xdp_chain(config)?;
        Ok(())
    }
}

/// Build the mapping from program names to their config enabled flags.
///
/// Only includes Category A (independent TC/uprobe) programs.
/// XDP chain programs are handled by [`xdp_config_map`].
pub fn program_config_map(config: &AgentConfig) -> Vec<(&'static str, bool)> {
    vec![
        // tc-ids is also the vehicle of L7 capture.
        ("tc_ids", config.ids.enabled || config.l7.enabled),
        ("tc_threatintel", config.threatintel.enabled),
        ("tc_dns", config.dns.enabled),
        ("tc_conntrack", config.conntrack.enabled),
        ("tc_nat", config.nat.enabled),
        ("tc_scrub", config.firewall.scrub.enabled),
        ("uprobe_dlp", config.dlp.enabled),
        ("cgroup_attribution", config.attribution.enabled),
        ("tracepoint_process", config.process_table.enabled),
        (
            "cgroup_clusterip",
            config.container.kubernetes.cluster_ip.enabled,
        ),
    ]
}

/// The XDP programs that can be the root of the chain, in chain order.
const XDP_CHAIN: [&str; 3] = ["xdp_firewall", "xdp_ratelimit", "xdp_loadbalancer"];

/// What to unload and what to load, both in chain order, to go from the XDP
/// programs `loaded` to the ones `wanted`. The same root keeps the programs
/// both lists share; a different root unloads everything and loads again.
fn plan_xdp(wanted: &[&'static str], loaded: &[&'static str]) -> XdpPlan {
    if wanted.first() == loaded.first() {
        (
            loaded
                .iter()
                .copied()
                .filter(|n| !wanted.contains(n))
                .collect(),
            wanted
                .iter()
                .copied()
                .filter(|n| !loaded.contains(n))
                .collect(),
        )
    } else {
        (loaded.to_vec(), wanted.to_vec())
    }
}

type XdpPlan = (Vec<&'static str>, Vec<&'static str>);

/// The kernel counter maps a program's metrics readers read.
fn metrics_maps(program: &str) -> &'static [&'static str] {
    match program {
        "xdp_firewall" => &["FIREWALL_METRICS"],
        "xdp_ratelimit" => &["RATELIMIT_METRICS", "DDOS_METRICS"],
        "xdp_loadbalancer" => &["LB_METRICS"],
        "tc_ids" => &["IDS_METRICS", "L7_EDGE_STATS"],
        "tc_threatintel" => &["THREATINTEL_METRICS"],
        "tc_dns" => &["DNS_METRICS"],
        "tc_conntrack" => &["CT_METRICS"],
        "tc_nat" => &["NAT_METRICS"],
        "tc_scrub" => &["SCRUB_METRICS"],
        "uprobe_dlp" => &["DLP_METRICS"],
        "cgroup_attribution" => &["ATTRIBUTION_METRICS"],
        "tracepoint_process" => &["PROCESS_METRICS"],
        "cgroup_clusterip" => &["CLUSTERIP_METRICS"],
        _ => &[],
    }
}

/// Build the XDP program config map, in chain order.
pub fn xdp_config_map(config: &AgentConfig) -> Vec<(&'static str, bool)> {
    vec![
        ("xdp_firewall", config.firewall.enabled),
        ("xdp_ratelimit", config.ratelimit.enabled),
        ("xdp_loadbalancer", config.loadbalancer.enabled),
    ]
}

/// The VIP announcer's clock: once a second it lets an unrenewed speaker
/// grant lapse, so an elected node cut off from its elector stops answering
/// within a second of its deadline, every fifth second it reads the BGP
/// sessions back and pushes the policy again to a daemon that lost it, and
/// every fifteenth second it mirrors the kernel's per-VIP reply counters into
/// Prometheus.
pub(crate) async fn vip_announcer_tick(
    svc: Arc<RwLock<application::vip_announcer_service_impl::VipAnnouncerService>>,
    cancel: CancellationToken,
) {
    const METRICS_EVERY: u32 = 15;
    const BGP_EVERY: u32 = 5;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut beats: u32 = 0;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = tick.tick() => {
                if svc.read().await.grant_remaining(std::time::Instant::now())
                    .is_some_and(|left| left.is_zero())
                    && let Err(e) = svc.write().await.expire_grant(std::time::Instant::now())
                {
                    warn!("vip announcer grant expiry failed: {e}");
                }
                beats = beats.wrapping_add(1);
                if beats.is_multiple_of(BGP_EVERY) && svc.read().await.bgp_enabled() {
                    svc.write().await.supervise_bgp();
                }
                if beats.is_multiple_of(METRICS_EVERY)
                    && let Err(e) = svc.read().await.refresh_metrics()
                {
                    warn!("vip announcer metrics refresh failed: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::plan_xdp;

    const FW: &str = "xdp_firewall";
    const RL: &str = "xdp_ratelimit";
    const LB: &str = "xdp_loadbalancer";

    #[test]
    fn the_same_root_keeps_what_both_chains_share() {
        assert_eq!(plan_xdp(&[FW, LB], &[FW, RL]), (vec![RL], vec![LB]));
        assert_eq!(plan_xdp(&[FW, RL, LB], &[FW]), (vec![], vec![RL, LB]));
    }

    #[test]
    fn a_new_root_rebuilds_the_chain() {
        assert_eq!(
            plan_xdp(&[RL, LB], &[FW, RL, LB]),
            (vec![FW, RL, LB], vec![RL, LB])
        );
        assert_eq!(plan_xdp(&[FW, LB], &[LB]), (vec![LB], vec![FW, LB]));
    }

    #[test]
    fn an_empty_side_only_loads_or_only_unloads() {
        assert_eq!(plan_xdp(&[RL], &[]), (vec![], vec![RL]));
        assert_eq!(plan_xdp(&[], &[FW, RL]), (vec![FW, RL], vec![]));
    }

    fn wanted(yaml: &str, program: &str) -> bool {
        let config = infrastructure::config::AgentConfig::from_yaml(yaml).unwrap();
        super::program_config_map(&config)
            .into_iter()
            .find(|(name, _)| *name == program)
            .map(|(_, enabled)| enabled)
            .unwrap()
    }

    #[test]
    fn a_reload_follows_the_cluster_address_switch_both_ways() {
        let on = "agent:\n  interfaces: [eth0]\ncontainer:\n  kubernetes:\n    enabled: true\n    cluster_ip:\n      enabled: true\n      workloads:\n        - pods:\n            match_labels: {app: checkout}\n";
        let off = "agent:\n  interfaces: [eth0]\ncontainer:\n  kubernetes:\n    enabled: true\n    cluster_ip:\n      enabled: false\n";
        assert!(wanted(on, "cgroup_clusterip"));
        assert!(!wanted(off, "cgroup_clusterip"));
        assert!(!wanted("agent:\n  interfaces: [eth0]", "cgroup_clusterip"));
    }

    #[test]
    fn an_unloaded_cluster_address_object_stops_being_counted() {
        assert_eq!(
            super::metrics_maps("cgroup_clusterip"),
            ["CLUSTERIP_METRICS"]
        );
    }
}
