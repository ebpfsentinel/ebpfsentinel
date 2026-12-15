use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use adapters::metrics::AgentMetrics;
use application::alert_replay::AlertReplayBuffer;
use application::alias_service_impl::AliasAppService;
use application::audit_service_impl::AuditAppService;
use application::conntrack_service_impl::ConnTrackAppService;
use application::ddos_service_impl::DdosAppService;
use application::dlp_service_impl::DlpAppService;
use application::dns_blocklist_service_impl::DnsBlocklistAppService;
use application::dns_cache_service_impl::DnsCacheAppService;
use application::domain_reputation_service_impl::DomainReputationAppService;
use application::firewall_service_impl::FirewallAppService;
use application::ids_service_impl::IdsAppService;
use application::ips_service_impl::IpsAppService;
use application::l7_service_impl::L7AppService;
use application::lb_service_impl::LbAppService;
use application::learning_service::LearningAppService;
use application::nat_service_impl::NatAppService;
use application::process_table_service::ProcessTableService;
use application::qos_service_impl::QosAppService;
use application::ratelimit_service_impl::RateLimitAppService;
use application::routing_service_impl::RoutingAppService;
use application::threatintel_service_impl::ThreatIntelAppService;
use application::vip_announcer_service_impl::VipAnnouncerService;
use application::workload_policy_service::WorkloadPolicyService;
use application::zone_service_impl::ZoneAppService;
use arc_swap::{ArcSwap, ArcSwapOption};
use domain::alert::entity::Alert;
use domain::conntrack::entity::ConntrackEvent;
use infrastructure::config::AgentConfig;
use ports::secondary::alert_store::{AlertStore, AlertTriageStore};
use ports::secondary::auth_provider::AuthProvider;
use ports::secondary::bridge_network_port::BridgeNetworkPort;
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::tpm_evidence_port::TpmEvidenceSource;
use tokio::sync::{Notify, RwLock, broadcast, mpsc};

use super::agent_handler::ContainerCoverage;

/// Shared application state for the REST API server.
///
/// Passed to Axum handlers via `State(Arc<AppState>)`.
pub struct AppState {
    pub metrics: Arc<AgentMetrics>,
    pub ebpf_loaded: Arc<AtomicBool>,
    pub start_time: Instant,
    pub version: &'static str,
    pub firewall_service: Arc<RwLock<FirewallAppService>>,
    pub ips_service: Arc<ArcSwap<IpsAppService>>,
    pub l7_service: Arc<ArcSwap<L7AppService>>,
    pub ratelimit_service: Arc<RwLock<RateLimitAppService>>,
    pub threatintel_service: Arc<ArcSwap<ThreatIntelAppService>>,
    pub audit_service: Arc<AuditAppService>,
    pub ids_service: Option<Arc<ArcSwap<IdsAppService>>>,
    pub conntrack_service: Option<Arc<RwLock<ConnTrackAppService>>>,
    pub ddos_service: Option<Arc<ArcSwap<DdosAppService>>>,
    pub dlp_service: Option<Arc<ArcSwap<DlpAppService>>>,
    pub nat_service: Option<Arc<RwLock<NatAppService>>>,
    pub alias_service: Option<Arc<RwLock<AliasAppService>>>,
    pub routing_service: Option<Arc<RwLock<RoutingAppService>>>,
    pub zone_service: Option<Arc<RwLock<ZoneAppService>>>,
    /// `GeoIP` lookup port. `Some` only when `GeoIP` is enabled and an mmdb-backed
    /// adapter was built successfully; drives `/api/v1/geoip/status`.
    pub geoip_port: Option<Arc<dyn GeoIpPort>>,
    /// The TPM evidence a remote verifier reads, asked of the warden. `Some`
    /// only when `attestation.tpm.enabled` is set and a warden is named;
    /// without it the attestation routes answer the node does not attest.
    pub tpm_evidence: Option<Arc<dyn TpmEvidenceSource>>,
    /// The container runtime's bridge networks. `Some` only when Docker
    /// enrichment is on; drives the learning window's segmentation document.
    pub bridge_networks: Option<Arc<dyn BridgeNetworkPort>>,
    pub loadbalancer_service: Option<Arc<RwLock<LbAppService>>>,
    pub vip_announcer_service: Option<Arc<RwLock<VipAnnouncerService>>>,
    pub qos_service: Option<Arc<RwLock<QosAppService>>>,
    pub cgroup_shaping:
        Option<Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>>,
    pub dns_cache_service: Option<Arc<DnsCacheAppService>>,
    pub dns_blocklist_service: Option<Arc<DnsBlocklistAppService>>,
    pub domain_reputation_service: Option<Arc<DomainReputationAppService>>,
    pub alert_store: Option<Arc<dyn AlertStore>>,
    /// What operators decided about stored alerts. `Some` whenever the
    /// alert store is, since both live in the same database.
    pub alert_triage: Option<Arc<dyn AlertTriageStore>>,
    pub auth_provider: Option<Arc<dyn AuthProvider>>,
    pub metrics_auth_required: bool,
    pub config: Arc<RwLock<AgentConfig>>,
    pub reload_trigger: mpsc::Sender<()>,
    /// Path to the on-disk config file. `Some` at runtime (set by startup);
    /// lets the reload endpoint validate the new config synchronously and
    /// reject a malformed reload with `400` instead of silently dropping it.
    pub config_path: Option<Arc<str>>,
    /// Notified once each config reload has been fully applied to
    /// [`Self::config`]. `Some` at runtime; lets the reload endpoint block
    /// until the new config is observable before returning.
    pub reload_complete: Option<Arc<Notify>>,
    /// The reload task's count of reloads begun and ended, with the reason
    /// the last one refused the file. `Some` in the standalone agent; lets
    /// the reload endpoint and a configuration write answer what the agent
    /// runs rather than that a reload was asked for. A caller that leaves it
    /// `None` keeps the [`Self::reload_complete`] answer.
    pub reload_outcome: Option<tokio::sync::watch::Receiver<crate::reload::ReloadOutcome>>,
    /// The configuration the agent started with. `Some` at runtime; the
    /// blocks a reload does not re-read are compared against it to report
    /// which edits wait for a restart.
    pub boot_config: Option<Arc<AgentConfig>>,
    /// The stop command's side. `Some` at runtime; a state without it answers
    /// the stop route `503`.
    pub local_stop: Option<Arc<crate::lifecycle::LocalStop>>,
    /// Manual threat-intel feed re-fetch trigger. `Some` only when the feed
    /// fetcher task is running (threat intel enabled with ≥1 feed); `None`
    /// otherwise, in which case the refresh endpoint reports unavailable.
    pub feed_refresh_trigger: Option<mpsc::Sender<()>>,
    /// Set for as long as one threat-intel feed cycle is fetching. The write
    /// rate limit bounds how often the refresh route is called and not how many
    /// outbound fetches stack up behind each other, so the route claims this
    /// flag and refuses a second caller instead of queueing a second download.
    /// Replaced by [`Self::with_feed_refresh_trigger`] with the flag the feed
    /// fetcher itself holds; the placeholder installed here is only ever read
    /// when there is no trigger, in which case the route reports unavailable
    /// before touching it.
    pub feed_refresh_in_flight: Arc<AtomicBool>,
    pub ebpf_program_status: Arc<RwLock<HashMap<String, bool>>>,
    pub fingerprint_cache: Option<Arc<domain::l7::ja4::FingerprintCache>>,
    /// What recent TLS handshakes negotiated.
    pub handshake_log: Option<Arc<domain::l7::handshake::HandshakeLog>>,
    pub response_engine: Option<Arc<RwLock<domain::response::engine::ResponseEngine>>>,
    /// Where a containment decision is written down so that it is still in
    /// force after a restart. `None` when the store could not be opened, which
    /// costs the agent its memory of a decision and never the decision itself.
    pub mitigation_store: Option<Arc<dyn ports::secondary::mitigation_store::MitigationStore>>,
    pub capture_engine: Option<Arc<RwLock<domain::capture::engine::CaptureEngine>>>,
    /// Pool of `AF_PACKET` sockets pre-opened by the privileged launcher for
    /// rootless packet capture. `None` when the launcher did not provision any
    /// (capture then degrades gracefully).
    pub pcap_pool: Option<Arc<adapters::net::pcap_capture::PcapSocketPool>>,
    /// Broadcast sender for conntrack lifecycle events. SSE clients
    /// subscribe by calling `tx.subscribe()`.
    pub conntrack_event_tx: Option<broadcast::Sender<ConntrackEvent>>,
    /// What the flow exporter has done, when one is running. Empty when no
    /// sink is configured, which is what the status route then says rather
    /// than answering with zeroes that look like an exporter writing nothing.
    /// Filled after the eBPF load, like the container coverage below, because
    /// the exporter's tasks take the cancellation token the agent only has
    /// once the HTTP state is built.
    pub flow_export: Arc<ArcSwapOption<application::flow_export_service::FlowExportHandle>>,
    /// Broadcast sender feeding the SSE alerts stream. SSE handlers
    /// subscribe via `tx.subscribe()`.
    pub alert_stream_tx: Option<broadcast::Sender<Alert>>,
    /// Replay buffer used by the SSE alerts handler to honour the
    /// `Last-Event-ID` resume contract.
    pub alert_replay_buffer: Option<Arc<AlertReplayBuffer>>,
    /// What the agent sees of the containers on this node, as its startup
    /// decided it. Swapped once the resolver and the enrichers are built, so
    /// a status read before that says `starting` rather than guessing.
    pub container_coverage: Arc<ArcSwap<ContainerCoverage>>,
    /// The Podman enricher, read on every status request for the runtimes
    /// it has gone to so far. Empty when Podman is not enabled.
    pub podman_enricher: Arc<ArcSwapOption<adapters::container::PodmanEnricher>>,
    /// The process table, where the exec and exit tracepoints attached.
    /// Empty when the table is turned off or the kernel refused the hooks, in
    /// which case the route says so rather than answering with an empty list
    /// that looks like a node running nothing. Swapped in once the container
    /// resolver and the enrichers have been built, like the coverage above:
    /// a table answering before that would name no container.
    pub process_table_service: ArcSwapOption<ProcessTableService>,
    /// The host rules and their counters, installed with the process table
    /// whose events they are evaluated on; empty where the table is off.
    pub host_rule_service: ArcSwapOption<application::host_rule_service::HostRuleService>,
    /// The mass encryption verdict and what it reached in shadow, installed
    /// with the file watch it reads; empty where the watch is off.
    pub ransom_service: ArcSwapOption<application::ransom_service::RansomService>,
    /// The write refusal's mode and what it would have refused in shadow,
    /// installed when the refusal starts; empty where it is off or could not
    /// start.
    pub write_refusal: ArcSwapOption<application::write_refusal_control::WriteRefusalControl>,
    /// Which workloads the DLP probes are reading, when the configuration
    /// scopes DLP at all. Filled after the eBPF load, because the maps it
    /// reports on are installed there; empty on a node reading every task.
    pub dlp_scope_service: ArcSwapOption<application::dlp_scope_service::DlpScopeService>,
    /// The workload policy, where the cgroup hooks attached. Empty when the
    /// document carries no workload rule or the kernel refused the attach,
    /// in which case the route says so rather than answering that nothing
    /// names this workload, which reads like a policy that admits it.
    pub workload_policy_service: ArcSwapOption<WorkloadPolicyService>,
    /// The `NetworkPolicy` replay, where the cluster is read for policy.
    /// Empty when network policy is off, its hooks did not attach, or the
    /// agent was built without Kubernetes support, in which case the route
    /// says so rather than answering that nothing would be refused.
    pub netpol_replay: ArcSwapOption<application::netpol_replay_service::NetpolReplayService>,
    /// Runs a crafted packet through the loaded programs. Installed once the
    /// programs are, so a request before then is told the datapath is not up.
    pub datapath_trace: ArcSwapOption<application::datapath_trace_service::DatapathTraceService>,
    /// What the agent sees of each pod on this node. Always present: the
    /// link watcher reports into it from startup, and it answers only once a
    /// pod inventory is installed, which needs Kubernetes.
    pub pod_coverage: Arc<application::pod_coverage_service::PodCoverageService>,
    /// The virtual machines whose tap or macvtap devices the link watcher
    /// found. Empty when the link watcher does not run, in which case the
    /// route says so rather than answering that the host carries no guest.
    pub guest_inventory: ArcSwapOption<application::guest_inventory_service::GuestInventoryService>,
    /// Learning mode. Empty when the configuration turns it off, in which
    /// case the routes say the node does not learn rather than answering
    /// that it learnt nothing.
    pub learning_service: ArcSwapOption<LearningAppService>,
    /// The L7 request meter, read by the service map. Empty until the event
    /// dispatcher starts.
    pub service_graph: ArcSwapOption<application::l7_red_meter::L7RedMeter>,
    /// The cryptographic posture of each edge. Empty until the event
    /// dispatcher starts.
    pub crypto_posture: ArcSwapOption<application::crypto_posture_meter::CryptoPostureMeter>,
    /// The kernel's drop counts, once the counter is attached.
    pub kernel_drops: ArcSwapOption<application::kernel_drop_service::KernelDropService>,
    /// TCP health per edge, once its tracepoints are attached. The service
    /// map reads the round-trip times it keeps.
    pub tcp_health: ArcSwapOption<application::tcp_health_service::TcpHealthService>,
    /// The node's listeners, read from the socket hooks' tables.
    pub exposure: ArcSwapOption<application::exposure_service::ExposureService>,
    /// The inventory of the node's packet sockets, once it reads.
    pub raw_sockets: ArcSwapOption<application::raw_socket_service::RawSocketWatcher>,
    /// The hidden port sweep, once it runs.
    pub hidden_ports: ArcSwapOption<application::hidden_port_service::HiddenPortWatcher>,
    /// The hidden process sweep, once it runs.
    pub hidden_processes: ArcSwapOption<application::hidden_process_service::HiddenProcessWatcher>,
    /// The package inventory, once it reads.
    pub package_inventory:
        ArcSwapOption<application::package_inventory_service::PackageInventoryService>,
    /// The inventory of the other eBPF programs on the network path, once
    /// it reads.
    pub network_programs:
        ArcSwapOption<application::network_program_service::NetworkProgramWatcher>,
    /// Whether the process-tree detections are sampling, for the coverage
    /// matrix.
    pub process_detections: AtomicBool,
    /// Held across every API read-modify-write of a service kept behind an
    /// `ArcSwap` (L7 rules, `DDoS` policies, IPS rule modes). Two writes that
    /// each cloned the same snapshot would both be answered and audited while
    /// the second store dropped the first change.
    pub swap_writes: tokio::sync::Mutex<()>,
}

impl AppState {
    #[allow(clippy::similar_names, clippy::too_many_arguments)]
    pub fn new(
        metrics: Arc<AgentMetrics>,
        ebpf_loaded: Arc<AtomicBool>,
        firewall_service: Arc<RwLock<FirewallAppService>>,
        ips_service: Arc<ArcSwap<IpsAppService>>,
        l7_service: Arc<ArcSwap<L7AppService>>,
        ratelimit_service: Arc<RwLock<RateLimitAppService>>,
        threatintel_service: Arc<ArcSwap<ThreatIntelAppService>>,
        audit_service: Arc<AuditAppService>,
        config: Arc<RwLock<AgentConfig>>,
        reload_trigger: mpsc::Sender<()>,
        ebpf_program_status: Arc<RwLock<HashMap<String, bool>>>,
    ) -> Self {
        Self {
            metrics,
            ebpf_loaded,
            start_time: Instant::now(),
            version: env!("CARGO_PKG_VERSION"),
            firewall_service,
            ips_service,
            l7_service,
            ratelimit_service,
            threatintel_service,
            audit_service,
            ids_service: None,
            conntrack_service: None,
            ddos_service: None,
            dlp_service: None,
            process_table_service: ArcSwapOption::empty(),
            host_rule_service: ArcSwapOption::empty(),
            ransom_service: ArcSwapOption::empty(),
            write_refusal: ArcSwapOption::empty(),
            dlp_scope_service: ArcSwapOption::empty(),
            workload_policy_service: ArcSwapOption::empty(),
            netpol_replay: ArcSwapOption::empty(),
            datapath_trace: ArcSwapOption::empty(),
            pod_coverage: Arc::new(application::pod_coverage_service::PodCoverageService::new()),
            guest_inventory: ArcSwapOption::empty(),
            learning_service: ArcSwapOption::empty(),
            process_detections: AtomicBool::new(false),
            swap_writes: tokio::sync::Mutex::new(()),
            service_graph: ArcSwapOption::empty(),
            crypto_posture: ArcSwapOption::empty(),
            kernel_drops: ArcSwapOption::empty(),
            tcp_health: ArcSwapOption::empty(),
            exposure: ArcSwapOption::empty(),
            raw_sockets: ArcSwapOption::empty(),
            hidden_ports: ArcSwapOption::empty(),
            hidden_processes: ArcSwapOption::empty(),
            package_inventory: ArcSwapOption::empty(),
            network_programs: ArcSwapOption::empty(),
            nat_service: None,
            alias_service: None,
            routing_service: None,
            zone_service: None,
            geoip_port: None,
            tpm_evidence: None,
            bridge_networks: None,
            loadbalancer_service: None,
            vip_announcer_service: None,
            qos_service: None,
            cgroup_shaping: None,
            dns_cache_service: None,
            dns_blocklist_service: None,
            domain_reputation_service: None,
            alert_store: None,
            alert_triage: None,
            auth_provider: None,
            metrics_auth_required: false,
            config,
            reload_trigger,
            config_path: None,
            reload_complete: None,
            reload_outcome: None,
            boot_config: None,
            local_stop: None,
            feed_refresh_trigger: None,
            feed_refresh_in_flight: Arc::new(AtomicBool::new(false)),
            ebpf_program_status,
            fingerprint_cache: None,
            handshake_log: None,
            response_engine: None,
            mitigation_store: None,
            capture_engine: None,
            pcap_pool: None,
            conntrack_event_tx: None,
            flow_export: Arc::new(ArcSwapOption::empty()),
            alert_stream_tx: None,
            alert_replay_buffer: None,
            container_coverage: Arc::new(ArcSwap::from_pointee(ContainerCoverage::starting())),
            podman_enricher: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Attach a manual threat-intel feed re-fetch trigger, together with the
    /// flag the feed fetcher raises while a cycle is running. Both come from
    /// the same task, so a caller can never be handed one without the other.
    #[must_use]
    pub fn with_feed_refresh_trigger(
        mut self,
        tx: mpsc::Sender<()>,
        in_flight: Arc<AtomicBool>,
    ) -> Self {
        self.feed_refresh_trigger = Some(tx);
        self.feed_refresh_in_flight = in_flight;
        self
    }

    /// Attach a capture engine for manual packet capture.
    #[must_use]
    pub fn with_capture_engine(
        mut self,
        engine: Arc<RwLock<domain::capture::engine::CaptureEngine>>,
    ) -> Self {
        self.capture_engine = Some(engine);
        self
    }

    /// Attach the launcher-provisioned `AF_PACKET` socket pool used for rootless
    /// packet capture.
    #[must_use]
    pub fn with_pcap_pool(
        mut self,
        pool: Arc<adapters::net::pcap_capture::PcapSocketPool>,
    ) -> Self {
        self.pcap_pool = Some(pool);
        self
    }

    /// Attach a response engine for manual TTL actions.
    #[must_use]
    pub fn with_response_engine(
        mut self,
        engine: Arc<RwLock<domain::response::engine::ResponseEngine>>,
    ) -> Self {
        self.response_engine = Some(engine);
        self
    }

    /// Attach the store that keeps containment decisions across a restart.
    #[must_use]
    pub fn with_mitigation_store(
        mut self,
        store: Arc<dyn ports::secondary::mitigation_store::MitigationStore>,
    ) -> Self {
        self.mitigation_store = Some(store);
        self
    }

    /// Attach a JA4 fingerprint cache.
    #[must_use]
    pub fn with_fingerprint_cache(mut self, cache: Arc<domain::l7::ja4::FingerprintCache>) -> Self {
        self.fingerprint_cache = Some(cache);
        self
    }

    /// Attach the log of recent TLS handshakes.
    #[must_use]
    pub fn with_handshake_log(mut self, log: Arc<domain::l7::handshake::HandshakeLog>) -> Self {
        self.handshake_log = Some(log);
        self
    }

    /// Attach an IDS service.
    #[must_use]
    pub fn with_ids_service(mut self, svc: Arc<ArcSwap<IdsAppService>>) -> Self {
        self.ids_service = Some(svc);
        self
    }

    /// Attach a conntrack service.
    #[must_use]
    pub fn with_conntrack_service(mut self, svc: Arc<RwLock<ConnTrackAppService>>) -> Self {
        self.conntrack_service = Some(svc);
        self
    }

    /// Attach a conntrack event broadcast sender for SSE streaming.
    #[must_use]
    pub fn with_conntrack_event_tx(mut self, tx: broadcast::Sender<ConntrackEvent>) -> Self {
        self.conntrack_event_tx = Some(tx);
        self
    }

    /// Attach the broadcast sender used by the SSE alerts stream.
    #[must_use]
    pub fn with_alert_stream_tx(mut self, tx: broadcast::Sender<Alert>) -> Self {
        self.alert_stream_tx = Some(tx);
        self
    }

    /// Attach the replay buffer used by the SSE alerts stream's
    /// `Last-Event-ID` resume contract.
    #[must_use]
    pub fn with_alert_replay_buffer(mut self, buffer: Arc<AlertReplayBuffer>) -> Self {
        self.alert_replay_buffer = Some(buffer);
        self
    }

    /// Attach a `DDoS` protection service.
    #[must_use]
    pub fn with_ddos_service(mut self, svc: Arc<ArcSwap<DdosAppService>>) -> Self {
        self.ddos_service = Some(svc);
        self
    }

    /// Attach a DLP service.
    #[must_use]
    pub fn with_dlp_service(mut self, svc: Arc<ArcSwap<DlpAppService>>) -> Self {
        self.dlp_service = Some(svc);
        self
    }

    /// Hand the process table over, once it has everything it names a
    /// process with.
    pub fn install_process_table_service(&self, svc: Arc<ProcessTableService>) {
        self.process_table_service.store(Some(svc));
    }

    /// Hand the host rules over, once the process table feeds them.
    pub fn install_host_rule_service(
        &self,
        svc: Arc<application::host_rule_service::HostRuleService>,
    ) {
        self.host_rule_service.store(Some(svc));
    }

    /// Hand the mass encryption verdict over, once the file watch feeds it.
    pub fn install_ransom_service(&self, svc: Arc<application::ransom_service::RansomService>) {
        self.ransom_service.store(Some(svc));
    }

    /// Hand the write refusal's mode and shadow reading over, once it runs.
    pub fn install_write_refusal_control(
        &self,
        control: Arc<application::write_refusal_control::WriteRefusalControl>,
    ) {
        self.write_refusal.store(Some(control));
    }

    /// Hand the DLP scope resolver over, once its maps are installed.
    pub fn install_dlp_scope_service(
        &self,
        svc: Arc<application::dlp_scope_service::DlpScopeService>,
    ) {
        self.dlp_scope_service.store(Some(svc));
    }

    /// Hand the workload policy over, once it is in force in the kernel.
    pub fn install_workload_policy_service(&self, svc: Arc<WorkloadPolicyService>) {
        self.workload_policy_service.store(Some(svc));
    }

    /// Hand the `NetworkPolicy` replay over, once the cluster is watched.
    pub fn install_netpol_replay(
        &self,
        svc: Arc<application::netpol_replay_service::NetpolReplayService>,
    ) {
        self.netpol_replay.store(Some(svc));
    }

    /// Hand the packet trace over, once the programs it runs are loaded.
    pub fn install_guest_inventory(
        &self,
        svc: Arc<application::guest_inventory_service::GuestInventoryService>,
    ) {
        self.guest_inventory.store(Some(svc));
    }

    pub fn install_datapath_trace(
        &self,
        svc: Arc<application::datapath_trace_service::DatapathTraceService>,
    ) {
        self.datapath_trace.store(Some(svc));
    }

    /// Hand learning mode over, once whatever stores its windows is open.
    pub fn install_learning_service(&self, svc: Arc<LearningAppService>) {
        self.learning_service.store(Some(svc));
    }

    /// Hand the TCP health service over once its tracepoints are attached.
    pub fn install_tcp_health(
        &self,
        service: Arc<application::tcp_health_service::TcpHealthService>,
    ) {
        self.tcp_health.store(Some(service));
    }

    /// Hand the L7 request meter over once the dispatcher holding it exists.
    pub fn install_service_graph(&self, meter: Arc<application::l7_red_meter::L7RedMeter>) {
        self.service_graph.store(Some(meter));
    }

    /// Hand the posture meter over once the dispatcher holding it exists.
    pub fn install_crypto_posture(
        &self,
        meter: Arc<application::crypto_posture_meter::CryptoPostureMeter>,
    ) {
        self.crypto_posture.store(Some(meter));
    }

    /// Hand the kernel drop counter over once it is attached.
    pub fn install_kernel_drops(
        &self,
        service: Arc<application::kernel_drop_service::KernelDropService>,
    ) {
        self.kernel_drops.store(Some(service));
    }

    /// Hand the listener inventory over. It shares the workload resolver,
    /// so it reads nothing until the socket hooks attach.
    pub fn install_exposure(&self, service: Arc<application::exposure_service::ExposureService>) {
        self.exposure.store(Some(service));
    }

    /// Hand the packet socket inventory over once it reads.
    pub fn install_raw_sockets(
        &self,
        watcher: Arc<application::raw_socket_service::RawSocketWatcher>,
    ) {
        self.raw_sockets.store(Some(watcher));
    }

    /// Hand the hidden port sweep over once it runs.
    pub fn install_hidden_ports(
        &self,
        watcher: Arc<application::hidden_port_service::HiddenPortWatcher>,
    ) {
        self.hidden_ports.store(Some(watcher));
    }

    /// Hand the hidden process sweep over once it runs.
    pub fn install_hidden_processes(
        &self,
        watcher: Arc<application::hidden_process_service::HiddenProcessWatcher>,
    ) {
        self.hidden_processes.store(Some(watcher));
    }

    /// Hand the package inventory over once it reads.
    pub fn install_package_inventory(
        &self,
        service: Arc<application::package_inventory_service::PackageInventoryService>,
    ) {
        self.package_inventory.store(Some(service));
    }

    /// Hand the network program inventory over once it reads.
    pub fn install_network_programs(
        &self,
        watcher: Arc<application::network_program_service::NetworkProgramWatcher>,
    ) {
        self.network_programs.store(Some(watcher));
    }

    /// Attach a NAT service.
    #[must_use]
    pub fn with_nat_service(mut self, svc: Arc<RwLock<NatAppService>>) -> Self {
        self.nat_service = Some(svc);
        self
    }

    /// Attach an alias service.
    #[must_use]
    pub fn with_alias_service(mut self, svc: Arc<RwLock<AliasAppService>>) -> Self {
        self.alias_service = Some(svc);
        self
    }

    /// Attach a routing service.
    #[must_use]
    pub fn with_routing_service(mut self, svc: Arc<RwLock<RoutingAppService>>) -> Self {
        self.routing_service = Some(svc);
        self
    }

    /// Attach a zone service.
    #[must_use]
    pub fn with_zone_service(mut self, svc: Arc<RwLock<ZoneAppService>>) -> Self {
        self.zone_service = Some(svc);
        self
    }

    /// Attach a `GeoIP` lookup port (drives `/api/v1/geoip/status`).
    #[must_use]
    pub fn with_geoip_port(mut self, port: Arc<dyn GeoIpPort>) -> Self {
        self.geoip_port = Some(port);
        self
    }

    /// Attach the source of the TPM evidence the attestation routes serve.
    #[must_use]
    pub fn with_tpm_evidence(mut self, source: Arc<dyn TpmEvidenceSource>) -> Self {
        self.tpm_evidence = Some(source);
        self
    }

    /// Attach the source of the runtime's bridge networks.
    #[must_use]
    pub fn with_bridge_networks(mut self, port: Arc<dyn BridgeNetworkPort>) -> Self {
        self.bridge_networks = Some(port);
        self
    }

    /// Attach a load balancer service.
    #[must_use]
    pub fn with_loadbalancer_service(mut self, svc: Arc<RwLock<LbAppService>>) -> Self {
        self.loadbalancer_service = Some(svc);
        self
    }

    /// Attach the L2 VIP announcer service (drives `/api/v1/lb/vips`).
    #[must_use]
    pub fn with_vip_announcer_service(mut self, svc: Arc<RwLock<VipAnnouncerService>>) -> Self {
        self.vip_announcer_service = Some(svc);
        self
    }

    /// Attach a `QoS` / traffic shaping service.
    #[must_use]
    pub fn with_qos_service(mut self, svc: Arc<RwLock<QosAppService>>) -> Self {
        self.qos_service = Some(svc);
        self
    }

    /// Attach the per-workload shaping service.
    #[must_use]
    pub fn with_cgroup_shaping(
        mut self,
        svc: Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>,
    ) -> Self {
        self.cgroup_shaping = Some(svc);
        self
    }

    /// Return the per-workload shaping service, or an API error if not available.
    pub fn cgroup_shaping_service(
        &self,
    ) -> Result<
        &Arc<application::qos_cgroup_shaping_service::QosCgroupShapingService>,
        super::error::ApiError,
    > {
        self.cgroup_shaping
            .as_ref()
            .ok_or(super::error::ApiError::NotFound {
                code: domain::error_code::SERVICE_NOT_AVAILABLE,
                message: "per-workload shaping is not available".to_string(),
            })
    }

    /// Return a reference to the `QoS` service, or an API error if not available.
    pub fn qos_service(&self) -> Result<&Arc<RwLock<QosAppService>>, super::error::ApiError> {
        self.qos_service
            .as_ref()
            .ok_or(super::error::ApiError::NotFound {
                code: domain::error_code::SERVICE_NOT_AVAILABLE,
                message: "QoS service is not enabled".to_string(),
            })
    }

    /// Attach DNS intelligence services.
    #[must_use]
    pub fn with_dns_services(
        mut self,
        cache: Arc<DnsCacheAppService>,
        blocklist: Arc<DnsBlocklistAppService>,
    ) -> Self {
        self.dns_cache_service = Some(cache);
        self.dns_blocklist_service = Some(blocklist);
        self
    }

    /// Attach a domain reputation service.
    #[must_use]
    pub fn with_domain_reputation_service(mut self, svc: Arc<DomainReputationAppService>) -> Self {
        self.domain_reputation_service = Some(svc);
        self
    }

    /// Attach an alert store for false-positive marking and alert queries.
    #[must_use]
    pub fn with_alert_store(mut self, store: Arc<dyn AlertStore>) -> Self {
        self.alert_store = Some(store);
        self
    }

    /// Attach the stop command's side.
    #[must_use]
    pub fn with_local_stop(mut self, stop: Arc<crate::lifecycle::LocalStop>) -> Self {
        self.local_stop = Some(stop);
        self
    }

    /// Attach the triage kept beside the alert store.
    #[must_use]
    pub fn with_alert_triage(mut self, store: Arc<dyn AlertTriageStore>) -> Self {
        self.alert_triage = Some(store);
        self
    }

    /// Attach an auth provider and configure metrics auth.
    #[must_use]
    pub fn with_auth_provider(
        mut self,
        provider: Arc<dyn AuthProvider>,
        metrics_auth_required: bool,
    ) -> Self {
        self.auth_provider = Some(provider);
        self.metrics_auth_required = metrics_auth_required;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    use domain::audit::entity::AuditEntry;
    use domain::audit::error::AuditError;
    use domain::firewall::engine::FirewallEngine;
    use domain::ips::engine::IpsEngine;
    use domain::l7::engine::L7Engine;
    use domain::ratelimit::engine::RateLimitEngine;
    use domain::threatintel::engine::ThreatIntelEngine;
    use ports::secondary::audit_sink::AuditSink;
    use ports::secondary::metrics_port::MetricsPort;
    use ports::test_utils::NoopMetrics;

    struct NoopSink;
    impl AuditSink for NoopSink {
        fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
            Ok(())
        }
    }

    #[test]
    fn new_creates_valid_state() {
        let metrics = Arc::new(AgentMetrics::new());
        let ebpf = Arc::new(AtomicBool::new(false));
        let noop: Arc<dyn MetricsPort> = Arc::new(NoopMetrics);
        let fw_svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::clone(&noop));
        let ips_svc = IpsAppService::new(IpsEngine::default(), Arc::clone(&noop));
        let l7_svc = L7AppService::new(L7Engine::new(), Arc::clone(&noop));
        let rl_svc = RateLimitAppService::new(RateLimitEngine::new(), Arc::clone(&noop));
        let ti_svc = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&noop),
            vec![],
        );
        let audit_svc = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
        let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
        let state = AppState::new(
            metrics,
            ebpf,
            Arc::new(RwLock::new(fw_svc)),
            Arc::new(ArcSwap::from_pointee(ips_svc)),
            Arc::new(ArcSwap::from_pointee(l7_svc)),
            Arc::new(RwLock::new(rl_svc)),
            Arc::new(ArcSwap::from_pointee(ti_svc)),
            Arc::new(audit_svc),
            Arc::new(RwLock::new(
                AgentConfig::from_yaml("agent:\n  interfaces: [eth0]").unwrap(),
            )),
            reload_tx,
            Arc::new(RwLock::new(HashMap::new())),
        );

        assert!(!state.ebpf_loaded.load(Ordering::Relaxed));
        assert!(!state.version.is_empty());
    }
}
