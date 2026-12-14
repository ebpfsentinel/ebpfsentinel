use crate::ebpf::XDP_ATTACH_MODES;
use domain::tcp_health::{RTT_BUCKETS, TcpCounts, TcpRtt, rtt_bucket_bound_us};
use ports::secondary::metrics_port::{
    AlertMetrics, AuditMetrics, ConfigMetrics, ConntrackMetrics, DdosMetrics, DlpMetrics,
    DnsMetrics, DomainMetrics, EventMetrics, FirewallMetrics, IpsMetrics, LbMetrics, PacketMetrics,
    RoutingMetrics, SystemMetrics, ThreatIntelMetrics, ZoneMetrics,
};
use prometheus_client::encoding::{EncodeLabelSet, EncodeMetric, MetricEncoder, NoLabelSet};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets_range};
use prometheus_client::metrics::{MetricType, TypedMetric};
use prometheus_client::registry::Registry;
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

// ── Label types ─────────────────────────────────────────────────────

/// Labels for the handshakes each TLS link completed: the link the provider
/// was built for and the group the handshake completed on.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TlsHandshakeLabels {
    pub link: String,
    pub group: String,
}

/// The handshake ledger of [`crate::tls`], read at scrape time.
///
/// The ledger is process-wide because the providers that write it are built
/// in places that hold no metrics handle - a SIEM exporter, a reqwest client,
/// the process default - so the registry reads it rather than being told.
#[derive(Debug, Default)]
pub struct TlsHandshakes;

impl TypedMetric for TlsHandshakes {
    const TYPE: MetricType = MetricType::Counter;
}

impl EncodeMetric for TlsHandshakes {
    fn encode(&self, mut encoder: MetricEncoder) -> Result<(), std::fmt::Error> {
        for handshake in crate::tls::handshake_counts() {
            let labels = TlsHandshakeLabels {
                link: handshake.link.to_owned(),
                group: crate::tls::group_name(handshake.group),
            };
            encoder
                .encode_family(&labels)?
                .encode_counter::<NoLabelSet, _, u64>(&handshake.count, None)?;
        }
        Ok(())
    }

    fn metric_type(&self) -> MetricType {
        Self::TYPE
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct PacketLabels {
    pub interface: String,
    pub action: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReasonLabels {
    pub reason: String,
}

/// Labels for the per-program ring-buffer counters. `source` is the eBPF
/// program that produced the record (`tc-ids`, `xdp-firewall`, …).
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RingBufLabels {
    pub source: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RingBufDrainLabels {
    pub source: String,
    pub trigger: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RingBufDropLabels {
    pub source: String,
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct GeoLookupLabels {
    /// `hit` when the IP resolved to a country, `miss` otherwise.
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ComponentLabels {
    pub component: String,
}

/// Labels for the file change counter: `kind` is one of the six kinds of
/// change the file watch names.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FileChangeLabels {
    pub kind: String,
}

/// Labels for the file drift counter: `what` is one of the differences a
/// baseline comparison names.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FileDriftLabels {
    pub what: String,
}

/// Labels for the workload link hot-plug: `kind` is the link kind the
/// watcher classified (`veth`, `netkit`, `macvlan`, `ipvlan`,
/// `bridge-member`).
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct LinkKindLabels {
    pub kind: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ProgramLabels {
    pub program: String,
}

/// One capability above the kernel floor, by its catalogue identifier.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CapabilityLabels {
    pub capability: String,
}

/// One eBPF map, by the full name the ELF gives it.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct MapLabels {
    pub map: String,
}

/// One interface and one of the XDP modes it could be running in.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct XdpModeLabels {
    pub interface: String,
    pub mode: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReloadLabels {
    pub component: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AlertLabels {
    pub component: String,
    pub severity: String,
    pub technique_id: String,
}

/// A country as two upper-case letters, or `unknown`; never anything the
/// address it was derived from would let somebody recover.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CountryLabels {
    pub country: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DestinationLabels {
    pub destination: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RuleLabels {
    pub component: String,
    pub rule_id: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RuleIdLabels {
    pub rule_id: String,
}

/// A host rule decided in the kernel, and what became of one of its
/// matches: `refused`, or `would_have` for a rule in shadow.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HostRefusalLabels {
    pub rule: String,
    pub outcome: String,
}

/// A workload firewall rule and whether it is carrying its refusals out.
///
/// The mode is a label rather than two counter families because a rule moves
/// between the two and an operator reads the same series before and after.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct WorkloadRuleLabels {
    pub rule_id: String,
    pub mode: String,
}

/// One flow-export sink, named by its format and its index in configuration.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FlowSinkLabels {
    pub sink: String,
}

/// A flow-export sink and why a write failed.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FlowSinkReasonLabels {
    pub sink: String,
    pub reason: String,
}

/// Why a flow record was built and never written.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FlowDropLabels {
    pub reason: String,
}

/// What the learning aggregate did with one observation.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct LearningOutcomeLabels {
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AttackTypeLabels {
    pub attack_type: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct GatewayLabels {
    pub gateway: String,
}

/// Labels for the per-service request counter. Every value is bounded:
/// `service` by the cap on distinct names, the other three by fixed sets.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7RequestLabels {
    pub service: String,
    pub role: String,
    pub protocol: String,
    pub outcome: String,
}

/// Labels for the kernel drop counter. `reason` is a member of an
/// enumeration the running kernel defines, `interface` a device name of at
/// most fifteen bytes, and the kernel-side map caps the pairs at 4096.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct KernelDropLabels {
    pub reason: String,
    pub interface: String,
}

/// Labels for the TCP retransmission counter. `service` and `peer` are
/// bounded by the cap on distinct service names, `role` by a fixed pair.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TcpEdgeLabels {
    pub service: String,
    pub peer: String,
    pub role: String,
}

/// Labels for the time a write takes to reach a stage: an edge and the stage,
/// `scheduled`, `sent` or `acked`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TcpSendLabels {
    pub service: String,
    pub peer: String,
    pub role: String,
    pub stage: String,
}

/// A histogram whose samples were already bucketed in the kernel: what the
/// agent adds is a batch of bucket counts, never one observation, so the
/// bounds are the kernel's and the series is fed without replaying samples.
#[derive(Debug, Default)]
pub struct RttHistogram {
    samples: Mutex<TcpRtt>,
}

impl RttHistogram {
    /// Add a batch of round-trip time samples.
    pub fn add(&self, rtt: &TcpRtt) {
        self.samples
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .add(rtt);
    }
}

impl TypedMetric for RttHistogram {
    const TYPE: MetricType = MetricType::Histogram;
}

impl EncodeMetric for RttHistogram {
    fn encode(&self, mut encoder: MetricEncoder) -> Result<(), std::fmt::Error> {
        let samples = *self
            .samples
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut buckets = [(0.0, 0); RTT_BUCKETS];
        for (bucket, (slot, count)) in buckets.iter_mut().zip(samples.buckets).enumerate() {
            #[allow(clippy::cast_precision_loss)] // bounds are powers of two far below 2^52
            let bound = rtt_bucket_bound_us(bucket).map_or(f64::MAX, |us| us as f64 / 1e6);
            *slot = (bound, count);
        }
        #[allow(clippy::cast_precision_loss)] // a sum of microseconds, read as seconds
        let sum = samples.sum_us as f64 / 1e6;
        encoder.encode_histogram::<NoLabelSet>(sum, samples.count, &buckets, None)
    }

    fn metric_type(&self) -> MetricType {
        Self::TYPE
    }
}

/// Labels for the TCP reset counter: an edge and `sent` or `received`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TcpResetLabels {
    pub service: String,
    pub peer: String,
    pub role: String,
    pub direction: String,
}

/// Labels for the TCP connection counter: an edge and `opened`, `failed` or
/// `closed`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TcpConnectionLabels {
    pub service: String,
    pub peer: String,
    pub role: String,
    pub outcome: String,
}

/// Labels for `l7_port_promise`: a port from the agent's fixed table of
/// promises and one of three verdicts, so the series are bounded by the table.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct PortPromiseLabels {
    pub port: String,
    pub verdict: String,
}

/// Labels for `l7_flow_refusals`: `refused` or `not_enforced`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7FlowRefusalLabels {
    pub outcome: String,
}

/// Labels for `l7_edge_verdicts`: what the classifier decided on a
/// request's first segment.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7EdgeVerdictLabels {
    pub verdict: String,
}

/// Labels for `l7_edge_unread`: why the classifier could not judge a
/// request's first segment.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7EdgeUnreadLabels {
    pub reason: String,
}

/// Labels for `l7_http2_unread`: why a connection stopped being read.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7Http2UnreadLabels {
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct L7DurationLabels {
    pub service: String,
    pub role: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct WorkerLabels {
    pub worker_id: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ServiceLabels {
    pub service: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OverlaySectionLabels {
    pub section: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ZoneLabels {
    pub zone: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ZonePacketLabels {
    pub zone: String,
    pub action: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FeedLabels {
    pub feed: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct VipLabels {
    pub vip: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct BgpPeerLabels {
    pub peer: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct PolicyLabels {
    pub policy: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DnsAllowListLabels {
    pub container: String,
    pub verdict: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EncryptedDnsLabels {
    pub protocol: String,
    pub resolver: String,
}

/// Distinct `resolver` values `encrypted_dns_detections` names before the
/// rest fold onto [`ENCRYPTED_DNS_RESOLVER_OVERFLOW`].
///
/// A `DoT` detection takes the resolver straight out of the `ClientHello`
/// SNI, which the client writes, so an unlabelled cap would let one peer
/// mint a series per connection and grow the registry until the process
/// dies. An estate talks to a handful of resolvers, so the cap keeps every
/// real one named and turns a flood into a single series.
const ENCRYPTED_DNS_RESOLVER_CAP: usize = 64;

/// The `resolver` label everything past [`ENCRYPTED_DNS_RESOLVER_CAP`]
/// carries.
const ENCRYPTED_DNS_RESOLVER_OVERFLOW: &str = "other";

// ── Agent metrics registry ──────────────────────────────────────────

/// Prometheus metrics registry for the agent.
///
/// All metric families use interior mutability (atomics), so recording
/// metrics only requires `&self`. The registry itself is NOT Clone -
/// wrap in `Arc` for multi-task sharing.
pub struct AgentMetrics {
    registry: Registry,
    pub packets_total: Family<PacketLabels, Counter>,
    pub events_dropped_total: Family<ReasonLabels, Counter>,
    pub rules_loaded: Family<ComponentLabels, Gauge>,
    pub ebpf_program_status: Family<ProgramLabels, Gauge>,
    /// A family with no labels rather than a bare gauge: a bare one is exported
    /// at zero from the moment the registry exists, and zero here is a
    /// measurement - a datapath that attached everything it loaded. A family
    /// exports nothing until something has actually looked.
    pub ebpf_attach_blocked: Family<Vec<(String, String)>, Gauge>,
    /// A family with no labels for the same reason as the one above: zero here
    /// is a verifier that refused nothing, and a bare gauge would export that
    /// from the moment the registry existed, before anything had been loaded.
    pub ebpf_verifier_rejections: Family<Vec<(String, String)>, Gauge>,
    pub ebpf_link_handovers: Family<Vec<(String, String)>, Gauge>,
    pub ebpf_link_handover_fallbacks: Family<Vec<(String, String)>, Gauge>,
    /// Write-once maps frozen behind their one write, and the freezes the
    /// kernel refused. Both are families for the same reason as the two above.
    pub ebpf_frozen_maps: Family<Vec<(String, String)>, Gauge>,
    pub ebpf_map_freeze_refusals: Family<Vec<(String, String)>, Gauge>,
    /// Occupancy per map, in parts per thousand. Only the maps that refuse an
    /// insert when full are ever set, so a map with no series here is one
    /// nobody could measure rather than one sitting empty.
    pub ebpf_map_fill_permille: Family<MapLabels, Gauge>,
    pub xdp_attach_mode: Family<XdpModeLabels, Gauge>,
    pub packet_processing_duration: Family<ProgramLabels, Histogram>,
    pub rules_reloads_total: Family<ReloadLabels, Counter>,
    pub alerts_total: Family<AlertLabels, Counter>,
    pub alerts_dropped_total: Family<ReasonLabels, Counter>,
    pub alerts_exported_total: Family<DestinationLabels, Counter>,
    pub alerts_export_failures_total: Family<DestinationLabels, Counter>,
    pub threatintel_matches_total: Family<FeedLabels, Counter>,
    /// Indicators each feed yielded at its last successful refresh.
    pub threatintel_feed_indicators: Family<FeedLabels, Gauge>,
    /// When each feed last refreshed successfully, in seconds since the epoch.
    pub threatintel_feed_last_refresh: Family<FeedLabels, Gauge>,
    /// How long a full reload of the indicator sets into the eBPF maps took.
    pub threatintel_reload_duration_seconds: Histogram,
    /// Indicators written by the last full reload.
    pub threatintel_reload_indicators: Gauge,
    pub zone_interfaces: Family<ZoneLabels, Gauge>,
    pub zone_policies: Family<ZoneLabels, Gauge>,
    /// Entries the configuration overlay holds, per section.
    pub config_overlay_entries: Family<OverlaySectionLabels, Gauge>,
    pub zone_packets_total: Family<ZonePacketLabels, Counter>,
    pub alert_sender_circuit_state: Family<DestinationLabels, Gauge>,
    /// Live SSE alert-stream subscriber count. Set by handler on
    /// connect / disconnect.
    pub alerts_sse_subscribers: Gauge,
    /// Alerts gRPC alert-stream subscribers missed by falling behind.
    pub alerts_grpc_missed_total: Counter,
    pub ips_blacklist_size: Gauge,
    pub ips_blocks_total: Counter,
    /// Auto-response enforcements applied, by the policy that matched.
    /// Policy names come out of the configuration file, so the label set is
    /// as bounded as the estate's own configuration.
    pub auto_responses_total: Family<PolicyLabels, Counter>,
    pub alerts_by_rule_total: Family<RuleLabels, Counter>,
    /// Socket operations each workload firewall rule refused, read from the
    /// kernel's own per-rule array rather than counted off the alerts: a
    /// refusal whose record found no room in the ring buffer still happened,
    /// and a security figure that loses it reads as a rule that stopped
    /// matching.
    pub workload_denials_total: Family<WorkloadRuleLabels, Counter>,
    /// Acts a host rule refused in the kernel, or would have refused in
    /// shadow, by rule and outcome.
    pub host_refusals_total: Family<HostRefusalLabels, Counter>,
    /// Bytes the kernel counted leaving cgroups each per-workload shaping
    /// rule holds to a rate, summed over the rule's cgroups.
    pub cgroup_shaping_bytes_total: Family<RuleIdLabels, Counter>,
    /// Packets each shaping rule's cgroups had dropped because their
    /// departure time fell past the rule's horizon.
    pub cgroup_shaping_dropped_horizon_total: Family<RuleIdLabels, Counter>,
    /// What each shaping rule's cgroups sent over the last read interval,
    /// in bits per second: the figure to hold against the configured rate.
    pub cgroup_shaping_achieved_bps: Family<RuleIdLabels, Gauge>,
    /// Distinct edges the open learning window holds, zero when none is
    /// open: an operator decides the window was long enough by watching
    /// this stop growing, which a counter cannot show.
    pub learning_edges: Gauge,
    /// Observations the learning window folded, by what the aggregate did
    /// with each, so a window that filled and a window that saw nothing in
    /// scope do not read alike.
    pub learning_observations_total: Family<LearningOutcomeLabels, Counter>,
    /// Flow records each export sink wrote.
    pub flows_exported_total: Family<FlowSinkLabels, Counter>,
    /// Writes a sink could not complete, by reason.
    pub flow_export_failures_total: Family<FlowSinkReasonLabels, Counter>,
    /// Flow records built and never written: the cost of the queue bound, of
    /// a sink in backoff and of a table at capacity, each under its own
    /// reason rather than lost in one number.
    pub flows_dropped_total: Family<FlowDropLabels, Counter>,
    /// Alerts by the country their source address resolved to, `unknown`
    /// when it resolved to none, so the series add up to `alerts_total`.
    pub alerts_by_source_country_total: Family<CountryLabels, Counter>,
    pub false_positives_total: Family<RuleLabels, Counter>,
    pub memory_usage_bytes: Gauge,
    pub cpu_usage_percent: Gauge<f64, AtomicU64>,
    pub open_fds: Gauge,
    pub thread_count: Gauge,
    /// Packet-capture sockets borrowed from the pre-opened pool, and the pool's
    /// size. Set on every borrow and return.
    pub pcap_sockets_in_use: Gauge,
    pub pcap_sockets_pooled: Gauge,
    pub file_changes_total: Family<FileChangeLabels, Counter>,
    pub file_change_overflows_total: Counter,
    pub file_watch_filesystems: Gauge,
    pub file_watch_filesystems_refused: Gauge,
    pub file_drifts_total: Family<FileDriftLabels, Counter>,
    pub file_baselines: Gauge,
    pub file_baselines_refused_total: Counter,
    pub dns_cache_entries: Gauge,
    pub dns_cache_hits_total: Counter,
    pub dns_cache_evictions_total: Counter,
    pub dns_blocked_domains_total: Counter,
    pub dns_injected_ips: Gauge,
    /// Encrypted DNS connections detected, by protocol and resolver. The
    /// resolver label is bounded: see [`ENCRYPTED_DNS_RESOLVER_CAP`].
    pub encrypted_dns_detections_total: Family<EncryptedDnsLabels, Counter>,
    /// Queries the agent's resolver decided for a container its DNS
    /// allow-list names, by container and verdict.
    pub dns_allowlist_queries_total: Family<DnsAllowListLabels, Counter>,
    /// Resolver names already given a series, so a value past the cap can be
    /// told from one already on the wire.
    encrypted_dns_resolvers: Mutex<HashSet<String>>,
    pub domain_reputation_high_risk: Gauge,
    pub domain_auto_blocked_total: Counter,
    pub geoip_lookups_total: Family<GeoLookupLabels, Counter>,
    pub ids_domain_matches_total: Family<RuleIdLabels, Counter>,
    pub dlp_scans_total: Counter,
    pub dlp_matches_total: Family<RuleIdLabels, Counter>,
    pub dlp_scan_duration_seconds: Histogram,
    pub ddos_attacks_detected_total: Family<AttackTypeLabels, Counter>,
    pub ddos_attacks_active: Gauge,
    pub ddos_mitigations_total: Family<AttackTypeLabels, Counter>,
    pub conntrack_active: Gauge,
    pub routing_gateway_status: Family<GatewayLabels, Gauge>,
    pub routing_failovers_total: Counter,
    pub routing_gateways_total: Gauge,
    pub audit_events_total: Counter,
    pub audit_failures_total: Counter,
    pub lb_backends_healthy: Family<ServiceLabels, Gauge>,
    /// Cumulative forged ARP replies per VIP, mirrored from the kernel
    /// `VIP_ARP_REPLIES` map (gauge mirror of a kernel counter).
    pub lb_vip_arp_replies: Family<VipLabels, Gauge>,
    /// Speaker takeovers per VIP (userspace-incremented on promotion).
    pub lb_vip_takeovers_total: Family<VipLabels, Counter>,
    /// 1 while this node answers for its VIPs, 0 while it stays silent.
    pub lb_vip_speaker: Gauge,
    pub lb_vip_bgp_session_established: Family<BgpPeerLabels, Gauge>,
    pub worker_events_total: Family<WorkerLabels, Counter>,
    pub worker_processing_duration: Family<WorkerLabels, Histogram>,
    /// Records drained from a datapath ring buffer, per producing program.
    /// Paired with the kernel-side `events_dropped` slot of the same
    /// program's metrics map, this separates what the kernel refused to
    /// emit from what userspace received.
    pub ringbuf_events_total: Family<RingBufLabels, Counter>,
    /// Drained records userspace threw away before the pipeline saw them.
    /// Without this a committed-then-discarded record is indistinguishable
    /// from one the kernel never emitted.
    pub ringbuf_events_dropped_total: Family<RingBufDropLabels, Counter>,
    /// Drain passes that found records, by what started them. Against
    /// `ringbuf_events_total` this is the batch size a wakeup delivers.
    pub ringbuf_drains_total: Family<RingBufDrainLabels, Counter>,
    /// Delay between the kernel committing a record and userspace draining
    /// it. Both ends read `CLOCK_BOOTTIME`, so the timestamps are comparable.
    pub ringbuf_latency_seconds: Family<RingBufLabels, Histogram>,
    pub l7_requests_total: Family<L7RequestLabels, Counter>,
    pub l7_request_duration_seconds: Family<L7DurationLabels, Histogram>,
    /// Packets the kernel freed without delivering, by the reason it gave
    /// and the interface the packet was on.
    pub kernel_drops_total: Family<KernelDropLabels, Counter>,
    /// Drops the kernel-side counter saw but had no room to count under a
    /// reason and interface.
    pub kernel_drops_uncounted_total: Counter,
    pub tcp_retransmits_total: Family<TcpEdgeLabels, Counter>,
    pub tcp_resets_total: Family<TcpResetLabels, Counter>,
    pub tcp_connections_total: Family<TcpConnectionLabels, Counter>,
    pub tcp_health_uncounted_total: Counter,
    pub tcp_rtt_seconds: Family<TcpEdgeLabels, RttHistogram>,
    /// Time from a write handed over to each stage the kernel timestamps,
    /// by edge and stage.
    pub tcp_send_latency_seconds: Family<TcpSendLabels, RttHistogram>,
    /// Connections compared with the protocol their port promises, by port
    /// and verdict.
    pub l7_port_promise_total: Family<PortPromiseLabels, Counter>,
    /// Connections left unjudged because the table of judged ones was full.
    pub l7_port_promise_uncounted_total: Counter,
    /// L7 `deny` and `reject` verdicts, by whether the connection was written
    /// into the classifier's table of refused connections.
    pub l7_flow_refusals_total: Family<L7FlowRefusalLabels, Counter>,
    /// Cleartext HTTP/2 connections whose header blocks stopped being
    /// decoded, by reason.
    pub l7_http2_unread_total: Family<L7Http2UnreadLabels, Counter>,
    /// What the classifier decided on requests' first segments, before
    /// they reached the server.
    pub l7_edge_verdicts_total: Family<L7EdgeVerdictLabels, Counter>,
    /// First segments the classifier could not judge, by reason.
    pub l7_edge_unread_total: Family<L7EdgeUnreadLabels, Counter>,
    /// Requests refused before the server whose RST pair the per-source
    /// throttle withheld.
    pub l7_edge_rst_rate_limited_total: Counter,
    pub container_resolver_cache_hits_total: Counter,
    pub container_resolver_cache_misses_total: Counter,
    pub container_resolver_errors_total: Counter,
    /// Time from the first message announcing a workload link to the agent's
    /// TC chain being attached to it.
    pub link_attach_gap_seconds: Family<LinkKindLabels, Histogram>,
    /// Packets workload links had carried, both directions, by the time the
    /// agent's TC chain was attached to them.
    pub link_attach_unguarded_packets_total: Family<LinkKindLabels, Counter>,
    /// Time workload links were read both by the node agent and by a pod
    /// profile agent inside the pod, before the node agent stood back.
    pub link_inspected_twice_seconds: Family<LinkKindLabels, Histogram>,
    /// IDS flow-kill counter - times the IDS pipeline decided to
    /// mark a conntrack entry `IPS_DYING` to terminate a live flow
    /// following a block-mode rule match.
    pub ids_ct_dying_total: Counter,
    /// TLS `ClientHello` fingerprints computed, counted and not named: see
    /// the `FingerprintMetrics` implementation for why the JA4 value is not
    /// a label.
    pub fingerprints_seen_total: Counter,
    /// Whether eBPF is loaded through a BPF token: `1` when the agent
    /// loaded its programs via `BPF_TOKEN_CREATE` (the only supported
    /// path), `0` when running in API-only mode with no eBPF attached.
    pub bpf_token_used: Gauge,
    /// Whether each capability above the kernel floor is active on this
    /// host: `1` active, `0` inactive. Set once at start-up from the
    /// capability report, one series per catalogue entry.
    pub kernel_capability_active: Family<CapabilityLabels, Gauge>,
}

impl AgentMetrics {
    /// Create a new metrics registry with all metrics registered under
    /// the `ebpfsentinel` prefix.
    #[allow(clippy::too_many_lines)]
    pub fn new() -> Self {
        let mut registry = Registry::with_prefix("ebpfsentinel");

        let packets_total = Family::<PacketLabels, Counter>::default();
        registry.register(
            "packets",
            "Total packets processed by the agent",
            packets_total.clone(),
        );

        let events_dropped_total = Family::<ReasonLabels, Counter>::default();
        registry.register(
            "events_dropped",
            "Events dropped due to backpressure or errors",
            events_dropped_total.clone(),
        );

        let rules_loaded = Family::<ComponentLabels, Gauge>::default();
        registry.register(
            "rules_loaded",
            "Number of active rules per component",
            rules_loaded.clone(),
        );

        let ebpf_program_status = Family::<ProgramLabels, Gauge>::default();
        registry.register(
            "ebpf_program_status",
            "eBPF program load status (1=loaded, 0=load refused); a program this configuration does not ask for has no series",
            ebpf_program_status.clone(),
        );

        let ebpf_attach_blocked = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_attach_blocked",
            "eBPF programs that loaded but could not be attached",
            ebpf_attach_blocked.clone(),
        );

        let ebpf_verifier_rejections = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_verifier_rejections",
            "eBPF program loads the kernel verifier refused",
            ebpf_verifier_rejections.clone(),
        );

        let ebpf_link_handovers = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_link_handovers",
            "eBPF hooks whose program was replaced without a detach window",
            ebpf_link_handovers.clone(),
        );

        let ebpf_link_handover_fallbacks = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_link_handover_fallbacks",
            "eBPF hooks the kernel made detach and attach again instead of replacing",
            ebpf_link_handover_fallbacks.clone(),
        );

        let ebpf_frozen_maps = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_frozen_maps",
            "eBPF maps written once at load and made read-only behind that write",
            ebpf_frozen_maps.clone(),
        );

        let ebpf_map_freeze_refusals = Family::<Vec<(String, String)>, Gauge>::default();
        registry.register(
            "ebpf_map_freeze_refusals",
            "eBPF maps left writable because the kernel refused to freeze them",
            ebpf_map_freeze_refusals.clone(),
        );

        let ebpf_map_fill_permille = Family::<MapLabels, Gauge>::default();
        registry.register(
            "ebpf_map_fill_permille",
            "How full an eBPF map that refuses inserts is, in parts per thousand",
            ebpf_map_fill_permille.clone(),
        );

        let xdp_attach_mode = Family::<XdpModeLabels, Gauge>::default();
        registry.register(
            "xdp_attach_mode",
            "XDP mode an interface's program is running in (1=in force)",
            xdp_attach_mode.clone(),
        );

        let packet_processing_duration =
            Family::<ProgramLabels, Histogram>::new_with_constructor(|| {
                // Exponential buckets from 1μs to 10ms (10 buckets)
                Histogram::new(exponential_buckets_range(0.000_001, 0.01, 10))
            });
        registry.register(
            "packet_processing_duration_seconds",
            "Packet processing latency in seconds",
            packet_processing_duration.clone(),
        );

        let rules_reloads_total = Family::<ReloadLabels, Counter>::default();
        registry.register(
            "rules_reloads",
            "Configuration reload attempts",
            rules_reloads_total.clone(),
        );

        let alerts_total = Family::<AlertLabels, Counter>::default();
        registry.register(
            "alerts",
            "Total alerts produced by component and severity",
            alerts_total.clone(),
        );

        let alerts_dropped_total = Family::<ReasonLabels, Counter>::default();
        registry.register(
            "alerts_dropped",
            "Alerts dropped due to dedup, throttle, or backpressure",
            alerts_dropped_total.clone(),
        );

        let alerts_exported_total = Family::<DestinationLabels, Counter>::default();
        registry.register(
            "alerts_exported",
            "Alerts accepted by an external sender's transport, by destination; acceptance is an HTTP 2xx, an SMTP hand-over or a place in the OTLP batch queue, and for a batched destination it is not confirmation from the collector",
            alerts_exported_total.clone(),
        );

        let alerts_export_failures_total = Family::<DestinationLabels, Counter>::default();
        registry.register(
            "alerts_export_failures",
            "Alert exports that failed, by destination; one per alert a sender gave up on and one per batch a flush could not deliver",
            alerts_export_failures_total.clone(),
        );

        let threatintel_matches_total = Family::<FeedLabels, Counter>::default();
        registry.register(
            "threatintel_matches",
            "IOC matches resolved against a threat-intelligence feed, by feed",
            threatintel_matches_total.clone(),
        );

        let threatintel_feed_indicators = Family::<FeedLabels, Gauge>::default();
        registry.register(
            "threatintel_feed_indicators",
            "Indicators a threat-intelligence feed yielded at its last successful refresh, by feed",
            threatintel_feed_indicators.clone(),
        );

        let threatintel_feed_last_refresh = Family::<FeedLabels, Gauge>::default();
        registry.register(
            "threatintel_feed_last_refresh_timestamp_seconds",
            "When a threat-intelligence feed last refreshed successfully, in seconds since the epoch, by feed",
            threatintel_feed_last_refresh.clone(),
        );

        // A reload runs from under a second on a small feed to tens of
        // seconds on a large one, so the buckets span that rather than the
        // millisecond range the packet-path histograms use.
        let threatintel_reload_duration_seconds =
            Histogram::new(exponential_buckets_range(0.001, 60.0, 12));
        registry.register(
            "threatintel_reload_duration_seconds",
            "Duration of a full reload of the threat-intelligence indicators into the eBPF maps, in seconds",
            threatintel_reload_duration_seconds.clone(),
        );

        let threatintel_reload_indicators = Gauge::default();
        registry.register(
            "threatintel_reload_indicators",
            "Indicators written into the eBPF maps by the last full reload",
            threatintel_reload_indicators.clone(),
        );

        let zone_interfaces = Family::<ZoneLabels, Gauge>::default();
        registry.register(
            "zone_interfaces",
            "Interfaces bound to each security zone",
            zone_interfaces.clone(),
        );

        let config_overlay_entries = Family::<OverlaySectionLabels, Gauge>::default();
        registry.register(
            "config_overlay_entries",
            "Writes the control API made that the configuration file does not carry, per section",
            config_overlay_entries.clone(),
        );

        let zone_policies = Family::<ZoneLabels, Gauge>::default();
        registry.register(
            "zone_policies",
            "Inter-zone policies whose source is this zone",
            zone_policies.clone(),
        );

        let zone_packets_total = Family::<ZonePacketLabels, Counter>::default();
        registry.register(
            "zone_packets",
            "Packets handled by zone posture, by zone and action",
            zone_packets_total.clone(),
        );

        let alert_sender_circuit_state = Family::<DestinationLabels, Gauge>::default();
        registry.register(
            "alert_sender_circuit_state",
            "Alert sender circuit breaker state (0=closed, 1=half-open, 2=open)",
            alert_sender_circuit_state.clone(),
        );

        let alerts_sse_subscribers = Gauge::default();
        registry.register(
            "alerts_sse_subscribers",
            "Current number of SSE alert-stream subscribers",
            alerts_sse_subscribers.clone(),
        );

        let alerts_grpc_missed_total = Counter::default();
        registry.register(
            "alerts_grpc_missed",
            "Alerts gRPC alert-stream subscribers missed by falling behind",
            alerts_grpc_missed_total.clone(),
        );

        let ips_blacklist_size = Gauge::default();
        registry.register(
            "ips_blacklist_size",
            "Current number of IPs in the IPS blacklist",
            ips_blacklist_size.clone(),
        );

        let ips_blocks_total = Counter::default();
        registry.register(
            "ips_blocks",
            "Total IPS enforcement actions (blocks)",
            ips_blocks_total.clone(),
        );

        let auto_responses_total = Family::<PolicyLabels, Counter>::default();
        registry.register(
            "auto_responses",
            "Auto-response enforcements applied, by policy",
            auto_responses_total.clone(),
        );

        let alerts_by_rule_total = Family::<RuleLabels, Counter>::default();
        registry.register(
            "alerts_by_rule",
            "Total alerts per component and rule_id",
            alerts_by_rule_total.clone(),
        );

        let workload_denials_total = Family::<WorkloadRuleLabels, Counter>::default();
        registry.register(
            "workload_denials",
            "Socket operations refused by each workload firewall rule, by rule_id and mode",
            workload_denials_total.clone(),
        );

        let host_refusals_total = Family::<HostRefusalLabels, Counter>::default();
        registry.register(
            "host_refusals",
            "Acts a host rule refused in the kernel, or would have refused in shadow, by rule and outcome",
            host_refusals_total.clone(),
        );

        let cgroup_shaping_bytes_total = Family::<RuleIdLabels, Counter>::default();
        registry.register(
            "cgroup_shaping_bytes",
            "Bytes sent by the cgroups each per-workload shaping rule holds to a rate, by rule_id",
            cgroup_shaping_bytes_total.clone(),
        );
        let cgroup_shaping_dropped_horizon_total = Family::<RuleIdLabels, Counter>::default();
        registry.register(
            "cgroup_shaping_dropped_horizon",
            "Packets dropped because their departure time fell past the rule's horizon, by rule_id",
            cgroup_shaping_dropped_horizon_total.clone(),
        );
        let cgroup_shaping_achieved_bps = Family::<RuleIdLabels, Gauge>::default();
        registry.register(
            "cgroup_shaping_achieved_bps",
            "Bits per second each per-workload shaping rule's cgroups sent over the last read interval",
            cgroup_shaping_achieved_bps.clone(),
        );

        let flows_exported_total = Family::<FlowSinkLabels, Counter>::default();
        registry.register(
            "flows_exported",
            "Flow records written by each flow-export sink",
            flows_exported_total.clone(),
        );

        let flow_export_failures_total = Family::<FlowSinkReasonLabels, Counter>::default();
        registry.register(
            "flow_export_failures",
            "Flow-export writes that could not reach their destination, by sink and reason",
            flow_export_failures_total.clone(),
        );

        let flows_dropped_total = Family::<FlowDropLabels, Counter>::default();
        registry.register(
            "flows_dropped",
            "Flow records built and never written, by reason",
            flows_dropped_total.clone(),
        );

        let learning_edges = Gauge::default();
        registry.register(
            "learning_edges",
            "Distinct destination edges the open learning window holds, zero when no window is open",
            learning_edges.clone(),
        );

        let learning_observations_total = Family::<LearningOutcomeLabels, Counter>::default();
        registry.register(
            "learning_observations",
            "Observations folded into the learning window, by what the aggregate did with each",
            learning_observations_total.clone(),
        );

        let alerts_by_source_country_total = Family::<CountryLabels, Counter>::default();
        registry.register(
            "alerts_by_source_country",
            "Total alerts by the ISO 3166-1 alpha-2 country their source address resolved to through GeoIP, unknown when it resolved to none",
            alerts_by_source_country_total.clone(),
        );

        let false_positives_total = Family::<RuleLabels, Counter>::default();
        registry.register(
            "false_positives",
            "Total false positive markings per component and rule_id",
            false_positives_total.clone(),
        );

        let memory_usage_bytes = Gauge::default();
        registry.register(
            "memory_usage_bytes",
            "Process resident set size (RSS) in bytes",
            memory_usage_bytes.clone(),
        );

        let cpu_usage_percent: Gauge<f64, AtomicU64> = Gauge::default();
        registry.register(
            "cpu_usage_percent",
            "Process CPU usage percentage",
            cpu_usage_percent.clone(),
        );

        let open_fds = Gauge::default();
        registry.register(
            "open_fds",
            "Number of open file descriptors for the process",
            open_fds.clone(),
        );

        let thread_count = Gauge::default();
        registry.register(
            "thread_count",
            "Number of threads in the process",
            thread_count.clone(),
        );

        let pcap_sockets_in_use = Gauge::default();
        registry.register(
            "pcap_sockets_in_use",
            "Packet-capture sockets currently borrowed from the pre-opened pool",
            pcap_sockets_in_use.clone(),
        );

        let pcap_sockets_pooled = Gauge::default();
        registry.register(
            "pcap_sockets_pooled",
            "Packet-capture sockets the pre-opened pool holds",
            pcap_sockets_pooled.clone(),
        );

        let file_changes_total = Family::<FileChangeLabels, Counter>::default();
        registry.register(
            "file_changes",
            "File changes the file watch reported, by kind of change",
            file_changes_total.clone(),
        );

        let file_change_overflows_total = Counter::default();
        registry.register(
            "file_change_overflows",
            "Readings of the file watch the kernel said changes were lost before",
            file_change_overflows_total.clone(),
        );

        let file_watch_filesystems = Gauge::default();
        registry.register(
            "file_watch_filesystems",
            "Filesystems the file watch covers",
            file_watch_filesystems.clone(),
        );

        let file_watch_filesystems_refused = Gauge::default();
        registry.register(
            "file_watch_filesystems_refused",
            "Filesystems the file watch was asked for and refused",
            file_watch_filesystems_refused.clone(),
        );

        let file_drifts_total = Family::<FileDriftLabels, Counter>::default();
        registry.register(
            "file_drifts",
            "Differences found between a file's baseline and a new reading of it, by what differed",
            file_drifts_total.clone(),
        );

        let file_baselines = Gauge::default();
        registry.register(
            "file_baselines",
            "File baselines kept",
            file_baselines.clone(),
        );

        let file_baselines_refused_total = Counter::default();
        registry.register(
            "file_baselines_refused",
            "Paths that got no baseline because the store was full",
            file_baselines_refused_total.clone(),
        );

        let dns_cache_entries = Gauge::default();
        registry.register(
            "dns_cache_entries",
            "Current number of entries in the DNS resolution cache",
            dns_cache_entries.clone(),
        );

        let dns_cache_hits_total = Counter::default();
        registry.register(
            "dns_cache_hits",
            "Total DNS cache lookup hits",
            dns_cache_hits_total.clone(),
        );

        let dns_cache_evictions_total = Counter::default();
        registry.register(
            "dns_cache_evictions",
            "Total DNS cache evictions (LRU + TTL expiry)",
            dns_cache_evictions_total.clone(),
        );

        let dns_blocked_domains_total = Counter::default();
        registry.register(
            "dns_blocked_domains",
            "Total DNS domains matched by blocklist",
            dns_blocked_domains_total.clone(),
        );

        let dns_injected_ips = Gauge::default();
        registry.register(
            "dns_injected_ips",
            "Current number of IPs injected from DNS blocklist",
            dns_injected_ips.clone(),
        );

        let encrypted_dns_detections_total = Family::<EncryptedDnsLabels, Counter>::default();
        registry.register(
            "encrypted_dns_detections",
            "Encrypted DNS connections detected, by protocol and resolver",
            encrypted_dns_detections_total.clone(),
        );

        let dns_allowlist_queries_total = Family::<DnsAllowListLabels, Counter>::default();
        registry.register(
            "dns_allowlist_queries",
            "Queries the agent's resolver decided for an allow-listed container, by verdict",
            dns_allowlist_queries_total.clone(),
        );

        let domain_reputation_high_risk = Gauge::default();
        registry.register(
            "domain_reputation_high_risk",
            "Number of high-risk domains tracked by the reputation engine",
            domain_reputation_high_risk.clone(),
        );

        let domain_auto_blocked_total = Counter::default();
        registry.register(
            "domain_auto_blocked",
            "Total domains auto-blocked by the reputation engine",
            domain_auto_blocked_total.clone(),
        );

        let geoip_lookups_total = Family::<GeoLookupLabels, Counter>::default();
        registry.register(
            "geoip_lookups",
            "Total GeoIP database lookups, labelled hit/miss",
            geoip_lookups_total.clone(),
        );

        let ids_domain_matches_total = Family::<RuleIdLabels, Counter>::default();
        registry.register(
            "ids_domain_matches",
            "Total IDS rule matches based on domain pattern",
            ids_domain_matches_total.clone(),
        );

        let dlp_scans_total = Counter::default();
        registry.register(
            "dlp_scans",
            "Total DLP data scans performed",
            dlp_scans_total.clone(),
        );

        let dlp_matches_total = Family::<RuleIdLabels, Counter>::default();
        registry.register(
            "dlp_matches",
            "Total DLP pattern matches by pattern_id",
            dlp_matches_total.clone(),
        );

        let dlp_scan_duration_seconds =
            Histogram::new(exponential_buckets_range(0.000_01, 0.1, 10));
        registry.register(
            "dlp_scan_duration_seconds",
            "DLP scan latency in seconds",
            dlp_scan_duration_seconds.clone(),
        );

        let ddos_attacks_detected_total = Family::<AttackTypeLabels, Counter>::default();
        registry.register(
            "ddos_attacks_detected",
            "Total DDoS attacks detected by type",
            ddos_attacks_detected_total.clone(),
        );

        let ddos_attacks_active = Gauge::default();
        registry.register(
            "ddos_attacks_active",
            "Current number of active DDoS attacks",
            ddos_attacks_active.clone(),
        );

        let ddos_mitigations_total = Family::<AttackTypeLabels, Counter>::default();
        registry.register(
            "ddos_mitigations",
            "Total DDoS mitigation actions by type",
            ddos_mitigations_total.clone(),
        );

        let conntrack_active = Gauge::default();
        registry.register(
            "conntrack_active",
            "Current number of active tracked connections",
            conntrack_active.clone(),
        );

        let routing_gateway_status = Family::<GatewayLabels, Gauge>::default();
        registry.register(
            "routing_gateway_status",
            "Gateway health status (1=healthy, 0=unhealthy)",
            routing_gateway_status.clone(),
        );

        let routing_failovers_total = Counter::default();
        registry.register(
            "routing_failovers",
            "Total gateway failover events",
            routing_failovers_total.clone(),
        );

        let routing_gateways_total = Gauge::default();
        registry.register(
            "routing_gateways",
            "Total number of configured gateways",
            routing_gateways_total.clone(),
        );

        let audit_events_total = Counter::default();
        registry.register(
            "audit_events",
            "Total audit events recorded",
            audit_events_total.clone(),
        );

        let audit_failures_total = Counter::default();
        registry.register(
            "audit_failures",
            "Total audit write failures",
            audit_failures_total.clone(),
        );

        let lb_backends_healthy = Family::<ServiceLabels, Gauge>::default();
        registry.register(
            "lb_backends_healthy",
            "Number of healthy backends per service",
            lb_backends_healthy.clone(),
        );

        let lb_vip_arp_replies = Family::<VipLabels, Gauge>::default();
        registry.register(
            "lb_vip_arp_replies",
            "Forged ARP replies per announced VIP",
            lb_vip_arp_replies.clone(),
        );

        let lb_vip_takeovers_total = Family::<VipLabels, Counter>::default();
        registry.register(
            "lb_vip_takeovers",
            "Speaker takeovers per announced VIP",
            lb_vip_takeovers_total.clone(),
        );

        let lb_vip_speaker = Gauge::default();
        registry.register(
            "lb_vip_speaker",
            "Whether this node answers ARP for its VIPs (1) or stays silent (0)",
            lb_vip_speaker.clone(),
        );

        let lb_vip_bgp_session_established = Family::<BgpPeerLabels, Gauge>::default();
        registry.register(
            "lb_vip_bgp_session_established",
            "Whether the BGP session announcing the VIPs to a peer is established (1) or not (0)",
            lb_vip_bgp_session_established.clone(),
        );

        let worker_events_total = Family::<WorkerLabels, Counter>::default();
        registry.register(
            "worker_events",
            "Events processed per dispatch worker",
            worker_events_total.clone(),
        );

        let worker_processing_duration =
            Family::<WorkerLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets_range(0.000_001, 0.1, 16))
            });
        registry.register(
            "worker_processing_duration_seconds",
            "Event processing duration per dispatch worker",
            worker_processing_duration.clone(),
        );

        let ringbuf_events_total = Family::<RingBufLabels, Counter>::default();
        registry.register(
            "ringbuf_events",
            "Records drained from a datapath ring buffer, per producing program",
            ringbuf_events_total.clone(),
        );

        let ringbuf_events_dropped_total = Family::<RingBufDropLabels, Counter>::default();
        registry.register(
            "ringbuf_events_dropped",
            "Drained records discarded by userspace before the pipeline",
            ringbuf_events_dropped_total.clone(),
        );

        let ringbuf_drains_total = Family::<RingBufDrainLabels, Counter>::default();
        registry.register(
            "ringbuf_drains",
            "Ring-buffer drain passes that found records, per producing program and trigger",
            ringbuf_drains_total.clone(),
        );

        // A record that sat in the ring for a whole second is a different
        // failure from one drained in microseconds, so the range spans both.
        let ringbuf_latency_seconds =
            Family::<RingBufLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets_range(0.000_001, 1.0, 16))
            });
        registry.register(
            "ringbuf_latency_seconds",
            "Delay between the kernel committing a ring-buffer record and userspace draining it",
            ringbuf_latency_seconds.clone(),
        );

        let kernel_drops_total = Family::<KernelDropLabels, Counter>::default();
        registry.register(
            "kernel_drops",
            "Packets the kernel dropped, by the reason it gave and the interface the packet was on",
            kernel_drops_total.clone(),
        );

        let kernel_drops_uncounted_total = Counter::default();
        registry.register(
            "kernel_drops_uncounted",
            "Kernel drops seen but not counted under a reason, because the pair map was full",
            kernel_drops_uncounted_total.clone(),
        );

        let tcp_retransmits_total = Family::<TcpEdgeLabels, Counter>::default();
        registry.register(
            "tcp_retransmits",
            "TCP segments sent again, by the local service, its peer and the local end's role",
            tcp_retransmits_total.clone(),
        );

        let tcp_resets_total = Family::<TcpResetLabels, Counter>::default();
        registry.register(
            "tcp_resets",
            "TCP resets sent or received, by the local service, its peer and the local end's role",
            tcp_resets_total.clone(),
        );

        let tcp_connections_total = Family::<TcpConnectionLabels, Counter>::default();
        registry.register(
            "tcp_connections",
            "TCP connections opened, failed before they were established, or closed, by edge",
            tcp_connections_total.clone(),
        );

        let tcp_rtt_seconds = Family::<TcpEdgeLabels, RttHistogram>::default();
        registry.register(
            "tcp_rtt_seconds",
            "Smoothed TCP round-trip time sampled when a connection is established and when it leaves that state, by edge",
            tcp_rtt_seconds.clone(),
        );

        let tcp_send_latency_seconds = Family::<TcpSendLabels, RttHistogram>::default();
        registry.register(
            "tcp_send_latency_seconds",
            "Time from a write handed to the TCP stack until the queueing discipline took it (scheduled), the driver was handed it (sent) and the peer acknowledged it (acked), timed by the kernel, by edge",
            tcp_send_latency_seconds.clone(),
        );

        let tcp_health_uncounted_total = Counter::default();
        registry.register(
            "tcp_health_uncounted",
            "TCP events seen but not counted under an edge, because the edge map was full or the socket could not be read",
            tcp_health_uncounted_total.clone(),
        );

        let l7_port_promise_total = Family::<PortPromiseLabels, Counter>::default();
        registry.register(
            "l7_port_promise",
            "Connections whose first payload was compared with the protocol their port promises, by port and verdict",
            l7_port_promise_total.clone(),
        );

        let l7_port_promise_uncounted_total = Counter::default();
        registry.register(
            "l7_port_promise_uncounted",
            "Connections left unjudged because the table of judged connections was full",
            l7_port_promise_uncounted_total.clone(),
        );

        let l7_flow_refusals_total = Family::<L7FlowRefusalLabels, Counter>::default();
        registry.register(
            "l7_flow_refusals",
            "L7 deny and reject verdicts, by whether the connection was refused in the datapath or left unenforced",
            l7_flow_refusals_total.clone(),
        );

        let l7_http2_unread_total = Family::<L7Http2UnreadLabels, Counter>::default();
        registry.register(
            "l7_http2_unread",
            "Cleartext HTTP/2 connections the L7 reader stopped decoding, by reason",
            l7_http2_unread_total.clone(),
        );

        let l7_edge_verdicts_total = Family::<L7EdgeVerdictLabels, Counter>::default();
        registry.register(
            "l7_edge_verdicts",
            "What the classifier decided on requests' first segments, before they reached the server",
            l7_edge_verdicts_total.clone(),
        );
        let l7_edge_unread_total = Family::<L7EdgeUnreadLabels, Counter>::default();
        registry.register(
            "l7_edge_unread",
            "First segments the classifier could not judge before the server, by reason",
            l7_edge_unread_total.clone(),
        );
        let l7_edge_rst_rate_limited_total = Counter::default();
        registry.register(
            "l7_edge_rst_rate_limited",
            "Requests refused before the server whose RST pair the per-source throttle withheld",
            l7_edge_rst_rate_limited_total.clone(),
        );

        let l7_requests_total = Family::<L7RequestLabels, Counter>::default();
        registry.register(
            "l7_requests",
            "L7 requests finished per service, side of the connection, protocol and outcome",
            l7_requests_total.clone(),
        );

        let l7_request_duration_seconds =
            Family::<L7DurationLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(domain::l7::red::DURATION_BUCKETS_SECONDS)
            });
        registry.register(
            "l7_request_duration_seconds",
            "Time from an L7 request to the first byte of its answer",
            l7_request_duration_seconds.clone(),
        );

        let container_resolver_cache_hits_total = Counter::default();
        registry.register(
            "container_resolver_cache_hits",
            "Container resolver cache hits",
            container_resolver_cache_hits_total.clone(),
        );

        let container_resolver_cache_misses_total = Counter::default();
        registry.register(
            "container_resolver_cache_misses",
            "Container resolver cache misses (proc reads)",
            container_resolver_cache_misses_total.clone(),
        );

        let container_resolver_errors_total = Counter::default();
        registry.register(
            "container_resolver_errors",
            "Container resolver read errors from /proc",
            container_resolver_errors_total.clone(),
        );

        // The window is a debounce of a tenth of a second plus a few
        // syscalls per program, so the range starts well under it and ends
        // where a link has plainly been missed until a resync.
        let link_attach_gap_seconds =
            Family::<LinkKindLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets_range(0.001, 120.0, 14))
            });
        registry.register(
            "link_attach_gap_seconds",
            "Time from the first message announcing a workload link to the TC chain being attached to it, by link kind",
            link_attach_gap_seconds.clone(),
        );

        let link_attach_unguarded_packets_total = Family::<LinkKindLabels, Counter>::default();
        registry.register(
            "link_attach_unguarded_packets",
            "Packets workload links carried, both directions, before the TC chain was attached to them, by link kind",
            link_attach_unguarded_packets_total.clone(),
        );

        // The node agent reads the claims every fifteen seconds and a claim
        // lapses after forty-five, so the window starts under a second and a
        // value past a minute means the claim was read late.
        let link_inspected_twice_seconds =
            Family::<LinkKindLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets_range(0.5, 300.0, 12))
            });
        registry.register(
            "link_inspected_twice_seconds",
            "Time workload links were read both by the node agent and by a pod profile agent inside the pod, before the node agent stood back, by link kind",
            link_inspected_twice_seconds.clone(),
        );

        let ids_ct_dying_total = Counter::default();
        registry.register(
            "ids_ct_dying",
            "IDS verdict pipeline marked a conntrack entry IPS_DYING (flow kill)",
            ids_ct_dying_total.clone(),
        );

        let fingerprints_seen_total = Counter::default();
        registry.register(
            "fingerprints_seen",
            "TLS ClientHello JA4 fingerprints computed by the L7 pipeline",
            fingerprints_seen_total.clone(),
        );

        let bpf_token_used = Gauge::default();
        registry.register(
            "bpf_token_used",
            "eBPF loaded via BPF token (1=token-loaded, 0=API-only/no eBPF)",
            bpf_token_used.clone(),
        );

        registry.register(
            "tls_handshakes",
            "TLS handshakes completed, by link and by the key-exchange group negotiated",
            TlsHandshakes,
        );

        let kernel_capability_active = Family::<CapabilityLabels, Gauge>::default();
        registry.register(
            "kernel_capability_active",
            "Capability above the kernel floor active on this host (1=active, 0=inactive)",
            kernel_capability_active.clone(),
        );

        Self {
            registry,
            packets_total,
            events_dropped_total,
            rules_loaded,
            ebpf_program_status,
            ebpf_attach_blocked,
            ebpf_verifier_rejections,
            ebpf_link_handovers,
            ebpf_link_handover_fallbacks,
            ebpf_frozen_maps,
            ebpf_map_freeze_refusals,
            ebpf_map_fill_permille,
            xdp_attach_mode,
            packet_processing_duration,
            rules_reloads_total,
            alerts_total,
            alerts_dropped_total,
            alerts_exported_total,
            alerts_export_failures_total,
            threatintel_matches_total,
            threatintel_feed_indicators,
            threatintel_feed_last_refresh,
            threatintel_reload_duration_seconds,
            threatintel_reload_indicators,
            zone_interfaces,
            zone_policies,
            config_overlay_entries,
            zone_packets_total,
            alert_sender_circuit_state,
            alerts_sse_subscribers,
            alerts_grpc_missed_total,
            ips_blacklist_size,
            ips_blocks_total,
            auto_responses_total,
            alerts_by_rule_total,
            workload_denials_total,
            host_refusals_total,
            cgroup_shaping_bytes_total,
            cgroup_shaping_dropped_horizon_total,
            cgroup_shaping_achieved_bps,
            learning_edges,
            learning_observations_total,
            flows_exported_total,
            flow_export_failures_total,
            flows_dropped_total,
            alerts_by_source_country_total,
            false_positives_total,
            memory_usage_bytes,
            cpu_usage_percent,
            open_fds,
            thread_count,
            pcap_sockets_in_use,
            pcap_sockets_pooled,
            file_changes_total,
            file_change_overflows_total,
            file_watch_filesystems,
            file_watch_filesystems_refused,
            file_drifts_total,
            file_baselines,
            file_baselines_refused_total,
            dns_cache_entries,
            dns_cache_hits_total,
            dns_cache_evictions_total,
            dns_blocked_domains_total,
            dns_injected_ips,
            encrypted_dns_detections_total,
            dns_allowlist_queries_total,
            encrypted_dns_resolvers: Mutex::new(HashSet::new()),
            domain_reputation_high_risk,
            domain_auto_blocked_total,
            geoip_lookups_total,
            ids_domain_matches_total,
            dlp_scans_total,
            dlp_matches_total,
            dlp_scan_duration_seconds,
            ddos_attacks_detected_total,
            ddos_attacks_active,
            ddos_mitigations_total,
            conntrack_active,
            routing_gateway_status,
            routing_failovers_total,
            routing_gateways_total,
            audit_events_total,
            audit_failures_total,
            lb_backends_healthy,
            lb_vip_arp_replies,
            lb_vip_takeovers_total,
            lb_vip_speaker,
            lb_vip_bgp_session_established,
            worker_events_total,
            worker_processing_duration,
            ringbuf_events_total,
            ringbuf_events_dropped_total,
            ringbuf_drains_total,
            ringbuf_latency_seconds,
            l7_requests_total,
            l7_request_duration_seconds,
            kernel_drops_total,
            kernel_drops_uncounted_total,
            tcp_retransmits_total,
            tcp_resets_total,
            tcp_connections_total,
            tcp_health_uncounted_total,
            tcp_rtt_seconds,
            tcp_send_latency_seconds,
            l7_port_promise_total,
            l7_port_promise_uncounted_total,
            l7_flow_refusals_total,
            l7_http2_unread_total,
            l7_edge_verdicts_total,
            l7_edge_unread_total,
            l7_edge_rst_rate_limited_total,
            container_resolver_cache_hits_total,
            container_resolver_cache_misses_total,
            container_resolver_errors_total,
            link_attach_gap_seconds,
            link_attach_unguarded_packets_total,
            link_inspected_twice_seconds,
            ids_ct_dying_total,
            fingerprints_seen_total,
            bpf_token_used,
            kernel_capability_active,
        }
    }

    /// The `resolver` label to export for a detection, folding everything
    /// past [`ENCRYPTED_DNS_RESOLVER_CAP`] distinct values onto
    /// [`ENCRYPTED_DNS_RESOLVER_OVERFLOW`].
    fn bounded_resolver(&self, resolver: &str) -> String {
        let Ok(mut seen) = self.encrypted_dns_resolvers.lock() else {
            // A poisoned guard means a panic while holding it. Counting the
            // detection under the overflow label keeps the series moving
            // rather than losing it to a lock nobody can repair.
            return ENCRYPTED_DNS_RESOLVER_OVERFLOW.to_string();
        };
        if seen.contains(resolver) {
            return resolver.to_string();
        }
        if seen.len() >= ENCRYPTED_DNS_RESOLVER_CAP {
            return ENCRYPTED_DNS_RESOLVER_OVERFLOW.to_string();
        }
        seen.insert(resolver.to_string());
        resolver.to_string()
    }

    /// Record whether eBPF was loaded through a BPF token (`true`) or the
    /// agent is running in API-only mode with no eBPF (`false`).
    pub fn set_bpf_token_used(&self, token_loaded: bool) {
        self.bpf_token_used.set(i64::from(token_loaded));
    }

    /// Publish the capability report: one series per catalogue entry.
    pub fn set_kernel_capabilities(
        &self,
        report: &crate::ebpf::capability_report::CapabilityReport,
    ) {
        for entry in &report.entries {
            self.kernel_capability_active
                .get_or_create(&CapabilityLabels {
                    capability: entry.capability.id.to_string(),
                })
                .set(i64::from(entry.active()));
        }
    }

    /// Encode all registered metrics to `OpenMetrics` text format.
    pub fn encode(&self) -> String {
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &self.registry)
            .expect("encoding metrics to string should not fail");
        buffer
    }
}

impl Default for AgentMetrics {
    fn default() -> Self {
        Self::new()
    }
}

// ── Sub-trait implementations ──────────────────────────────────────

impl PacketMetrics for AgentMetrics {
    fn record_packet(&self, interface: &str, action: &str) {
        self.packets_total
            .get_or_create(&PacketLabels {
                interface: interface.to_string(),
                action: action.to_string(),
            })
            .inc();
    }

    fn record_packets_by(&self, interface: &str, action: &str, count: u64) {
        self.packets_total
            .get_or_create(&PacketLabels {
                interface: interface.to_string(),
                action: action.to_string(),
            })
            .inc_by(count);
    }

    fn record_kernel_drops(&self, reason: &str, interface: &str, count: u64) {
        self.kernel_drops_total
            .get_or_create(&KernelDropLabels {
                reason: reason.to_string(),
                interface: interface.to_string(),
            })
            .inc_by(count);
    }

    fn record_kernel_drops_uncounted(&self, count: u64) {
        self.kernel_drops_uncounted_total.inc_by(count);
    }

    fn record_tcp_edge(&self, service: &str, peer: &str, role: &str, counts: &TcpCounts) {
        if counts.rtt.count > 0 {
            self.tcp_rtt_seconds
                .get_or_create(&TcpEdgeLabels {
                    service: service.to_string(),
                    peer: peer.to_string(),
                    role: role.to_string(),
                })
                .add(&counts.rtt);
        }
        if !counts.send.is_empty() {
            for (stage, samples) in [
                ("scheduled", &counts.send.scheduled),
                ("sent", &counts.send.sent),
                ("acked", &counts.send.acked),
            ] {
                if samples.count > 0 {
                    self.tcp_send_latency_seconds
                        .get_or_create(&TcpSendLabels {
                            service: service.to_string(),
                            peer: peer.to_string(),
                            role: role.to_string(),
                            stage: stage.to_string(),
                        })
                        .add(samples);
                }
            }
        }
        if counts.retransmits > 0 {
            self.tcp_retransmits_total
                .get_or_create(&TcpEdgeLabels {
                    service: service.to_string(),
                    peer: peer.to_string(),
                    role: role.to_string(),
                })
                .inc_by(counts.retransmits);
        }
        for (direction, added) in [
            ("sent", counts.resets_sent),
            ("received", counts.resets_received),
        ] {
            if added > 0 {
                self.tcp_resets_total
                    .get_or_create(&TcpResetLabels {
                        service: service.to_string(),
                        peer: peer.to_string(),
                        role: role.to_string(),
                        direction: direction.to_string(),
                    })
                    .inc_by(added);
            }
        }
        for (outcome, added) in [
            ("opened", counts.opened),
            ("failed", counts.failed),
            ("closed", counts.closed),
        ] {
            if added > 0 {
                self.tcp_connections_total
                    .get_or_create(&TcpConnectionLabels {
                        service: service.to_string(),
                        peer: peer.to_string(),
                        role: role.to_string(),
                        outcome: outcome.to_string(),
                    })
                    .inc_by(added);
            }
        }
    }

    fn record_tcp_health_uncounted(&self, count: u64) {
        self.tcp_health_uncounted_total.inc_by(count);
    }

    fn record_l7_port_promise(&self, port: u16, verdict: &str) {
        self.l7_port_promise_total
            .get_or_create(&PortPromiseLabels {
                port: port.to_string(),
                verdict: verdict.to_string(),
            })
            .inc();
    }

    fn record_l7_port_promise_uncounted(&self) {
        self.l7_port_promise_uncounted_total.inc();
    }

    fn record_l7_flow_refusal(&self, outcome: &str) {
        self.l7_flow_refusals_total
            .get_or_create(&L7FlowRefusalLabels {
                outcome: outcome.to_string(),
            })
            .inc();
    }

    fn record_l7_http2_unread(&self, reason: &str) {
        self.l7_http2_unread_total
            .get_or_create(&L7Http2UnreadLabels {
                reason: reason.to_string(),
            })
            .inc();
    }

    fn record_l7_edge_stat(&self, slot: &str, delta: u64) {
        if slot == "rst_rate_limited" {
            self.l7_edge_rst_rate_limited_total.inc_by(delta);
        } else if let Some(reason) = slot.strip_prefix("unread_") {
            self.l7_edge_unread_total
                .get_or_create(&L7EdgeUnreadLabels {
                    reason: reason.to_string(),
                })
                .inc_by(delta);
        } else {
            self.l7_edge_verdicts_total
                .get_or_create(&L7EdgeVerdictLabels {
                    verdict: slot.to_string(),
                })
                .inc_by(delta);
        }
    }

    fn observe_processing_duration(&self, program: &str, duration_seconds: f64) {
        self.packet_processing_duration
            .get_or_create(&ProgramLabels {
                program: program.to_string(),
            })
            .observe(duration_seconds);
    }

    fn record_l7_request(
        &self,
        service: &str,
        role: &str,
        protocol: &str,
        outcome: &str,
        duration_seconds: Option<f64>,
    ) {
        self.l7_requests_total
            .get_or_create(&L7RequestLabels {
                service: service.to_string(),
                role: role.to_string(),
                protocol: protocol.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
        if let Some(seconds) = duration_seconds {
            self.l7_request_duration_seconds
                .get_or_create(&L7DurationLabels {
                    service: service.to_string(),
                    role: role.to_string(),
                    protocol: protocol.to_string(),
                })
                .observe(seconds);
        }
    }

    fn record_cgroup_shaping(&self, rule_id: &str, bytes: u64, dropped_horizon: u64) {
        let labels = RuleIdLabels {
            rule_id: rule_id.to_string(),
        };
        self.cgroup_shaping_bytes_total
            .get_or_create(&labels)
            .inc_by(bytes);
        self.cgroup_shaping_dropped_horizon_total
            .get_or_create(&labels)
            .inc_by(dropped_horizon);
    }

    fn set_cgroup_shaping_achieved(&self, rule_id: &str, bps: u64) {
        self.cgroup_shaping_achieved_bps
            .get_or_create(&RuleIdLabels {
                rule_id: rule_id.to_string(),
            })
            .set(i64::try_from(bps).unwrap_or(i64::MAX));
    }
}

impl FirewallMetrics for AgentMetrics {
    fn set_rules_loaded(&self, component: &str, count: u64) {
        self.rules_loaded
            .get_or_create(&ComponentLabels {
                component: component.to_string(),
            })
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_program_status(&self, program: &str, loaded: bool) {
        // Callers hold the symbol name, since it is what they looked the
        // program up by; the label carries the name every other surface uses.
        self.ebpf_program_status
            .get_or_create(&ProgramLabels {
                program: crate::ebpf::published_program_name(program),
            })
            .set(i64::from(loaded));
    }

    fn clear_ebpf_program_status(&self, program: &str) {
        // Removed rather than set to zero: zero is this build asking the
        // kernel for the program and being refused, which is an incident, and
        // a feature nobody turned on is not one.
        self.ebpf_program_status.remove(&ProgramLabels {
            program: crate::ebpf::published_program_name(program),
        });
    }

    fn set_ebpf_attach_blocked(&self, count: u64) {
        self.ebpf_attach_blocked
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_verifier_rejections(&self, count: u64) {
        self.ebpf_verifier_rejections
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_link_handovers(&self, count: u64) {
        self.ebpf_link_handovers
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_link_handover_fallbacks(&self, count: u64) {
        self.ebpf_link_handover_fallbacks
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_frozen_maps(&self, count: u64) {
        self.ebpf_frozen_maps
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_map_freeze_refusals(&self, count: u64) {
        self.ebpf_map_freeze_refusals
            .get_or_create(&Vec::new())
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_ebpf_map_fill(&self, map: &str, permille: u16) {
        self.ebpf_map_fill_permille
            .get_or_create(&MapLabels {
                map: map.to_string(),
            })
            .set(i64::from(permille));
    }

    fn clear_ebpf_map_fill(&self) {
        self.ebpf_map_fill_permille.clear();
    }

    fn set_xdp_attach_mode(&self, interface: &str, mode: &str) {
        for known in XDP_ATTACH_MODES {
            self.xdp_attach_mode
                .get_or_create(&XdpModeLabels {
                    interface: interface.to_string(),
                    mode: (*known).to_string(),
                })
                .set(i64::from(*known == *mode));
        }
    }

    fn clear_xdp_attach_mode(&self, interface: &str) {
        for known in XDP_ATTACH_MODES {
            self.xdp_attach_mode
                .get_or_create(&XdpModeLabels {
                    interface: interface.to_string(),
                    mode: (*known).to_string(),
                })
                .set(0);
        }
    }
}

impl AlertMetrics for AgentMetrics {
    fn record_alert(&self, component: &str, severity: &str, technique_id: &str) {
        self.alerts_total
            .get_or_create(&AlertLabels {
                component: component.to_string(),
                severity: severity.to_string(),
                technique_id: technique_id.to_string(),
            })
            .inc();
    }

    fn record_alert_dropped(&self, reason: &str) {
        self.alerts_dropped_total
            .get_or_create(&ReasonLabels {
                reason: reason.to_string(),
            })
            .inc();
    }

    fn record_alert_exported(&self, destination: &str) {
        self.alerts_exported_total
            .get_or_create(&DestinationLabels {
                destination: destination.to_string(),
            })
            .inc();
    }

    fn record_alert_export_failed(&self, destination: &str) {
        self.alerts_export_failures_total
            .get_or_create(&DestinationLabels {
                destination: destination.to_string(),
            })
            .inc();
    }

    fn record_alert_by_rule(&self, component: &str, rule_id: &str) {
        self.alerts_by_rule_total
            .get_or_create(&RuleLabels {
                component: component.to_string(),
                rule_id: rule_id.to_string(),
            })
            .inc();
    }

    fn record_workload_denials(&self, rule_id: &str, enforced: bool, count: u64) {
        self.workload_denials_total
            .get_or_create(&WorkloadRuleLabels {
                rule_id: rule_id.to_string(),
                mode: if enforced { "enforce" } else { "observe" }.to_string(),
            })
            .inc_by(count);
    }

    fn record_host_refusal(&self, rule: &str, outcome: &str) {
        self.host_refusals_total
            .get_or_create(&HostRefusalLabels {
                rule: rule.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
    }

    fn record_flows_exported(&self, sink: &str, count: u64) {
        self.flows_exported_total
            .get_or_create(&FlowSinkLabels {
                sink: sink.to_string(),
            })
            .inc_by(count);
    }

    fn record_flow_export_failure(&self, sink: &str, reason: &str) {
        self.flow_export_failures_total
            .get_or_create(&FlowSinkReasonLabels {
                sink: sink.to_string(),
                reason: reason.to_string(),
            })
            .inc();
    }

    fn record_flows_dropped(&self, reason: &str, count: u64) {
        self.flows_dropped_total
            .get_or_create(&FlowDropLabels {
                reason: reason.to_string(),
            })
            .inc_by(count);
    }

    fn set_learning_edges(&self, count: u64) {
        self.learning_edges
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    fn record_learning_observation(&self, outcome: &str) {
        self.learning_observations_total
            .get_or_create(&LearningOutcomeLabels {
                outcome: outcome.to_string(),
            })
            .inc();
    }

    fn record_alert_source_country(&self, country: &str) {
        self.alerts_by_source_country_total
            .get_or_create(&CountryLabels {
                country: country.to_string(),
            })
            .inc();
    }

    fn record_false_positive(&self, component: &str, rule_id: &str) {
        self.false_positives_total
            .get_or_create(&RuleLabels {
                component: component.to_string(),
                rule_id: rule_id.to_string(),
            })
            .inc();
    }

    fn record_circuit_state(&self, destination: &str, state: u8) {
        self.alert_sender_circuit_state
            .get_or_create(&DestinationLabels {
                destination: destination.to_string(),
            })
            .set(i64::from(state));
    }

    fn record_ids_domain_match(&self, rule_id: &str) {
        self.ids_domain_matches_total
            .get_or_create(&RuleIdLabels {
                rule_id: rule_id.to_string(),
            })
            .inc();
    }

    fn set_alerts_sse_subscribers(&self, count: i64) {
        self.alerts_sse_subscribers.set(count);
    }

    fn record_grpc_alerts_missed(&self, count: u64) {
        self.alerts_grpc_missed_total.inc_by(count);
    }
}

impl IpsMetrics for AgentMetrics {
    fn set_ips_blacklist_size(&self, size: u64) {
        self.ips_blacklist_size
            .set(size.try_into().unwrap_or(i64::MAX));
    }

    fn record_ips_block(&self) {
        self.ips_blocks_total.inc();
    }

    fn record_auto_response(&self, policy_name: &str) {
        self.auto_responses_total
            .get_or_create(&PolicyLabels {
                policy: policy_name.to_string(),
            })
            .inc();
    }
}

impl ThreatIntelMetrics for AgentMetrics {
    fn record_threatintel_match(&self, feed_id: &str) {
        self.threatintel_matches_total
            .get_or_create(&FeedLabels {
                feed: feed_id.to_string(),
            })
            .inc();
    }

    fn record_threatintel_feed_loaded(&self, feed_id: &str, indicators: u64) {
        let labels = FeedLabels {
            feed: feed_id.to_string(),
        };
        self.threatintel_feed_indicators
            .get_or_create(&labels)
            .set(i64::try_from(indicators).unwrap_or(i64::MAX));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.threatintel_feed_last_refresh
            .get_or_create(&labels)
            .set(i64::try_from(now).unwrap_or(i64::MAX));
    }

    fn observe_threatintel_reload(&self, seconds: f64, indicators: u64) {
        self.threatintel_reload_duration_seconds.observe(seconds);
        self.threatintel_reload_indicators
            .set(i64::try_from(indicators).unwrap_or(i64::MAX));
    }
}

impl ZoneMetrics for AgentMetrics {
    fn set_zone_interfaces(&self, zone: &str, count: u64) {
        self.zone_interfaces
            .get_or_create(&ZoneLabels {
                zone: zone.to_string(),
            })
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    fn record_zone_packets_by(&self, zone: &str, action: &str, delta: u64) {
        self.zone_packets_total
            .get_or_create(&ZonePacketLabels {
                zone: zone.to_string(),
                action: action.to_string(),
            })
            .inc_by(delta);
    }

    fn set_zone_policies(&self, zone: &str, count: u64) {
        self.zone_policies
            .get_or_create(&ZoneLabels {
                zone: zone.to_string(),
            })
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }
}

impl DnsMetrics for AgentMetrics {
    fn set_dns_cache_entries(&self, count: u64) {
        self.dns_cache_entries
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn increment_dns_cache_hits(&self) {
        self.dns_cache_hits_total.inc();
    }

    fn increment_dns_cache_evictions(&self) {
        self.dns_cache_evictions_total.inc();
    }

    fn increment_dns_blocked_domains(&self) {
        self.dns_blocked_domains_total.inc();
    }

    fn set_dns_injected_ips(&self, count: u64) {
        self.dns_injected_ips
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn record_encrypted_dns(&self, protocol: &str, resolver: &str) {
        self.encrypted_dns_detections_total
            .get_or_create(&EncryptedDnsLabels {
                protocol: protocol.to_string(),
                resolver: self.bounded_resolver(resolver),
            })
            .inc();
    }

    fn record_dns_allowlist_query(&self, container: &str, refused: bool) {
        self.dns_allowlist_queries_total
            .get_or_create(&DnsAllowListLabels {
                container: container.to_string(),
                verdict: if refused { "refused" } else { "allowed" }.to_string(),
            })
            .inc();
    }
}

impl DomainMetrics for AgentMetrics {
    fn set_domain_reputation_high_risk(&self, count: u64) {
        self.domain_reputation_high_risk
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn record_reputation_auto_block(&self, _domain: &str) {
        self.domain_auto_blocked_total.inc();
    }

    fn record_geoip_lookup(&self, found: bool) {
        self.geoip_lookups_total
            .get_or_create(&GeoLookupLabels {
                result: if found { "hit" } else { "miss" }.to_string(),
            })
            .inc();
    }
}

impl SystemMetrics for AgentMetrics {
    fn set_memory_usage_bytes(&self, bytes: u64) {
        self.memory_usage_bytes
            .set(bytes.try_into().unwrap_or(i64::MAX));
    }

    fn set_cpu_usage_percent(&self, percent: f64) {
        self.cpu_usage_percent.set(percent);
    }

    fn set_open_fds(&self, count: u64) {
        self.open_fds.set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_thread_count(&self, count: u64) {
        self.thread_count.set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_pcap_sockets(&self, in_use: u64, total: u64) {
        self.pcap_sockets_in_use
            .set(in_use.try_into().unwrap_or(i64::MAX));
        self.pcap_sockets_pooled
            .set(total.try_into().unwrap_or(i64::MAX));
    }

    fn record_file_changes(&self, kind: &str, count: u64) {
        self.file_changes_total
            .get_or_create(&FileChangeLabels {
                kind: kind.to_string(),
            })
            .inc_by(count);
    }

    fn record_file_change_overflow(&self) {
        self.file_change_overflows_total.inc();
    }

    fn set_file_watch_filesystems(&self, watched: u64, refused: u64) {
        self.file_watch_filesystems
            .set(watched.try_into().unwrap_or(i64::MAX));
        self.file_watch_filesystems_refused
            .set(refused.try_into().unwrap_or(i64::MAX));
    }

    fn record_file_drifts(&self, what: &str, count: u64) {
        self.file_drifts_total
            .get_or_create(&FileDriftLabels {
                what: what.to_string(),
            })
            .inc_by(count);
    }

    fn set_file_baselines(&self, count: u64) {
        self.file_baselines
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn record_file_baseline_refused(&self) {
        self.file_baselines_refused_total.inc();
    }
}

impl ConfigMetrics for AgentMetrics {
    fn record_config_reload(&self, component: &str, result: &str) {
        self.rules_reloads_total
            .get_or_create(&ReloadLabels {
                component: component.to_string(),
                result: result.to_string(),
            })
            .inc();
    }

    fn set_config_overlay_entries(&self, section: &str, count: u64) {
        self.config_overlay_entries
            .get_or_create(&OverlaySectionLabels {
                section: section.to_string(),
            })
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }
}

impl EventMetrics for AgentMetrics {
    fn record_event_dropped(&self, reason: &str) {
        self.events_dropped_total
            .get_or_create(&ReasonLabels {
                reason: reason.to_string(),
            })
            .inc();
    }

    fn record_worker_event(&self, worker_id: usize) {
        self.worker_events_total
            .get_or_create(&WorkerLabels {
                worker_id: worker_id.to_string(),
            })
            .inc();
    }

    fn observe_worker_duration(&self, worker_id: usize, duration_seconds: f64) {
        self.worker_processing_duration
            .get_or_create(&WorkerLabels {
                worker_id: worker_id.to_string(),
            })
            .observe(duration_seconds);
    }

    fn record_ringbuf_event(&self, source: &str) {
        self.ringbuf_events_total
            .get_or_create(&RingBufLabels {
                source: source.to_string(),
            })
            .inc();
    }

    fn record_ringbuf_event_dropped(&self, source: &str, reason: &str) {
        self.ringbuf_events_dropped_total
            .get_or_create(&RingBufDropLabels {
                source: source.to_string(),
                reason: reason.to_string(),
            })
            .inc();
    }

    fn record_ringbuf_drain(&self, source: &str, trigger: &str) {
        self.ringbuf_drains_total
            .get_or_create(&RingBufDrainLabels {
                source: source.to_string(),
                trigger: trigger.to_string(),
            })
            .inc();
    }

    fn observe_ringbuf_latency(&self, source: &str, seconds: f64) {
        self.ringbuf_latency_seconds
            .get_or_create(&RingBufLabels {
                source: source.to_string(),
            })
            .observe(seconds);
    }
}

impl DlpMetrics for AgentMetrics {
    fn record_dlp_scan(&self) {
        self.dlp_scans_total.inc();
    }

    fn record_dlp_match(&self, pattern_id: &str) {
        self.dlp_matches_total
            .get_or_create(&RuleIdLabels {
                rule_id: pattern_id.to_string(),
            })
            .inc();
    }

    fn observe_dlp_scan_duration(&self, duration_seconds: f64) {
        self.dlp_scan_duration_seconds.observe(duration_seconds);
    }
}

impl DdosMetrics for AgentMetrics {
    fn record_ddos_attack_detected(&self, attack_type: &str) {
        self.ddos_attacks_detected_total
            .get_or_create(&AttackTypeLabels {
                attack_type: attack_type.to_string(),
            })
            .inc();
    }

    fn set_ddos_attacks_active(&self, count: u64) {
        self.ddos_attacks_active
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn record_ddos_mitigation(&self, attack_type: &str) {
        self.ddos_mitigations_total
            .get_or_create(&AttackTypeLabels {
                attack_type: attack_type.to_string(),
            })
            .inc();
    }
}

impl ConntrackMetrics for AgentMetrics {
    fn set_conntrack_active(&self, count: u64) {
        self.conntrack_active
            .set(count.try_into().unwrap_or(i64::MAX));
    }
}

impl RoutingMetrics for AgentMetrics {
    fn set_routing_gateway_status(&self, gateway: &str, healthy: bool) {
        self.routing_gateway_status
            .get_or_create(&GatewayLabels {
                gateway: gateway.to_string(),
            })
            .set(i64::from(healthy));
    }

    fn record_routing_failover(&self) {
        self.routing_failovers_total.inc();
    }

    fn set_routing_gateways_total(&self, count: u64) {
        self.routing_gateways_total
            .set(count.try_into().unwrap_or(i64::MAX));
    }
}

impl AuditMetrics for AgentMetrics {
    fn record_audit_event(&self) {
        self.audit_events_total.inc();
    }

    fn record_audit_failure(&self) {
        self.audit_failures_total.inc();
    }
}

impl LbMetrics for AgentMetrics {
    fn set_lb_backends_healthy(&self, service: &str, count: u64) {
        self.lb_backends_healthy
            .get_or_create(&ServiceLabels {
                service: service.to_string(),
            })
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn set_vip_arp_replies(&self, vip: &str, count: u64) {
        self.lb_vip_arp_replies
            .get_or_create(&VipLabels {
                vip: vip.to_string(),
            })
            .set(count.try_into().unwrap_or(i64::MAX));
    }

    fn record_vip_takeover(&self, vip: &str) {
        self.lb_vip_takeovers_total
            .get_or_create(&VipLabels {
                vip: vip.to_string(),
            })
            .inc();
    }

    fn set_vip_speaker(&self, speaking: bool) {
        self.lb_vip_speaker.set(i64::from(speaking));
    }

    fn set_vip_bgp_established(&self, peer: &str, established: bool) {
        self.lb_vip_bgp_session_established
            .get_or_create(&BgpPeerLabels {
                peer: peer.to_string(),
            })
            .set(i64::from(established));
    }
}

impl ports::secondary::metrics_port::FingerprintMetrics for AgentMetrics {
    /// Count the fingerprint without naming it.
    ///
    /// A JA4 is computed from bytes the client chose, so a label carrying
    /// the value is a series per client stack and a memory-exhaustion path
    /// the peer controls. Unlike a resolver name it has no small real
    /// vocabulary to cap onto - the distinct count is unbounded by design -
    /// so the values are not exported here at all. They stay readable per
    /// flow through the fingerprint cache the API and the CLI serve.
    fn record_fingerprint_seen(&self, _ja4: &str) {
        self.fingerprints_seen_total.inc();
    }
}

impl ports::secondary::metrics_port::ContainerMetrics for AgentMetrics {
    fn record_container_cache_hit(&self) {
        self.container_resolver_cache_hits_total.inc();
    }

    fn record_container_cache_miss(&self) {
        self.container_resolver_cache_misses_total.inc();
    }

    fn record_container_resolver_error(&self) {
        self.container_resolver_errors_total.inc();
    }

    fn observe_link_attach_gap(&self, kind: &str, seconds: f64) {
        self.link_attach_gap_seconds
            .get_or_create(&LinkKindLabels {
                kind: kind.to_owned(),
            })
            .observe(seconds);
    }

    fn observe_link_inspected_twice(&self, kind: &str, seconds: f64) {
        self.link_inspected_twice_seconds
            .get_or_create(&LinkKindLabels {
                kind: kind.to_owned(),
            })
            .observe(seconds);
    }

    fn record_link_unguarded_packets(&self, kind: &str, packets: u64) {
        self.link_attach_unguarded_packets_total
            .get_or_create(&LinkKindLabels {
                kind: kind.to_owned(),
            })
            .inc_by(packets);
    }
}

impl ports::secondary::metrics_port::CtMetrics for AgentMetrics {
    fn record_ids_ct_dying(&self) {
        self.ids_ct_dying_total.inc();
    }
}

// MetricsPort is automatically implemented via the blanket impl
// since AgentMetrics implements all sub-traits.

#[cfg(test)]
mod tests {
    use super::*;
    use domain::tcp_health::TcpSendLatency;
    use ports::secondary::metrics_port::MetricsPort;

    #[test]
    fn new_creates_valid_registry() {
        let metrics = AgentMetrics::new();
        let encoded = metrics.encode();
        // Should contain EOF marker (OpenMetrics format)
        assert!(encoded.contains("# EOF"));
    }

    #[test]
    fn counter_increment_appears_in_output() {
        let metrics = AgentMetrics::new();
        metrics.record_packet("eth0", "pass");
        metrics.record_packet("eth0", "pass");
        metrics.record_packet("eth0", "drop");

        let encoded = metrics.encode();
        // Named exactly rather than by substring: a substring of the right
        // name is still a substring of a wrong one.
        assert!(encoded.contains("# TYPE ebpfsentinel_packets counter"));
        assert!(
            encoded.contains("ebpfsentinel_packets_total{interface=\"eth0\",action=\"pass\"} 2")
        );
        assert!(
            encoded.contains("ebpfsentinel_packets_total{interface=\"eth0\",action=\"drop\"} 1")
        );
    }

    #[test]
    fn first_segment_slots_land_in_their_own_families() {
        let metrics = AgentMetrics::new();
        metrics.record_l7_edge_stat("refused", 3);
        metrics.record_l7_edge_stat("unread", 2);
        metrics.record_l7_edge_stat("unread_not_http1_tls", 2);
        metrics.record_l7_edge_stat("rst_rate_limited", 1);
        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_l7_edge_verdicts_total{verdict=\"refused\"} 3"));
        assert!(encoded.contains("ebpfsentinel_l7_edge_verdicts_total{verdict=\"unread\"} 2"));
        assert!(encoded.contains("ebpfsentinel_l7_edge_unread_total{reason=\"not_http1_tls\"} 2"));
        assert!(encoded.contains("ebpfsentinel_l7_edge_rst_rate_limited_total 1"));
    }

    #[test]
    fn gauge_set_appears_in_output() {
        let metrics = AgentMetrics::new();
        metrics.set_rules_loaded("firewall", 42);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_rules_loaded"));
        assert!(encoded.contains("component=\"firewall\""));
        assert!(encoded.contains("42"));
    }

    #[test]
    fn the_capability_gauge_carries_exactly_the_catalogue() {
        use crate::ebpf::capabilities::CATALOGUE;
        use crate::ebpf::capability_report::{Evidence, build};
        let metrics = AgentMetrics::new();
        let report = build(Some("6.18.12+deb13-amd64".into()), true, None, &|id| {
            (id == "bpf_lsm").then_some(Evidence::Lsm {
                active: true,
                built: Some(true),
                read: true,
            })
        });
        metrics.set_kernel_capabilities(&report);
        let encoded = metrics.encode();
        let mut labels: Vec<&str> = encoded
            .lines()
            .filter(|l| l.starts_with("ebpfsentinel_kernel_capability_active{"))
            .filter_map(|l| l.split('"').nth(1))
            .collect();
        labels.sort_unstable();
        let mut catalogue: Vec<&str> = CATALOGUE.iter().map(|c| c.id).collect();
        catalogue.sort_unstable();
        assert_eq!(labels, catalogue);
        assert!(
            encoded.contains("ebpfsentinel_kernel_capability_active{capability=\"bpf_lsm\"} 1")
        );
        assert!(
            encoded
                .contains("ebpfsentinel_kernel_capability_active{capability=\"write_refusal\"} 0")
        );
    }

    #[test]
    fn ebpf_program_status_loaded() {
        let metrics = AgentMetrics::new();
        metrics.set_ebpf_program_status("xdp_firewall", true);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_ebpf_program_status"));
        // The caller passes the symbol it loaded the program by and the label
        // carries the artefact name, which is the one the ops endpoint, the
        // documentation and the fleet API all use for the same program.
        assert!(encoded.contains("program=\"xdp-firewall\""));
        assert!(!encoded.contains("program=\"xdp_firewall\""));
    }

    #[test]
    fn a_program_the_configuration_leaves_off_has_no_series() {
        // The whole point of the split: zero means this build asked the kernel
        // for the program and was refused, so a feature nobody turned on must
        // not read the same as one that is broken.
        let metrics = AgentMetrics::new();
        metrics.set_ebpf_program_status("xdp_firewall", true);
        metrics.clear_ebpf_program_status("tc_ids");

        let encoded = metrics.encode();
        assert!(encoded.contains("program=\"xdp-firewall\""));
        assert!(!encoded.contains("program=\"tc-ids\""));
    }

    #[test]
    fn a_program_turned_off_by_a_reload_stops_being_published() {
        // A reload that disables a loaded program leaves the series behind,
        // frozen at the last value it was given, which reads as a datapath
        // still running the thing that has just been detached.
        let metrics = AgentMetrics::new();
        metrics.set_ebpf_program_status("tc_qos", true);
        assert!(metrics.encode().contains("program=\"tc-qos\""));

        metrics.clear_ebpf_program_status("tc_qos");
        assert!(!metrics.encode().contains("program=\"tc-qos\""));
    }

    #[test]
    fn a_build_that_never_looked_exports_no_blocked_count_at_all() {
        // Zero blocked is a datapath with nothing wrong, so it must not be what
        // a build with no eBPF at all reports by simply existing.
        let metrics = AgentMetrics::new();

        assert!(!metrics.encode().contains("ebpf_attach_blocked"));
    }

    #[test]
    fn attach_blocked_counts_programs_that_loaded_and_attached_nowhere() {
        let metrics = AgentMetrics::new();
        metrics.set_ebpf_attach_blocked(2);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_ebpf_attach_blocked{} 2"));
    }

    #[test]
    fn exactly_one_xdp_mode_is_in_force_for_an_interface() {
        let metrics = AgentMetrics::new();
        metrics.set_xdp_attach_mode("eth0", "generic");

        let encoded = metrics.encode();
        assert!(encoded.contains("interface=\"eth0\",mode=\"generic\"} 1"));
        assert!(encoded.contains("interface=\"eth0\",mode=\"native\"} 0"));
    }

    #[test]
    fn a_mode_that_stopped_being_true_is_taken_down_rather_than_left_standing() {
        // An interface that fell back from native to generic must not go on
        // reporting native: two modes at one would be read as two attachments.
        let metrics = AgentMetrics::new();
        metrics.set_xdp_attach_mode("eth0", "native");
        metrics.set_xdp_attach_mode("eth0", "generic");

        let encoded = metrics.encode();
        assert!(encoded.contains("interface=\"eth0\",mode=\"native\"} 0"));
        assert!(encoded.contains("interface=\"eth0\",mode=\"generic\"} 1"));
    }

    #[test]
    fn an_interface_carrying_nothing_reports_no_mode_at_all() {
        let metrics = AgentMetrics::new();
        metrics.set_xdp_attach_mode("eth0", "native");
        metrics.clear_xdp_attach_mode("eth0");

        let encoded = metrics.encode();
        for mode in XDP_ATTACH_MODES {
            assert!(encoded.contains(&format!("mode=\"{mode}\"}} 0")));
        }
    }

    #[test]
    fn histogram_observe_appears_in_output() {
        let metrics = AgentMetrics::new();
        metrics.observe_processing_duration("xdp_firewall", 0.000_050); // 50μs

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_packet_processing_duration_seconds"));
        assert!(encoded.contains("program=\"xdp_firewall\""));
    }

    #[test]
    fn events_dropped_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_event_dropped("channel_full");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_events_dropped"));
        assert!(encoded.contains("reason=\"channel_full\""));
    }

    #[test]
    fn worker_metrics() {
        let metrics = AgentMetrics::new();
        metrics.record_worker_event(0);
        metrics.record_worker_event(0);
        metrics.record_worker_event(1);
        metrics.observe_worker_duration(0, 0.000_042);
        metrics.observe_worker_duration(1, 0.000_078);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_worker_events"));
        assert!(encoded.contains("worker_id=\"0\""));
        assert!(encoded.contains("worker_id=\"1\""));
        assert!(encoded.contains("ebpfsentinel_worker_processing_duration_seconds"));
    }

    #[test]
    fn metrics_port_trait_impl() {
        // Verify AgentMetrics implements MetricsPort via trait object
        let metrics = AgentMetrics::new();
        let port: &dyn MetricsPort = &metrics;
        port.record_packet("lo", "pass");
        port.set_rules_loaded("firewall", 5);
        port.set_ebpf_program_status("xdp_firewall", true);
        port.record_event_dropped("parse_error");
        port.observe_processing_duration("xdp_firewall", 0.001);
        port.record_config_reload("firewall", "success");
        port.record_alert("ids", "high", "T1071");
        port.record_alert_dropped("dedup");
        port.record_circuit_state("webhook", 0);
        port.set_ips_blacklist_size(5);
        port.record_ips_block();
        port.record_alert_by_rule("ids", "ids-001");
        port.record_false_positive("ids", "ids-001");
        port.set_memory_usage_bytes(1024 * 1024);
        port.set_cpu_usage_percent(25.5);

        // Every call through the trait object lands on the series the agent
        // serves, with the labels and the value it was given.
        let encoded = metrics.encode();
        let has = |name: &str, labels: &[&str], value: &str| {
            encoded.lines().any(|line| {
                line.starts_with(name)
                    && line[name.len()..].starts_with(['{', ' '])
                    && labels.iter().all(|l| line.contains(l))
                    && line.ends_with(&format!(" {value}"))
            })
        };
        let expected: [(&str, &[&str], &str); 14] = [
            (
                "ebpfsentinel_packets_total",
                &["interface=\"lo\"", "action=\"pass\""],
                "1",
            ),
            (
                "ebpfsentinel_rules_loaded",
                &["component=\"firewall\""],
                "5",
            ),
            ("ebpfsentinel_ebpf_program_status", &[], "1"),
            (
                "ebpfsentinel_events_dropped_total",
                &["reason=\"parse_error\""],
                "1",
            ),
            (
                "ebpfsentinel_rules_reloads_total",
                &["component=\"firewall\"", "result=\"success\""],
                "1",
            ),
            (
                "ebpfsentinel_alerts_total",
                &[
                    "component=\"ids\"",
                    "severity=\"high\"",
                    "technique_id=\"T1071\"",
                ],
                "1",
            ),
            (
                "ebpfsentinel_alerts_dropped_total",
                &["reason=\"dedup\""],
                "1",
            ),
            (
                "ebpfsentinel_alert_sender_circuit_state",
                &["destination=\"webhook\""],
                "0",
            ),
            ("ebpfsentinel_ips_blacklist_size", &[], "5"),
            ("ebpfsentinel_ips_blocks_total", &[], "1"),
            (
                "ebpfsentinel_alerts_by_rule_total",
                &["component=\"ids\"", "rule_id=\"ids-001\""],
                "1",
            ),
            (
                "ebpfsentinel_false_positives_total",
                &["component=\"ids\"", "rule_id=\"ids-001\""],
                "1",
            ),
            ("ebpfsentinel_memory_usage_bytes", &[], "1048576"),
            ("ebpfsentinel_cpu_usage_percent", &[], "25.5"),
        ];
        for (name, labels, value) in expected {
            assert!(
                has(name, labels, value),
                "no {name} {labels:?} = {value} in:\n{encoded}"
            );
        }
        // The duration went to its histogram: one observation.
        assert!(
            encoded.lines().any(|l| l
                .starts_with("ebpfsentinel_packet_processing_duration_seconds_count")
                && l.ends_with(" 1")),
            "no processing duration observation in:\n{encoded}"
        );
    }

    #[test]
    fn the_auto_response_call_site_moves_a_series_per_policy() {
        let metrics = AgentMetrics::new();
        let port: &dyn MetricsPort = &metrics;
        port.record_auto_response("block-critical");
        port.record_auto_response("block-critical");
        port.record_auto_response("throttle-high");

        let encoded = metrics.encode();
        assert!(
            encoded.contains("ebpfsentinel_auto_responses_total{policy=\"block-critical\"} 2"),
            "{encoded}"
        );
        assert!(
            encoded.contains("ebpfsentinel_auto_responses_total{policy=\"throttle-high\"} 1"),
            "{encoded}"
        );
    }

    #[test]
    fn the_encrypted_dns_call_site_moves_a_series_per_protocol_and_resolver() {
        let metrics = AgentMetrics::new();
        let port: &dyn MetricsPort = &metrics;
        port.record_encrypted_dns("dot", "dns.google");
        port.record_encrypted_dns("dot", "dns.google");
        port.record_encrypted_dns("doh", "cloudflare-dns.com");

        let encoded = metrics.encode();
        assert!(
            encoded.contains(
                "ebpfsentinel_encrypted_dns_detections_total{protocol=\"dot\",resolver=\"dns.google\"} 2"
            ),
            "{encoded}"
        );
        assert!(
            encoded.contains(
                "ebpfsentinel_encrypted_dns_detections_total{protocol=\"doh\",resolver=\"cloudflare-dns.com\"} 1"
            ),
            "{encoded}"
        );
    }

    #[test]
    fn a_resolver_past_the_cap_folds_onto_one_series() {
        // The SNI a DoT client sends is the resolver label, so a peer that
        // varies it must not be able to add a series per connection.
        let metrics = AgentMetrics::new();
        let port: &dyn MetricsPort = &metrics;
        for i in 0..ENCRYPTED_DNS_RESOLVER_CAP {
            port.record_encrypted_dns("dot", &format!("resolver-{i}.example"));
        }
        for i in 0..1_000 {
            port.record_encrypted_dns("dot", &format!("flood-{i}.example"));
        }

        let encoded = metrics.encode();
        let series = encoded
            .lines()
            .filter(|line| line.starts_with("ebpfsentinel_encrypted_dns_detections_total{"))
            .count();
        assert_eq!(
            series,
            ENCRYPTED_DNS_RESOLVER_CAP + 1,
            "the cap plus one overflow series and nothing more: {encoded}"
        );
        assert!(
            encoded.contains(
                "ebpfsentinel_encrypted_dns_detections_total{protocol=\"dot\",resolver=\"other\"} 1000"
            ),
            "{encoded}"
        );
        assert!(
            !encoded.contains("flood-0.example"),
            "a resolver past the cap must not reach the exposition: {encoded}"
        );
    }

    #[test]
    fn the_fingerprint_call_site_counts_without_naming_the_value() {
        // A JA4 is attacker-chosen, so the count moves and the value never
        // becomes a label.
        let metrics = AgentMetrics::new();
        let port: &dyn MetricsPort = &metrics;
        port.record_fingerprint_seen("t13d1516h2_8daaf6152771_02713d6af862");
        port.record_fingerprint_seen("t13d1517h2_8daaf6152771_e5627efa2ab1");

        let encoded = metrics.encode();
        assert!(
            encoded.contains("ebpfsentinel_fingerprints_seen_total 2"),
            "{encoded}"
        );
        assert!(
            !encoded.contains("t13d1516h2"),
            "the fingerprint value must not reach the exposition: {encoded}"
        );
    }

    #[test]
    fn alert_counter_increments() {
        let metrics = AgentMetrics::new();
        metrics.record_alert("ids", "high", "T1071");
        metrics.record_alert("ids", "critical", "T1041");

        let encoded = metrics.encode();
        // `ebpfsentinel_alerts` is a substring of four other series, so the
        // whole name and its labels are asserted instead.
        assert!(encoded.contains("# TYPE ebpfsentinel_alerts counter"));
        assert!(encoded.contains(
            "ebpfsentinel_alerts_total{component=\"ids\",severity=\"high\",technique_id=\"T1071\"} 1"
        ));
        assert!(encoded.contains(
            "ebpfsentinel_alerts_total{component=\"ids\",severity=\"critical\",technique_id=\"T1041\"} 1"
        ));
    }

    #[test]
    fn alert_dropped_counter_increments() {
        let metrics = AgentMetrics::new();
        metrics.record_alert_dropped("dedup");
        metrics.record_alert_dropped("throttle");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_alerts_dropped"));
        assert!(encoded.contains("reason=\"dedup\""));
        assert!(encoded.contains("reason=\"throttle\""));
    }

    #[test]
    fn alert_export_failure_counter_increments() {
        let metrics = AgentMetrics::new();
        metrics.record_alert_export_failed("otlp");

        let encoded = metrics.encode();
        assert!(
            encoded.contains("ebpfsentinel_alerts_export_failures_total{destination=\"otlp\"} 1")
        );
        // A failure is not an acceptance: the two series stay comparable only
        // while nothing writes both for one attempt.
        assert!(!encoded.contains("ebpfsentinel_alerts_exported_total{destination=\"otlp\"}"));
    }

    #[test]
    fn alert_exported_counter_increments() {
        let metrics = AgentMetrics::new();
        metrics.record_alert_exported("otlp");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_alerts_exported"));
        assert!(encoded.contains("destination=\"otlp\""));
        // It must NOT be recorded as a drop.
        assert!(!encoded.contains("reason=\"otlp_exported\""));
    }

    #[test]
    fn circuit_state_gauge() {
        let metrics = AgentMetrics::new();
        metrics.record_circuit_state("webhook-dest", 0);
        metrics.record_circuit_state("webhook-dest", 2);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_alert_sender_circuit_state"));
        assert!(encoded.contains("destination=\"webhook-dest\""));
    }

    #[test]
    fn ips_blacklist_size_gauge() {
        let metrics = AgentMetrics::new();
        metrics.set_ips_blacklist_size(42);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_ips_blacklist_size"));
        assert!(encoded.contains("42"));
    }

    #[test]
    fn ips_blocks_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_ips_block();
        metrics.record_ips_block();

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_ips_blocks"));
    }

    #[test]
    fn alerts_by_rule_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_alert_by_rule("ids", "ids-001");
        metrics.record_alert_by_rule("ids", "ids-001");
        metrics.record_alert_by_rule("dlp", "dlp-001");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_alerts_by_rule"));
        assert!(encoded.contains("rule_id=\"ids-001\""));
        assert!(encoded.contains("rule_id=\"dlp-001\""));
    }

    #[test]
    fn a_loaded_feed_reports_its_indicators_and_when_it_refreshed() {
        let metrics = AgentMetrics::new();
        metrics.record_threatintel_feed_loaded("blocklist", 1_200);

        let encoded = metrics.encode();
        assert!(
            encoded.contains("ebpfsentinel_threatintel_feed_indicators{feed=\"blocklist\"} 1200")
        );
        let stamp = encoded
            .lines()
            .find(|line| {
                line.starts_with("ebpfsentinel_threatintel_feed_last_refresh_timestamp_seconds{")
            })
            .and_then(|line| line.rsplit_once(' '))
            .and_then(|(_, value)| value.parse::<u64>().ok())
            .expect("a refresh time");
        // After the year the product was written, which is all a wall clock
        // can be held to.
        assert!(stamp > 1_700_000_000);
    }

    #[test]
    fn alerts_by_source_country_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_alert_source_country("KP");
        metrics.record_alert_source_country("KP");
        metrics.record_alert_source_country("unknown");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_alerts_by_source_country_total{country=\"KP\"} 2"));
        assert!(
            encoded.contains("ebpfsentinel_alerts_by_source_country_total{country=\"unknown\"} 1")
        );
    }

    #[test]
    fn false_positives_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_false_positive("ids", "ids-001");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_false_positives"));
        assert!(encoded.contains("rule_id=\"ids-001\""));
        assert!(encoded.contains("component=\"ids\""));
    }

    #[test]
    fn memory_usage_gauge() {
        let metrics = AgentMetrics::new();
        metrics.set_memory_usage_bytes(1_048_576);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_memory_usage_bytes"));
        assert!(encoded.contains("1048576"));
    }

    #[test]
    fn cpu_usage_gauge() {
        let metrics = AgentMetrics::new();
        metrics.set_cpu_usage_percent(42.5);

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_cpu_usage_percent"));
    }

    #[test]
    fn round_trip_samples_encode_as_cumulative_buckets_in_seconds() {
        let metrics = AgentMetrics::new();
        let mut buckets = [0; RTT_BUCKETS];
        buckets[0] = 2; // below 64 us
        buckets[4] = 1; // below 1024 us
        buckets[RTT_BUCKETS - 1] = 1; // above the last bound
        let counts = TcpCounts {
            rtt: TcpRtt {
                buckets,
                sum_us: 2_000_100,
                count: 4,
            },
            ..TcpCounts::default()
        };
        metrics.record_tcp_edge("shop/api", "shop/db", "client", &counts);
        metrics.record_tcp_edge("shop/api", "shop/db", "client", &counts);

        let encoded = metrics.encode();
        let edge = "service=\"shop/api\",peer=\"shop/db\",role=\"client\"";
        for line in [
            format!("ebpfsentinel_tcp_rtt_seconds_count{{{edge}}} 8"),
            format!("ebpfsentinel_tcp_rtt_seconds_sum{{{edge}}} 4.0002"),
            format!("ebpfsentinel_tcp_rtt_seconds_bucket{{le=\"0.000064\",{edge}}} 4"),
            format!("ebpfsentinel_tcp_rtt_seconds_bucket{{le=\"0.001024\",{edge}}} 6"),
            format!("ebpfsentinel_tcp_rtt_seconds_bucket{{le=\"+Inf\",{edge}}} 8"),
        ] {
            assert!(
                encoded.lines().any(|l| l == line),
                "{line} missing from\n{encoded}"
            );
        }
    }

    #[test]
    fn timed_writes_encode_one_histogram_per_stage_reached() {
        let metrics = AgentMetrics::new();
        let mut buckets = [0; RTT_BUCKETS];
        buckets[0] = 3;
        let scheduled = TcpRtt {
            buckets,
            sum_us: 30,
            count: 3,
        };
        let mut buckets = [0; RTT_BUCKETS];
        buckets[6] = 1;
        let acked = TcpRtt {
            buckets,
            sum_us: 3_000,
            count: 1,
        };
        let counts = TcpCounts {
            send: TcpSendLatency {
                scheduled,
                acked,
                ..TcpSendLatency::default()
            },
            ..TcpCounts::default()
        };
        metrics.record_tcp_edge("shop/api", "shop/db", "client", &counts);

        let encoded = metrics.encode();
        let edge = "service=\"shop/api\",peer=\"shop/db\",role=\"client\"";
        for line in [
            format!("ebpfsentinel_tcp_send_latency_seconds_count{{{edge},stage=\"scheduled\"}} 3"),
            format!("ebpfsentinel_tcp_send_latency_seconds_sum{{{edge},stage=\"acked\"}} 0.003"),
        ] {
            assert!(
                encoded.lines().any(|l| l == line),
                "{line} missing from\n{encoded}"
            );
        }
        // A stage no write reached writes no series.
        assert!(!encoded.contains("stage=\"sent\""));
        assert!(!encoded.contains("ebpfsentinel_tcp_rtt_seconds_count"));
    }

    #[test]
    fn an_edge_without_round_trip_samples_writes_no_histogram() {
        let metrics = AgentMetrics::new();
        metrics.record_tcp_edge(
            "shop/api",
            "shop/db",
            "client",
            &TcpCounts {
                opened: 1,
                ..TcpCounts::default()
            },
        );
        assert!(
            !metrics
                .encode()
                .contains("ebpfsentinel_tcp_rtt_seconds_count")
        );
    }

    #[test]
    fn config_reload_counter() {
        let metrics = AgentMetrics::new();
        metrics.record_config_reload("firewall", "success");
        metrics.record_config_reload("firewall", "failure");

        let encoded = metrics.encode();
        assert!(encoded.contains("ebpfsentinel_rules_reloads"));
        assert!(encoded.contains("component=\"firewall\""));
        assert!(encoded.contains("result=\"success\""));
        assert!(encoded.contains("result=\"failure\""));
    }

    #[test]
    fn l7_request_counts_every_outcome_and_times_only_the_answered() {
        let metrics = AgentMetrics::new();
        metrics.record_l7_request("shop/api", "server", "http", "ok", Some(0.003));
        metrics.record_l7_request("shop/api", "server", "http", "unanswered", None);

        let encoded = metrics.encode();
        assert!(encoded.contains(
            "ebpfsentinel_l7_requests_total{service=\"shop/api\",role=\"server\",protocol=\"http\",outcome=\"unanswered\"} 1"
        ));
        assert!(encoded.contains(
            "ebpfsentinel_l7_request_duration_seconds_count{service=\"shop/api\",role=\"server\",protocol=\"http\"} 1"
        ));
        assert!(encoded.contains("le=\"0.005\""));
    }

    #[test]
    fn tls_handshakes_are_exported_by_link_and_group() {
        let metrics = AgentMetrics::new();
        crate::tls::record(
            "metrics-test-link",
            tokio_rustls::rustls::NamedGroup::X25519MLKEM768,
        );
        let encoded = metrics.encode();
        assert!(
            encoded.contains(
                "ebpfsentinel_tls_handshakes_total{link=\"metrics-test-link\",group=\"X25519MLKEM768\"} 1"
            ),
            "{encoded}"
        );
    }

    /// Every metric this registry holds, as the name it is registered under
    /// and the metric type it encodes as.
    ///
    /// The series an operator queries is derived from the pair rather than
    /// written here: the `ebpfsentinel_` prefix in front, and the `_total`
    /// suffix the text encoder appends to every counter and to nothing else.
    /// Deriving it is the whole point - a counter registered under a name
    /// that already ends in `_total` is exported as `_total_total`, which is
    /// a series no dashboard, alert rule or runbook naming the intended one
    /// will ever match.
    ///
    /// Adding, renaming or removing a metric means editing this list, and
    /// that is deliberate: the edit is where somebody notices that a query
    /// written against the old name has just stopped returning anything.
    const REGISTERED_METRICS: &[(&str, &str)] = &[
        ("alert_sender_circuit_state", "gauge"),
        ("alerts", "counter"),
        ("alerts_by_rule", "counter"),
        ("alerts_by_source_country", "counter"),
        ("alerts_dropped", "counter"),
        ("alerts_export_failures", "counter"),
        ("alerts_exported", "counter"),
        ("alerts_grpc_missed", "counter"),
        ("alerts_sse_subscribers", "gauge"),
        ("audit_events", "counter"),
        ("audit_failures", "counter"),
        ("auto_responses", "counter"),
        ("bpf_token_used", "gauge"),
        ("config_overlay_entries", "gauge"),
        ("kernel_capability_active", "gauge"),
        ("tls_handshakes", "counter"),
        ("cgroup_shaping_achieved_bps", "gauge"),
        ("cgroup_shaping_bytes", "counter"),
        ("cgroup_shaping_dropped_horizon", "counter"),
        ("container_resolver_cache_hits", "counter"),
        ("container_resolver_cache_misses", "counter"),
        ("container_resolver_errors", "counter"),
        ("conntrack_active", "gauge"),
        ("cpu_usage_percent", "gauge"),
        ("ddos_attacks_active", "gauge"),
        ("ddos_attacks_detected", "counter"),
        ("ddos_mitigations", "counter"),
        ("dlp_matches", "counter"),
        ("dlp_scan_duration_seconds", "histogram"),
        ("dlp_scans", "counter"),
        ("dns_allowlist_queries", "counter"),
        ("dns_blocked_domains", "counter"),
        ("dns_cache_entries", "gauge"),
        ("dns_cache_evictions", "counter"),
        ("dns_cache_hits", "counter"),
        ("dns_injected_ips", "gauge"),
        ("domain_auto_blocked", "counter"),
        ("domain_reputation_high_risk", "gauge"),
        ("ebpf_attach_blocked", "gauge"),
        ("ebpf_frozen_maps", "gauge"),
        ("ebpf_link_handover_fallbacks", "gauge"),
        ("ebpf_link_handovers", "gauge"),
        ("ebpf_map_freeze_refusals", "gauge"),
        ("ebpf_map_fill_permille", "gauge"),
        ("ebpf_program_status", "gauge"),
        ("ebpf_verifier_rejections", "gauge"),
        ("encrypted_dns_detections", "counter"),
        ("events_dropped", "counter"),
        ("false_positives", "counter"),
        ("file_baselines", "gauge"),
        ("file_baselines_refused", "counter"),
        ("file_change_overflows", "counter"),
        ("file_changes", "counter"),
        ("file_drifts", "counter"),
        ("file_watch_filesystems", "gauge"),
        ("file_watch_filesystems_refused", "gauge"),
        ("fingerprints_seen", "counter"),
        ("flow_export_failures", "counter"),
        ("flows_dropped", "counter"),
        ("flows_exported", "counter"),
        ("geoip_lookups", "counter"),
        ("host_refusals", "counter"),
        ("ids_ct_dying", "counter"),
        ("ids_domain_matches", "counter"),
        ("ips_blacklist_size", "gauge"),
        ("ips_blocks", "counter"),
        ("kernel_drops", "counter"),
        ("kernel_drops_uncounted", "counter"),
        ("lb_backends_healthy", "gauge"),
        ("lb_vip_arp_replies", "gauge"),
        ("lb_vip_bgp_session_established", "gauge"),
        ("lb_vip_speaker", "gauge"),
        ("lb_vip_takeovers", "counter"),
        ("l7_request_duration_seconds", "histogram"),
        ("l7_requests", "counter"),
        ("l7_port_promise", "counter"),
        ("l7_port_promise_uncounted", "counter"),
        ("l7_flow_refusals", "counter"),
        ("l7_http2_unread", "counter"),
        ("l7_edge_verdicts", "counter"),
        ("l7_edge_unread", "counter"),
        ("l7_edge_rst_rate_limited", "counter"),
        ("learning_edges", "gauge"),
        ("learning_observations", "counter"),
        ("link_attach_gap_seconds", "histogram"),
        ("link_attach_unguarded_packets", "counter"),
        ("link_inspected_twice_seconds", "histogram"),
        ("memory_usage_bytes", "gauge"),
        ("open_fds", "gauge"),
        ("packet_processing_duration_seconds", "histogram"),
        ("packets", "counter"),
        ("pcap_sockets_in_use", "gauge"),
        ("pcap_sockets_pooled", "gauge"),
        ("ringbuf_events", "counter"),
        ("ringbuf_events_dropped", "counter"),
        ("ringbuf_drains", "counter"),
        ("ringbuf_latency_seconds", "histogram"),
        ("routing_failovers", "counter"),
        ("routing_gateway_status", "gauge"),
        ("routing_gateways", "gauge"),
        ("rules_loaded", "gauge"),
        ("rules_reloads", "counter"),
        ("tcp_connections", "counter"),
        ("tcp_health_uncounted", "counter"),
        ("tcp_resets", "counter"),
        ("tcp_retransmits", "counter"),
        ("tcp_rtt_seconds", "histogram"),
        ("tcp_send_latency_seconds", "histogram"),
        ("thread_count", "gauge"),
        ("threatintel_feed_indicators", "gauge"),
        ("threatintel_feed_last_refresh_timestamp_seconds", "gauge"),
        ("threatintel_matches", "counter"),
        ("threatintel_reload_duration_seconds", "histogram"),
        ("threatintel_reload_indicators", "gauge"),
        ("worker_events", "counter"),
        ("worker_processing_duration_seconds", "histogram"),
        ("workload_denials", "counter"),
        ("xdp_attach_mode", "gauge"),
        ("zone_interfaces", "gauge"),
        ("zone_packets", "counter"),
        ("zone_policies", "gauge"),
    ];

    /// The family name the `# TYPE` line carries: the prefix and nothing
    /// else, whatever the kind.
    fn family_name(registered: &str) -> String {
        format!("ebpfsentinel_{registered}")
    }

    /// The series name a query has to name, which is the family name plus the
    /// `_total` suffix the text encoder appends to a counter sample and to
    /// nothing else.
    fn queried_name(registered: &str, kind: &str) -> String {
        if kind == "counter" {
            format!("ebpfsentinel_{registered}_total")
        } else {
            format!("ebpfsentinel_{registered}")
        }
    }

    /// `# TYPE <name> <kind>` lines of an exposition, in encounter order.
    fn type_lines(encoded: &str) -> Vec<(String, String)> {
        encoded
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .filter_map(|rest| rest.split_once(' '))
            .map(|(name, kind)| (name.to_string(), kind.to_string()))
            .collect()
    }

    /// A registry with one child in every labelled family.
    ///
    /// A `Family` with no children is silent, so an empty registry exposes
    /// only the metrics that are not families and a name check over it would
    /// cover half the surface. Fields are touched directly rather than
    /// through the recording methods on purpose: what is being checked here
    /// is the name a metric is exported under, not whether the pipeline
    /// reaches it.
    fn populated_registry() -> AgentMetrics {
        let m = AgentMetrics::new();
        populate_datapath_counter_families(&m);
        populate_detection_counter_families(&m);
        populate_gauge_families(&m);
        populate_histograms(&m);
        m
    }

    /// One child in every labelled counter family on the packet path.
    fn populate_datapath_counter_families(m: &AgentMetrics) {
        m.packets_total
            .get_or_create(&PacketLabels {
                interface: "eth0".into(),
                action: "pass".into(),
            })
            .inc();
        m.events_dropped_total
            .get_or_create(&ReasonLabels {
                reason: "backpressure".into(),
            })
            .inc();
        m.rules_reloads_total
            .get_or_create(&ReloadLabels {
                component: "firewall".into(),
                result: "success".into(),
            })
            .inc();
        m.zone_packets_total
            .get_or_create(&ZonePacketLabels {
                zone: "wan".into(),
                action: "pass".into(),
            })
            .inc();
        m.geoip_lookups_total
            .get_or_create(&GeoLookupLabels {
                result: "hit".into(),
            })
            .inc();
        m.lb_vip_takeovers_total
            .get_or_create(&VipLabels {
                vip: "web-vip".into(),
            })
            .inc();
        m.worker_events_total
            .get_or_create(&WorkerLabels {
                worker_id: "0".into(),
            })
            .inc();
        m.ringbuf_events_total
            .get_or_create(&RingBufLabels {
                source: "tc-ids".into(),
            })
            .inc();
        m.ringbuf_events_dropped_total
            .get_or_create(&RingBufDropLabels {
                source: "tc-ids".into(),
                reason: "parse".into(),
            })
            .inc();
        m.ringbuf_drains_total
            .get_or_create(&RingBufDrainLabels {
                source: "tc-ids".into(),
                trigger: "wakeup".into(),
            })
            .inc();
    }

    /// One child in every labelled counter family that counts a
    /// detection or its delivery.
    fn populate_detection_counter_families(m: &AgentMetrics) {
        m.dns_allowlist_queries_total
            .get_or_create(&DnsAllowListLabels {
                container: "web".into(),
                verdict: "refused".into(),
            })
            .inc();
        m.alerts_total
            .get_or_create(&AlertLabels {
                component: "ids".into(),
                severity: "high".into(),
                technique_id: "T1071".into(),
            })
            .inc();
        m.alerts_by_source_country_total
            .get_or_create(&CountryLabels {
                country: "KP".into(),
            })
            .inc();
        m.alerts_dropped_total
            .get_or_create(&ReasonLabels {
                reason: "dedup".into(),
            })
            .inc();
        m.alerts_exported_total
            .get_or_create(&DestinationLabels {
                destination: "webhook".into(),
            })
            .inc();
        m.alerts_export_failures_total
            .get_or_create(&DestinationLabels {
                destination: "webhook".into(),
            })
            .inc();
        m.threatintel_matches_total
            .get_or_create(&FeedLabels {
                feed: "abuse-ch".into(),
            })
            .inc();
        m.record_threatintel_feed_loaded("abuse-ch", 10);
        m.observe_threatintel_reload(0.25, 10);
        m.alerts_by_rule_total
            .get_or_create(&RuleLabels {
                component: "ids".into(),
                rule_id: "ids-001".into(),
            })
            .inc();
        m.false_positives_total
            .get_or_create(&RuleLabels {
                component: "ids".into(),
                rule_id: "ids-001".into(),
            })
            .inc();
        m.ids_domain_matches_total
            .get_or_create(&RuleIdLabels {
                rule_id: "ids-002".into(),
            })
            .inc();
        m.dlp_matches_total
            .get_or_create(&RuleIdLabels {
                rule_id: "dlp-001".into(),
            })
            .inc();
        m.record_workload_denials("workload-001", true, 1);
        m.record_host_refusal("no-chroot", "would_have");
        m.record_cgroup_shaping("batch", 1_500, 1);
        m.set_cgroup_shaping_achieved("batch", 8_000_000);
        m.set_learning_edges(3);
        m.record_learning_observation("new_edge");
        m.record_flows_exported("ipfix-udp-127.0.0.1:4739", 1);
        m.record_flow_export_failure("ipfix-udp-127.0.0.1:4739", "transport");
        m.record_flows_dropped("queue_full", 1);
        m.ddos_attacks_detected_total
            .get_or_create(&AttackTypeLabels {
                attack_type: "syn_flood".into(),
            })
            .inc();
        m.ddos_mitigations_total
            .get_or_create(&AttackTypeLabels {
                attack_type: "syn_flood".into(),
            })
            .inc();
        m.auto_responses_total
            .get_or_create(&PolicyLabels {
                policy: "block-critical".into(),
            })
            .inc();
        m.encrypted_dns_detections_total
            .get_or_create(&EncryptedDnsLabels {
                protocol: "dot".into(),
                resolver: "dns.google".into(),
            })
            .inc();
    }

    /// One child in every labelled gauge family.
    fn populate_gauge_families(m: &AgentMetrics) {
        m.rules_loaded
            .get_or_create(&ComponentLabels {
                component: "firewall".into(),
            })
            .set(1);
        m.ebpf_program_status
            .get_or_create(&ProgramLabels {
                program: "xdp-firewall".into(),
            })
            .set(1);
        m.ebpf_attach_blocked.get_or_create(&Vec::new()).set(0);
        m.ebpf_verifier_rejections.get_or_create(&Vec::new()).set(0);
        m.ebpf_link_handovers.get_or_create(&Vec::new()).set(0);
        m.ebpf_link_handover_fallbacks
            .get_or_create(&Vec::new())
            .set(0);
        m.ebpf_frozen_maps.get_or_create(&Vec::new()).set(0);
        m.ebpf_map_freeze_refusals.get_or_create(&Vec::new()).set(0);
        m.ebpf_map_fill_permille
            .get_or_create(&MapLabels {
                map: "IDS_PATTERNS".into(),
            })
            .set(0);
        m.xdp_attach_mode
            .get_or_create(&XdpModeLabels {
                interface: "eth0".into(),
                mode: "native".into(),
            })
            .set(1);
        m.zone_interfaces
            .get_or_create(&ZoneLabels { zone: "wan".into() })
            .set(1);
        m.zone_policies
            .get_or_create(&ZoneLabels { zone: "wan".into() })
            .set(1);
        m.config_overlay_entries
            .get_or_create(&OverlaySectionLabels {
                section: "qos.pipes".into(),
            })
            .set(1);
        m.alert_sender_circuit_state
            .get_or_create(&DestinationLabels {
                destination: "webhook".into(),
            })
            .set(0);
        m.routing_gateway_status
            .get_or_create(&GatewayLabels {
                gateway: "gw0".into(),
            })
            .set(1);
        m.lb_backends_healthy
            .get_or_create(&ServiceLabels {
                service: "web".into(),
            })
            .set(2);
        m.lb_vip_arp_replies
            .get_or_create(&VipLabels {
                vip: "web-vip".into(),
            })
            .set(3);
        m.lb_vip_bgp_session_established
            .get_or_create(&BgpPeerLabels {
                peer: "tor1".into(),
            })
            .set(1);
        m.link_attach_unguarded_packets_total
            .get_or_create(&LinkKindLabels {
                kind: "veth".into(),
            })
            .inc_by(4);
    }

    /// One observation in every histogram, family or not: a histogram is
    /// sampled as `_bucket`, `_sum` and `_count`, and an unobserved family
    /// emits none of them.
    fn populate_histograms(m: &AgentMetrics) {
        m.packet_processing_duration
            .get_or_create(&ProgramLabels {
                program: "xdp-firewall".into(),
            })
            .observe(0.000_01);
        m.worker_processing_duration
            .get_or_create(&WorkerLabels {
                worker_id: "0".into(),
            })
            .observe(0.000_01);
        m.ringbuf_latency_seconds
            .get_or_create(&RingBufLabels {
                source: "tc-ids".into(),
            })
            .observe(0.000_01);
        m.record_l7_request("shop/api", "server", "http", "ok", Some(0.001));
        m.record_kernel_drops("NO_SOCKET", "eth0", 1);
        m.record_tcp_edge(
            "shop/api",
            "off_node",
            "server",
            &TcpCounts {
                retransmits: 1,
                resets_sent: 1,
                opened: 1,
                rtt: TcpRtt {
                    buckets: {
                        let mut b = [0; RTT_BUCKETS];
                        b[4] = 1;
                        b
                    },
                    sum_us: 700,
                    count: 1,
                },
                send: TcpSendLatency {
                    acked: TcpRtt {
                        buckets: {
                            let mut b = [0; RTT_BUCKETS];
                            b[4] = 1;
                            b
                        },
                        sum_us: 700,
                        count: 1,
                    },
                    ..TcpSendLatency::default()
                },
                ..TcpCounts::default()
            },
        );
        m.record_l7_port_promise(443, "mismatch");
        m.record_l7_flow_refusal("refused");
        m.record_l7_http2_unread("lost_bytes");
        m.record_l7_edge_stat("refused", 2);
        m.record_l7_edge_stat("unread_segmented", 1);
        m.record_l7_edge_stat("rst_rate_limited", 1);
        m.record_file_changes("written", 1);
        m.record_file_drifts("content", 1);
        m.dlp_scan_duration_seconds.observe(0.000_01);
        m.link_attach_gap_seconds
            .get_or_create(&LinkKindLabels {
                kind: "veth".into(),
            })
            .observe(0.12);
        m.link_inspected_twice_seconds
            .get_or_create(&LinkKindLabels {
                kind: "veth".into(),
            })
            .observe(3.0);
        m.kernel_capability_active
            .get_or_create(&CapabilityLabels {
                capability: "bpf_lsm".into(),
            })
            .set(1);
        // Read at scrape time from the process-wide handshake ledger, so the
        // series is on the wire only once some link has completed one.
        crate::tls::record(
            "populated-registry",
            tokio_rustls::rustls::NamedGroup::X25519,
        );
    }

    #[test]
    fn the_exposition_carries_exactly_the_series_the_list_names() {
        let encoded = populated_registry().encode();

        let mut on_the_wire = type_lines(&encoded);
        on_the_wire.sort();

        let mut expected: Vec<(String, String)> = REGISTERED_METRICS
            .iter()
            .map(|(name, kind)| (family_name(name), (*kind).to_string()))
            .collect();
        expected.sort();

        assert_eq!(
            on_the_wire, expected,
            "the exposition and the checked-in list disagree; a metric was added, renamed or removed without updating the list"
        );

        // The `# TYPE` line names the family; a query names the sample, which
        // for a counter carries the suffix the encoder appends. Both are
        // checked, because it is the second one an alert rule is written
        // against.
        for (name, kind) in REGISTERED_METRICS {
            let queried = queried_name(name, kind);
            // A histogram is sampled as `_bucket`, `_sum` and `_count` rather
            // than under the family name, so the count line stands for it.
            let sampled = if *kind == "histogram" {
                format!("{queried}_count")
            } else {
                queried.clone()
            };
            assert!(
                encoded.contains(&format!("\n{sampled}{{"))
                    || encoded.contains(&format!("\n{sampled} ")),
                "{sampled} is on no sample line of the exposition"
            );
        }
    }

    #[test]
    fn the_list_names_every_metric_the_registry_registers() {
        // Read off the source rather than off an exposition, because a family
        // nothing has written is silent and would slip past a wire check.
        let source = include_str!("metrics.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(before, _)| before);

        let mut registered: Vec<&str> = Vec::new();
        let mut lines = production.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "registry.register(" {
                continue;
            }
            let name = lines
                .next()
                .expect("a register call is followed by its name")
                .trim()
                .trim_end_matches(',')
                .trim_matches('"');
            registered.push(name);
        }
        registered.sort_unstable();

        let mut listed: Vec<&str> = REGISTERED_METRICS.iter().map(|(name, _)| *name).collect();
        listed.sort_unstable();

        assert_eq!(
            registered, listed,
            "the checked-in list and the registrations in this file disagree"
        );
    }

    /// Collect every `.rs` file under `dir`, recursively.
    fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            panic!(
                "the metrics reachability test cannot read {}",
                dir.display()
            );
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn every_registered_family_is_written_from_outside_this_file() {
        // Families read at scrape time from a ledger kept outside this file
        // rather than written through a method: the ledger's own tests are
        // what prove something writes it.
        const READ_AT_SCRAPE: &[&str] = &["tls_handshakes"];
        // Families written by a destination a binary built on these crates
        // registers through `AlertPipeline::with_extension_sender`: this
        // tree delivers by log and OTLP only, so nothing here opens a circuit.
        const WRITTEN_BY_AN_EXTENSION: &[&str] = &["alert_sender_circuit_state"];

        // A family nothing ever writes is silent on the wire, so a dashboard
        // panel or an alert rule naming it stays empty for ever and reads as
        // an estate with nothing happening rather than as a metric nobody
        // wired. The registrations, the methods that write them and the call
        // sites are all read off the sources, because a family with no child
        // encodes to nothing and cannot be caught on an exposition.
        let source = include_str!("metrics.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(before, _)| before);

        // Registration name -> the struct field it publishes.
        let mut fields: Vec<(&str, &str)> = Vec::new();
        let mut lines = production.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "registry.register(" {
                continue;
            }
            let name = lines
                .next()
                .expect("a register call is followed by its name")
                .trim()
                .trim_end_matches(',')
                .trim_matches('"');
            let _help = lines.next();
            let field = lines
                .next()
                .expect("a register call is followed by the field it publishes")
                .trim()
                .trim_end_matches(',')
                .trim_end_matches(".clone()");
            fields.push((name, field));
        }
        assert_eq!(
            fields.len(),
            REGISTERED_METRICS.len(),
            "a registration was read without the field it publishes"
        );

        // Field -> the methods of this file that write it.
        let mut writers: Vec<(&str, Vec<&str>)> =
            fields.iter().map(|(_, f)| (*f, Vec::new())).collect();
        let mut current: Option<&str> = None;
        for line in production.lines() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed
                .strip_prefix("pub fn ")
                .or_else(|| trimmed.strip_prefix("fn "))
                && let Some((name, _)) = rest.split_once('(')
            {
                current = Some(name);
            }
            let Some(method) = current else { continue };
            for (field, methods) in &mut writers {
                if line.contains(&format!("self.{field}")) && !methods.contains(&method) {
                    methods.push(method);
                }
            }
        }

        // Every call site the agent has, minus this file and minus test code,
        // because the port's own exerciser and this module's tests call every
        // method and would make an unwired family look reached.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for dir in [
            "src",
            "../agent/src",
            "../application/src",
            "../domain/src",
            "../infrastructure/src",
        ] {
            rust_sources(&root.join(dir), &mut files);
        }
        let here = root.join("src").join("metrics.rs");
        let corpus: String = files
            .iter()
            .filter(|path| **path != here)
            .map(|path| {
                let text = std::fs::read_to_string(path).expect("a listed source file is readable");
                text.split_once("#[cfg(test)]")
                    .map_or(text.clone(), |(before, _)| before.to_string())
            })
            .collect();

        let mut unreached: Vec<&str> = Vec::new();
        for (name, field) in fields
            .iter()
            .filter(|(n, _)| !READ_AT_SCRAPE.contains(n) && !WRITTEN_BY_AN_EXTENSION.contains(n))
        {
            let methods = writers
                .iter()
                .find(|(f, _)| f == field)
                .map_or_default(|(_, m)| m.as_slice());
            assert!(
                !methods.is_empty(),
                "{name} is registered but no method in this file writes {field}"
            );
            if !methods
                .iter()
                .any(|method| corpus.contains(&format!(".{method}(")))
            {
                unreached.push(name);
            }
        }

        assert!(
            unreached.is_empty(),
            "these families are registered and nothing outside this file ever writes them: {unreached:?}"
        );
    }

    #[test]
    fn no_registered_name_carries_a_suffix_the_encoder_owns() {
        for (name, kind) in REGISTERED_METRICS {
            assert!(
                !name.ends_with("_total"),
                "{name} is registered with the `_total` suffix the text encoder appends to counters; a counter becomes `_total_total` and anything else claims to be a counter"
            );

            let queried = queried_name(name, kind);
            assert_eq!(
                *kind == "counter",
                queried.ends_with("_total"),
                "{queried} carries `_total` and is a {kind}, which is not valid OpenMetrics"
            );
        }
    }
}
