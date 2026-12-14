// Focused sub-traits for recording Prometheus metrics, grouped by domain.
//
// All methods take `&self` because the underlying implementation uses
// atomic operations (interior mutability via `prometheus-client`).
//
// Default implementations are no-ops, allowing test mocks to implement
// only the sub-traits relevant to the service under test.

use domain::tcp_health::TcpCounts;

// ── Packet processing metrics ──────────────────────────────────────

pub trait PacketMetrics: Send + Sync {
    /// Record a processed packet with interface and action labels.
    fn record_packet(&self, _interface: &str, _action: &str) {}

    /// Add `count` to the processed-packet counter for an interface/action.
    ///
    /// Used by the kernel-metrics poll loop to mirror a cumulative eBPF
    /// counter: it reads the absolute per-CPU value, computes the delta
    /// since the previous poll, and adds only that delta - so the exposed
    /// counter tracks the real kernel counter rather than the poll cadence.
    fn record_packets_by(&self, _interface: &str, _action: &str, _count: u64) {}

    /// Observe a packet processing duration in seconds.
    fn observe_processing_duration(&self, _program: &str, _duration_seconds: f64) {}

    /// Add `count` packets the kernel dropped for `reason` on `interface`.
    ///
    /// Fed with the difference between two readings of the kernel's own
    /// counter, like `record_packets_by`.
    fn record_kernel_drops(&self, _reason: &str, _interface: &str, _count: u64) {}

    /// Add `count` drops the kernel saw but could not count under a reason
    /// and interface, because its pair map was full.
    fn record_kernel_drops_uncounted(&self, _count: u64) {}

    /// Add what one TCP edge counted since the last reading, under the
    /// service of its local end, the service of its peer and the local end's
    /// `role` (`client` or `server`).
    fn record_tcp_edge(&self, _service: &str, _peer: &str, _role: &str, _counts: &TcpCounts) {}

    /// Add `count` TCP events the kernel saw but could not count under an
    /// edge, because the edge map was full or the socket could not be read.
    fn record_tcp_health_uncounted(&self, _count: u64) {}

    /// Count one connection whose first payload was compared with the
    /// protocol its well-known `port` promises. `verdict` is `match`,
    /// `mismatch` or `unclassified`.
    fn record_l7_port_promise(&self, _port: u16, _verdict: &str) {}

    /// Count one connection left unjudged because the table of judged
    /// connections was full.
    fn record_l7_port_promise_uncounted(&self) {}

    /// Count one L7 `deny` or `reject` verdict by what became of it:
    /// `refused` when the connection went into the classifier's table of
    /// refused connections, `not_enforced` when it could not.
    fn record_l7_flow_refusal(&self, _outcome: &str) {}

    /// Count one cleartext HTTP/2 connection the L7 reader stopped reading,
    /// by reason: `lost_bytes`, `hpack`, `too_large`, `bad_frame`, or
    /// `evicted` when the table of connections was full.
    fn record_l7_http2_unread(&self, _reason: &str) {}

    /// Add `delta` to what the classifier decided on requests' first
    /// segments, by the label of its counter slot: a verdict (`refused`,
    /// `allowed`, `logged`, `unmatched`, `unread`), a reason a request went
    /// unread (`unread_` and the reason), or `rst_rate_limited`.
    fn record_l7_edge_stat(&self, _slot: &str, _delta: u64) {}

    /// Record one L7 request that finished, against the service it is
    /// counted under and the side of the connection that service was on.
    ///
    /// `outcome` is `ok`, `error` or `unanswered`; `duration_seconds` is
    /// absent for an unanswered request, which has no duration to observe.
    fn record_l7_request(
        &self,
        _service: &str,
        _role: &str,
        _protocol: &str,
        _outcome: &str,
        _duration_seconds: Option<f64>,
    ) {
    }

    /// Add what the cgroups under one shaping rule sent, and what the
    /// shaper dropped for them past the horizon, since the last reading.
    fn record_cgroup_shaping(&self, _rule_id: &str, _bytes: u64, _dropped_horizon: u64) {}

    /// Set the rate the cgroups under one shaping rule achieved over the
    /// last reading, in bits per second.
    fn set_cgroup_shaping_achieved(&self, _rule_id: &str, _bps: u64) {}
}

// ── Firewall / eBPF program metrics ────────────────────────────────

pub trait FirewallMetrics: Send + Sync {
    /// Set the number of active rules for a given component.
    fn set_rules_loaded(&self, _component: &str, _count: u64) {}

    /// Set the load status of a program this configuration asks for.
    ///
    /// Only ever called for a program the agent asked the kernel to load, so
    /// one means loaded and zero means the load was refused. A program the
    /// configuration leaves off is not a zero here: it publishes no series at
    /// all, through `clear_ebpf_program_status`, because a zero that could mean
    /// either "broken" or "deliberately off" cannot be alerted on without
    /// knowing the configuration that produced it - and whoever reads the
    /// metric does not have it.
    fn set_ebpf_program_status(&self, _program: &str, _loaded: bool) {}

    /// Forget the load status of a program this configuration does not ask for.
    ///
    /// Called where a feature is off at startup and where one is turned off by
    /// a reload, so a series left behind by a program that used to be loaded
    /// goes rather than freezing at its last value.
    fn clear_ebpf_program_status(&self, _program: &str) {}

    /// Set how many programs loaded but could not be attached.
    ///
    /// Distinct from the load status beside it: a program that loaded and was
    /// then refused an attachment is running nowhere, and the load gauge says
    /// it is fine. Zero here is a measurement, so a build that cannot look must
    /// not call this at all rather than call it with nothing.
    fn set_ebpf_attach_blocked(&self, _count: u64) {}

    /// Set the XDP mode an interface's program is actually running in.
    ///
    /// The requested mode is configuration; this is what the kernel granted,
    /// which is a different fact whenever a driver refused native and the
    /// attach fell back. `mode` is one of `native`, `generic`, `offloaded`,
    /// `multiple` or `unknown`, and every other mode for that interface is
    /// cleared, so exactly one series carries one at a time.
    fn set_xdp_attach_mode(&self, _interface: &str, _mode: &str) {}

    /// Forget every XDP mode recorded for an interface.
    ///
    /// An interface carrying no XDP program at all has no mode, which is not
    /// the same answer as a mode nobody recognises: leaving the last known one
    /// standing would report an attachment that has gone.
    fn clear_xdp_attach_mode(&self, _interface: &str) {}

    /// Set how many program loads the kernel verifier has refused.
    ///
    /// Zero is a measurement and says the verifier accepted everything this
    /// build asked it to load, so a build that cannot count must not call this
    /// at all: a zero nobody measured reads as a clean verifier, which is the
    /// worst kind of wrong figure because every figure beside it is right.
    fn set_ebpf_verifier_rejections(&self, _count: u64) {}

    /// Set how many hooks changed program without ever being detached.
    ///
    /// A program replaced through `BPF_LINK_UPDATE` leaves no window in which
    /// the interface carries nothing, so this counts the reloads a packet
    /// could not cross unexamined.
    fn set_ebpf_link_handovers(&self, _count: u64) {}

    /// Set how many hooks had to be detached and attached again.
    ///
    /// The kernel refuses to update a link whose type has no replacement path,
    /// and that fallback is the old behaviour: an interface bare for as long
    /// as the attach takes. Zero is the figure an estate should see, which is
    /// why it is published rather than only logged.
    fn set_ebpf_link_handover_fallbacks(&self, _count: u64) {}

    /// Set how many write-once maps are frozen.
    ///
    /// A map holding a reading of the running kernel is frozen behind its one
    /// write, so this is the count of maps no later write can reach from
    /// userspace.
    fn set_ebpf_frozen_maps(&self, _count: u64) {}

    /// Set how many freezes the kernel refused.
    ///
    /// `BPF_MAP_FREEZE` is refused where the command wants a capability a
    /// token-only process does not hold. The map then stays writable, which
    /// costs the protection and nothing else, so the refusal is published
    /// rather than turned into a failed start.
    fn set_ebpf_map_freeze_refusals(&self, _count: u64) {}

    /// Set how full one eBPF map is, in parts per thousand.
    ///
    /// Only the maps that refuse an insert when they are full are reported: an
    /// LRU map evicts instead, so it sits at its ceiling in normal service and
    /// its occupancy is not a fault. A map that is not reported was not
    /// measured, which is not the same answer as a map sitting empty.
    fn set_ebpf_map_fill(&self, _map: &str, _permille: u16) {}

    /// Forget every map fullness recorded.
    ///
    /// The maps die with the loaders, so a measurement left standing would
    /// report occupancy in a datapath that has been torn down.
    fn clear_ebpf_map_fill(&self) {}
}

// ── Alert pipeline metrics ─────────────────────────────────────────

pub trait AlertMetrics: Send + Sync {
    /// Record an alert produced by a component with given severity and ATT&CK technique.
    fn record_alert(&self, _component: &str, _severity: &str, _technique_id: &str) {}

    /// Record an alert dropped (dedup, throttle, backpressure, etc.).
    fn record_alert_dropped(&self, _reason: &str) {}

    /// Record an alert accepted by an external sender's transport, labelled
    /// by destination (`otlp`, or the name a build registers a sender under).
    ///
    /// Acceptance is where the destination stops being able to refuse: an HTTP
    /// 2xx for a webhook, an SMTP hand-over for an email, a place in the batch
    /// queue for OTLP. It is deliberately not a claim that a collector stored
    /// the record, because a batched exporter reports that after the fact and
    /// never per alert - that half is what `record_alert_export_failed`
    /// reports.
    fn record_alert_exported(&self, _destination: &str) {}

    /// Record an export that failed, labelled by the same destination the
    /// successful one carries, so the two series are comparable.
    ///
    /// A failure is counted once per alert the sender gave up on, and once per
    /// batch a flush could not deliver, since a batched exporter cannot say
    /// which alerts were in the batch it lost.
    fn record_alert_export_failed(&self, _destination: &str) {}

    /// Record an alert for per-rule counting (enables FP rate computation).
    fn record_alert_by_rule(&self, _component: &str, _rule_id: &str) {}

    /// Add what a workload firewall rule refused since the last reading.
    ///
    /// A count rather than an increment, because the figure is read out of
    /// the kernel's own per-rule array: the caller holds the previous
    /// reading and passes the difference.
    fn record_workload_denials(&self, _rule_id: &str, _enforced: bool, _count: u64) {}

    /// Count one act a host rule decided in the kernel: `outcome` is
    /// `refused`, or `would_have` for a rule in shadow.
    fn record_host_refusal(&self, _rule: &str, _outcome: &str) {}

    /// How many distinct edges the open learning window holds.
    ///
    /// A gauge rather than a counter, and zero when no window is open: the
    /// figure an operator watches is whether the aggregate has stopped
    /// growing, which a counter that only ever rises cannot show.
    fn set_learning_edges(&self, _count: u64) {}

    /// One observation folded into the open learning window.
    ///
    /// `outcome` is what the aggregate did with it - `new_edge`,
    /// `known_edge`, `out_of_scope`, `unattributed`, `dropped` or `ignored` -
    /// because a window that filled up and one that saw nothing in scope
    /// read the same way on the edge count alone.
    fn record_learning_observation(&self, _outcome: &str) {}

    /// Add the flow records one sink wrote.
    fn record_flows_exported(&self, _sink: &str, _count: u64) {}

    /// Record that a sink could not write, with the reason in one word.
    fn record_flow_export_failure(&self, _sink: &str, _reason: &str) {}

    /// Add the flow records that were built and never written, with the
    /// reason: a full queue, a sink in backoff, a table at capacity. A
    /// dropped flow is a counter rather than a silence.
    fn record_flows_dropped(&self, _reason: &str, _count: u64) {}

    /// Record an alert against the country its source address resolved to:
    /// an upper-case ISO 3166-1 alpha-2 code, or `unknown` when it resolved
    /// to none. Called once for every alert `record_alert` counts, so the two
    /// totals agree.
    fn record_alert_source_country(&self, _country: &str) {}

    /// Record a false positive marking for a given component and rule.
    fn record_false_positive(&self, _component: &str, _rule_id: &str) {}

    /// Record circuit breaker state for an alert sender destination.
    /// State values: 0=closed, 1=half-open, 2=open.
    fn record_circuit_state(&self, _destination: &str, _state: u8) {}

    /// Record an IDS rule match based on domain pattern (not just IP+port).
    fn record_ids_domain_match(&self, _rule_id: &str) {}

    /// Set the current number of live SSE alert-stream subscribers.
    ///
    /// Called by the SSE handler on connect / disconnect to keep the
    /// `ebpfsentinel_alerts_sse_subscribers` gauge accurate.
    fn set_alerts_sse_subscribers(&self, _count: i64) {}

    /// Add the alerts a gRPC alert-stream subscriber missed because it read
    /// slower than the broadcast channel filled, which ends its stream.
    fn record_grpc_alerts_missed(&self, _count: u64) {}
}

// ── IPS metrics ────────────────────────────────────────────────────

pub trait IpsMetrics: Send + Sync {
    /// Set the current IPS blacklist size gauge.
    fn set_ips_blacklist_size(&self, _size: u64) {}

    /// Increment the IPS blocks counter.
    fn record_ips_block(&self) {}

    /// Increment the auto-response counter for a given policy.
    fn record_auto_response(&self, _policy_name: &str) {}
}

// ── DNS metrics ────────────────────────────────────────────────────

/// Zone observability. Zone enforcement itself lives in eBPF, so these
/// describe the programmed state - which interfaces each zone owns and how
/// many inter-zone policies reference it - rather than per-packet decisions.
pub trait ZoneMetrics: Send + Sync {
    /// Set the number of interfaces bound to a zone.
    fn set_zone_interfaces(&self, _zone: &str, _count: u64) {}

    /// Set the number of inter-zone policies whose source is this zone.
    fn set_zone_policies(&self, _zone: &str, _count: u64) {}

    /// Add to the per-zone packet counter. `action` is `passed` or `dropped`;
    /// the value is a delta read from the datapath, so the exposed counter
    /// tracks the kernel's and is independent of the poll cadence.
    fn record_zone_packets_by(&self, _zone: &str, _action: &str, _delta: u64) {}
}

/// Threat-intelligence observability.
pub trait ThreatIntelMetrics: Send + Sync {
    /// Record an IOC match resolved against a feed, labelled by feed id.
    fn record_threatintel_match(&self, _feed_id: &str) {}

    /// Record a feed refreshed successfully just now, with the indicators it
    /// yielded, so how fresh each feed is and how much it holds can be read
    /// without its contents.
    fn record_threatintel_feed_loaded(&self, _feed_id: &str, _indicators: u64) {}

    /// Observe how long a full reload of the indicator sets into the eBPF
    /// maps took, in seconds, with the number of indicators it wrote.
    ///
    /// A reload replaces the whole set, so the datapath is matching against a
    /// partly written table for exactly this long. It is the figure that says
    /// whether a feed has outgrown the host, which no counter of indicators
    /// can answer on its own.
    fn observe_threatintel_reload(&self, _seconds: f64, _indicators: u64) {}
}

pub trait DnsMetrics: Send + Sync {
    /// Set the current number of entries in the DNS resolution cache.
    fn set_dns_cache_entries(&self, _count: u64) {}

    /// Increment the DNS cache hit counter.
    fn increment_dns_cache_hits(&self) {}

    /// Increment the DNS cache eviction counter.
    fn increment_dns_cache_evictions(&self) {}

    /// Increment the DNS blocked domains counter.
    fn increment_dns_blocked_domains(&self) {}

    /// Set the number of IPs currently injected from DNS blocklist.
    fn set_dns_injected_ips(&self, _count: u64) {}

    /// Record an encrypted DNS detection (`DoH` or `DoT`).
    fn record_encrypted_dns(&self, _protocol: &str, _resolver: &str) {}

    /// Record a query the agent's resolver answered for a container its
    /// DNS allow-list names, refused or forwarded. The label is bounded by
    /// the configuration, which is the only place a governed name comes from.
    fn record_dns_allowlist_query(&self, _container: &str, _refused: bool) {}
}

// ── Domain reputation metrics ──────────────────────────────────────

pub trait DomainMetrics: Send + Sync {
    /// Set the number of high-risk domains tracked by the reputation engine.
    fn set_domain_reputation_high_risk(&self, _count: u64) {}

    /// Record a reputation-driven auto-block event for the given domain.
    fn record_reputation_auto_block(&self, _domain: &str) {}

    /// Record a `GeoIP` database lookup. `found` is true when the IP resolved.
    fn record_geoip_lookup(&self, _found: bool) {}
}

// ── System resource metrics ────────────────────────────────────────

pub trait SystemMetrics: Send + Sync {
    /// Set the current process memory usage (RSS) in bytes.
    fn set_memory_usage_bytes(&self, _bytes: u64) {}

    /// Set the current process CPU usage as a percentage (0.0-100.0+).
    fn set_cpu_usage_percent(&self, _percent: f64) {}

    /// Set the number of open file descriptors for the process.
    fn set_open_fds(&self, _count: u64) {}

    /// Set the number of threads in the process.
    fn set_thread_count(&self, _count: u64) {}

    /// Set how many packet-capture sockets are borrowed against how many the
    /// pool holds.
    ///
    /// The sockets are pre-opened by the privileged launcher or the warden and
    /// handed to the agent, so the pool is a fixed budget: an operator whose
    /// captures start failing needs to see whether every socket is in use
    /// rather than only that a capture refused to start. Published on every
    /// borrow and every return, so a socket a capture never gave back is
    /// visible without reproducing the capture.
    fn set_pcap_sockets(&self, _in_use: u64, _total: u64) {}

    /// Add `count` file changes of `kind` the file watch reported.
    fn record_file_changes(&self, _kind: &str, _count: u64) {}

    /// Count one reading the kernel said changes were lost before, because
    /// its queue was full.
    fn record_file_change_overflow(&self) {}

    /// Set how many filesystems the file watch covers and how many it was
    /// refused, published each time the watch is opened.
    fn set_file_watch_filesystems(&self, _watched: u64, _refused: u64) {}

    /// Count `count` differences found between a file's baseline and a new
    /// reading of it, by what differed: `content`, `mode`, `owner` and the
    /// rest of the drift names.
    fn record_file_drifts(&self, _what: &str, _count: u64) {}

    /// Set how many file baselines are kept.
    fn set_file_baselines(&self, _count: u64) {}

    /// Count one path that got no baseline because the store was full.
    fn record_file_baseline_refused(&self) {}
}

// ── Configuration metrics ──────────────────────────────────────────

pub trait ConfigMetrics: Send + Sync {
    /// Record a configuration reload attempt (success or failure).
    fn record_config_reload(&self, _component: &str, _result: &str) {}

    /// Set how many entries the configuration overlay holds for a section:
    /// writes the API made that the file does not carry.
    fn set_config_overlay_entries(&self, _section: &str, _count: u64) {}
}

// ── Event pipeline metrics ─────────────────────────────────────────

pub trait EventMetrics: Send + Sync {
    /// Record a dropped event with a reason label.
    fn record_event_dropped(&self, _reason: &str) {}

    /// Record one record drained from a datapath ring buffer, labelled by the
    /// program that produced it.
    ///
    /// This closes an accounting gap. The kernel side already counts what it
    /// refused to emit, in the `events_dropped` slot of each program's metrics
    /// map. Userspace counted nothing: a record that was committed and then
    /// thrown away at the channel looked exactly like a record the kernel
    /// never emitted. Drained, dropped-in-userspace and refused-by-the-kernel
    /// are now three separate numbers, so a record that went missing between
    /// the commit and the pipeline is visible instead of inferred.
    fn record_ringbuf_event(&self, _source: &str) {}

    /// Record a drained record that userspace threw away before the pipeline
    /// saw it, labelled by the producing program and the reason.
    fn record_ringbuf_event_dropped(&self, _source: &str, _reason: &str) {}

    /// Record one drain pass that found at least one record, labelled by the
    /// producing program and by what started it: `wakeup` when the kernel
    /// woke the reader because a batch had built up, `tick` when the reader's
    /// own periodic drain collected records that never reached that point.
    ///
    /// Records drained divided by drain passes is the batch size, which is
    /// what the wakeup threshold exists to raise.
    fn record_ringbuf_drain(&self, _source: &str, _trigger: &str) {}

    /// Observe the delay between the kernel committing a ring-buffer record
    /// and userspace draining it, in seconds.
    ///
    /// Both ends read `CLOCK_BOOTTIME`, so the two timestamps are comparable.
    fn observe_ringbuf_latency(&self, _source: &str, _seconds: f64) {}
    /// Record an event processed by a specific dispatch worker.
    fn record_worker_event(&self, _worker_id: usize) {}
    /// Observe event processing duration for a specific worker.
    fn observe_worker_duration(&self, _worker_id: usize, _duration_seconds: f64) {}
}

// ── DLP metrics ──────────────────────────────────────────────────

pub trait DlpMetrics: Send + Sync {
    fn record_dlp_scan(&self) {}
    fn record_dlp_match(&self, _pattern_id: &str) {}
    fn observe_dlp_scan_duration(&self, _duration_seconds: f64) {}
}

// ── DDoS metrics ─────────────────────────────────────────────────

pub trait DdosMetrics: Send + Sync {
    fn record_ddos_attack_detected(&self, _attack_type: &str) {}
    fn set_ddos_attacks_active(&self, _count: u64) {}
    fn record_ddos_mitigation(&self, _attack_type: &str) {}
}

// ── Connection tracking metrics ──────────────────────────────────

pub trait ConntrackMetrics: Send + Sync {
    fn set_conntrack_active(&self, _count: u64) {}
}

// ── Routing metrics ──────────────────────────────────────────────

pub trait RoutingMetrics: Send + Sync {
    fn set_routing_gateway_status(&self, _gateway: &str, _healthy: bool) {}
    fn record_routing_failover(&self) {}
    fn set_routing_gateways_total(&self, _count: u64) {}
}

// ── Audit metrics ────────────────────────────────────────────────

pub trait AuditMetrics: Send + Sync {
    fn record_audit_event(&self) {}
    fn record_audit_failure(&self) {}
}

// ── Load balancer metrics ────────────────────────────────────────

pub trait LbMetrics: Send + Sync {
    /// Set the number of backends currently passing health checks for a
    /// service.
    ///
    /// Set for every configured service whenever the set changes, and set to
    /// zero for a service that has gone, because a gauge left standing at its
    /// last value reports backends for a service nobody is running.
    fn set_lb_backends_healthy(&self, _service: &str, _count: u64) {}

    /// Mirror the kernel's cumulative forged-ARP-reply count for a VIP
    /// (read from the `VIP_ARP_REPLIES` per-CPU map, summed across CPUs).
    fn set_vip_arp_replies(&self, _vip: &str, _count: u64) {}

    /// Record a speaker takeover that emitted gratuitous ARP for a VIP.
    fn record_vip_takeover(&self, _vip: &str) {}

    /// Whether this node currently answers for its VIPs: 1 while it speaks,
    /// 0 while it is a standby or an elected node holding no grant.
    fn set_vip_speaker(&self, _speaking: bool) {}

    /// Whether the BGP session with `peer` is established (1) or not (0).
    fn set_vip_bgp_established(&self, _peer: &str, _established: bool) {}
}

// ── Fingerprint metrics ──────────────────────────────────────────

pub trait FingerprintMetrics: Send + Sync {
    /// Record a JA4 fingerprint seen for a given hash.
    fn record_fingerprint_seen(&self, _ja4: &str) {}
}

// ── Container resolver metrics ──────────────────────────────────────

pub trait ContainerMetrics: Send + Sync {
    /// Increment the container resolver cache hit counter.
    fn record_container_cache_hit(&self) {}

    /// Increment the container resolver cache miss counter.
    fn record_container_cache_miss(&self) {}

    /// Increment the container resolver read-error counter.
    fn record_container_resolver_error(&self) {}

    /// Record how long a workload link of `kind` existed before the agent's
    /// TC chain was attached to it, from the first message announcing it.
    fn observe_link_attach_gap(&self, _kind: &str, _seconds: f64) {}

    /// Record how long a workload link of `kind` was read by both the node
    /// agent and a pod profile agent inside the pod, from the pod agent's
    /// chain going on to the node agent standing back from the link.
    fn observe_link_inspected_twice(&self, _kind: &str, _seconds: f64) {}

    /// Add the packets a workload link of `kind` had carried, both
    /// directions, by the time the agent's TC chain was attached to it.
    fn record_link_unguarded_packets(&self, _kind: &str, _packets: u64) {}
}

// ── Netfilter conntrack metrics ────────────────────────────────────

/// Metrics emitted by the kernel netfilter conntrack delegation
/// path. Today the only consumer is the IDS kill-flow primitive,
/// but this trait will grow as more CT kfuncs land.
pub trait CtMetrics: Send + Sync {
    /// Increment the `ids_ct_dying` counter - the IDS verdict pipeline
    /// decided a flow should be torn down.
    ///
    /// A verdict rather than an outcome: it is raised once per block-mode
    /// match reaching userspace, and the kernel may find no conntrack entry
    /// to mark behind it. What the kernel actually applied is counted in the
    /// kernel, on the `ct_kill_confirmed` slot of `IDS_METRICS`, against the
    /// drops of the same map as its denominator.
    fn record_ids_ct_dying(&self) {}
}

// ── Composite super-trait ──────────────────────────────────────────

/// Unified metrics port composing all domain-specific sub-traits.
///
/// Services accept `Arc<dyn MetricsPort>` for full access. The sub-traits
/// provide default no-op implementations so that test mocks only need to
/// override the methods they care about.
pub trait MetricsPort:
    PacketMetrics
    + FirewallMetrics
    + AlertMetrics
    + IpsMetrics
    + DnsMetrics
    + DomainMetrics
    + SystemMetrics
    + ConfigMetrics
    + EventMetrics
    + DlpMetrics
    + DdosMetrics
    + ConntrackMetrics
    + RoutingMetrics
    + AuditMetrics
    + LbMetrics
    + FingerprintMetrics
    + ContainerMetrics
    + CtMetrics
    + ThreatIntelMetrics
    + ZoneMetrics
{
}

/// Blanket implementation: any type implementing all sub-traits automatically
/// implements `MetricsPort`.
impl<T> MetricsPort for T where
    T: PacketMetrics
        + FirewallMetrics
        + AlertMetrics
        + IpsMetrics
        + DnsMetrics
        + DomainMetrics
        + SystemMetrics
        + ConfigMetrics
        + EventMetrics
        + DlpMetrics
        + DdosMetrics
        + ConntrackMetrics
        + RoutingMetrics
        + AuditMetrics
        + LbMetrics
        + FingerprintMetrics
        + ContainerMetrics
        + CtMetrics
        + ThreatIntelMetrics
        + ZoneMetrics
{
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_port_is_object_safe() {
        // Compile-time check: MetricsPort must be usable as dyn trait.
        fn _check(port: &dyn MetricsPort) {
            port.record_packet("eth0", "pass");
            port.set_rules_loaded("firewall", 10);
            port.record_config_reload("firewall", "success");
            port.record_alert("ids", "high", "T1071");
            port.record_alert_dropped("dedup");
            port.record_circuit_state("webhook", 0);
            port.set_ips_blacklist_size(10);
            port.record_ips_block();
            port.record_alert_by_rule("ids", "ids-001");
            port.record_false_positive("ids", "ids-001");
            port.set_memory_usage_bytes(1024);
            port.set_cpu_usage_percent(12.5);
            port.set_dns_cache_entries(42);
            port.increment_dns_cache_hits();
            port.increment_dns_cache_evictions();
            port.increment_dns_blocked_domains();
            port.set_dns_injected_ips(5);
            port.set_domain_reputation_high_risk(5);
            port.record_dlp_scan();
            port.record_dlp_match("pci-001");
            port.observe_dlp_scan_duration(0.001);
            port.record_ddos_attack_detected("syn_flood");
            port.set_ddos_attacks_active(2);
            port.record_ddos_mitigation("syn_flood");
            port.set_conntrack_active(100);
            port.set_routing_gateway_status("gw-1", true);
            port.record_routing_failover();
            port.set_routing_gateways_total(3);
            port.record_audit_event();
            port.record_audit_failure();
            port.set_lb_backends_healthy("web", 3);
            port.record_fingerprint_seen("t13d0305h2_abc_def");
        }
    }

    /// Verify that a minimal mock only needs empty trait impls.
    #[test]
    fn minimal_mock_compiles() {
        struct MinimalMock;
        impl PacketMetrics for MinimalMock {}
        impl FirewallMetrics for MinimalMock {}
        impl AlertMetrics for MinimalMock {}
        impl IpsMetrics for MinimalMock {}
        impl DnsMetrics for MinimalMock {}
        impl DomainMetrics for MinimalMock {}
        impl SystemMetrics for MinimalMock {}
        impl ConfigMetrics for MinimalMock {}
        impl EventMetrics for MinimalMock {}
        impl DlpMetrics for MinimalMock {}
        impl DdosMetrics for MinimalMock {}
        impl ConntrackMetrics for MinimalMock {}
        impl RoutingMetrics for MinimalMock {}
        impl AuditMetrics for MinimalMock {}
        impl LbMetrics for MinimalMock {}
        impl FingerprintMetrics for MinimalMock {}
        impl ContainerMetrics for MinimalMock {}
        impl CtMetrics for MinimalMock {}
        impl ThreatIntelMetrics for MinimalMock {}
        impl ZoneMetrics for MinimalMock {}

        let mock = MinimalMock;
        let port: &dyn MetricsPort = &mock;
        port.record_packet("eth0", "pass"); // no-op
    }
}
