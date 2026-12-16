use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use adapters::ebpf::MetricsReader;
use application::zone_service_impl::ZoneAppService;
use ports::secondary::metrics_port::MetricsPort;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

/// Periodically read eBPF `PerCpuArray` metrics maps and record values
/// into the Prometheus-based `AgentMetrics` registry.
///
/// Each `MetricsReader` owns a single `*_METRICS` map. We read a fixed
/// set of indices per map and mirror them onto the
/// `ebpfsentinel_packets_total{interface="<MAP>",action="<label>"}`
/// counter family.
///
/// The eBPF maps hold **cumulative** per-CPU counters, so each poll the
/// loop computes the delta against the previous reading and adds only that
/// delta. The exposed counter therefore tracks the real kernel counter and
/// is independent of the poll cadence. A reading that drops below the
/// previous value (program reload zeroes the map) is treated as a counter
/// reset: the new absolute value is taken as the delta.
///
/// This loop is **not** a safety net for missed ring-buffer notifications and
/// must not be retired alongside one. A `PerCpuArray` has no notification
/// channel of any kind: nothing wakes userspace when the kernel bumps a slot,
/// so polling is the only way to read these maps, and the delta arithmetic
/// exists so the exported counter matches the kernel counter regardless of how
/// often the poll happens. The event path is a separate mechanism entirely -
/// the three ring-buffer readers are epoll-driven and observe a record as soon
/// as the kernel commits it, without waiting for a tick here.
///
/// Accepts a shared `Arc<RwLock<Vec<MetricsReader>>>` so that readers
/// can be added/removed dynamically as eBPF programs are loaded/unloaded.
pub async fn run_kernel_metrics_loop(
    readers: Arc<RwLock<Vec<MetricsReader>>>,
    metrics: Arc<dyn MetricsPort>,
    interval: Duration,
    cancel: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    // Skip first immediate tick - metrics are 0 at startup
    ticker.tick().await;

    // Last absolute value seen per (map name, index), to derive deltas.
    let mut last: HashMap<(String, u32), u64> = HashMap::new();

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }

        let readers_lock = readers.read().await;
        for reader in readers_lock.iter() {
            let map_name = reader.map_name();
            let labels = metric_labels(map_name);
            for (idx, action) in labels {
                match reader.read_metric(*idx) {
                    Ok(value) => {
                        let key = (map_name.to_string(), *idx);
                        let prev = last.get(&key).copied().unwrap_or(0);
                        // Counter reset (map recreated on reload) → the
                        // current absolute value is the delta.
                        let delta = if value >= prev { value - prev } else { value };
                        // Recorded even at zero, so a loaded program's counter
                        // exists from the first poll. Skipping it kept the
                        // exposition shorter and made absence mean two things
                        // at once: a slot this build never writes and a slot
                        // it writes that nothing has hit yet. A reader cannot
                        // tell those apart, and the second read as the first
                        // is how a counter nobody measured gets defended as a
                        // clean run.
                        if map_name == "L7_EDGE_STATS" {
                            metrics.record_l7_edge_stat(action, delta);
                        } else {
                            metrics.record_packets_by(map_name, action, delta);
                        }
                        last.insert(key, value);
                    }
                    Err(e) => {
                        tracing::debug!(
                            map = map_name,
                            index = idx,
                            error = %e,
                            "kernel metric read failed"
                        );
                    }
                }
            }
        }
    }
}

/// Return (index, label) pairs for the standard metric indices of a given map.
#[allow(clippy::too_many_lines)]
fn metric_labels(map_name: &str) -> &'static [(u32, &'static str)] {
    match map_name {
        "FIREWALL_METRICS" => &[
            (0, "passed"),
            (1, "dropped"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "rejected"),
            (6, "mtu_exceeded"),
            (7, "reject_throttled"),
            (8, "frags_pulled"),
            (9, "reject_global_throttled"),
            (10, "reject_unanswerable"),
        ],
        // The rate limiter counts what it let through rather than what it
        // recognised: slot 0 is incremented on every XDP_PASS, including the
        // packets no rule names and the ones an interface group excluded, so
        // calling it "matched" reported the whole link as rule matches.
        // Slot 6 is the excess a `pass` rule forwarded anyway, kept apart from
        // slot 1 so a rule observing rather than enforcing does not read as
        // drops that never happened.
        "RATELIMIT_METRICS" => &[
            (0, "passed"),
            (1, "dropped"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "mtu_exceeded"),
            (6, "throttled_passed"),
        ],
        // tc-ids carries two indices tc-threatintel does not: attribution to
        // the sending cgroup, which is counted separately from a tenant
        // resolved through the cgroup map, and the kernel's confirmation that
        // the flow behind a dropped packet was actually marked dying. The
        // eighth counts the packets of a connection an L7 rule refused. The
        // last three count the packets handed up whole for the rules decided
        // on each packet, those the ring had no room for, and those cut at
        // the record's size. Then the packets passed on uninspected because
        // they carry the forensics mirror's mark, and last the L7 segments
        // left uncaptured because their connection had spent its share of
        // the capture ring.
        "IDS_METRICS" => &[
            (0, "matched"),
            (1, "dropped"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "cgroup_resolved"),
            (6, "cgroup_attributed"),
            (7, "ct_kill_confirmed"),
            (8, "l7_flow_dropped"),
            (9, "packets_captured"),
            (10, "packets_lost"),
            (11, "packets_truncated"),
            (12, "mirror_copies_passed"),
            (13, "l7_over_budget"),
        ],
        // What tc-ids decided on a request's first segment, before the server
        // saw it: one slot per verdict, then why a request went unread, then
        // the refusals whose RST pair the per-source throttle withheld.
        "L7_EDGE_STATS" => &[
            (0, "refused"),
            (1, "allowed"),
            (2, "logged"),
            (3, "unmatched"),
            (4, "unread"),
            (5, "unread_segmented"),
            (6, "unread_too_long"),
            (7, "unread_non_ascii"),
            (8, "unread_not_http1_tls"),
            (9, "rst_rate_limited"),
        ],
        "THREATINTEL_METRICS" => &[
            (0, "matched"),
            (1, "dropped"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
        ],
        // Per-zone counters are indexed by zone id, not by a fixed action
        // list, so they are read by `zone_metric_labels` instead.
        "DNS_METRICS" => &[
            (0, "inspected"),
            (1, "emitted"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "queries_shed"),
        ],
        "DLP_METRICS" => &[
            (0, "write_events"),
            (1, "read_events"),
            (2, "errors"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "ktls_events"),
            (6, "ktls_suppressed"),
            (7, "ktls_unreadable"),
            (8, "out_of_scope"),
            (9, "over_budget"),
        ],
        // The hooks counted apart, so an operator can see which of them is
        // doing the work on this node: the six socket hooks fold into the
        // three labels an address family does not distinguish, and the
        // socket join counts on its own. Then the way a record is lost, and
        // the flows indexed by their five-tuple so a connection read out of
        // the kernel's own table can still be named, and last the listening
        // sockets recorded and those taken out again.
        "ATTRIBUTION_METRICS" => &[
            (0, "connect"),
            (1, "post_bind"),
            (2, "sendmsg"),
            (3, "sock_ops"),
            (4, "no_cookie"),
            (5, "insert_failed"),
            (6, "flow_indexed"),
            (7, "listener"),
            (8, "listener_gone"),
            (9, "accept"),
        ],
        // One exec, one exit, and the two ways the table loses a line: a
        // ring buffer with nobody draining it fast enough, and a thread exit
        // that is not the process ending.
        // Which hook the decision was taken at, then what was decided: an
        // observing policy counts `would_refuse` where an enforcing one
        // counts `refused`, so turning enforcement on changes which counter
        // moves and not how much. The last two are the honest ones - a task
        // the userspace side had not named yet, and a workload no rule
        // covers, and the refusal whose record found no room in the ring,
        // which is the gap between the per-rule counters and the alerts.
        "WORKLOAD_METRICS" => &[
            (0, "connect"),
            (1, "sendmsg"),
            (2, "bind"),
            (3, "allowed"),
            (4, "refused"),
            (5, "would_refuse"),
            (6, "unresolved"),
            (7, "no_rule"),
            (8, "event_lost"),
            (9, "dns_lost"),
            (10, "lineage_truncated"),
        ],
        // What the quarantine check decided before the rules were consulted:
        // the workload was cut off, the entry had lapsed and the rules got the
        // call, the quarantine was observing rather than enforcing, or the
        // record found no room in the ring. `expired` moving is the normal end
        // of a quarantine nobody released by hand.
        "QUARANTINE_METRICS" => &[
            (0, "refused"),
            (1, "expired"),
            (2, "observed"),
            (3, "event_lost"),
            (4, "dropped"),
        ],
        // `NetworkPolicy` on the packet hooks, per direction: consulted,
        // refused, and what enforcement would have refused while observing.
        // `reply_admitted` is the datagrams let into an ingress-isolated pod
        // because they answer one it sent.
        "NETPOL_METRICS" => &[
            (0, "egress_checked"),
            (1, "egress_refused"),
            (2, "egress_would_refuse"),
            (3, "ingress_checked"),
            (4, "ingress_refused"),
            (5, "ingress_would_refuse"),
            (6, "reply_admitted"),
        ],
        // `command_line_read` is an exec whose arguments the kernel copied
        // at exec; `command_line_lost` is one it could not, the ring being
        // over the share left to arguments or the copy failing, whose
        // arguments are then read from /proc after the exec.
        "PROCESS_METRICS" => &[
            (0, "exec"),
            (1, "exit"),
            (2, "events_dropped"),
            (3, "thread_exit"),
            (4, "fork"),
            (5, "thread_fork"),
            (6, "lineage_unresolved"),
            (7, "outside_namespace"),
            (8, "command_line_read"),
            (9, "command_line_lost"),
        ],
        // What became of each arming: the signal went out, the kernel's own
        // protected set refused it, the window closed before the target made
        // a syscall, or the helper itself said no. `sent` is a signal
        // delivered and not a process stopped, which is why the service goes
        // and looks afterwards and this counter is never read as a kill
        // count.
        // Every exec seen with the offsets in place, then where its digest
        // came from: hashed by IMA as SHA-256, answered from the file's
        // unchanged entry, or left to the agent's own read because IMA used
        // another algorithm or failed, the file has fs-verity on, is larger
        // than the kernel hashes, or could not be read. `invalidated` is an
        // entry dropped because its file was opened for writing or truncated.
        "EXEC_DIGEST_METRICS" => &[
            (0, "execs"),
            (1, "computed"),
            (2, "reused"),
            (3, "unavailable"),
            (4, "verity"),
            (5, "too_large"),
            (6, "unreadable"),
            (7, "invalidated"),
        ],
        // Every internet socket created or connected by a task with an
        // executable, then what the allow-list said. `unreadable` is a call
        // whose executable the kernel could not read, decided as outside
        // the list, and `event_lost` is a record the ring had no room for,
        // the decision itself having been taken either way.
        "EXEC_NET_METRICS" => &[
            (0, "checked"),
            (1, "allowed"),
            (2, "refused"),
            (3, "would_refuse"),
            (4, "unreadable"),
            (5, "event_lost"),
        ],
        // Every write-open and truncation not by the agent, then those under
        // a watched directory. `refused` and `would_refuse` are past the
        // threshold, in enforce and in shadow; `unresolved` is a call whose
        // path could not be walked or ran deeper than the walk goes, let
        // through; `table_full` a writer the kernel would not update the
        // counter map for, let through (the map evicts its least recent
        // writer, so it stays at zero outside memory pressure); `event_lost`
        // a record the ring had no room for; `inherited` a write counted
        // against the process that forked the writer; `executable_replaced`
        // a task outside the expected writers replacing its executable;
        // `expected` a write under a system path by an executable expected
        // there, or by the kernel itself, let through.
        "WRITE_REFUSAL_METRICS" => &[
            (0, "checked"),
            (1, "watched"),
            (2, "refused"),
            (3, "would_refuse"),
            (4, "unresolved"),
            (5, "table_full"),
            (6, "event_lost"),
            (7, "expected"),
            (8, "inherited"),
            (9, "executable_replaced"),
        ],
        // Every act a host rule decided in the kernel was asked about, by a
        // task other than the agent and the warden, then what the rules
        // said: `refused` in enforce, `would_refuse` in shadow, `matched` by
        // a rule that alerts only. `event_lost` is a record the ring had no
        // room for and `unreadable` an act whose caller could not be read,
        // decided on the rules naming no caller. `executable_replaced` is a
        // prctl that would have named another file as a task's executable,
        // refused while a rule in force names an executable.
        "HOST_REFUSE_METRICS" => &[
            (0, "checked"),
            (1, "refused"),
            (2, "would_refuse"),
            (3, "matched"),
            (4, "event_lost"),
            (5, "unreadable"),
            (6, "executable_replaced"),
        ],
        // Every descriptor asked for on one of the agent's own maps or
        // links that the guard decided, then the refusals: a writable map
        // descriptor, or a link descriptor, asked for by another task.
        "BPF_GUARD_METRICS" => &[
            (0, "checked"),
            (1, "refused_map"),
            (2, "refused_link"),
            (3, "refused_attach"),
        ],
        // Every signal, trace, unlink, rename or cgroup write aimed at a
        // protected task or inode that the tamper guard decided, the
        // refusals, what passed because a signed stop had opened the window,
        // and the refusals the ring had no room to report.
        "TAMPER_GUARD_METRICS" => &[
            (0, "checked"),
            (1, "refused"),
            (2, "window"),
            (3, "event_lost"),
        ],
        "REDIRECT_METRICS" => &[
            (0, "redirected"),
            (1, "refused"),
            (2, "port_skipped"),
            (3, "published"),
            (4, "publish_failed"),
        ],
        // Connections of the opted-in workloads to a cluster address the
        // table holds: sent to a backend, left to kube-proxy because no
        // backend could be read or no reverse record written, sent to the
        // backend a session affinity remembered, and the peer address or
        // datagram source rewritten back to the cluster address.
        "CLUSTERIP_METRICS" => &[
            (0, "translated"),
            (1, "left_to_kube_proxy"),
            (2, "affinity_hit"),
            (3, "reversed"),
        ],
        "SIGNAL_METRICS" => &[
            (0, "sent"),
            (1, "protected"),
            (2, "expired"),
            (3, "helper_failed"),
            (4, "event_lost"),
        ],
        "CT_METRICS" => &[
            (0, "new"),
            (1, "established"),
            (2, "closed"),
            (3, "invalid"),
            (4, "evicted"),
            (5, "errors"),
            (6, "lookups"),
            (7, "hits"),
            (8, "total_seen"),
            (9, "kfunc_lookups"),
            (10, "kfunc_hits"),
            (11, "kfunc_misses"),
            (12, "kfunc_state_new"),
            (13, "kfunc_state_established"),
            (14, "kfunc_state_related"),
            (15, "kfunc_state_invalid"),
            (16, "kfunc_marked"),
            (17, "kfunc_read_errors"),
        ],
        "NAT_METRICS" => &[
            (0, "snat_applied"),
            (1, "dnat_applied"),
            (2, "masq_applied"),
            (3, "port_alloc_fail"),
            (4, "errors"),
            (5, "total_seen"),
            (6, "nptv6_translated"),
            (7, "hairpin_applied"),
            (8, "reverse_applied"),
            (9, "reverse_untracked"),
            (10, "xfrm_steered"),
            (11, "fou_encap"),
            (12, "rewrite_dropped"),
            (13, "xfrm_failed"),
            (14, "port_exhausted"),
            (15, "fou_failed"),
        ],
        "SCRUB_METRICS" => &[
            (0, "packets"),
            (1, "ttl_fixed"),
            (2, "mss_clamped"),
            (3, "df_cleared"),
            (4, "ipid_randomized"),
            (5, "errors"),
            (6, "hop_fixed"),
            (7, "total_seen"),
            (8, "tcp_flags_scrubbed"),
            (9, "ecn_stripped"),
            (10, "tos_normalized"),
            (11, "tcp_ts_stripped"),
            (12, "fragments_dropped"),
        ],
        "DDOS_METRICS" => &[
            (0, "syn_rcv"),
            (1, "syn_flood_drops"),
            (2, "icmp_pass"),
            (3, "icmp_drop"),
            (4, "amp_passed"),
            (5, "amp_dropped"),
            (6, "oversized_icmp"),
            (7, "errors"),
            (8, "events_dropped"),
            (9, "conn_tracked"),
            (10, "half_open_drops"),
            (11, "rst_flood_drops"),
            (12, "fin_flood_drops"),
            (13, "ack_flood_drops"),
            (14, "total_seen"),
            (15, "syncookie_sent"),
            (16, "syncookie_valid"),
            (17, "syncookie_invalid"),
        ],
        "LB_METRICS" => &[
            (0, "forwarded"),
            (1, "no_backend"),
            (2, "bytes_forwarded"),
            (3, "events_dropped"),
            (4, "total_seen"),
            (5, "mtu_exceeded"),
            (6, "frags_pulled"),
        ],
        // The shaper's whole report: it emits no per-packet event, so there
        // is no `events_dropped` slot to read here.
        "QOS_METRICS" => &[
            (0, "total_seen"),
            (1, "shaped"),
            (2, "dropped_loss"),
            (3, "dropped_queue"),
            (4, "delayed"),
            (5, "errors"),
        ],
        _ => &[(0, "index_0"), (1, "index_1"), (2, "errors")],
    }
}

// ── Per-zone counters ────────────────────────────────────────────────

/// Name of the counter slot that holds traffic on interfaces no zone claims.
const UNZONED: &str = "unzoned";

/// Poll the datapath's per-zone counters and mirror them into the metrics
/// port, labelled by zone name.
///
/// The zone maps are indexed by `zone_id`, an internal 1-based position in
/// the configuration that would mean nothing to an operator, so the names are
/// read from the zone service on every tick: it is the same source the maps
/// are programmed from, and reading it late is what keeps the labels right
/// after a zone is added or removed at runtime.
///
/// Slot 0 counts the packets that reached the default policy on an interface
/// no zone claims, which is exported under [`UNZONED`]: traffic escaping the
/// zoning entirely is exactly what an operator needs to see.
///
/// Deltas are derived exactly as in [`run_kernel_metrics_loop`]: the kernel
/// counter is absolute, so the exposed counter tracks it regardless of the
/// poll cadence, and a value that dropped (map recreated on reload) is taken
/// as the new delta. The counters are pinned, so a firewall loaded again by a
/// reload finds them where the previous load left them: the first pass only
/// records where they stand, and what they held before is not counted twice.
pub async fn run_zone_metrics_loop(
    passed: MetricsReader,
    dropped: MetricsReader,
    zones: Arc<RwLock<ZoneAppService>>,
    metrics: Arc<dyn MetricsPort>,
    interval: Duration,
    cancel: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    let mut baseline = true;
    let mut last: HashMap<(u32, &'static str), u64> = HashMap::new();

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }

        let mut zone_names = vec![(0u32, UNZONED.to_string())];
        {
            let svc = zones.read().await;
            zone_names.extend(
                svc.zones()
                    .iter()
                    .enumerate()
                    .map(|(idx, zone)| (u32::try_from(idx + 1).unwrap_or(0), zone.id.clone())),
            );
        }

        for (zone_id, zone_name) in &zone_names {
            for (reader, action) in [(&passed, "passed"), (&dropped, "dropped")] {
                match reader.read_metric(*zone_id) {
                    Ok(value) => {
                        let key = (*zone_id, action);
                        let prev = last.get(&key).copied().unwrap_or(0);
                        let delta = if value >= prev { value - prev } else { value };
                        if delta > 0 && !baseline {
                            metrics.record_zone_packets_by(zone_name, action, delta);
                        }
                        last.insert(key, value);
                    }
                    Err(e) => {
                        tracing::debug!(
                            zone = %zone_name,
                            action,
                            error = %e,
                            "zone metric read failed"
                        );
                    }
                }
            }
        }
        baseline = false;
    }
}

/// Periodically export what the datapath actually achieved, as opposed to what
/// was asked of it.
///
/// Two facts, both states of the machine rather than counts, and both invisible
/// in every other metric this agent exports:
///
/// * how many programs loaded and were then refused an attachment, which leaves
///   a process running, answering its health check and reporting zeros while
///   watching nothing;
/// * which XDP mode each interface's program is running in, which is the
///   kernel's answer rather than the configured one - a driver that refused
///   native and a fallback that landed on generic look identical in the
///   configuration and cost an order of magnitude in the datapath.
///
/// Polled rather than recorded at attach time because neither fact is ours to
/// keep: an attachment can be replaced, an interface can go down, and a value
/// written once at startup would go on asserting a mode that stopped being true
/// hours ago. An interface the kernel will not answer for is cleared rather than
/// left standing, because the last known mode of an interface that no longer
/// carries a program is the one answer worse than none.
pub async fn run_datapath_state_loop(
    interfaces: Vec<String>,
    metrics: Arc<dyn MetricsPort>,
    interval: Duration,
    cancel: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    let mut tick: u32 = 0;

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }

        let blocked = adapters::ebpf::blocked_attaches().len();
        metrics.set_ebpf_attach_blocked(u64::try_from(blocked).unwrap_or(u64::MAX));
        metrics.set_ebpf_verifier_rejections(adapters::ebpf::kfunc_loader::verifier_rejections());

        // Both figures are cumulative for the life of the process: a reload
        // that replaced a program and one that could not are each worth the
        // same attention later, and a counter reset at every tick would hide
        // the second one between two scrapes.
        let handover = adapters::ebpf::link_handover::stats();
        metrics.set_ebpf_link_handovers(handover.handovers);
        metrics.set_ebpf_link_handover_fallbacks(handover.fallbacks);

        // A map is frozen once and stays frozen, so the first figure settles
        // at what this kernel allowed and the second one says what it refused.
        // The pair is what tells an estate whether the write-once maps are
        // actually read-only here, which no log line survives long enough to.
        let frozen = adapters::ebpf::map_freeze::frozen_maps().len();
        metrics.set_ebpf_frozen_maps(u64::try_from(frozen).unwrap_or(u64::MAX));
        metrics.set_ebpf_map_freeze_refusals(adapters::ebpf::map_freeze::refusals());

        for interface in &interfaces {
            match xdp_mode_of(interface) {
                Some(mode) => metrics.set_xdp_attach_mode(interface, mode),
                None => metrics.clear_xdp_attach_mode(interface),
            }
        }

        if tick.is_multiple_of(MAP_FILL_EVERY_TICKS) {
            let fills = adapters::ebpf::map_fills();
            if fills.is_empty() {
                // Nothing measurable is left, which is what a torn-down
                // datapath looks like. Keeping the last occupancy standing
                // would report maps that no longer exist.
                metrics.clear_ebpf_map_fill();
            } else {
                for fill in fills {
                    metrics.set_ebpf_map_fill(&fill.name, fill.permille());
                }
            }
        }
        tick = tick.wrapping_add(1);
    }
}

/// How many state ticks pass between two map-fullness measurements.
///
/// The measurement walks every map that can refuse an insert, key by key,
/// which is thousands of syscalls the state loop has no reason to spend every
/// time it looks at an attachment. A map filling up is a slow fault, so asking
/// an order of magnitude less often costs nothing an operator would notice.
const MAP_FILL_EVERY_TICKS: u32 = 10;

/// The XDP mode the kernel reports for one interface, or nothing.
///
/// Nothing covers all three ways there is no answer - the name does not
/// resolve, the interface carries no XDP program, the question could not be
/// asked - because none of them is a mode and reporting one would be inventing
/// a measurement.
fn xdp_mode_of(interface: &str) -> Option<&'static str> {
    let ifindex = adapters::ebpf::kfunc_attach::iface_to_ifindex(interface).ok()?;
    match adapters::ebpf::xdp_attachment(ifindex) {
        Ok(Some(attachment)) => Some(attachment.mode.as_str()),
        Ok(None) => None,
        Err(e) => {
            tracing::debug!(
                interface,
                error = %e,
                "XDP attachment could not be read"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{metric_labels, xdp_mode_of};
    use ebpf_common::l7edge::{
        EDGE_STAT_RST_RATE_LIMITED, EDGE_STAT_UNREAD, UNREAD_NON_ASCII, UNREAD_NOT_HTTP1_TLS,
        UNREAD_SEGMENTED, UNREAD_TOO_LONG, reason_stat,
    };

    #[test]
    fn the_first_segment_counters_carry_the_kernel_slots() {
        let labels = metric_labels("L7_EDGE_STATS");
        let at = |slot: Option<u32>| {
            labels
                .iter()
                .find(|(idx, _)| Some(*idx) == slot)
                .map(|(_, l)| *l)
        };
        assert_eq!(at(Some(EDGE_STAT_UNREAD)), Some("unread"));
        assert_eq!(at(reason_stat(UNREAD_SEGMENTED)), Some("unread_segmented"));
        assert_eq!(at(reason_stat(UNREAD_TOO_LONG)), Some("unread_too_long"));
        assert_eq!(at(reason_stat(UNREAD_NON_ASCII)), Some("unread_non_ascii"));
        assert_eq!(
            at(reason_stat(UNREAD_NOT_HTTP1_TLS)),
            Some("unread_not_http1_tls")
        );
        assert_eq!(
            at(Some(EDGE_STAT_RST_RATE_LIMITED)),
            Some("rst_rate_limited")
        );
    }

    #[test]
    fn an_interface_no_kernel_knows_reports_no_mode_rather_than_an_unknown_one() {
        // The three ways there is no answer are one answer here. A name that
        // does not resolve is not an interface running XDP in an unrecognised
        // mode, and reporting it as one would put a machine on a screen as
        // misconfigured rather than as unmeasured.
        assert_eq!(xdp_mode_of("no-such-interface-0"), None);
    }

    #[test]
    fn ids_metrics_expose_the_cgroup_tenant_counter() {
        // Index 5 of IDS_METRICS is where tc-ids counts tenants resolved from
        // the packet's cgroup. The kernel program owns the index, so a change
        // there without a change here would silently mislabel the counter.
        let labels = metric_labels("IDS_METRICS");
        assert_eq!(
            labels.iter().find(|(idx, _)| *idx == 5).map(|(_, l)| *l),
            Some("cgroup_resolved")
        );
    }

    #[test]
    fn ids_metrics_separate_attribution_from_tenant_resolution() {
        // The two events are unrelated: attribution happens for any packet
        // whose sending cgroup is visible, tenant resolution only for one
        // the cgroup map names. One shared index would report a tenant that
        // was never resolved.
        let labels = metric_labels("IDS_METRICS");
        assert_eq!(
            labels.iter().find(|(idx, _)| *idx == 6).map(|(_, l)| *l),
            Some("cgroup_attributed")
        );
        assert!(
            !metric_labels("THREATINTEL_METRICS")
                .iter()
                .any(|(idx, _)| *idx == 6)
        );
    }

    #[test]
    fn what_the_kernel_applied_is_counted_apart_from_what_was_decided() {
        // Slot 1 is the packet this program shot, slot 7 is the conntrack
        // entry the kernel found and marked behind it. A flow with no entry
        // is dropped and confirms nothing, so one label for both would report
        // a decision as an enforcement.
        let labels = metric_labels("IDS_METRICS");
        assert_eq!(
            labels.iter().find(|(idx, _)| *idx == 7).map(|(_, l)| *l),
            Some("ct_kill_confirmed")
        );
        assert_eq!(
            labels.iter().find(|(idx, _)| *idx == 1).map(|(_, l)| *l),
            Some("dropped")
        );
    }

    #[test]
    fn a_packet_passed_for_its_mirror_mark_is_counted_under_its_own_name() {
        // Such a packet escapes every rule, so it must never read as a
        // packet inspected or matched.
        let labels = metric_labels("IDS_METRICS");
        assert_eq!(
            labels
                .iter()
                .find(|(idx, _)| *idx == ebpf_common::ids::IDS_METRIC_MIRROR_COPIES_PASSED)
                .map(|(_, l)| *l),
            Some("mirror_copies_passed")
        );
    }

    #[test]
    fn a_shed_query_is_not_read_as_a_full_dns_ring() {
        let labels = metric_labels("DNS_METRICS");
        let label = |idx| labels.iter().find(|(i, _)| *i == idx).map(|(_, l)| *l);
        assert_eq!(
            label(ebpf_common::dns::DNS_METRIC_QUERIES_SHED),
            Some("queries_shed")
        );
        assert_eq!(
            label(ebpf_common::dns::DNS_METRIC_EVENTS_DROPPED),
            Some("events_dropped")
        );
    }

    #[test]
    fn a_segment_held_to_its_capture_budget_is_not_read_as_a_lost_event() {
        // A connection held to its share is policy, a full ring is loss: an
        // operator reads the two apart.
        let labels = metric_labels("IDS_METRICS");
        let label = |idx| labels.iter().find(|(i, _)| *i == idx).map(|(_, l)| *l);
        assert_eq!(
            label(ebpf_common::ids::IDS_METRIC_L7_OVER_BUDGET),
            Some("l7_over_budget")
        );
        assert_ne!(
            label(ebpf_common::ids::IDS_METRIC_L7_OVER_BUDGET),
            label(ebpf_common::ids::IDS_METRIC_EVENTS_DROPPED)
        );
    }

    /// Every `*_METRICS` per-CPU array the metrics loop reads, with the
    /// `ebpf-common` constant the kernel program sizes it from.
    ///
    /// A map is here or its slots are exported under positional names like
    /// `metric_17`, which tells an operator nothing.
    const KERNEL_METRIC_MAPS: &[(&str, u32)] = &[
        (
            "FIREWALL_METRICS",
            ebpf_common::firewall::FIREWALL_METRIC_COUNT,
        ),
        (
            "RATELIMIT_METRICS",
            ebpf_common::ratelimit::RATELIMIT_METRIC_COUNT,
        ),
        ("IDS_METRICS", ebpf_common::ids::IDS_METRIC_COUNT),
        ("L7_EDGE_STATS", ebpf_common::l7edge::EDGE_STAT_COUNT),
        (
            "THREATINTEL_METRICS",
            ebpf_common::threatintel::THREATINTEL_METRIC_COUNT,
        ),
        ("DNS_METRICS", ebpf_common::dns::DNS_METRIC_COUNT),
        ("DLP_METRICS", ebpf_common::dlp::DLP_METRIC_COUNT),
        ("CT_METRICS", ebpf_common::conntrack::CT_METRIC_COUNT),
        ("NAT_METRICS", ebpf_common::nat::NAT_METRIC_COUNT),
        ("SCRUB_METRICS", ebpf_common::scrub::SCRUB_METRIC_COUNT),
        ("DDOS_METRICS", ebpf_common::ddos::DDOS_METRIC_COUNT),
        ("LB_METRICS", ebpf_common::loadbalancer::LB_METRIC_COUNT),
        ("QOS_METRICS", ebpf_common::qos::QOS_METRIC_COUNT),
        (
            "ATTRIBUTION_METRICS",
            ebpf_common::attribution::ATTRIBUTION_METRIC_COUNT,
        ),
        (
            "PROCESS_METRICS",
            ebpf_common::process::PROCESS_METRIC_COUNT,
        ),
        (
            "WORKLOAD_METRICS",
            ebpf_common::workload_policy::WORKLOAD_METRIC_COUNT,
        ),
        ("SIGNAL_METRICS", ebpf_common::signal::SIGNAL_METRIC_COUNT),
        (
            "EXEC_DIGEST_METRICS",
            ebpf_common::exec_digest::EXEC_DIGEST_METRIC_COUNT,
        ),
        (
            "EXEC_NET_METRICS",
            ebpf_common::exec_network::EXEC_NET_METRIC_COUNT,
        ),
        (
            "WRITE_REFUSAL_METRICS",
            ebpf_common::write_refusal::WRITE_REFUSAL_METRIC_COUNT,
        ),
        (
            "HOST_REFUSE_METRICS",
            ebpf_common::host_refuse::HOST_REFUSE_METRIC_COUNT,
        ),
        (
            "BPF_GUARD_METRICS",
            ebpf_common::bpf_guard::BPF_GUARD_METRIC_COUNT,
        ),
        (
            "TAMPER_GUARD_METRICS",
            ebpf_common::tamper_guard::TAMPER_GUARD_METRIC_COUNT,
        ),
        (
            "REDIRECT_METRICS",
            ebpf_common::redirect::REDIRECT_METRIC_COUNT,
        ),
        (
            "QUARANTINE_METRICS",
            ebpf_common::quarantine::QUARANTINE_METRIC_COUNT,
        ),
        ("NETPOL_METRICS", ebpf_common::netpol::NETPOL_METRIC_COUNT),
        (
            "CLUSTERIP_METRICS",
            ebpf_common::clusterip::CLUSTERIP_METRIC_COUNT,
        ),
    ];

    #[test]
    fn the_shaper_reports_through_named_counters_only() {
        // tc-qos reports nothing on the event ring, so these slots are what an
        // operator watches while a link is shaped. Each one carries the name
        // of what it counts, and none claims a ring-buffer refusal the
        // program can no longer make.
        let labels: Vec<&str> = metric_labels("QOS_METRICS")
            .iter()
            .map(|(_, l)| *l)
            .collect();
        assert_eq!(
            labels,
            [
                "total_seen",
                "shaped",
                "dropped_loss",
                "dropped_queue",
                "delayed",
                "errors"
            ]
        );
        assert_eq!(
            u32::try_from(labels.len()).ok(),
            Some(ebpf_common::qos::QOS_METRIC_COUNT)
        );
    }

    #[test]
    fn every_map_labels_every_index_the_kernel_writes() {
        // The kernel program sizes each map from its `*_METRIC_COUNT`
        // constant, so a slot added there and not here is a counter the
        // kernel increments and nobody can read. Reading the count rather
        // than a number written out here is what makes that a build failure
        // in this file rather than a gap somebody notices under attack.
        for (map, count) in KERNEL_METRIC_MAPS {
            let labels = metric_labels(map);
            for idx in 0..*count {
                assert!(
                    labels.iter().any(|(i, _)| *i == idx),
                    "{map} index {idx} has no label"
                );
            }
        }
    }

    #[test]
    fn no_map_labels_an_index_the_kernel_never_writes() {
        // A label past the end of the array is read back as an error on every
        // poll and exports nothing, so it reads as a counter that stays at
        // zero rather than as a table naming a slot that does not exist.
        for (map, count) in KERNEL_METRIC_MAPS {
            for (idx, label) in metric_labels(map) {
                assert!(
                    idx < count,
                    "{map} labels index {idx} as {label}, past the {count} slots the map holds"
                );
            }
        }
    }

    #[test]
    fn every_labelled_map_is_held_to_its_kernel_slot_count() {
        // Read the arms off the source rather than listing them here, so a
        // map added to the table without a slot count fails this test instead
        // of quietly escaping both assertions above.
        let source = include_str!("ebpf_metrics.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(before, _)| before);
        let arms: Vec<&str> = production
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                let rest = trimmed.strip_prefix('"')?;
                let (name, tail) = rest.split_once('"')?;
                tail.trim_start().starts_with("=>").then_some(name)
            })
            .collect();
        assert!(
            !arms.is_empty(),
            "no map arm was read out of the label table"
        );

        for arm in arms {
            assert!(
                KERNEL_METRIC_MAPS.iter().any(|(map, _)| *map == arm),
                "{arm} is labelled but carries no kernel slot count"
            );
        }
    }

    #[test]
    fn every_map_the_agent_polls_carries_a_label_table() {
        // A map opened by the startup path and missing from the label table
        // falls through to the positional fallback, which exports every slot
        // as `index_0`, `index_1` and `errors` regardless of what the kernel
        // counts there. The per-zone maps are indexed by zone id rather than
        // by a fixed action list, so they are read by `zone_metric_labels`.
        let startup = include_str!("startup.rs");
        let mut polled: Vec<&str> = Vec::new();
        for (_, rest) in startup
            .match_indices("MetricsReader::new(")
            .map(|(i, _)| (i, &startup[i + "MetricsReader::new(".len()..]))
        {
            let Some(open) = rest.find('"') else { continue };
            let Some(len) = rest[open + 1..].find('"') else {
                continue;
            };
            let name = &rest[open + 1..open + 1 + len];
            if !name.starts_with("ZONE_METRICS") && !polled.contains(&name) {
                polled.push(name);
            }
        }
        assert!(
            !polled.is_empty(),
            "no polled map name was read out of the startup path"
        );

        for name in polled {
            assert!(
                KERNEL_METRIC_MAPS.iter().any(|(map, _)| *map == name),
                "{name} is polled but has no label table, so its slots export as positional names"
            );
        }
    }

    #[test]
    fn every_metric_index_is_declared_once() {
        for (map, _) in KERNEL_METRIC_MAPS {
            let labels = metric_labels(map);
            let mut indices: Vec<u32> = labels.iter().map(|(idx, _)| *idx).collect();
            indices.sort_unstable();
            let before = indices.len();
            indices.dedup();
            assert_eq!(indices.len(), before, "{map} declares an index twice");
        }
    }

    #[test]
    fn every_action_label_is_unique_within_its_map() {
        // Two slots sharing a label add together on the wire, so a flood
        // counter would be indistinguishable from the one beside it.
        for (map, _) in KERNEL_METRIC_MAPS {
            let mut labels: Vec<&str> = metric_labels(map).iter().map(|(_, l)| *l).collect();
            labels.sort_unstable();
            let before = labels.len();
            labels.dedup();
            assert_eq!(labels.len(), before, "{map} declares an action label twice");
        }
    }

    #[test]
    fn unknown_maps_fall_back_to_positional_labels() {
        let labels = metric_labels("SOMETHING_ELSE");
        assert_eq!(labels.len(), 3);
        assert_eq!(labels[2], (2, "errors"));
    }
}
