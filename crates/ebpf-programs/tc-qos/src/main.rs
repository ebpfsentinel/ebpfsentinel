#![no_std]
#![no_main]

use aya_ebpf::bindings::_bindgen_ty_28::BPF_SKB_TSTAMP_DELIVERY_MONO;
use aya_ebpf::helpers::generated::{bpf_skb_cgroup_id, bpf_skb_ecn_set_ce, bpf_skb_set_tstamp};
use aya_ebpf::{
    EbpfContext,
    bindings::TC_ACT_OK,
    bindings::TC_ACT_SHOT,
    btf_maps::{Array, HashMap, LruPerCpuHashMap, PerCpuArray, PerCpuHashMap},
    cty::c_void,
    helpers::{
        bpf_get_prandom_u32, bpf_ktime_get_boot_ns, bpf_ktime_get_ns, bpf_l3_csum_replace,
        bpf_skb_store_bytes,
    },
    macros::{btf_map, classifier},
    programs::TcContext,
};
use ebpf_common::{
    event::FLAG_IPV6,
    firewall::FW_EMPTY_QOS_CLASSIFIERS,
    qos::{
        MAX_QOS_CGROUP_LINKS, MAX_QOS_CGROUP_SHAPES, MAX_QOS_DSCP_UNTRUSTED,
        MAX_QOS_EDT_INTERFACES, MAX_QOS_FLOW_STATES, QOS_METRIC_COUNT, QOS_METRIC_DELAYED,
        QOS_METRIC_DROPPED_LOSS, QOS_METRIC_DROPPED_QUEUE, QOS_METRIC_ERRORS, QOS_METRIC_SHAPED,
        QOS_METRIC_TOTAL_SEEN, QOS_MODE_SHAPE, QOS_SCOPE_MASK, QOS_SCOPE_SHAPES_EMPTY,
        QOS_SCOPE_STRIDE, QOS_SHAPE_CATCHALL, QOS_SHAPE_DPORT, QOS_SHAPE_DSCP, QOS_SHAPE_FULL,
        QOS_SHAPE_HOSTS, QOS_SHAPE_HOSTS_DPORT, QOS_SHAPE_NO_DSCP, QOS_SHAPE_PORTS,
        QOS_SHAPE_PROTO, QOS_SHAPE_SPORT, QosBucketWords, QosCgroupCounters, QosCgroupShape,
        QosCharge, QosClassifierKey, QosClassifierValue, QosFlowKey, QosFlowState, QosPace,
        QosPipeConfig, QosPipeState, QosQueueConfig, QosQueueState, QosWord, VLAN_ANY, qos_charge,
        qos_charge_shared, qos_direction_matches, qos_dscp_to_set, qos_pace, qos_pipe_horizon_ns,
        qos_spacing_ns, qos_tos_with_dscp,
    },
};
use ebpf_helpers::frag;
use ebpf_helpers::increment_metric;
use ebpf_helpers::net::{
    IPV6_HDR_LEN, Ipv6Hdr, PROTO_TCP, PROTO_UDP, ipv6_addr_to_u32x4, u16_from_be_bytes,
    u32_from_be_bytes,
};
use ebpf_helpers::pktmeta;
use ebpf_helpers::raw_skb;
use ebpf_helpers::tc::{ptr_at, skip_ipv6_ext_headers};
use ebpf_helpers::tenant::{
    InterfaceGroups, TenantIfindexMap, TenantSubnetV4, TenantSubnetV6, TenantVlanMap,
    group_matches, interface_groups, tenant_v4, tenant_v6,
};
use ebpf_helpers::trace::{self, reason, stage};
use network_types::{
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

// ── Maps ────────────────────────────────────────────────────────────

/// `QoS` pipe configuration (written by userspace). Index = pipe_id (0-63).
#[btf_map]
static QOS_PIPE_CONFIG: Array<QosPipeConfig, 64> = Array::new();

/// `QoS` queue configuration (written by userspace). Index = queue_id (0-255).
#[btf_map]
static QOS_QUEUE_CONFIG: Array<QosQueueConfig, 256> = Array::new();

/// `QoS` classifier lookup: 5-tuple+DSCP -> queue_id + priority.
#[btf_map]
static QOS_CLASSIFIERS: HashMap<QosClassifierKey, QosClassifierValue, 1024> = HashMap::new();

/// Which tables userspace knows to be empty, one bit each.
///
/// The same kernel object the firewall reads: the loader pins every map under
/// its ELF name, so one publisher answers for every program declaring it. A
/// set bit means the lookups behind it can only miss. Zero means nothing has
/// been published, so every lookup stays in place - a stale value here can
/// only cost time, never a rule.
#[btf_map]
static FW_EMPTY_FEATURES: Array<u32, 1> = Array::new();

/// Which classifier shapes hold no rule, one bit each.
///
/// The classification ladder rebuilds a key from the packet once per shape a
/// rule could have been written in, which is sixteen lookups for an unmarked
/// packet and thirty for a marked one, whatever the table actually holds.
/// Userspace knows which shapes were loaded and publishes them here, so the
/// ladder walks those and skips the rest. Same inverted sense as
/// `FW_EMPTY_FEATURES`: a set bit means that shape holds nothing, zero means
/// nothing was published and every step stays in place, and a stale value can
/// only cost time rather than a rule.
#[btf_map]
static QOS_EMPTY_SHAPES: Array<u32, 1> = Array::new();

/// Read the published emptiness mask, or zero when nothing was published.
#[inline(always)]
fn empty_features() -> u32 {
    match FW_EMPTY_FEATURES.get(0) {
        Some(&mask) => mask,
        None => 0,
    }
}

/// Whether the tables behind one gate bit are known to hold nothing.
#[inline(always)]
fn feature_empty(gates: u32, bit: u32) -> bool {
    (gates & bit) != 0
}

/// Read the published shape mask, or zero when nothing was published.
#[inline(always)]
fn empty_shapes() -> u32 {
    match QOS_EMPTY_SHAPES.get(0) {
        Some(&mask) => mask,
        None => 0,
    }
}

/// Whether one shape of one scope is known to hold nothing.
#[inline(always)]
fn shape_empty(scope: u32, shape: u32) -> bool {
    (scope & (1u32 << shape)) != 0
}

/// Per-pipe token bucket. Index = pipe_id (0-63).
///
/// Shared across CPUs on purpose: a pipe's rate is a cap on everything
/// classified into it, so the credit has to be drawn from one place. A
/// per-CPU bucket would hand each core the full rate and multiply the cap by
/// the core count. Its words move only through [`MapWord`].
#[btf_map]
static QOS_PIPE_STATE: Array<QosPipeState, 64> = Array::new();

/// Per-queue token bucket: the queue's own share of its pipe. Index =
/// queue_id (0-255). Shared across CPUs for the same reason as the pipe's.
#[btf_map]
static QOS_QUEUE_STATE: Array<QosQueueState, 256> = Array::new();

/// One word of a bucket in `QOS_PIPE_STATE` or `QOS_QUEUE_STATE`, moved only
/// by the BPF atomic instructions, so the shaper's arithmetic holds while
/// every CPU charges the same bucket.
struct MapWord(*mut u64);

impl QosWord for MapWord {
    #[inline(always)]
    fn exchange(&self, value: u64) -> u64 {
        // SAFETY: a MapWord is only built on a field of a value an array
        // map lookup returned, which stays live for the program's run.
        unsafe { ebpf_helpers::atomic::exchange(self.0, value) }
    }

    #[inline(always)]
    fn fetch_add(&self, delta: u64) -> u64 {
        // SAFETY: as for exchange.
        unsafe { ebpf_helpers::atomic::fetch_add(self.0, delta) }
    }
}

/// Next free departure slot of each queue of a shaped pipe, on the
/// monotonic clock. Index = queue_id (0-255). Shared across CPUs for the same
/// reason as the buckets: the queue's rate caps every core together. A packet
/// takes its slot through [`pace_shared`], so two cores never leave at the
/// same one, and a packet dropped past the horizon writes nothing.
#[btf_map]
static QOS_QUEUE_EDT: Array<u64, 256> = Array::new();

/// Interfaces whose arriving DSCP is not trusted. A packet arriving on one
/// has its code point reset to best effort before it is classified, unless a
/// classifier then writes one: a sender beyond the boundary cannot choose its
/// own class. Key = ifindex, value unused.
#[btf_map]
static QOS_DSCP_UNTRUSTED: HashMap<u32, u8, { MAX_QOS_DSCP_UNTRUSTED as usize }> = HashMap::new();

/// Per-flow pacing state, keyed by the whole 5-tuple. Per-CPU LRU eliminates
/// cross-CPU contention, and a flow's departure times only ever matter
/// relative to its own past packets. A flow whose packets leave from two
/// CPUs keeps one floor on each, which holds its order all the same: the
/// departure computed below is the monotonic clock or the socket's own
/// departure time, each non-decreasing for one flow, plus a constant delay.
#[btf_map]
static QOS_FLOW_STATE: LruPerCpuHashMap<
    QosFlowKey,
    QosFlowState,
    { MAX_QOS_FLOW_STATES as usize },
> = LruPerCpuHashMap::new();

/// Per-CPU packet counters, the whole of what this program reports.
///
/// Shaping acts on every packet of a busy link, so a per-packet record would
/// be the loudest producer on the host. It has no event channel of its own:
/// the agent polls these slots and exports them as
/// `ebpfsentinel_packets_total{interface="QOS_METRICS",action=...}`, which
/// keeps the security alert path free of traffic that is not an alert.
#[btf_map]
static QOS_METRICS: PerCpuArray<u64, { QOS_METRIC_COUNT as usize }> = PerCpuArray::new();

/// Host-side link -> cgroup v2 id of the workload behind it.
///
/// A container's packet reaches the uplink forwarded from its veth, with no
/// socket left to ask, so `bpf_skb_cgroup_id` reads 0 there. The link it
/// arrived on is still on the packet, and the agent publishes which cgroup
/// owns each host-side end it attached to.
#[btf_map]
static QOS_CGROUP_LINKS: HashMap<u32, u64, { MAX_QOS_CGROUP_LINKS as usize }> = HashMap::new();

/// Cgroup v2 id -> the rate it is shaped to. Written whole by the agent from
/// the shaping rules and the workloads they select.
#[btf_map]
static QOS_CGROUP_SHAPES: HashMap<u64, QosCgroupShape, { MAX_QOS_CGROUP_SHAPES as usize }> =
    HashMap::new();

/// Cgroup v2 id -> earliest departure time of its next byte (monotonic ns).
///
/// Shared by every CPU because the rate is a cap on everything the cgroup
/// sends: a per-CPU clock would hand each core the full rate. A packet takes
/// its time through [`pace_shared`], so no core's packet is lost from the
/// count, and the entry is replaced by no packet once it exists.
#[btf_map]
static QOS_CGROUP_EDT: HashMap<u64, u64, { MAX_QOS_CGROUP_SHAPES as usize }> = HashMap::new();

/// Cgroup v2 id -> what the shaper did for it, per CPU. The agent sums the
/// CPUs and measures the achieved rate from the byte count.
#[btf_map]
static QOS_CGROUP_COUNTERS: PerCpuHashMap<
    u64,
    QosCgroupCounters,
    { MAX_QOS_CGROUP_SHAPES as usize },
> = PerCpuHashMap::new();

/// The interfaces, by index, whose qdisc holds a packet until its departure
/// time. A packet leaving any other interface is not shaped at all: a
/// departure time there is ignored, and the horizon would turn the shaper
/// into a policer dropping what it was meant to space out.
#[btf_map]
static QOS_EDT_INTERFACES: HashMap<u32, u8, { MAX_QOS_EDT_INTERFACES as usize }> = HashMap::new();

/// Per-interface group membership bitmask. Key = ifindex (u32), Value = group bitmask (u32).
#[btf_map]
static INTERFACE_GROUPS: InterfaceGroups = InterfaceGroups::new();

/// Tenant resolution: VLAN ID -> tenant_id.
#[btf_map]
static TENANT_VLAN_MAP: TenantVlanMap = TenantVlanMap::new();

/// Tenant resolution: ifindex -> `tenant_id`.
///
/// Distinct from `INTERFACE_GROUPS`, whose value is a group bitmask: an
/// interface in group 2 is not the property of tenant 2.
#[btf_map]
static TENANT_IFINDEX_MAP: TenantIfindexMap = TenantIfindexMap::new();

/// LPM trie for subnet-based tenant resolution (IPv4).
#[btf_map]
static TENANT_SUBNET_V4: TenantSubnetV4 = TenantSubnetV4::new();

/// LPM trie for subnet-based tenant resolution (IPv6).
#[btf_map]
static TENANT_SUBNET_V6: TenantSubnetV6 = TenantSubnetV6::new();

// ── Helper wrappers ─────────────────────────────────────────────────

#[inline(always)]
fn increment_qos_metric(traced: bool, index: u32) {
    if !traced {
        increment_metric!(QOS_METRICS, index);
    }
}

// ── Interface group helpers ──────────────────────────────────────────

/// Get the interface group membership for the current packet's ingress interface.
#[inline(always)]
fn get_iface_groups(ctx: &TcContext) -> u32 {
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    interface_groups(&INTERFACE_GROUPS, ifindex)
}

/// Resolve the tenant ID for the current packet.
/// Priority: VLAN-based > interface-based > subnet (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id(ifindex: u32, vlan_id: u16, src_ip: u32) -> u32 {
    tenant_v4(
        &TENANT_VLAN_MAP,
        &TENANT_IFINDEX_MAP,
        &TENANT_SUBNET_V4,
        ifindex,
        vlan_id,
        src_ip,
    )
}

/// Resolve the tenant ID for an IPv6 packet.
/// Priority: VLAN-based > interface-based > subnet V6 (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id_v6(ifindex: u32, vlan_id: u16, src_addr: &[u32; 4]) -> u32 {
    tenant_v6(
        &TENANT_VLAN_MAP,
        &TENANT_IFINDEX_MAP,
        &TENANT_SUBNET_V6,
        ifindex,
        vlan_id,
        src_addr,
    )
}

// ── Entry point ─────────────────────────────────────────────────────

/// TC classifier entry point for egress QoS. Default-to-pass on error.
#[classifier]
pub fn tc_qos(ctx: TcContext) -> i32 {
    dispatch(&ctx, false)
}

/// TC classifier entry point for ingress QoS. Default-to-pass on error.
///
/// The hook a packet arrives on cannot be read from the context: `skb_iif`
/// stays set to the incoming device while a forwarded packet travels the
/// egress path, which is the normal case for a router. The direction is
/// therefore carried by the entry point itself, one per hook, so a pipe can
/// be matched against the hook it is actually running on.
#[classifier]
pub fn tc_qos_ingress(ctx: TcContext) -> i32 {
    dispatch(&ctx, true)
}

#[inline(always)]
fn dispatch(ctx: &TcContext, is_ingress: bool) -> i32 {
    // A traced packet is classified and shaped like any other, against
    // buckets and departure times it reads and never writes back.
    let traced = trace::tc(ctx);
    increment_qos_metric(traced, QOS_METRIC_TOTAL_SEEN);
    let action = match try_tc_qos(ctx, is_ingress, traced) {
        Ok(action) => action,
        Err(()) => {
            increment_qos_metric(traced, QOS_METRIC_ERRORS);
            trace::tc_record(ctx, stage::QOS, reason::MALFORMED, 0, 0);
            TC_ACT_OK
        }
    };
    // Under TCX (kernel >= 6.6) returning TC_ACT_OK terminates the program
    // chain on this hook; translate a "pass" verdict to TCX_NEXT (-1) so other
    // tc programs on the same interface still run. Terminal verdicts pass through.
    if action == TC_ACT_OK { -1 } else { action }
}

// ── Shaping per cgroup ──────────────────────────────────────────────

/// The departure time already on the packet, when it is one: a timestamp of
/// the monotonic delivery kind set by the sending socket or by an earlier
/// step. A receive timestamp is on another clock and is never compared.
#[inline(always)]
fn delivery_time_on_packet(ctx: &TcContext) -> u64 {
    let skb = raw_skb(ctx);
    if unsafe { (*skb).tstamp_type } as u32 == BPF_SKB_TSTAMP_DELIVERY_MONO {
        unsafe { (*skb).tstamp }
    } else {
        0
    }
}

/// Earliest-departure-time shaping of the cgroup the packet belongs to.
///
/// Returns `true` when the packet is to be dropped, because its departure
/// would land beyond the cgroup's horizon. Every other packet leaves with a
/// departure time spaced from the previous one by the time its own bytes take
/// at the configured rate, and the fq qdisc holds it until then. A packet of
/// no cgroup, or of a cgroup without a rate, is left as it came.
#[inline(always)]
fn shape_cgroup(ctx: &TcContext, traced: bool) -> bool {
    let skb = raw_skb(ctx);
    let leaves_on = unsafe { (*skb).ifindex };
    if unsafe { QOS_EDT_INTERFACES.get(&leaves_on) }.is_none() {
        return false;
    }
    let came_in_on = unsafe { (*skb).ingress_ifindex };
    let cgroup_id = match unsafe { QOS_CGROUP_LINKS.get(&came_in_on) } {
        Some(&id) => id,
        None => unsafe { bpf_skb_cgroup_id(skb as *mut _) },
    };
    if cgroup_id == 0 {
        return false;
    }
    let shape = match unsafe { QOS_CGROUP_SHAPES.get(&cgroup_id) } {
        Some(shape) => *shape,
        None => return false,
    };

    let wire_len = unsafe { (*skb).len };
    let len = u64::from(wire_len);
    let now = unsafe { bpf_ktime_get_ns() };
    let pace = match QOS_CGROUP_EDT.get_ptr_mut(&cgroup_id) {
        Some(slot) if !traced => {
            pace_shared(slot, now, 0, wire_len, shape.ps_per_byte, shape.horizon_ns)
        }
        Some(slot) => qos_pace(
            unsafe { core::ptr::read_volatile(slot) },
            now,
            0,
            wire_len,
            shape.ps_per_byte,
            shape.horizon_ns,
        ),
        None => {
            let pace = qos_pace(0, now, 0, wire_len, shape.ps_per_byte, shape.horizon_ns);
            if let (false, QosPace::Leave { next, .. }) = (traced, pace) {
                // The first packet of a cgroup opens its slot; a CPU that
                // lost the race to open it leaves at once, as the winner did.
                let _ = QOS_CGROUP_EDT.insert(&cgroup_id, &next, BPF_NOEXIST);
            }
            pace
        }
    };
    let departure = match pace {
        QosPace::Leave { departure, .. } => departure,
        QosPace::Drop => {
            if !traced {
                count_cgroup(cgroup_id, 0, true);
            }
            return true;
        }
    };
    if traced {
        return false;
    }

    if departure > now && departure > delivery_time_on_packet(ctx) {
        unsafe {
            bpf_skb_set_tstamp(skb, departure, BPF_SKB_TSTAMP_DELIVERY_MONO);
        }
    }
    count_cgroup(cgroup_id, len, false);
    false
}

/// Add one packet to the cgroup's counters on this CPU.
#[inline(always)]
fn count_cgroup(cgroup_id: u64, len: u64, dropped: bool) {
    if let Some(counters) = QOS_CGROUP_COUNTERS.get_ptr_mut(&cgroup_id) {
        let counters = unsafe { &mut *counters };
        if dropped {
            counters.dropped_horizon += 1;
        } else {
            counters.bytes += len;
            counters.packets += 1;
        }
        return;
    }
    let first = if dropped {
        QosCgroupCounters {
            bytes: 0,
            packets: 0,
            dropped_horizon: 1,
        }
    } else {
        QosCgroupCounters {
            bytes: len,
            packets: 1,
            dropped_horizon: 0,
        }
    };
    let _ = QOS_CGROUP_COUNTERS.insert(&cgroup_id, &first, 0);
}

// ── Shaping per queue ───────────────────────────────────────────────

/// Whether the interface the packet leaves on holds a packet until its
/// departure time: only there does pacing space anything out.
#[inline(always)]
fn edt_honoured(ctx: &TcContext) -> bool {
    let leaves_on = unsafe { (*raw_skb(ctx)).ifindex };
    unsafe { QOS_EDT_INTERFACES.get(&leaves_on) }.is_some()
}

/// Earliest-departure-time pacing of a queue of a shaped pipe.
///
/// Returns `true` when the packet is to be dropped, because its departure
/// would land beyond the pipe's horizon. Every other packet leaves at the
/// queue's next free slot and moves the slot on by the time its bytes take
/// at the queue's rate; past half the horizon it carries an ECN mark, so a
/// sender slows before the drop. A trace reads the slot and writes nothing.
#[inline(always)]
fn pace_queue(
    ctx: &TcContext,
    queue_id: u32,
    queue_cfg: &QosQueueConfig,
    pipe_cfg: &QosPipeConfig,
    traced: bool,
) -> bool {
    let ps_per_byte = u64::from(queue_cfg.ps_per_byte);
    if ps_per_byte == 0 {
        return false;
    }
    let Some(slot) = QOS_QUEUE_EDT.get_ptr_mut(queue_id) else {
        return false;
    };
    let skb = raw_skb(ctx);
    let wire_len = unsafe { (*skb).len };
    let now = unsafe { bpf_ktime_get_ns() };
    let floor = delivery_time_on_packet(ctx);
    let horizon_ns = qos_pipe_horizon_ns(pipe_cfg);
    let pace = if traced {
        // A trace reads the slot as it stands and leaves it so.
        let next = unsafe { core::ptr::read_volatile(slot) };
        qos_pace(next, now, floor, wire_len, ps_per_byte, horizon_ns)
    } else {
        pace_shared(slot, now, floor, wire_len, ps_per_byte, horizon_ns)
    };
    match pace {
        QosPace::Drop => true,
        QosPace::Leave {
            departure,
            next: _,
            congested,
        } => {
            if traced {
                return false;
            }
            if departure > now {
                unsafe {
                    bpf_skb_set_tstamp(skb, departure, BPF_SKB_TSTAMP_DELIVERY_MONO);
                }
            }
            if congested {
                unsafe { bpf_skb_ecn_set_ce(skb) };
            }
            false
        }
    }
}

/// `BPF_NOEXIST`: insert only when the key is absent.
const BPF_NOEXIST: u64 = 1;

/// Lost compare-and-swaps after which a packet takes its slot by an add.
const PACE_RETRIES: u32 = 4;

/// Take one packet's departure from a slot every CPU shares.
///
/// The slot moves by compare-and-swap from the value the packet read, so two
/// CPUs never leave at the same time and the rate holds across every core. A
/// packet past the horizon writes nothing. After [`PACE_RETRIES`] lost swaps
/// the packet takes its time by an atomic add, which cannot fail: the slot
/// only moves forward, so what the add returns is at least the value read.
#[inline(always)]
fn pace_shared(
    slot: *mut u64,
    now: u64,
    floor: u64,
    len: u32,
    ps_per_byte: u64,
    horizon_ns: u64,
) -> QosPace {
    let mut tries = 0;
    while tries < PACE_RETRIES {
        // SAFETY: `slot` points at a value a map lookup returned, live for
        // the program's run.
        let next = unsafe { core::ptr::read_volatile(slot) };
        let pace = qos_pace(next, now, floor, len, ps_per_byte, horizon_ns);
        let QosPace::Leave { next: moved, .. } = pace else {
            return pace;
        };
        // SAFETY: as above.
        if unsafe { ebpf_helpers::atomic::compare_exchange(slot, next, moved) } == next {
            return pace;
        }
        tries += 1;
    }
    let spacing = qos_spacing_ns(len, ps_per_byte);
    // SAFETY: as above.
    let taken = unsafe { ebpf_helpers::atomic::fetch_add(slot, spacing) };
    let mut departure = if taken > now { taken } else { now };
    if floor > departure {
        departure = floor;
    }
    QosPace::Leave {
        departure,
        next: taken.saturating_add(spacing),
        congested: departure - now > horizon_ns / 2,
    }
}

// ── Marking ─────────────────────────────────────────────────────────

/// Whether the packet arrived on an interface whose DSCP is not trusted.
#[inline(always)]
fn dscp_untrusted(ctx: &TcContext, is_ingress: bool) -> bool {
    if !is_ingress {
        return false;
    }
    let came_in_on = unsafe { (*raw_skb(ctx)).ifindex };
    unsafe { QOS_DSCP_UNTRUSTED.get(&came_in_on) }.is_some()
}

/// Write `dscp` into the packet's traffic class, its two ECN bits kept.
///
/// The store goes through a helper, which invalidates every packet pointer
/// taken before it: callers read the header fields they need first. IPv4
/// carries a header checksum, patched by the one 16-bit word the TOS byte
/// sits in; IPv6 has none.
#[inline(always)]
fn write_dscp(ctx: &TcContext, l3_offset: usize, is_v6: bool, dscp: u8) {
    if is_v6 {
        let Ok(b0) = ctx.load::<u8>(l3_offset) else {
            return;
        };
        let Ok(b1) = ctx.load::<u8>(l3_offset + 1) else {
            return;
        };
        let tc = ((b0 & 0x0f) << 4) | (b1 >> 4);
        let new_tc = qos_tos_with_dscp(tc, dscp);
        if new_tc == tc {
            return;
        }
        let bytes = [
            (b0 & 0xf0) | (new_tc >> 4),
            ((new_tc & 0x0f) << 4) | (b1 & 0x0f),
        ];
        unsafe {
            bpf_skb_store_bytes(
                ctx.as_ptr() as *mut _,
                l3_offset as u32,
                bytes.as_ptr() as *const c_void,
                2,
                0,
            );
        }
    } else {
        let Ok(tos) = ctx.load::<u8>(l3_offset + 1) else {
            return;
        };
        let new_tos = qos_tos_with_dscp(tos, dscp);
        if new_tos == tos {
            return;
        }
        unsafe {
            bpf_skb_store_bytes(
                ctx.as_ptr() as *mut _,
                (l3_offset + 1) as u32,
                &new_tos as *const u8 as *const c_void,
                1,
                0,
            );
            // The TOS byte is the low-address half of the first header word,
            // the high byte of that word read natively on this little-endian
            // target; the version byte beside it cancels out of the diff.
            bpf_l3_csum_replace(
                ctx.as_ptr() as *mut _,
                (l3_offset + 10) as u32,
                u64::from(tos) << 8,
                u64::from(new_tos) << 8,
                2,
            );
        }
    }
}

// ── Packet processing ───────────────────────────────────────────────

#[inline(always)]
fn try_tc_qos(ctx: &TcContext, is_ingress: bool, traced: bool) -> Result<i32, ()> {
    // No rule is loaded, so the classification ladder below can only miss on
    // every one of its steps and nothing this program does past the match
    // would fire. The parse goes with it: a program behind this one that
    // needs it does its own.
    // Shaping per cgroup runs ahead of the classifiers and does not depend
    // on any being loaded: a workload's rate is a rule of its own.
    if !is_ingress && shape_cgroup(ctx, traced) {
        trace::tc_record(ctx, stage::QOS, reason::RATE, 0, 0);
        return Ok(TC_ACT_SHOT);
    }

    if feature_empty(empty_features(), FW_EMPTY_QOS_CLASSIFIERS) {
        trace::tc_record(ctx, stage::QOS, reason::DEFAULT, 0, 0);
        return Ok(TC_ACT_OK);
    }

    // The parse the chain already holds, or this program's own if it is
    // first.
    let meta = pktmeta::resolve(ctx)?;
    let flags = meta.event_flags();

    if meta.is_ipv4() {
        process_qos_v4(ctx, meta.l3(), meta.vlan_id, flags, is_ingress)
    } else if meta.is_ipv6() {
        process_qos_v6(ctx, meta.l3(), meta.vlan_id, flags, is_ingress)
    } else {
        trace::tc_record(ctx, stage::QOS, reason::MALFORMED, 0, 0);
        Ok(TC_ACT_OK)
    }
}

/// IPv4 `QoS` processing path.
#[inline(always)]
fn process_qos_v4(
    ctx: &TcContext,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
    is_ingress: bool,
) -> Result<i32, ()> {
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    // A fragment after the first carries no transport header.
    let protocol = if frag::ipv4_is_later(unsafe { (*ipv4hdr).frags }) {
        IpProto::Reserved
    } else {
        unsafe { (*ipv4hdr).proto() }.unwrap_or(IpProto::Reserved)
    };
    // Extract DSCP from TOS field (top 6 bits)
    let tos = unsafe { (*ipv4hdr).tos };
    let dscp = tos >> 2;

    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    let l4_offset = l3_offset + ihl;

    // Parse L4 ports
    let (src_port, dst_port) = match protocol {
        IpProto::Tcp => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*tcphdr).source }),
                u16_from_be_bytes(unsafe { (*tcphdr).dest }),
            )
        }
        IpProto::Udp => {
            let udphdr: *const UdpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*udphdr).src }),
                u16_from_be_bytes(unsafe { (*udphdr).dst }),
            )
        }
        _ => (0u16, 0u16),
    };

    let src_addr = [src_ip, 0, 0, 0];

    // Past the trust boundary the code point the sender chose is reset
    // before it can pick a class. Every header field is read above: the
    // rewrite invalidates the header pointer.
    let dscp = if dscp != 0 && dscp_untrusted(ctx, is_ingress) {
        if !trace::tc(ctx) {
            write_dscp(ctx, l3_offset, false, 0);
        }
        0
    } else {
        dscp
    };

    let dst_addr = [dst_ip, 0, 0, 0];

    apply_qos(
        ctx,
        &src_addr,
        &dst_addr,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol as u8,
        dscp,
        vlan_id,
        flags,
        is_ingress,
        l3_offset,
    )
}

/// IPv6 `QoS` processing path.
#[inline(always)]
fn process_qos_v6(
    ctx: &TcContext,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
    is_ingress: bool,
) -> Result<i32, ()> {
    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_raw = unsafe { (*ipv6hdr).src_addr };
    let dst_raw = unsafe { (*ipv6hdr).dst_addr };
    let src_addr = ipv6_addr_to_u32x4(&src_raw);
    let dst_addr = ipv6_addr_to_u32x4(&dst_raw);
    let next_hdr = unsafe { (*ipv6hdr).next_hdr };

    // Extract DSCP from the version/traffic-class/flow-label u32.
    // Layout (network byte order): version(4) + traffic_class(8) + flow_label(20).
    // _vtcfl is stored in big-endian; convert to host order first.
    let vtcfl = u32::from_be(unsafe { (*ipv6hdr)._vtcfl });
    // traffic_class is bits 20-27 (after version nibble)
    let traffic_class = ((vtcfl >> 20) & 0xFF) as u8;
    let dscp = traffic_class >> 2;

    let mut l4_offset = l3_offset + IPV6_HDR_LEN;
    let protocol = match skip_ipv6_ext_headers(ctx, l4_offset, next_hdr) {
        Some((proto, new_offset)) => {
            l4_offset = new_offset;
            proto
        }
        None => next_hdr,
    };

    let (src_port, dst_port) = match protocol {
        PROTO_TCP => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*tcphdr).source }),
                u16_from_be_bytes(unsafe { (*tcphdr).dest }),
            )
        }
        PROTO_UDP => {
            let udphdr: *const UdpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*udphdr).src }),
                u16_from_be_bytes(unsafe { (*udphdr).dst }),
            )
        }
        _ => (0u16, 0u16),
    };

    // The classifiers are keyed by 32-bit addresses, so an IPv6 one is
    // folded for that lookup alone; pacing keys on the whole address.
    let src_ip_hash = src_addr[0] ^ src_addr[1] ^ src_addr[2] ^ src_addr[3];
    let dst_ip_hash = dst_addr[0] ^ dst_addr[1] ^ dst_addr[2] ^ dst_addr[3];

    let dscp = if dscp != 0 && dscp_untrusted(ctx, is_ingress) {
        if !trace::tc(ctx) {
            write_dscp(ctx, l3_offset, true, 0);
        }
        0
    } else {
        dscp
    };

    apply_qos(
        ctx,
        &src_addr,
        &dst_addr,
        src_ip_hash,
        dst_ip_hash,
        src_port,
        dst_port,
        protocol,
        dscp,
        vlan_id,
        flags,
        is_ingress,
        l3_offset,
    )
}

// ── Classification ──────────────────────────────────────────────────

/// Classify a packet, first against classifiers scoped to its VLAN, then
/// against VLAN-agnostic ones. A classifier naming a VLAN therefore wins over
/// a broader one that names none, and a classifier for VLAN 0 only ever sees
/// untagged traffic.
/// Returns the matched classifier value, or None.
#[inline(always)]
fn classify(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
    vlan_id: u16,
) -> Option<QosClassifierValue> {
    // One read of the published mask for both scopes. The scope naming a VLAN
    // occupies the low bits and the one naming none the high bits, in the order
    // the ladder walks them.
    let shapes = empty_shapes();

    let in_vlan = shapes & QOS_SCOPE_MASK;
    if !scope_empty(in_vlan)
        && let Some(val) = classify_in_vlan(
            src_ip, dst_ip, src_port, dst_port, protocol, dscp, vlan_id, in_vlan,
        )
    {
        return Some(val);
    }

    let any_vlan = (shapes >> QOS_SCOPE_STRIDE) & QOS_SCOPE_MASK;
    if scope_empty(any_vlan) {
        return None;
    }
    classify_in_vlan(
        src_ip, dst_ip, src_port, dst_port, protocol, dscp, VLAN_ANY, any_vlan,
    )
}

/// Whether one scope holds no rule at all, so the whole ladder can be skipped.
#[inline(always)]
fn scope_empty(scope: u32) -> bool {
    (scope & QOS_SCOPE_SHAPES_EMPTY) == QOS_SCOPE_SHAPES_EMPTY
}

/// Progressive wildcard lookups within one VLAN scope.
///
/// A classifier encodes "any" as a zero in the match tuple, so a rule is found
/// by rebuilding its key from the packet with the fields it left open zeroed
/// out. The ladder walks from the most specific shape to the least, and a rule
/// that names a DSCP is tried before one that leaves it open: an operator who
/// wrote the DSCP down meant it to take precedence over a rule that says
/// nothing about it.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn classify_in_vlan(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
    vlan_id: u16,
    scope: u32,
) -> Option<QosClassifierValue> {
    // Whether the packet's own marking is worth a pass of its own: it has to
    // carry one, and some rule in this scope has to name one. Where neither
    // holds, the single pass below with the DSCP left open is the whole ladder.
    let marked = dscp != 0 && !shape_empty(scope, QOS_SHAPE_NO_DSCP);

    if marked
        && let Some(val) = classify_at_dscp(
            src_ip, dst_ip, src_port, dst_port, protocol, dscp, vlan_id, scope,
        )
    {
        return Some(val);
    }

    // Same ladder with the DSCP left open.
    if let Some(val) = classify_at_dscp(
        src_ip, dst_ip, src_port, dst_port, protocol, 0, vlan_id, scope,
    ) {
        return Some(val);
    }

    // Rules that name neither a host nor a port: a DSCP-only marking rule, a
    // protocol-wide rule, and the wildcard that puts everything left over
    // under a pipe.
    if marked
        && !shape_empty(scope, QOS_SHAPE_DSCP)
        && let Some(val) = lookup(0, 0, 0, 0, 0, dscp, vlan_id)
    {
        return Some(val);
    }
    if !shape_empty(scope, QOS_SHAPE_PROTO)
        && let Some(val) = lookup(0, 0, 0, 0, protocol, 0, vlan_id)
    {
        return Some(val);
    }
    if shape_empty(scope, QOS_SHAPE_CATCHALL) {
        return None;
    }
    lookup(0, 0, 0, 0, 0, 0, vlan_id)
}

/// The host/port half of the ladder, at one fixed DSCP.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn classify_at_dscp(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
    vlan_id: u16,
    scope: u32,
) -> Option<QosClassifierValue> {
    // 1. Exact 5-tuple.
    if !shape_empty(scope, QOS_SHAPE_FULL)
        && let Some(val) = lookup(src_ip, dst_ip, src_port, dst_port, protocol, dscp, vlan_id)
    {
        return Some(val);
    }
    // 2. Wildcard src_port - the ephemeral side of a connection is never named.
    if !shape_empty(scope, QOS_SHAPE_HOSTS_DPORT)
        && let Some(val) = lookup(src_ip, dst_ip, 0, dst_port, protocol, dscp, vlan_id)
    {
        return Some(val);
    }
    // 3. Wildcard both ports - a host-to-host rule.
    if !shape_empty(scope, QOS_SHAPE_HOSTS)
        && let Some(val) = lookup(src_ip, dst_ip, 0, 0, protocol, dscp, vlan_id)
    {
        return Some(val);
    }
    // 4. Wildcard IPs, exact ports - a port pair that applies to any host.
    if !shape_empty(scope, QOS_SHAPE_PORTS)
        && let Some(val) = lookup(0, 0, src_port, dst_port, protocol, dscp, vlan_id)
    {
        return Some(val);
    }
    // 5. By destination port, any host (shape all traffic to TCP/443).
    if !shape_empty(scope, QOS_SHAPE_DPORT)
        && let Some(val) = lookup(0, 0, 0, dst_port, protocol, dscp, vlan_id)
    {
        return Some(val);
    }
    // 6. By source port, any host.
    if shape_empty(scope, QOS_SHAPE_SPORT) {
        return None;
    }
    lookup(0, 0, src_port, 0, protocol, dscp, vlan_id)
}

/// One classifier map lookup for a fully-built key.
#[inline(always)]
fn lookup(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
    vlan_id: u16,
) -> Option<QosClassifierValue> {
    let key = QosClassifierKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        dscp,
        vlan_id,
    };
    unsafe { QOS_CLASSIFIERS.get(&key) }.copied()
}

// ── Core QoS logic ──────────────────────────────────────────────────

/// Apply `QoS` policy to a classified packet.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn apply_qos(
    ctx: &TcContext,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
    vlan_id: u16,
    flags: u8,
    is_ingress: bool,
    l3_offset: usize,
) -> Result<i32, ()> {
    let traced = trace::tc(ctx);
    // A pass anywhere below is the default: nothing classified the packet
    // into a pipe that shapes it.
    trace::tc_record(ctx, stage::QOS, reason::DEFAULT, 0, 0);

    // Step 1: Classify the packet
    let classifier_val = match classify(src_ip, dst_ip, src_port, dst_port, protocol, dscp, vlan_id)
    {
        Some(v) => v,
        None => return Ok(TC_ACT_OK), // No matching rule -> pass
    };

    // Check interface group membership for the classifier value.
    let iface_groups = get_iface_groups(ctx);
    if !group_matches(classifier_val.group_mask, iface_groups) {
        return Ok(TC_ACT_OK); // group mismatch -> pass
    }

    // Check tenant isolation for the classifier. The tenant is resolved
    // once per chain: read back if a program before this one left it,
    // left for the ones behind it otherwise.
    let tenant_id = match pktmeta::read_cb(ctx).and_then(|m| m.tenant()) {
        Some(t) => t,
        None => {
            let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
            let t = if (flags & FLAG_IPV6) != 0 {
                unsafe { resolve_tenant_id_v6(ifindex, vlan_id, src_addr) }
            } else {
                unsafe { resolve_tenant_id(ifindex, vlan_id, src_ip) }
            };
            if !traced {
                pktmeta::write_tenant(ctx, t);
            }
            t
        }
    };
    if classifier_val.tenant_id != 0 && classifier_val.tenant_id != tenant_id {
        return Ok(TC_ACT_OK); // tenant mismatch -> pass
    }

    // Marking belongs to the class, not to the pipe: a classifier that names
    // a code point writes it whatever its queue and pipe do with the packet.
    if let Some(mark) = qos_dscp_to_set(&classifier_val)
        && mark != dscp
        && !traced
    {
        write_dscp(ctx, l3_offset, (flags & FLAG_IPV6) != 0, mark);
    }

    // Step 2: Get queue config -> pipe config
    let queue_id = classifier_val.queue_id as u32;
    let queue_cfg = match QOS_QUEUE_CONFIG.get(queue_id) {
        Some(q) => q,
        None => return Ok(TC_ACT_OK),
    };

    if queue_cfg.enabled == 0 {
        return Ok(TC_ACT_OK);
    }

    let pipe_id = queue_cfg.pipe_id as u32;
    let pipe_cfg = match QOS_PIPE_CONFIG.get(pipe_id) {
        Some(p) => p,
        None => return Ok(TC_ACT_OK),
    };

    if pipe_cfg.enabled == 0 {
        return Ok(TC_ACT_OK);
    }

    // A pipe shapes one direction unless it declares both. Without this the
    // program, which is attached to both hooks, would charge every packet
    // against the same token bucket twice on forwarded traffic.
    if !qos_direction_matches(pipe_cfg.direction, is_ingress) {
        return Ok(TC_ACT_OK);
    }

    // Check interface group membership for the pipe.
    if !group_matches(pipe_cfg.group_mask, iface_groups) {
        return Ok(TC_ACT_OK);
    }

    // Check tenant isolation for the pipe.
    if pipe_cfg.tenant_id != 0 && pipe_cfg.tenant_id != tenant_id {
        return Ok(TC_ACT_OK); // tenant mismatch -> pass
    }

    // Step 3: Loss emulation - random drop. A trace asks what the pipe does
    // to the packet, not what a die roll did to it, so the roll is skipped
    // and the pipe reported below with its loss rate.
    if pipe_cfg.loss_rate > 0 && !traced {
        let rand = unsafe { bpf_get_prandom_u32() } % 10000;
        if rand < u32::from(pipe_cfg.loss_rate) {
            increment_qos_metric(traced, QOS_METRIC_DROPPED_LOSS);
            return Ok(TC_ACT_SHOT);
        }
    }

    // Step 4a: Shaping. A shaped pipe paces each of its queues at the
    // queue's share with a departure time, where the interface the packet
    // leaves on holds it until then. Anywhere else, ingress included, the
    // pipe polices, because a departure time there is ignored.
    let paced = pipe_cfg.ns_per_byte > 0
        && pipe_cfg.mode == QOS_MODE_SHAPE
        && !is_ingress
        && edt_honoured(ctx);
    if paced {
        if pace_queue(ctx, queue_id, queue_cfg, pipe_cfg, traced) {
            increment_qos_metric(traced, QOS_METRIC_DROPPED_QUEUE);
            trace::tc_record(ctx, stage::QOS, reason::RATE, pipe_id, queue_id);
            return Ok(TC_ACT_SHOT);
        }
        increment_qos_metric(traced, QOS_METRIC_DELAYED);
    }

    // Step 4b: Token bucket bandwidth enforcement. The queue's own share
    // passes first, whatever the other queues of the pipe are doing; beyond
    // it the packet passes only on credit the pipe still holds. A trace reads
    // both buckets as they stand and writes neither back.
    if pipe_cfg.ns_per_byte > 0 && !paced {
        let now_ns = unsafe { bpf_ktime_get_boot_ns() };
        // The bucket is charged what the packet puts on the wire, which is
        // skb->len like the pacing paths above: a GSO packet carries tens of
        // segments past its linear head, and data_end - data covers only
        // that head, so it would pass a whole burst at the price of one MTU.
        // SAFETY: the context of a TC classifier is a live __sk_buff.
        let pkt_len = u64::from(unsafe { (*raw_skb(ctx)).len });

        let should_drop = match (
            QOS_PIPE_STATE.get_ptr_mut(pipe_id),
            QOS_QUEUE_STATE.get_ptr_mut(queue_id),
        ) {
            (Some(pipe_ptr), Some(queue_ptr)) => {
                let charged = if traced {
                    // A trace charges a copy, so it reads both buckets as
                    // they stand and leaves them so.
                    // SAFETY: both pointers come from a successful lookup
                    // in an array map, so they point at live values.
                    let mut pipe_now = unsafe { *pipe_ptr };
                    // SAFETY: as above.
                    let mut queue_now = unsafe { *queue_ptr };
                    qos_charge(
                        &mut pipe_now,
                        pipe_cfg,
                        &mut queue_now,
                        queue_cfg,
                        now_ns,
                        pkt_len,
                    )
                } else {
                    // Every CPU the NIC spreads the pipe's flows over charges
                    // these two buckets at once, so each word moves only by
                    // an atomic add or exchange: a load and a store from two
                    // CPUs would lose one charge, and the pipe would pass
                    // more than its rate.
                    // SAFETY: both pointers come from a successful lookup in
                    // an array map, so each names a live value whose four
                    // u64 and i64 fields are 8-byte aligned words of it. The
                    // i64 credit is read as its two's complement u64.
                    let (pipe_tokens, pipe_stamp, queue_tokens, queue_stamp) = unsafe {
                        (
                            MapWord((&raw mut (*pipe_ptr).tokens).cast::<u64>()),
                            MapWord(&raw mut (*pipe_ptr).last_refill_ns),
                            MapWord(&raw mut (*queue_ptr).tokens),
                            MapWord(&raw mut (*queue_ptr).last_refill_ns),
                        )
                    };
                    qos_charge_shared(
                        &QosBucketWords {
                            tokens: &pipe_tokens,
                            stamp: &pipe_stamp,
                        },
                        pipe_cfg,
                        &QosBucketWords {
                            tokens: &queue_tokens,
                            stamp: &queue_stamp,
                        },
                        queue_cfg,
                        now_ns,
                        pkt_len,
                    )
                };
                if charged.running_low(pipe_cfg, queue_cfg) && !traced {
                    // SAFETY: the context of a TC classifier is a live
                    // __sk_buff.
                    unsafe { bpf_skb_ecn_set_ce(raw_skb(ctx)) };
                }
                charged.verdict == QosCharge::Drop
            }
            // Both arrays are sized for every id a config can hold, so this
            // is unreachable; passing is the safe reading of "no bucket".
            _ => false,
        };

        if should_drop {
            increment_qos_metric(traced, QOS_METRIC_DROPPED_QUEUE);
            trace::tc_record(ctx, stage::QOS, reason::RATE, pipe_id, queue_id);
            return Ok(TC_ACT_SHOT);
        }
    }

    // Step 5: EDT (Earliest Departure Time) pacing via bpf_skb_set_tstamp.
    // Sets skb->tstamp = max(now + delay_ns, prev_edt): every packet leaves
    // delay_ns after it was seen, and never ahead of the flow's previous
    // packet, so fq keeps the flow in order without the delay compounding.
    // BPF_SKB_TSTAMP_DELIVERY_MONO reads the timestamp as CLOCK_MONOTONIC,
    // which is bpf_ktime_get_ns; the boot clock drifts from it after suspend.
    if pipe_cfg.delay_ns > 0 {
        let now_ns_edt = unsafe { bpf_ktime_get_ns() };
        let flow = QosFlowKey {
            src_addr: *src_addr,
            dst_addr: *dst_addr,
            src_port,
            dst_port,
            protocol,
            is_ipv6: u8::from((flags & FLAG_IPV6) != 0),
            _padding: [0; 2],
        };
        // A departure time already set, by the sending socket or by the
        // cgroup's own rate, is a floor the delay is added onto rather than
        // a value to overwrite with an earlier one.
        let set_before = delivery_time_on_packet(ctx);
        let base = if set_before > now_ns_edt {
            set_before
        } else {
            now_ns_edt
        };
        let target = base.saturating_add(pipe_cfg.delay_ns);

        let edt = match QOS_FLOW_STATE.get_ptr_mut(&flow) {
            Some(state_ptr) => {
                let state = unsafe { &mut *state_ptr };
                let departure = if state.last_edt_ns > target {
                    state.last_edt_ns
                } else {
                    target
                };
                if !traced {
                    state.last_edt_ns = departure;
                }
                departure
            }
            None => {
                let new_state = QosFlowState {
                    last_edt_ns: target,
                    pipe_id: pipe_id as u8,
                    queue_id: queue_id as u8,
                    _padding: [0; 6],
                };
                if !traced {
                    let _ = QOS_FLOW_STATE.insert(&flow, &new_state, 0);
                }
                target
            }
        };

        unsafe {
            bpf_skb_set_tstamp(raw_skb(ctx), edt, BPF_SKB_TSTAMP_DELIVERY_MONO);
        }

        increment_qos_metric(traced, QOS_METRIC_DELAYED);
    }

    // Mark as shaped if any shaping was applied
    increment_qos_metric(traced, QOS_METRIC_SHAPED);
    trace::tc_record(ctx, stage::QOS, reason::REWRITE, pipe_id, queue_id);

    Ok(TC_ACT_OK)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
