#![no_std]
#![no_main]

use core::ffi::c_void;

use aya_ebpf::helpers::generated::{
    bpf_clone_redirect, bpf_csum_diff, bpf_get_socket_cookie, bpf_l4_csum_replace,
    bpf_skb_cgroup_id, bpf_skb_change_tail, bpf_skb_load_bytes, bpf_skb_store_bytes,
};
use aya_ebpf::{
    bindings::TC_ACT_OK,
    bindings::TC_ACT_SHOT,
    bindings::{__sk_buff, BPF_F_INGRESS, BPF_F_RECOMPUTE_CSUM},
    btf_maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    helpers::{bpf_get_prandom_u32, bpf_get_smp_processor_id, bpf_ktime_get_boot_ns, bpf_loop},
    macros::{btf_map, classifier},
    programs::TcContext,
};
use ebpf_common::{
    event::{
        EVENT_TYPE_IDS, EVENT_TYPE_L7, EVENT_TYPE_PACKET, FLAG_IPV6, L7_ACTION_CAPTURED,
        L7_ACTION_REFUSED_BEFORE_SERVER, L7Segment, MAX_L7_PAYLOAD, MAX_L7_PORTS,
        MAX_PACKET_CAPTURE, PacketCapture, PacketEvent, SMALL_L7_PAYLOAD, SMALL_PACKET_CAPTURE,
    },
    firewall::{
        FW_EMPTY_IDS_CAPTURE_PORTS, FW_EMPTY_IDS_CAPTURE_PROTOS, FW_EMPTY_IDS_PATTERNS,
        FW_EMPTY_IDS_SRC_PATTERNS, FW_EMPTY_IFACE_GROUPS, FW_EMPTY_L7_PORTS, FW_EMPTY_TENANTS,
    },
    ids::{
        IDS_ACTION_DROP, IDS_CAPTURE_PORT_ENTRIES, IDS_METRIC_CGROUP_ATTRIBUTED,
        IDS_METRIC_CGROUP_TENANT_RESOLVED, IDS_METRIC_COUNT, IDS_METRIC_CT_KILL_CONFIRMED,
        IDS_METRIC_DROPPED, IDS_METRIC_ERRORS, IDS_METRIC_EVENTS_DROPPED,
        IDS_METRIC_L7_FLOW_DROPPED, IDS_METRIC_L7_OVER_BUDGET, IDS_METRIC_MATCHED,
        IDS_METRIC_MIRROR_COPIES_PASSED, IDS_METRIC_PACKETS_CAPTURED, IDS_METRIC_PACKETS_LOST,
        IDS_METRIC_PACKETS_TRUNCATED, IDS_METRIC_TOTAL_SEEN, IDS_MIRROR_COPY_MARK,
        IDS_SAMPLING_RANDOM, IDS_SCOPE_WORKLOAD, IDS_WORKLOAD_SCOPE_MAX_ENTRIES, IdsCaptureKey,
        IdsPatternKey, IdsPatternValue, IdsSamplingConfig, IdsWorkloadScopeKey,
        L7_CAPTURE_BUDGET_MAX_ENTRIES, L7_CAPTURE_BURST_BYTES, L7_DENIED_FLOW_TTL_NS,
        L7_DENIED_FLOWS_MAX_ENTRIES, L7CaptureBudget, L7FlowKey, L7FlowVerdict,
        WORKLOAD_LINK_MAX_ENTRIES, is_mirror_copy, l7_capture_spend,
    },
    l7edge::{
        EDGE_BUF, EDGE_MAX_RULES, EDGE_STAT_COUNT, EDGE_STAT_RST_RATE_LIMITED, EDGE_STEPS,
        EDGE_VERDICT_REFUSED, EDGE_VERDICT_UNREAD, EdgeFlow, EdgeRule, EdgeWork,
        L7_EDGE_OPEN_MAX_ENTRIES, edge_finish, edge_start, edge_step, reason_stat, scan_rule,
        verdict_stat, walk_finish, walk_start,
    },
    tenant::{MAX_TENANT_SUBNET_LPM_ENTRIES, MAX_TENANT_SUBNET_V6_LPM_ENTRIES},
};
use ebpf_helpers::frag;
use ebpf_helpers::gate::{EventGate, EventGateScratch, flow_event_due};
use ebpf_helpers::kfuncs::{BpfCtOpts, CtTuple, kill_flow_via_skb_ct, skb_packet_size};
use ebpf_helpers::net::{
    IPV6_HDR_LEN, Ipv6Hdr, PROTO_TCP, PROTO_UDP, ipv6_addr_to_u32x4, u16_from_be_bytes,
    u32_from_be_bytes, u32x4_to_bytes,
};
use ebpf_helpers::pktmeta;
use ebpf_helpers::raw_skb;
use ebpf_helpers::reject::{REJECT_RATELIMIT_ENTRIES, RejectBucket, reject_allowed, reject_key};
use ebpf_helpers::ringbuf::{avail_data, backpressure_threshold, submit_flags};
use ebpf_helpers::tc::{ptr_at, skip_ipv6_ext_headers};
use ebpf_helpers::trace::{self, reason, stage};
use ebpf_helpers::{emit_packet_event, increment_metric, opaque_usize};
use network_types::{
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

// ── Constants / types from ebpf-helpers ─────────────────────────────
// Network constants, header structs, ptr_at, skip_ipv6_ext_headers,
// byte helpers, and metric/ringbuf macros are imported from ebpf_helpers.

// ── Maps ────────────────────────────────────────────────────────────

/// IDS pattern lookup: dst_port+protocol → action + rule metadata.
#[btf_map]
static IDS_PATTERNS: HashMap<IdsPatternKey, IdsPatternValue, 10240> = HashMap::new();

/// Source-port IDS pattern lookup: `src_port`+protocol → action + rule
/// metadata. Lets a rule fire on the reply leg of a flow (response from a
/// server port) on the ingress hook, where the request itself is egress
/// and never seen. The `dst_port` field of [`IdsPatternKey`] carries the
/// source port for this map.
#[btf_map]
static IDS_SRC_PATTERNS: HashMap<IdsPatternKey, IdsPatternValue, 10240> = HashMap::new();

/// Per-CPU packet counters, indexed by the `IDS_METRIC_*` constants of `ebpf-common`.
#[btf_map]
static IDS_METRICS: PerCpuArray<u64, { IDS_METRIC_COUNT as usize }> = PerCpuArray::new();

/// Kernel->userspace alert ring, 1 MiB: the IDS matches and the L7 records
/// of requests refused before the server, the two kinds an alert is raised
/// from. Captured payloads go to `CAPTURE_EVENTS`, so a burst of traffic on
/// an inspected port fills that ring and never this one: about 7,500 IDS
/// records, or about 365 refused requests of 2,152 bytes, before
/// backpressure (sizing in `ebpf_helpers::ringbuf`).
#[btf_map]
static EVENTS: RingBuf<PacketEvent, { 256 * 4096 }> = RingBuf::new();

/// Kernel->userspace capture ring, 4 MiB: L7 payloads and whole packets
/// handed up for userspace to read, about 1,460 records of 2,152 bytes
/// before backpressure. Four times the alert ring because a capture record
/// carries up to 2 KiB, and at 1 MiB it would hold about 365 of them. Each
/// direction of a connection draws on its share through `L7_CAPTURE_BUDGET`.
#[btf_map]
static CAPTURE_EVENTS: RingBuf<PacketEvent, { 1024 * 4096 }> = RingBuf::new();

/// When each flow was last reported per rule and verdict
/// (`ebpf_helpers::gate`).
#[btf_map]
static IDS_EVENT_GATE: EventGate = EventGate::new();

/// The key the gate is asked about, off the stack.
#[btf_map]
static IDS_EVENT_GATE_SLOT: EventGateScratch = EventGateScratch::new();

/// Kernel-side IDS sampling configuration (single entry).
/// Mode + rate_threshold control event emission probability.
#[btf_map]
static IDS_SAMPLING_CONFIG: Array<IdsSamplingConfig, 1> = Array::new();

/// Mirror interface config: index 0 = target ifindex, index 1 = enabled (1/0).
/// Populated by enterprise forensics module.
#[btf_map]
static IDS_MIRROR_CONFIG: Array<u32, 2> = Array::new();

/// Which optional tables userspace has loaded nothing into.
///
/// The same map the firewall and the rate limiter gate on, shared by pin
/// because the tables behind it are shared too: the tenant sources and the
/// interface groups are one kernel object across the three programs.
/// Userspace publishes a bit per empty feature and the lookup is skipped. The
/// sense is inverted on purpose: an unwritten map, or an object loaded by a
/// userspace that never heard of it, reads 0 and every lookup still happens,
/// so a stale value can only be slower, never wrong.
#[btf_map]
static FW_EMPTY_FEATURES: Array<u32, 1> = Array::new();

#[inline(always)]
fn empty_features() -> u32 {
    match FW_EMPTY_FEATURES.get(0) {
        Some(&mask) => mask,
        None => 0,
    }
}

#[inline(always)]
fn feature_empty(gates: u32, bit: u32) -> bool {
    (gates & bit) != 0
}

/// Per-interface group membership bitmask. Key = ifindex (u32), Value = group bitmask (u32).
#[btf_map]
static INTERFACE_GROUPS: HashMap<u32, u32, 64> = HashMap::new();

/// Workload link -> cgroup v2 id of the container behind it.
///
/// Written by the agent when it attaches to a container's host-side link,
/// and removed when the link goes. The packet itself cannot say: the socket
/// of a packet crossing a veth has been released by the time it reaches the
/// host side, so `bpf_skb_cgroup_id` reads 0 there.
#[btf_map]
static WORKLOAD_LINKS: HashMap<u32, u64, { WORKLOAD_LINK_MAX_ENTRIES as usize }> = HashMap::new();

/// (cgroup v2 id, rule id) pairs for the rules scoped to workloads. A scoped
/// rule applies when the pair is present; presence is the answer and the
/// value is not read.
#[btf_map]
static IDS_WORKLOAD_SCOPE: HashMap<
    IdsWorkloadScopeKey,
    u8,
    { IDS_WORKLOAD_SCOPE_MAX_ENTRIES as usize },
> = HashMap::new();

/// Tenant resolution: VLAN ID -> tenant_id.
#[btf_map]
static TENANT_VLAN_MAP: HashMap<u32, u32, 1024> = HashMap::new();

/// Tenant resolution: ifindex -> `tenant_id`.
///
/// Distinct from `INTERFACE_GROUPS`, whose value is a group bitmask: an
/// interface in group 2 is not the property of tenant 2.
#[btf_map]
static TENANT_IFINDEX_MAP: HashMap<u32, u32, 1024> = HashMap::new();

/// LPM trie for subnet-based tenant resolution (IPv4).
#[btf_map]
static TENANT_SUBNET_V4: LpmTrie<[u8; 4], u32, { MAX_TENANT_SUBNET_LPM_ENTRIES as usize }> =
    LpmTrie::new();

/// LPM trie for subnet-based tenant resolution (IPv6).
#[btf_map]
static TENANT_SUBNET_V6: LpmTrie<[u8; 16], u32, { MAX_TENANT_SUBNET_V6_LPM_ENTRIES as usize }> =
    LpmTrie::new();

/// Cgroup-based tenant resolution: cgroup v2 id → tenant_id.
/// Populated by userspace from the container resolver. Used as the
/// lowest-priority fallback (after VLAN, interface, subnet), keyed by the
/// cgroup of the socket the skb carries. That socket is bound on egress; on
/// ingress, before the stack has looked one up, there is none and this
/// fallback stays silent.
#[btf_map]
static TENANT_CGROUP_MAP: HashMap<u64, u32, 4096> = HashMap::new();

/// L7 port lookup: service port → enabled flag. When set, TCP packets of a
/// conversation with this port have their payload captured and sent to
/// userspace for L7 protocol parsing. Capacity is `MAX_L7_PORTS` (256) -
/// enough to cover databases, message brokers, caches, and custom services
/// concurrently.
#[btf_map]
static L7_PORTS: HashMap<u16, u8, { MAX_L7_PORTS as usize }> = HashMap::new();

/// Connections an L7 rule refused, one entry per direction, written by the
/// agent when a captured request matches a `deny` or `reject` rule. A packet
/// of such a connection is shot here, in both directions, until the entry
/// expires. A SYN on the same addresses and ports is shot too rather than
/// read as a new connection: nothing seen here proves the refused one is
/// over (see `l7_flow_refused`).
#[btf_map]
static L7_DENIED_FLOWS: LruHashMap<
    L7FlowKey,
    L7FlowVerdict,
    { L7_DENIED_FLOWS_MAX_ENTRIES as usize },
> = LruHashMap::new();

/// What each direction of an inspected connection may still hand up to
/// `CAPTURE_EVENTS`: a burst of `L7_CAPTURE_BURST_BYTES`, then the refill
/// rate. A direction evicted as least recently used starts from a full
/// budget again.
#[btf_map]
static L7_CAPTURE_BUDGET: LruHashMap<
    L7FlowKey,
    L7CaptureBudget,
    { L7_CAPTURE_BUDGET_MAX_ENTRIES as usize },
> = LruHashMap::new();

/// Per-CPU room for the budget a direction starts from, so seeding its
/// entry takes nothing from the classifier's frame.
#[btf_map]
static L7_CAPTURE_SEED: PerCpuArray<L7CaptureBudget, 1> = PerCpuArray::new();

/// Per-CPU room for the `L7_DENIED_FLOWS` key. The classifier's frame is
/// close to the verifier's 512-byte ceiling, so a 40-byte key is built here
/// rather than on the stack.
#[btf_map]
static L7_FLOW_SCRATCH: PerCpuArray<L7FlowKey, 1> = PerCpuArray::new();

/// The L7 rules the kernel judges on the first segment of a connection, in
/// the agent's priority order, first match deciding. Only the first
/// `L7_EDGE_COUNT[0]` entries are read; the agent writes the rules before
/// the count, so a reader never walks a half-written list past its end.
#[btf_map]
static L7_EDGE_RULES: Array<EdgeRule, { EDGE_MAX_RULES as usize }> = Array::new();

/// Number of rules in `L7_EDGE_RULES`. Zero, the default, turns the reader off.
#[btf_map]
static L7_EDGE_COUNT: Array<u32, 1> = Array::new();

/// What the reader decided, one slot per verdict and per unread reason
/// (`ebpf_common::l7edge::EDGE_STAT_*`).
#[btf_map]
static L7_EDGE_STATS: PerCpuArray<u64, { EDGE_STAT_COUNT as usize }> = PerCpuArray::new();

/// Handshakes waiting for their first data segment: the sequence number the
/// client's first payload byte carries, keyed by the client-to-server tuple.
/// Only a segment starting there is judged: a later one, a retransmission
/// after the entry went, or data in the SYN itself, is left to the agent.
#[btf_map]
static L7_EDGE_OPEN: LruHashMap<L7FlowKey, u32, { L7_EDGE_OPEN_MAX_ENTRIES as usize }> =
    LruHashMap::new();

/// The reader's buffer, scan state and verdict: about 1.4 KiB, nowhere near
/// the classifier's stack.
#[btf_map]
static L7_EDGE_WORK: PerCpuArray<EdgeWork, 1> = PerCpuArray::new();

/// The per-source throttle on forged refusals, the table `xdp-firewall-reject`
/// spends from: both programs load from the same pin path, so a source
/// refused at L4 and at L7 draws on one bucket.
#[btf_map]
static REJECT_RATELIMIT: LruHashMap<u32, RejectBucket, REJECT_RATELIMIT_ENTRIES> =
    LruHashMap::new();

/// Room for the headers of the RST pair, and what the steps of the refusal
/// hand each other, out of the classifier's frame.
#[repr(C)]
#[derive(Clone, Copy)]
struct RefuseWork {
    /// The IP header as written: 20 bytes for IPv4, 40 for IPv6.
    ip: [u8; 40],
    /// The TCP header as written, without options.
    tcp: [u8; 20],
    /// The checksum field as found, then as the probe left it.
    check: [u8; 4],
    /// The pseudo-header the TCP checksum covers.
    pseudo: [u8; 40],
    /// Destination then source hardware address.
    mac: [u8; 12],
    /// The segment's endpoints, as the denied-flow table keys them.
    flow: L7FlowKey,
    l3: u32,
    l4: u32,
    payload_len: u32,
    rule_hash: u32,
    verdict: L7FlowVerdict,
    /// Sequence and acknowledgement numbers of the refused segment.
    client_seq: u32,
    client_ack: u32,
    /// The pseudo-header sum, the same for both answers.
    pseudo_sum: u32,
    /// Non-zero when the device still has to fill the checksum in.
    offloaded: u32,
}

#[btf_map]
static L7_REFUSE_WORK: PerCpuArray<RefuseWork, 1> = PerCpuArray::new();

/// Whether either end of the conversation is a configured L7 service port.
///
/// A configured port identifies a *service*, and only the client→server
/// direction carries it as the destination. Matching the destination alone
/// would therefore capture requests and drop every response - no server
/// banner and no `ServerHello`. Both ends are checked so a
/// conversation is captured whole, whichever hook sees the packet.
#[inline(always)]
fn l7_port_configured(gates: u32, src_port: u16, dst_port: u16) -> bool {
    // No service port is configured, so both probes below can only miss.
    if feature_empty(gates, FW_EMPTY_L7_PORTS) {
        return false;
    }
    unsafe { L7_PORTS.get(&dst_port) }.is_some() || unsafe { L7_PORTS.get(&src_port) }.is_some()
}

/// Protocols whose every packet is handed to userspace whole, indexed by
/// protocol number: a rule decided on the packet names the protocol and no
/// port. 0 is not captured, which is what an unwritten entry reads.
#[btf_map]
static IDS_CAPTURE_PROTOS: Array<u8, 256> = Array::new();

/// Protocol and port pairs whose packets are handed to userspace whole when
/// either end holds the port: a rule decided on the packet lists its ports.
#[btf_map]
static IDS_CAPTURE_PORTS: HashMap<IdsCaptureKey, u8, { IDS_CAPTURE_PORT_ENTRIES as usize }> =
    HashMap::new();

/// Whether a rule loaded in userspace is decided on this packet, so the
/// packet goes up whole. Each table is skipped when userspace published it
/// empty, so with no such rule the cost is the gate word already read.
#[inline(always)]
fn packet_captured(gates: u32, protocol: u8, src_port: u16, dst_port: u16) -> bool {
    if !feature_empty(gates, FW_EMPTY_IDS_CAPTURE_PROTOS)
        && IDS_CAPTURE_PROTOS
            .get(u32::from(protocol))
            .is_some_and(|hit| *hit != 0)
    {
        return true;
    }
    if feature_empty(gates, FW_EMPTY_IDS_CAPTURE_PORTS) {
        return false;
    }
    let dst = IdsCaptureKey {
        port: dst_port,
        protocol,
        _pad: 0,
    };
    let src = IdsCaptureKey {
        port: src_port,
        protocol,
        _pad: 0,
    };
    unsafe { IDS_CAPTURE_PORTS.get(&dst) }.is_some()
        || unsafe { IDS_CAPTURE_PORTS.get(&src) }.is_some()
}

/// Small packet record: header, capture lengths, and up to
/// `SMALL_PACKET_CAPTURE` bytes from the IP header on.
#[repr(C)]
struct PacketEventSmall {
    header: PacketEvent,
    capture: PacketCapture,
    bytes: [u8; SMALL_PACKET_CAPTURE],
}

/// Full packet record, up to `MAX_PACKET_CAPTURE` bytes from the IP header.
#[repr(C)]
struct PacketEventBuf {
    header: PacketEvent,
    capture: PacketCapture,
    bytes: [u8; MAX_PACKET_CAPTURE],
}

/// Small L7 event buffer: `PacketEvent` header + `SMALL_L7_PAYLOAD` bytes
/// of payload (512 B). Used when TCP payload ≤ 512 bytes - saves ~75%
/// RingBuf space vs the full buffer.
#[repr(C)]
struct L7EventSmall {
    header: PacketEvent,
    segment: L7Segment,
    payload: [u8; SMALL_L7_PAYLOAD],
}

/// Full L7 event buffer: `PacketEvent` header + `MAX_L7_PAYLOAD` bytes
/// of payload (2 KiB). Used when TCP payload > `SMALL_L7_PAYLOAD`.
#[repr(C)]
struct L7EventBuf {
    header: PacketEvent,
    segment: L7Segment,
    payload: [u8; MAX_L7_PAYLOAD],
}

// ── Metric indices ──────────────────────────────────────────────────
//
// Owned by `ebpf-common` so the userspace label table is sized off the same
// constant this map is, and a slot added here without a label there fails
// the build rather than exporting a positional name.

const METRIC_MATCHED: u32 = IDS_METRIC_MATCHED;
const METRIC_DROPPED: u32 = IDS_METRIC_DROPPED;
const METRIC_ERRORS: u32 = IDS_METRIC_ERRORS;
const METRIC_EVENTS_DROPPED: u32 = IDS_METRIC_EVENTS_DROPPED;
const METRIC_TOTAL_SEEN: u32 = IDS_METRIC_TOTAL_SEEN;
/// Tenant resolved via cgroup_id -> TENANT_CGROUP_MAP lookup.
const METRIC_CGROUP_TENANT_RESOLVED: u32 = IDS_METRIC_CGROUP_TENANT_RESOLVED;
/// A classified packet was attributed to the cgroup that sent it. Distinct
/// from the tenant counter above: attribution needs no map entry, so
/// sharing one index would make a mapped tenant indistinguishable from any
/// container sending traffic.
const METRIC_CGROUP_ATTRIBUTED: u32 = IDS_METRIC_CGROUP_ATTRIBUTED;
/// The kernel found the conntrack entry behind a dropped packet and accepted
/// the tear-down. Counted apart from `METRIC_DROPPED` because a drop is what
/// this program decided and this is what the kernel applied: a flow with no
/// entry to tear down is dropped all the same and confirms nothing.
const METRIC_CT_KILL_CONFIRMED: u32 = IDS_METRIC_CT_KILL_CONFIRMED;
/// A packet of a connection an L7 rule refused was shot.
const METRIC_L7_FLOW_DROPPED: u32 = IDS_METRIC_L7_FLOW_DROPPED;
const METRIC_PACKETS_CAPTURED: u32 = IDS_METRIC_PACKETS_CAPTURED;
const METRIC_PACKETS_LOST: u32 = IDS_METRIC_PACKETS_LOST;
const METRIC_PACKETS_TRUNCATED: u32 = IDS_METRIC_PACKETS_TRUNCATED;
const METRIC_MIRROR_COPIES_PASSED: u32 = IDS_METRIC_MIRROR_COPIES_PASSED;
const METRIC_L7_OVER_BUDGET: u32 = IDS_METRIC_L7_OVER_BUDGET;

/// Returns `true` if `ring` has backpressure (>75% full). The macro of the
/// same name takes the map by name; this takes it by reference so one body
/// serves both rings.
#[inline(always)]
fn ring_has_backpressure<const N: usize>(ring: &RingBuf<PacketEvent, N>) -> bool {
    avail_data(ring) > backpressure_threshold(ring)
}

/// Spend `cost` bytes of this direction's capture budget. Returns `false`
/// when the budget is spent, and the segment is then not captured.
///
/// The entry is updated in place without a lock, as the per-source reject
/// buckets are: two CPUs racing on one direction cost at most a segment's
/// worth of budget either way.
#[inline(always)]
fn l7_capture_allowed(flow: &FlowMeta, cost: u32) -> bool {
    // No scratch slot means no key to account against: capture as the
    // datapath did before budgets, the ring's backpressure still applies.
    let Some(key) = fill_flow_key(flow) else {
        return true;
    };
    // SAFETY: a helper with no argument and no side effect.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    // SAFETY: the per-CPU key slot filled above, held for this call.
    let key = unsafe { &*key };
    if let Some(budget) = L7_CAPTURE_BUDGET.get_ptr_mut(key) {
        // SAFETY: the pointer is the map's value for this key.
        let Some(next) = l7_capture_spend(unsafe { *budget }, now, cost) else {
            return false;
        };
        // SAFETY: as above; a racing write from another CPU is the
        // imprecision the doc comment accepts.
        unsafe { *budget = next };
        return true;
    }
    let Some(seed) = L7_CAPTURE_SEED.get_ptr_mut(0) else {
        return true;
    };
    // SAFETY: this CPU's seed slot, held for the length of this call.
    unsafe {
        (*seed).tokens = L7_CAPTURE_BURST_BYTES.saturating_sub(cost);
        (*seed)._pad = 0;
        (*seed).refilled_ns = now;
        let _ = L7_CAPTURE_BUDGET.insert(key, &*seed, 0);
    }
    true
}

/// Returns `true` if the event should be sampled out (i.e., skipped).
/// When sampling mode is `IDS_SAMPLING_NONE` or the config map is empty,
/// all events pass through (no sampling).
#[inline(always)]
fn should_skip_by_sampling() -> bool {
    if let Some(cfg) = IDS_SAMPLING_CONFIG.get(0)
        && cfg.mode == IDS_SAMPLING_RANDOM
    {
        let rand = unsafe { bpf_get_prandom_u32() };
        return rand > cfg.rate_threshold;
    }
    false
}

// ── Interface group helpers ──────────────────────────────────────────

/// Get the interface group membership for the current packet's ingress interface.
#[inline(always)]
fn get_iface_groups(ctx: &TcContext, gates: u32) -> u32 {
    // With no interface assigned to a group, every rule is floating and the
    // lookup can only miss.
    if feature_empty(gates, FW_EMPTY_IFACE_GROUPS) {
        return 0;
    }
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    match unsafe { INTERFACE_GROUPS.get(&ifindex) } {
        Some(&groups) => groups,
        None => 0,
    }
}

/// Check if a rule's `group_mask` matches the interface's group membership.
#[inline(always)]
fn group_matches(rule_group_mask: u32, iface_groups: u32) -> bool {
    let mask = rule_group_mask & 0x7FFF_FFFF;
    if mask == 0 {
        return true;
    }
    let hit = (mask & iface_groups) != 0;
    let invert = (rule_group_mask & 0x8000_0000) != 0;
    hit != invert
}

/// Resolve the tenant ID for the current packet.
/// Priority: VLAN-based > interface-based > subnet (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id(
    ctx: &TcContext,
    ifindex: u32,
    vlan_id: u16,
    src_ip: u32,
    gates: u32,
    traced: bool,
) -> u32 {
    // Nothing maps a tenant, so the four lookups below can only miss and the
    // answer is the default tenant.
    if feature_empty(gates, FW_EMPTY_TENANTS) {
        return 0;
    }
    unsafe {
        // Priority 1: VLAN-based (if packet has VLAN tag)
        if vlan_id != 0 {
            let vlan_key = vlan_id as u32;
            if let Some(&tid) = TENANT_VLAN_MAP.get(&vlan_key) {
                return tid;
            }
        }
        // Priority 2: Interface-based
        if let Some(&tid) = TENANT_IFINDEX_MAP.get(&ifindex) {
            return tid;
        }
        // Priority 3: Subnet-based (LPM trie on src_ip)
        if src_ip != 0 {
            let key = Key::new(32, src_ip.to_be_bytes());
            if let Some(&tid) = TENANT_SUBNET_V4.get(&key) {
                return tid;
            }
        }
        // Priority 4: Cgroup-based, from the socket the skb carries. Never
        // the current task's cgroup: a classifier also runs in softirq,
        // where the current task is whichever one the interrupt landed on.
        let cgroup_id = bpf_skb_cgroup_id(raw_skb(ctx) as *mut _);
        if cgroup_id != 0
            && let Some(&tid) = TENANT_CGROUP_MAP.get(&cgroup_id)
        {
            increment_metric(traced, METRIC_CGROUP_TENANT_RESOLVED);
            return tid;
        }
        // Default tenant
        0
    }
}

/// Resolve the tenant ID for an IPv6 packet.
/// Priority: VLAN-based > interface-based > subnet V6 (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id_v6(
    ctx: &TcContext,
    ifindex: u32,
    vlan_id: u16,
    src_addr: &[u32; 4],
    gates: u32,
    traced: bool,
) -> u32 {
    if feature_empty(gates, FW_EMPTY_TENANTS) {
        return 0;
    }
    unsafe {
        // Priority 1: VLAN-based (if packet has VLAN tag)
        if vlan_id != 0 {
            let vlan_key = vlan_id as u32;
            if let Some(&tid) = TENANT_VLAN_MAP.get(&vlan_key) {
                return tid;
            }
        }
        // Priority 2: Interface-based
        if let Some(&tid) = TENANT_IFINDEX_MAP.get(&ifindex) {
            return tid;
        }
        // Priority 3: Subnet-based (LPM trie on IPv6 src_addr)
        let addr_bytes = u32x4_to_bytes(src_addr);
        let key = Key::new(128, addr_bytes);
        if let Some(&tid) = TENANT_SUBNET_V6.get(&key) {
            return tid;
        }
        // Priority 4: Cgroup-based, from the socket the skb carries (see
        // the IPv4 resolver for why never the current task's).
        let cgroup_id = bpf_skb_cgroup_id(raw_skb(ctx) as *mut _);
        if cgroup_id != 0
            && let Some(&tid) = TENANT_CGROUP_MAP.get(&cgroup_id)
        {
            increment_metric(traced, METRIC_CGROUP_TENANT_RESOLVED);
            return tid;
        }
        // Default tenant
        0
    }
}

/// Whether a rule scoped to workloads applies to this packet.
///
/// The workload is the container behind the link the packet is on, as the
/// agent recorded it, and otherwise the cgroup of the socket that sent it.
/// The link comes first because it is authoritative where it exists: a
/// packet on a container's veth belongs to that container whatever task the
/// kernel happens to be running. A packet attributable to no cgroup is out
/// of every scope.
#[inline(always)]
fn workload_scope_matches(ctx: &TcContext, rule_id: u32) -> bool {
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    let cgroup_id = match unsafe { WORKLOAD_LINKS.get(&ifindex) } {
        Some(&id) => id,
        None => unsafe { bpf_skb_cgroup_id(raw_skb(ctx) as *mut _) },
    };
    if cgroup_id == 0 {
        return false;
    }
    let key = IdsWorkloadScopeKey {
        cgroup_id,
        rule_id,
        _padding: 0,
    };
    unsafe { IDS_WORKLOAD_SCOPE.get(&key) }.is_some()
}

// ── Container cgroup attribution ────────────────────────────────────

/// Resolve the cgroup v2 id to attribute to a classified packet.
///
/// On the egress path (where tc-ids is also attached when container
/// awareness is enabled) the kernel has already bound the originating
/// socket to the skb, so `bpf_skb_cgroup_id` returns the cgroup of the
/// process that generated the packet - i.e. the container that opened the
/// outbound connection. On ingress `skb->sk` is not yet set and this
/// returns 0. The current task's cgroup is deliberately not tried instead:
/// a classifier runs in softirq as often as in process context, and there
/// the current task is whichever one the interrupt landed on, so its cgroup
/// would attribute the packet to an unrelated container.
///
/// Returns 0 when no socket is bound, in which case userspace leaves the
/// alert un-enriched.
#[inline(always)]
unsafe fn resolve_skb_cgroup_id(ctx: &TcContext) -> u64 {
    unsafe {
        let from_skb = bpf_skb_cgroup_id(raw_skb(ctx) as *mut _);
        if from_skb != 0 {
            increment_metric(trace::tc(ctx), METRIC_CGROUP_ATTRIBUTED);
        }
        from_skb
    }
}

// ── Entry point ─────────────────────────────────────────────────────

/// TC classifier entry point. Delegates to try_tc_ids; any error returns TC_ACT_OK
/// (default-to-pass on internal error: a fault in the program never cuts traffic).
#[classifier]
pub fn tc_ids(ctx: TcContext) -> i32 {
    // A forensics mirror copy is this program's own output, not traffic. On a
    // mirror target that carries the chain it would match the rule that
    // mirrored it and be cloned again, so it passes uninspected. It is still
    // counted: anything else carrying the mark escapes the IDS the same way,
    // and the counter is where an operator sees that happen.
    // SAFETY: `mark` is a readable field of the classifier's `__sk_buff`.
    if is_mirror_copy(unsafe { (*raw_skb(&ctx)).mark }) {
        increment_metric(false, METRIC_MIRROR_COPIES_PASSED);
        return -1;
    }
    // A traced packet is matched like any other, and moves no counter,
    // raises no event, mirrors nothing and tears no flow down.
    let traced = trace::tc(&ctx);
    increment_metric(traced, METRIC_TOTAL_SEEN);
    let action = match try_tc_ids(&ctx) {
        Ok(action) => action,
        Err(()) => {
            increment_metric(traced, METRIC_ERRORS);
            trace::tc_record(&ctx, stage::IDS, reason::MALFORMED, 0, 0);
            TC_ACT_OK
        }
    };
    // Under TCX (kernel >= 6.6) returning TC_ACT_OK terminates the program
    // chain on this hook; translate a "pass" verdict to TCX_NEXT (-1) so other
    // tc programs on the same interface still run. Terminal verdicts pass through.
    if action == TC_ACT_OK { -1 } else { action }
}

// ── XDP metadata reading ────────────────────────────────────────────

// ── Packet processing ───────────────────────────────────────────────

#[inline(always)]
fn try_tc_ids(ctx: &TcContext) -> Result<i32, ()> {
    // The parse the chain already holds, or this program's own if it is
    // first.
    let meta = pktmeta::resolve(ctx)?;
    let flags = meta.event_flags();

    if meta.is_ipv4() {
        process_ids_v4(ctx, meta.l3(), meta.vlan_id, flags)
    } else if meta.is_ipv6() {
        process_ids_v6(ctx, meta.l3(), meta.vlan_id, flags)
    } else {
        trace::tc_record(ctx, stage::IDS, reason::MALFORMED, 0, 0);
        Ok(TC_ACT_OK)
    }
}

/// Packet identity fields shared across the IDS detection and L7 event
/// emitters. Bundled into one value so the hot-path helper signatures stay
/// small; every consumer is `#[inline(always)]`, so the struct is flattened
/// away by the optimiser and costs nothing at runtime.
struct FlowMeta {
    src_addr: [u32; 4],
    dst_addr: [u32; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    vlan_id: u16,
    /// `action` of the L7 record this segment raises.
    l7_action: u8,
}

/// IPv4 IDS processing path.
#[inline(always)]
fn process_ids_v4(ctx: &TcContext, l3_offset: usize, vlan_id: u16, flags: u8) -> Result<i32, ()> {
    // Read the empty-feature bitmask once: every gate below reads this copy.
    let gates = empty_features();
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    // A fragment after the first carries no transport header.
    let protocol = if frag::ipv4_is_later(unsafe { (*ipv4hdr).frags }) {
        IpProto::Reserved
    } else {
        unsafe { (*ipv4hdr).proto() }.unwrap_or(IpProto::Reserved)
    };
    // The number as carried, which the enum loses for a protocol it does not
    // name.
    let protocol_number = unsafe { *ipv4hdr.cast::<u8>().add(9) };

    // ihl() returns the header length in bytes (already multiplied by 4)
    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    let l4_offset = l3_offset + ihl;

    // Parse L4 ports. For TCP, keep a reference to the header so we can
    // reuse it for doff() in the L7 path (avoids a duplicate ptr_at).
    let mut tcp_hdr_ptr: Option<*const TcpHdr> = None;
    let (src_port, dst_port) = match protocol {
        IpProto::Tcp => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            tcp_hdr_ptr = Some(tcphdr);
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

    let mut flow = FlowMeta {
        src_addr: [src_ip, 0, 0, 0],
        dst_addr: [dst_ip, 0, 0, 0],
        src_port,
        dst_port,
        flags,
        vlan_id,
        l7_action: L7_ACTION_CAPTURED,
    };

    // L7 payload capture (independent of IDS patterns).
    // Reuse the TCP header pointer from the port parse above.
    if let Some(tcphdr) = tcp_hdr_ptr
        && l7_port_configured(gates, src_port, dst_port)
    {
        if let Some(rule_hash) = l7_flow_refused(&flow) {
            return Ok(drop_refused_l7_flow(ctx, &flow, rule_hash));
        }
        let tcp_data_off = (unsafe { (*tcphdr).doff() } as usize) * 4;
        let l7_offset = l4_offset + tcp_data_off;
        let refused = l7_edge_judge(ctx, &flow, tcphdr, l7_offset);
        if refused.is_some() {
            flow.l7_action = L7_ACTION_REFUSED_BEFORE_SERVER;
        }
        // bpf_skb_load_bytes handles fragmented packets natively
        // (via skb_header_pointer), so linearization via
        // bpf_skb_pull_data is unnecessary and wastes ~1µs on
        // large packets. Removed in favour of direct load.
        emit_l7_event(ctx, &flow, l7_offset, tcp_seq(tcphdr));
        if let Some((rule_hash, payload_len)) = refused {
            return Ok(l7_edge_refuse_from(
                ctx,
                &flow,
                l3_offset,
                l4_offset,
                payload_len,
                rule_hash,
            ));
        }
    }

    if packet_captured(gates, protocol_number, src_port, dst_port) {
        emit_packet(ctx, &flow, l3_offset, protocol_number);
    }

    // IDS pattern matching (key is port+protocol, no IP in key)
    process_ids_pattern(ctx, &flow, protocol as u8, gates)
}

/// IPv6 IDS processing path.
#[inline(always)]
fn process_ids_v6(ctx: &TcContext, l3_offset: usize, vlan_id: u16, flags: u8) -> Result<i32, ()> {
    let gates = empty_features();
    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).src_addr });
    let dst_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).dst_addr });
    let raw_next_hdr = unsafe { (*ipv6hdr).next_hdr };

    // Skip IPv6 extension headers to find the actual L4 protocol.
    let (next_hdr, l4_offset) =
        skip_ipv6_ext_headers(ctx, l3_offset + IPV6_HDR_LEN, raw_next_hdr).ok_or(())?;

    // Parse L4 ports. For TCP, keep a reference to the header so we can
    // reuse it for doff() in the L7 path (avoids a duplicate ptr_at).
    let mut tcp_hdr_ptr: Option<*const TcpHdr> = None;
    let (src_port, dst_port) = if next_hdr == PROTO_TCP {
        let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
        tcp_hdr_ptr = Some(tcphdr);
        (
            u16_from_be_bytes(unsafe { (*tcphdr).source }),
            u16_from_be_bytes(unsafe { (*tcphdr).dest }),
        )
    } else if next_hdr == PROTO_UDP {
        let udphdr: *const UdpHdr = unsafe { ptr_at(ctx, l4_offset)? };
        (
            u16_from_be_bytes(unsafe { (*udphdr).src }),
            u16_from_be_bytes(unsafe { (*udphdr).dst }),
        )
    } else {
        (0u16, 0u16)
    };

    let mut flow = FlowMeta {
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        flags,
        vlan_id,
        l7_action: L7_ACTION_CAPTURED,
    };

    // L7 payload capture for IPv6 TCP.
    // Reuse the TCP header pointer from the port parse above.
    if let Some(tcphdr) = tcp_hdr_ptr
        && l7_port_configured(gates, src_port, dst_port)
    {
        if let Some(rule_hash) = l7_flow_refused(&flow) {
            return Ok(drop_refused_l7_flow(ctx, &flow, rule_hash));
        }
        let tcp_data_off = (unsafe { (*tcphdr).doff() } as usize) * 4;
        let l7_offset = l4_offset + tcp_data_off;
        let refused = l7_edge_judge(ctx, &flow, tcphdr, l7_offset);
        if refused.is_some() {
            flow.l7_action = L7_ACTION_REFUSED_BEFORE_SERVER;
        }
        // bpf_skb_load_bytes handles fragments natively - no
        // linearization needed (see IPv4 path comment).
        emit_l7_event(ctx, &flow, l7_offset, tcp_seq(tcphdr));
        if let Some((rule_hash, payload_len)) = refused {
            return Ok(l7_edge_refuse_from(
                ctx,
                &flow,
                l3_offset,
                l4_offset,
                payload_len,
                rule_hash,
            ));
        }
    }

    if packet_captured(gates, next_hdr, src_port, dst_port) {
        emit_packet(ctx, &flow, l3_offset, next_hdr);
    }

    // IDS pattern matching (key is port+protocol, same map for v4/v6)
    process_ids_pattern(ctx, &flow, next_hdr, gates)
}

/// Look up an IDS pattern with the per-tenant rule contract: try the
/// packet's own tenant first, then fall back to the global (tenant 0) entry.
/// A standalone OSS agent only ever resolves tenant 0, so the fallback
/// collapses to a single lookup and behaviour is unchanged.
#[inline(always)]
unsafe fn lookup_ids_pattern<const MAX_ENTRIES: usize>(
    map: &'static HashMap<IdsPatternKey, IdsPatternValue, MAX_ENTRIES>,
    tenant_id: u32,
    port: u16,
    protocol: u8,
) -> Option<&'static IdsPatternValue> {
    unsafe {
        let tenant_key = IdsPatternKey {
            tenant_id,
            dst_port: port,
            protocol,
            _padding: 0,
        };
        if let Some(p) = map.get(&tenant_key) {
            return Some(p);
        }
        if tenant_id != 0 {
            let global_key = IdsPatternKey {
                tenant_id: 0,
                dst_port: port,
                protocol,
                _padding: 0,
            };
            return map.get(&global_key);
        }
        None
    }
}

/// IDS pattern lookup and action (shared by v4/v6 - key is tenant+port+protocol).
#[inline(always)]
fn process_ids_pattern(
    _ctx: &TcContext,
    flow: &FlowMeta,
    protocol: u8,
    gates: u32,
) -> Result<i32, ()> {
    let src_addr = &flow.src_addr;
    let dst_addr = &flow.dst_addr;
    let src_port = flow.src_port;
    let dst_port = flow.dst_port;
    let flags = flow.flags;
    let vlan_id = flow.vlan_id;
    let traced = trace::tc(_ctx);

    // No rule is loaded on either leg, so both lookups can only miss and
    // nothing this program does below would fire.
    if feature_empty(gates, FW_EMPTY_IDS_PATTERNS)
        && feature_empty(gates, FW_EMPTY_IDS_SRC_PATTERNS)
    {
        trace::tc_record(_ctx, stage::IDS, reason::DEFAULT, 0, 0);
        return Ok(TC_ACT_OK);
    }

    // Resolve the packet's tenant once per chain rather than once per
    // program: a classifier before this one may have left it, and what this
    // one resolves is left for the ones behind it. Rule lookup is
    // tenant-scoped with a fall back to the global (tenant 0) rule.
    let tenant_id = match pktmeta::read_cb(_ctx).and_then(|m| m.tenant()) {
        Some(t) => t,
        None => {
            let ifindex = unsafe { (*raw_skb(_ctx)).ifindex };
            let t = if (flags & FLAG_IPV6) != 0 {
                unsafe { resolve_tenant_id_v6(_ctx, ifindex, vlan_id, src_addr, gates, traced) }
            } else {
                unsafe { resolve_tenant_id(_ctx, ifindex, vlan_id, src_addr[0], gates, traced) }
            };
            pktmeta::write_tenant(_ctx, t);
            t
        }
    };

    // Match on destination port first (the request leg), then fall back to
    // source port (the reply leg) so server-response rules fire on ingress.
    let dst_hit = if feature_empty(gates, FW_EMPTY_IDS_PATTERNS) {
        None
    } else {
        unsafe { lookup_ids_pattern(&IDS_PATTERNS, tenant_id, dst_port, protocol) }
    };
    let pattern = match dst_hit {
        Some(p) => p,
        None => {
            if feature_empty(gates, FW_EMPTY_IDS_SRC_PATTERNS) {
                trace::tc_record(_ctx, stage::IDS, reason::DEFAULT, 0, 0);
                return Ok(TC_ACT_OK);
            }
            match unsafe { lookup_ids_pattern(&IDS_SRC_PATTERNS, tenant_id, src_port, protocol) } {
                Some(p) => p,
                None => {
                    trace::tc_record(_ctx, stage::IDS, reason::DEFAULT, 0, 0);
                    return Ok(TC_ACT_OK);
                }
            }
        }
    };

    // Check interface group membership before applying IDS action.
    let iface_groups = get_iface_groups(_ctx, gates);
    if !group_matches(pattern.group_mask, iface_groups) {
        trace::tc_record(_ctx, stage::IDS, reason::DEFAULT, 0, 0);
        return Ok(TC_ACT_OK); // group mismatch -> pass
    }
    if pattern.scope == IDS_SCOPE_WORKLOAD && !workload_scope_matches(_ctx, pattern.rule_id) {
        trace::tc_record(_ctx, stage::IDS, reason::DEFAULT, 0, 0);
        return Ok(TC_ACT_OK); // workload outside the rule's scope -> pass
    }

    increment_metric(traced, METRIC_MATCHED);
    trace::tc_record(
        _ctx,
        stage::IDS,
        reason::RULE,
        pattern.rule_id,
        u32::from(pattern.action),
    );

    // Kernel-side sampling: skip event emission probabilistically,
    // but always enforce the drop action for IPS mode.
    if !traced && !should_skip_by_sampling() {
        emit_ids_event(_ctx, flow, protocol, pattern.action, pattern.rule_id);

        // Packet mirroring for forensics (enterprise feature, controlled by config map)
        if let Some(mirror_enabled) = IDS_MIRROR_CONFIG.get(1)
            && *mirror_enabled == 1
            && let Some(ifindex) = IDS_MIRROR_CONFIG.get(0)
            && *ifindex > 0
        {
            let target_ifindex = *ifindex;
            let skb = raw_skb(_ctx);
            // The copy carries the mirror mark, which every tc_ids it meets on
            // the way to the sink passes untouched; the packet itself goes on
            // with the mark it came with.
            // SAFETY: `mark` is a readable and writable field of the
            // classifier's `__sk_buff`, and `skb` is the program's own context.
            unsafe {
                let mark = (*skb).mark;
                (*skb).mark = IDS_MIRROR_COPY_MARK;
                bpf_clone_redirect(
                    skb.cast(),
                    target_ifindex,
                    0, // flags: 0 = transmit on the target's egress (BPF_F_INGRESS unset)
                );
                (*skb).mark = mark;
            }
        }
    }

    if pattern.action == IDS_ACTION_DROP {
        // Tear the kernel netfilter conntrack entry behind this flow
        // down, by collapsing its timeout onto the gc rather than by
        // setting a status bit: `IPS_DYING` is in the kernel's
        // unchangeable mask and refused from a BPF program every time.
        // What it buys is that a dropped flow stops occupying an entry
        // it will never close on its own, since it never re-enters
        // netfilter. The userspace IdsAppService counter (ids_ct_dying)
        // is incremented by the packet pipeline, and it counts verdicts
        // rather than packets: it is what the agent decided, not what
        // the kernel did about it.
        //
        // One attempt per packet this branch shoots, which is why
        // METRIC_DROPPED below doubles as the attempt count and no
        // second slot restates it. The attempt and the drop have to
        // stay in this branch together, or the confirmation counter
        // loses the denominator that makes it readable.
        let tuple = if (flags & FLAG_IPV6) != 0 {
            CtTuple::v6(*src_addr, *dst_addr, src_port, dst_port)
        } else {
            CtTuple::v4(src_addr[0], dst_addr[0], src_port, dst_port)
        };
        let mut opts = if protocol == PROTO_TCP {
            BpfCtOpts::tcp()
        } else {
            BpfCtOpts::udp()
        };
        // The helper reports whether an entry was found and the kernel
        // accepted the tear-down, which is the kernel's own word on the
        // enforcement rather than ours.
        if !traced && unsafe { kill_flow_via_skb_ct(raw_skb(_ctx) as *mut _, tuple, &mut opts) } {
            increment_metric(traced, METRIC_CT_KILL_CONFIRMED);
        }

        increment_metric(traced, METRIC_DROPPED);
        Ok(TC_ACT_SHOT)
    } else {
        Ok(TC_ACT_OK)
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Sequence number of the segment's first payload byte, host order.
#[inline(always)]
fn tcp_seq(tcphdr: *const TcpHdr) -> u32 {
    // SAFETY: `tcphdr` was bounds-checked by `ptr_at` before it was kept.
    u32_from_be_bytes(unsafe { (*tcphdr).seq })
}

/// Whether the segment opens a connection: SYN without ACK.
#[inline(always)]
fn opening_syn(tcphdr: *const TcpHdr) -> bool {
    // SAFETY: `tcphdr` was bounds-checked by `ptr_at` before it was kept.
    unsafe { (*tcphdr).syn() != 0 && (*tcphdr).ack() == 0 }
}

/// The rule hash of the refusal standing against this packet's connection,
/// or `None` when the connection is not refused.
///
/// An entry past its expiry is removed and lets the packet through, and
/// only that lifts a refusal. A SYN on a refused tuple is shot like any
/// other segment of it: the refused connection may still be open at the
/// server, where its RST was withheld by the per-source throttle or lost on
/// the way, and a server answers a SYN on an open connection with a
/// challenge ACK and keeps it (RFC 5961). Lifting the refusal on a SYN, or
/// on a FIN or RST the client sends, would let a client that sends one go
/// on writing to the connection it was refused. The cost is that a client
/// reusing the exact same source port towards the same service inside the
/// refusal's lifetime is refused too; an ephemeral source port makes that
/// rare, and the entry expires on its own.
#[inline(always)]
fn l7_flow_refused(flow: &FlowMeta) -> Option<u32> {
    let key = L7_FLOW_SCRATCH.get_ptr_mut(0)?;
    // SAFETY: the per-CPU slot belongs to this program for the length of
    // this call; the classifier does not run re-entrantly on one CPU.
    let key = unsafe { &mut *key };
    key.src_addr = flow.src_addr;
    key.dst_addr = flow.dst_addr;
    key.src_port = flow.src_port;
    key.dst_port = flow.dst_port;
    key.ipv6 = u8::from((flow.flags & FLAG_IPV6) != 0);
    key._padding = [0; 3];
    // SAFETY: the value is copied out before the map is touched again.
    let verdict = unsafe { L7_DENIED_FLOWS.get(key) }.copied()?;
    // SAFETY: a helper with no argument and no side effect.
    if unsafe { bpf_ktime_get_boot_ns() } >= verdict.expires_boot_ns {
        let _ = L7_DENIED_FLOWS.remove(key);
        return None;
    }
    Some(verdict.rule_hash)
}

/// Shoot a packet of a refused connection and tear its conntrack entry down,
/// as an IDS drop does, so the connection stops holding an entry it will
/// never close.
#[inline(always)]
fn drop_refused_l7_flow(ctx: &TcContext, flow: &FlowMeta, rule_hash: u32) -> i32 {
    let traced = trace::tc(ctx);
    trace::tc_record(ctx, stage::IDS, reason::LIST, rule_hash, TC_ACT_SHOT as u32);
    if !traced {
        let tuple = if (flow.flags & FLAG_IPV6) != 0 {
            CtTuple::v6(flow.src_addr, flow.dst_addr, flow.src_port, flow.dst_port)
        } else {
            CtTuple::v4(
                flow.src_addr[0],
                flow.dst_addr[0],
                flow.src_port,
                flow.dst_port,
            )
        };
        let mut opts = BpfCtOpts::tcp();
        // SAFETY: the context is this program's own `__sk_buff`.
        if unsafe { kill_flow_via_skb_ct(raw_skb(ctx) as *mut _, tuple, &mut opts) } {
            increment_metric(traced, METRIC_CT_KILL_CONFIRMED);
        }
    }
    increment_metric(traced, METRIC_L7_FLOW_DROPPED);
    TC_ACT_SHOT
}

// ── Refusal before the server ───────────────────────────────────────

/// TCP flags of the RST the client receives, and of the one the server does.
const TCP_RST_ACK: u8 = 0x14;
const TCP_RST: u8 = 0x04;
/// Data offset byte of a 20-byte TCP header.
const TCP_DOFF_5: u8 = 0x50;
const TCP_HDR: u32 = 20;
const IPV4_HDR: u32 = 20;
const ETH_ADDRS: u32 = 12;
/// Which answer `l7_edge_answer` writes.
const TO_CLIENT: u32 = 0;
const TO_SERVER: u32 = 1;

/// Refuse the request the first segment carries: the client receives a RST
/// that answers its segment, the server receives one in its place, and the
/// connection is refused for whatever else either side sends on it.
///
/// The segment itself becomes both answers. Cut to its TCP header, it is
/// turned around and cloned back the way it came with the mirror mark, which
/// every classifier of this chain lets pass; then turned again and let go on
/// towards the server. Every checksum is written whole: the pseudo-header and
/// the 20-byte header are all a RST covers, so no byte the cut took away has
/// to be accounted for. A segment whose checksum the device still has to fill
/// in (an offloaded send, a coalesced receive) keeps that arrangement and
/// carries the pseudo-header sum only, which is what the device adds to.
///
/// Past the per-source bucket, or when the segment cannot be turned (IPv4
/// options, IPv6 extension headers, a helper refusing), the segment is shot:
/// the refusal holds and only the answer is missing.
///
/// The work is three functions called one after the other, never one from
/// another: the verifier adds the frames of a call chain together, and the
/// classifier leaves too little of the 512 bytes for one function doing it
/// all.
#[inline(always)]
fn l7_edge_refuse_from(
    ctx: &TcContext,
    flow: &FlowMeta,
    l3_offset: usize,
    l4_offset: usize,
    payload_len: u32,
    rule_hash: u32,
) -> i32 {
    let Some(w) = L7_REFUSE_WORK.get_ptr_mut(0) else {
        return TC_ACT_SHOT;
    };
    // SAFETY: this CPU's refusal slot; the classifier does not run
    // re-entrantly on one CPU.
    unsafe {
        (*w).flow = L7FlowKey {
            src_addr: flow.src_addr,
            dst_addr: flow.dst_addr,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            ipv6: u8::from((flow.flags & FLAG_IPV6) != 0),
            _padding: [0; 3],
        };
        (*w).l3 = l3_offset as u32;
        (*w).l4 = l4_offset as u32;
        (*w).payload_len = payload_len;
        (*w).rule_hash = rule_hash;
    }
    let skb = raw_skb(ctx) as *mut __sk_buff;
    if l7_edge_refuse(skb) != 0
        || l7_edge_answer(skb, TO_CLIENT) != 0
        || l7_edge_answer(skb, TO_SERVER) != 0
    {
        return TC_ACT_SHOT;
    }
    TC_ACT_OK
}

#[inline(always)]
fn helper_ok(ret: i64) -> Result<(), ()> {
    if ret < 0 { Err(()) } else { Ok(()) }
}

#[inline(always)]
fn step(result: Result<(), ()>) -> i32 {
    if result.is_ok() { 0 } else { -1 }
}

/// Fold a 32-bit one's complement sum to 16 bits.
#[inline(always)]
fn csum_fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// One's complement sum of `len` bytes at `at`, added to `seed`.
#[inline(always)]
fn csum_of(at: *mut u8, len: u32, seed: u32) -> u32 {
    // SAFETY: `at` points into this CPU's refusal work slot and `len` bytes
    // of it are in bounds; the helper reads them and writes nothing.
    unsafe { bpf_csum_diff(core::ptr::null_mut(), 0, at.cast(), len, seed) as u32 }
}

#[inline(always)]
fn refuse_work() -> Option<&'static mut RefuseWork> {
    // SAFETY: this CPU's refusal slot, filled by the classifier just before
    // and held by it until the refusal is over.
    L7_REFUSE_WORK.get_ptr_mut(0).map(|w| unsafe { &mut *w })
}

/// Record the refusal, spend the source's token, and cut the segment to the
/// headers both answers are made of. Zero when the answers may be written.
///
/// A global function, verified once for both families.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn l7_edge_refuse(skb: *mut __sk_buff) -> i32 {
    let Some(w) = refuse_work() else {
        return -1;
    };
    deny_both_directions(w);
    if !reject_allowed(&REJECT_RATELIMIT, reject_key(&w.flow.src_addr), false) {
        edge_count(EDGE_STAT_RST_RATE_LIMITED);
        return -1;
    }
    step(cut_segment(skb, w))
}

/// Record the refusal against both directions of the connection, so its
/// retransmissions and whatever the server would still send are shot.
#[inline(always)]
fn deny_both_directions(w: &mut RefuseWork) {
    // SAFETY: a helper with no argument and no side effect.
    w.verdict.expires_boot_ns = unsafe { bpf_ktime_get_boot_ns() } + L7_DENIED_FLOW_TTL_NS;
    w.verdict.rule_hash = w.rule_hash;
    w.verdict._padding = 0;
    let _ = L7_DENIED_FLOWS.insert(&w.flow, &w.verdict, 0);
    core::mem::swap(&mut w.flow.src_addr, &mut w.flow.dst_addr);
    core::mem::swap(&mut w.flow.src_port, &mut w.flow.dst_port);
    let _ = L7_DENIED_FLOWS.insert(&w.flow, &w.verdict, 0);
    core::mem::swap(&mut w.flow.src_addr, &mut w.flow.dst_addr);
    core::mem::swap(&mut w.flow.src_port, &mut w.flow.dst_port);
}

/// Read the headers, learn who fills the checksum in, cut the payload away
/// and prepare the IP header and pseudo-header both answers share.
#[inline(always)]
fn cut_segment(skb: *mut __sk_buff, w: &mut RefuseWork) -> Result<(), ()> {
    let (l3, l4) = (w.l3, w.l4);
    let ipv6 = w.flow.ipv6 != 0;
    let ip_len = if ipv6 { IPV6_HDR_LEN as u32 } else { IPV4_HDR };
    // A header the turn would have to rewrite beyond its fixed part (IPv4
    // options, IPv6 extension headers) is not answered.
    if l4 != l3 + ip_len {
        return Err(());
    }
    let check_at = l4 + 16;
    // SAFETY (every helper below): `skb` is this program's own context and
    // every pointer is into the refusal slot, in bounds for its length.
    unsafe {
        helper_ok(bpf_skb_load_bytes(
            skb.cast(),
            l3,
            w.ip.as_mut_ptr().cast(),
            ip_len,
        ))?;
        helper_ok(bpf_skb_load_bytes(
            skb.cast(),
            l4,
            w.tcp.as_mut_ptr().cast(),
            TCP_HDR,
        ))?;
        if l3 >= ETH_ADDRS + 2 {
            helper_ok(bpf_skb_load_bytes(
                skb.cast(),
                0,
                w.mac.as_mut_ptr().cast(),
                ETH_ADDRS,
            ))?;
        }
        // Whether the device still has to fill the checksum in. A one's
        // complement adjustment of the field reaches it unless the segment
        // is left to the device, which then sums the bytes itself; the field
        // is put back as it was either way.
        w.check[0] = w.tcp[16];
        w.check[1] = w.tcp[17];
        helper_ok(bpf_l4_csum_replace(skb, check_at, 0, 1, 0))?;
        helper_ok(bpf_skb_load_bytes(
            skb.cast(),
            check_at,
            w.check.as_mut_ptr().add(2).cast(),
            2,
        ))?;
        w.offloaded = u32::from(w.check[0] == w.check[2] && w.check[1] == w.check[3]);
        if w.offloaded == 0 {
            helper_ok(bpf_skb_store_bytes(
                skb,
                check_at,
                w.check.as_ptr().cast(),
                2,
                0,
            ))?;
        }
        helper_ok(bpf_skb_change_tail(skb, l4 + TCP_HDR, 0))?;
    }
    w.client_seq = u32::from_be_bytes([w.tcp[4], w.tcp[5], w.tcp[6], w.tcp[7]]);
    w.client_ack = u32::from_be_bytes([w.tcp[8], w.tcp[9], w.tcp[10], w.tcp[11]]);

    // The IP header as both answers carry it, less the addresses' order.
    let pseudo_len = if ipv6 {
        w.ip[4..6].copy_from_slice(&(TCP_HDR as u16).to_be_bytes());
        w.pseudo[..32].copy_from_slice(&w.ip[8..40]);
        w.pseudo[32..36].copy_from_slice(&TCP_HDR.to_be_bytes());
        w.pseudo[36] = 0;
        w.pseudo[37] = 0;
        w.pseudo[38] = 0;
        w.pseudo[39] = PROTO_TCP;
        40
    } else {
        w.ip[2..4].copy_from_slice(&((IPV4_HDR + TCP_HDR) as u16).to_be_bytes());
        w.ip[10] = 0;
        w.ip[11] = 0;
        let check = !csum_fold(csum_of(w.ip.as_mut_ptr(), IPV4_HDR, 0));
        w.ip[10..12].copy_from_slice(&check.to_ne_bytes());
        w.pseudo[..8].copy_from_slice(&w.ip[12..20]);
        w.pseudo[8] = 0;
        w.pseudo[9] = PROTO_TCP;
        w.pseudo[10..12].copy_from_slice(&(TCP_HDR as u16).to_be_bytes());
        12
    };
    // The pseudo-header sum does not depend on the addresses' order, so it
    // serves both answers.
    w.pseudo_sum = csum_of(w.pseudo.as_mut_ptr(), pseudo_len, 0);
    Ok(())
}

/// Write one of the two RSTs into the segment, from the headers the cut
/// prepared. The client's is turned around and cloned back the way the
/// segment came; the server's, turned again, is the segment going on.
///
/// A global function, verified once for both answers and both families.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn l7_edge_answer(skb: *mut __sk_buff, to: u32) -> i32 {
    let Some(w) = refuse_work() else {
        return -1;
    };
    swap_endpoints(w);
    if to == TO_SERVER {
        // The segment's own sequence number, the next the server expects, so
        // the connection closes there too.
        write_rst(w, w.client_seq, 0, TCP_RST);
        return step(store_headers(skb, w));
    }
    // The client's acknowledgement, and the segment it answers acknowledged.
    write_rst(
        w,
        w.client_ack,
        w.client_seq.wrapping_add(w.payload_len),
        TCP_RST_ACK,
    );
    if store_headers(skb, w).is_err() {
        return -1;
    }
    // SAFETY: `mark`, `ifindex` and `ingress_ifindex` are fields of this
    // program's own `__sk_buff`; the mark is put back once the clone is out.
    unsafe {
        let mark = (*skb).mark;
        (*skb).mark = IDS_MIRROR_COPY_MARK;
        // On the receiving side the RST leaves by the device the segment came
        // in by; on the sending side it is handed back to this host's stack.
        let ifindex = (*skb).ifindex;
        let flags = if (*skb).ingress_ifindex == ifindex {
            0
        } else {
            u64::from(BPF_F_INGRESS)
        };
        let sent = bpf_clone_redirect(skb, ifindex, flags);
        (*skb).mark = mark;
        step(helper_ok(sent))
    }
}

/// Turn the addresses, the ports and the hardware addresses around.
#[inline(always)]
fn swap_endpoints(w: &mut RefuseWork) {
    if w.flow.ipv6 != 0 {
        swap_run::<8, 24, 16, 40>(&mut w.ip);
    } else {
        swap_run::<12, 16, 4, 40>(&mut w.ip);
    }
    swap_run::<0, 2, 2, 20>(&mut w.tcp);
    swap_run::<0, 6, 6, 12>(&mut w.mac);
}

/// Swap the `LEN` bytes at `A` with those at `B`, at offsets the compiler
/// can see, so no bound is left to check at run time.
#[inline(always)]
fn swap_run<const A: usize, const B: usize, const LEN: usize, const N: usize>(bytes: &mut [u8; N]) {
    let mut i = 0;
    while i < LEN {
        let t = bytes[A + i];
        bytes[A + i] = bytes[B + i];
        bytes[B + i] = t;
        i += 1;
    }
}

/// Fill the TCP header of a RST and its checksum.
#[inline(always)]
fn write_rst(w: &mut RefuseWork, seq: u32, ack: u32, flags: u8) {
    w.tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    w.tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    w.tcp[12] = TCP_DOFF_5;
    w.tcp[13] = flags;
    w.tcp[16] = 0;
    w.tcp[17] = 0;
    w.tcp[18] = 0;
    w.tcp[19] = 0;
    let check = if w.offloaded != 0 {
        // The device adds the header to what the field holds.
        csum_fold(w.pseudo_sum)
    } else {
        !csum_fold(csum_of(w.tcp.as_mut_ptr(), TCP_HDR, w.pseudo_sum))
    };
    w.tcp[16..18].copy_from_slice(&check.to_ne_bytes());
}

/// Write the turned headers into the segment. A receive checksum the device
/// computed over the whole packet follows every byte that changes.
#[inline(always)]
fn store_headers(skb: *mut __sk_buff, w: &RefuseWork) -> Result<(), ()> {
    let recompute = u64::from(BPF_F_RECOMPUTE_CSUM);
    let ip_len = if w.flow.ipv6 != 0 {
        IPV6_HDR_LEN as u32
    } else {
        IPV4_HDR
    };
    // SAFETY: `skb` is this program's own context and every source is in
    // the refusal slot, in bounds for its length.
    unsafe {
        if w.l3 >= ETH_ADDRS + 2 {
            helper_ok(bpf_skb_store_bytes(
                skb,
                0,
                w.mac.as_ptr().cast(),
                ETH_ADDRS,
                0,
            ))?;
        }
        helper_ok(bpf_skb_store_bytes(
            skb,
            w.l3,
            w.ip.as_ptr().cast(),
            ip_len,
            recompute,
        ))?;
        helper_ok(bpf_skb_store_bytes(
            skb,
            w.l4,
            w.tcp.as_ptr().cast(),
            TCP_HDR,
            recompute,
        ))
    }
}

// ptr_at, skip_ipv6_ext_headers imported from ebpf_helpers::tc

// ── First-segment reader ────────────────────────────────────────────

/// Fill the per-CPU flow key with this segment's tuple.
#[inline(always)]
fn fill_flow_key(flow: &FlowMeta) -> Option<*mut L7FlowKey> {
    let key = L7_FLOW_SCRATCH.get_ptr_mut(0)?;
    // SAFETY: the per-CPU slot belongs to this program for the length of
    // this call; the classifier does not run re-entrantly on one CPU.
    let k = unsafe { &mut *key };
    k.src_addr = flow.src_addr;
    k.dst_addr = flow.dst_addr;
    k.src_port = flow.src_port;
    k.dst_port = flow.dst_port;
    k.ipv6 = u8::from((flow.flags & FLAG_IPV6) != 0);
    k._padding = [0; 3];
    Some(key)
}

#[inline(always)]
fn edge_count(slot: u32) {
    if let Some(counter) = L7_EDGE_STATS.get_ptr_mut(slot) {
        // SAFETY: a per-CPU slot, written by this CPU only.
        unsafe { *counter += 1 };
    }
}

/// `bpf_loop` body: open the scan (iteration 0 only).
#[inline(never)]
unsafe extern "C" fn edge_open_cb(_index: u32, _ctx: *mut c_void) -> i64 {
    if let Some(w) = L7_EDGE_WORK.get_ptr_mut(0) {
        // SAFETY: this CPU's work slot, held for the length of the judgement.
        edge_start(unsafe { &mut *w });
    }
    1
}

/// `bpf_loop` body: one step of the reader, 1 once it is done.
#[inline(never)]
unsafe extern "C" fn edge_read_cb(_index: u32, _ctx: *mut c_void) -> i64 {
    match L7_EDGE_WORK.get_ptr_mut(0) {
        // SAFETY: as above.
        Some(w) => i64::from(edge_step(unsafe { &mut *w })),
        None => 1,
    }
}

/// `bpf_loop` body: close the scan and set the walk up (iteration 0 only).
#[inline(never)]
unsafe extern "C" fn edge_close_cb(_index: u32, _ctx: *mut c_void) -> i64 {
    let count = L7_EDGE_COUNT.get(0).copied().unwrap_or(0);
    if let Some(w) = L7_EDGE_WORK.get_ptr_mut(0) {
        // SAFETY: as above.
        let w = unsafe { &mut *w };
        edge_finish(w);
        if !walk_start(w, count) {
            // Nothing to walk: mark the list as read to its end.
            w.outcome.count = 0;
        }
    }
    1
}

/// `bpf_loop` body: compare one rule, 1 once the walk is decided or done.
#[inline(never)]
unsafe extern "C" fn edge_rule_cb(index: u32, _ctx: *mut c_void) -> i64 {
    // The compiler knows the function answers 0 or 1 and would hand its
    // result back untested; the verifier knows only a global function's
    // type, and wants a callback's answer proved to be 0 or 1.
    i64::from(opaque_usize(l7_edge_rule(index) as usize) != 0)
}

/// Compare rule `index` against the fields read; 1 once the walk is decided
/// or done. A global function, so the verifier walks its byte loops once
/// rather than once for every state a caller arrives in.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn l7_edge_rule(index: u32) -> u32 {
    let Some(w) = L7_EDGE_WORK.get_ptr_mut(0) else {
        return 1;
    };
    // SAFETY: this CPU's work slot, held for the length of the judgement.
    let w = unsafe { &mut *w };
    if index >= w.outcome.count {
        return 1;
    }
    let Some(rule) = L7_EDGE_RULES.get(index) else {
        return 1;
    };
    u32::from(scan_rule(rule, &w.fields, &w.flow, &mut w.outcome))
}

/// Read the segment loaded into the work slot and walk the rules over it.
/// A global function for the same reason as `l7_edge_rule`: the packet
/// paths reaching it share one verification.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn l7_edge_eval(_unused: u32) -> u32 {
    // SAFETY: the callbacks are this program's own functions; they find the
    // work slot themselves and take no context.
    unsafe {
        let none = core::ptr::null_mut();
        bpf_loop(1, edge_open_cb as *mut c_void, none, 0);
        bpf_loop(EDGE_STEPS, edge_read_cb as *mut c_void, none, 0);
        bpf_loop(1, edge_close_cb as *mut c_void, none, 0);
        bpf_loop(EDGE_MAX_RULES, edge_rule_cb as *mut c_void, none, 0);
    }
    let Some(w) = L7_EDGE_WORK.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: as above.
    let w = unsafe { &mut *w };
    walk_finish(w);
    if let Some(slot) = verdict_stat(w.outcome.verdict) {
        edge_count(slot);
    }
    if w.outcome.verdict == EDGE_VERDICT_UNREAD
        && let Some(slot) = reason_stat(w.outcome.reason)
    {
        edge_count(slot);
    }
    0
}

/// Judge the first data segment of a client-to-server connection against
/// the rules the kernel holds, and count the answer.
///
/// Fail-open by construction: a segment the reader could not read, or that
/// no deny rule matched, goes on to the capture and the IDS below as before.
/// A deny answers with the rule hash and the segment's payload length, for
/// the caller to refuse it.
#[inline(always)]
fn l7_edge_judge(
    ctx: &TcContext,
    flow: &FlowMeta,
    tcphdr: *const TcpHdr,
    l7_offset: usize,
) -> Option<(u32, u32)> {
    let count = L7_EDGE_COUNT.get(0).copied()?;
    if count == 0 || trace::tc(ctx) {
        return None;
    }
    // The client speaks first in HTTP and TLS: judge what goes to the service.
    // SAFETY: a lookup of a local key, the value is only tested.
    unsafe { L7_PORTS.get(&flow.dst_port) }?;
    let key = fill_flow_key(flow)?;
    // SAFETY: the key slot filled above.
    let key = unsafe { &*key };
    if opening_syn(tcphdr) {
        let next = tcp_seq(tcphdr).wrapping_add(1);
        let _ = L7_EDGE_OPEN.insert(key, &next, 0);
        return None;
    }
    let pkt_len = unsafe { skb_packet_size(raw_skb(ctx) as *mut _) }
        .map_or(ctx.len() as usize, |total| total as usize);
    let avail = pkt_len.saturating_sub(l7_offset);
    if avail == 0 {
        return None;
    }
    // SAFETY: the value is copied out before the map is touched again.
    let expected = (unsafe { L7_EDGE_OPEN.get(key) }).copied()?;
    let _ = L7_EDGE_OPEN.remove(key);
    if tcp_seq(tcphdr) != expected {
        return None;
    }
    let w = L7_EDGE_WORK.get_ptr_mut(0)?;
    let to_load = if avail > EDGE_BUF { EDGE_BUF } else { avail };
    let to_load = opaque_usize(to_load).clamp(1, EDGE_BUF);
    // SAFETY: the destination is this CPU's work buffer, `EDGE_BUF` bytes.
    let loaded = unsafe {
        bpf_skb_load_bytes(
            raw_skb(ctx) as *const _,
            l7_offset as u32,
            (*w).buf.as_mut_ptr() as *mut _,
            to_load as u32,
        )
    };
    if loaded < 0 {
        return None;
    }
    // SAFETY: this CPU's work slot.
    unsafe {
        (*w).scan.len = to_load as u32;
        (*w).flow = EdgeFlow {
            src_addr: flow.src_addr,
            dst_addr: flow.dst_addr,
            dst_port: flow.dst_port,
            family: if (flow.flags & FLAG_IPV6) != 0 { 6 } else { 4 },
            _pad: 0,
        };
    }
    l7_edge_eval(0);
    // SAFETY: this CPU's work slot, written by the evaluation above.
    let outcome = unsafe { (*w).outcome };
    (outcome.verdict == EDGE_VERDICT_REFUSED).then_some((outcome.rule_hash, avail as u32))
}

/// Emit the IDS event for a matched packet.
///
/// The event macro returns early when the RingBuf is backlogged, so the emit
/// needs a boundary of its own: a bare `return` inside `process_ids_pattern`
/// would skip the mirroring and the enforcement that follow it. That boundary
/// used to be an immediately invoked closure, which is the one body in this
/// program LLVM declined to inline, and a second frame cost the program its
/// load outright: the verifier adds the frames of a call chain together and
/// refuses more than 512 bytes, which the classifier's own 488 plus the
/// closure's 40 overran, so `tc_ids` loaded nowhere and every IDS alert,
/// every mirrored frame and every automated response went with it. A named
/// function keeps the boundary in the source and takes it out of the object.
#[inline(always)]
fn emit_ids_event(ctx: &TcContext, flow: &FlowMeta, protocol: u8, action: u8, rule_id: u32) {
    // A rule keyed on a port and protocol matches every packet of a flow to
    // it: one event a second per flow and rule, the matched counter exact.
    if !flow_event_due(
        &IDS_EVENT_GATE,
        &IDS_EVENT_GATE_SLOT,
        &flow.src_addr,
        &flow.dst_addr,
        flow.src_port,
        flow.dst_port,
        protocol,
        action,
        rule_id,
    ) {
        return;
    }
    let cgroup_id = unsafe { resolve_skb_cgroup_id(ctx) };
    let src_addr = &flow.src_addr;
    let dst_addr = &flow.dst_addr;
    emit_packet_event!(EVENTS, IDS_METRICS, METRIC_EVENTS_DROPPED,
        src_addr, dst_addr, flow.src_port, flow.dst_port, protocol,
        EVENT_TYPE_IDS, action, rule_id, flow.flags, flow.vlan_id;
        tc ctx, cgroup cgroup_id);
}

/// Increment a per-CPU metric counter.
#[inline(always)]
fn increment_metric(traced: bool, index: u32) {
    if !traced {
        increment_metric!(IDS_METRICS, index);
    }
}

/// Emit an L7 event: `PacketEvent` header + raw payload bytes from the packet.
///
/// Uses tiered `RingBuf` reservation to minimize bandwidth:
/// - Packets with <= 512 bytes of TCP payload -> `L7EventSmall` (624 bytes)
/// - Packets with > 512 bytes -> `L7EventBuf` (2160 bytes, up to 2048 payload bytes)
///
/// Both tiers use compile-time constant lengths for `bpf_skb_load_bytes`
/// (required by the eBPF verifier on kernel 6.1+).
///
/// Uses a `bpf_dynptr` (kernel 6.4+ kfunc) to query the full packet size
/// including fragments without linearization, then falls back to
/// `ctx.len()` if the dynptr creation fails (should not happen on the 6.18 floor).
#[inline(always)]
fn emit_l7_event(ctx: &TcContext, flow: &FlowMeta, l7_offset: usize, seq: u32) {
    // A traced packet is nobody's traffic, so its payload is not captured.
    if trace::tc(ctx) {
        return;
    }

    // Full packet size including non-linear fragments, which `ctx.len()`
    // alone does not count. Falls back to `ctx.len()` if the dynptr cannot
    // be created (should not happen on the 6.18 floor). Protocol classification is
    // userspace work: the payload below is what it runs on.
    let pkt_len = unsafe { skb_packet_size(raw_skb(ctx) as *mut _) }
        .map_or(ctx.len() as usize, |total| total as usize);
    let payload_avail = pkt_len.saturating_sub(l7_offset);
    // A segment with no L7 payload (a bare ACK) carries nothing to inspect,
    // and spends no budget.
    if payload_avail == 0 {
        return;
    }

    let segment = L7Segment {
        tcp_seq: seq,
        wire_len: payload_avail as u32,
    };
    // A request refused before the server is an alert: it goes to the alert
    // ring and is never held to the connection's capture budget.
    if flow.l7_action == L7_ACTION_REFUSED_BEFORE_SERVER {
        emit_l7_on(&EVENTS, ctx, flow, l7_offset, payload_avail, segment);
        return;
    }
    if ring_has_backpressure(&CAPTURE_EVENTS) {
        increment_metric(false, METRIC_EVENTS_DROPPED);
        return;
    }
    let cost = if payload_avail > MAX_L7_PAYLOAD {
        MAX_L7_PAYLOAD
    } else {
        payload_avail
    };
    if !l7_capture_allowed(flow, cost as u32) {
        increment_metric(false, METRIC_L7_OVER_BUDGET);
        return;
    }
    emit_l7_on(
        &CAPTURE_EVENTS,
        ctx,
        flow,
        l7_offset,
        payload_avail,
        segment,
    );
}

/// Emit one L7 record on `ring`, in the tier its payload fits.
#[inline(always)]
fn emit_l7_on<const N: usize>(
    ring: &RingBuf<PacketEvent, N>,
    ctx: &TcContext,
    flow: &FlowMeta,
    l7_offset: usize,
    payload_avail: usize,
    segment: L7Segment,
) {
    if ring_has_backpressure(ring) {
        increment_metric(false, METRIC_EVENTS_DROPPED);
        return;
    }
    if payload_avail <= SMALL_L7_PAYLOAD {
        emit_l7_small(ring, ctx, flow, l7_offset, payload_avail, segment);
    } else {
        emit_l7_full(ring, ctx, flow, l7_offset, payload_avail, segment);
    }
}

/// Small L7 event (624 bytes): for packets with at most 512 bytes of TCP payload.
#[inline(always)]
fn emit_l7_small<const N: usize>(
    ring: &RingBuf<PacketEvent, N>,
    ctx: &TcContext,
    flow: &FlowMeta,
    l7_offset: usize,
    payload_avail: usize,
    segment: L7Segment,
) {
    // Bound the copy to what the packet actually carries, capped at the
    // buffer size. The clamp gives the verifier a known upper bound for
    // the `bpf_skb_load_bytes` length, and loading the exact available
    // length avoids the fixed-size load failing on short packets.
    let to_load = if payload_avail > SMALL_L7_PAYLOAD {
        SMALL_L7_PAYLOAD
    } else {
        payload_avail
    };
    // A segment with no L7 payload (e.g. a bare ACK) carries nothing to
    // inspect, so skip it.
    if to_load == 0 {
        return;
    }
    // The verifier snapshots a register's range into its spill slot *at spill
    // time* and never back-propagates a later refinement. The RingBuf reserve
    // below spills `to_load`, and LLVM places that spill before the `== 0`
    // guard above - so the reloaded length feeding `bpf_skb_load_bytes` carries
    // `[0, CAP]` and the helper rejects the zero case ("R4 invalid zero-sized
    // read"). Route the value through a barrier (so LLVM cannot re-prove it
    // non-zero and elide the lower clamp) then clamp to `[1, CAP]`: the stored
    // value now carries the lower bound, which survives the spill/reload.
    let to_load = opaque_usize(to_load).clamp(1, SMALL_L7_PAYLOAD);
    if let Some(mut entry) = ring.reserve_untyped::<L7EventSmall>(0) {
        let ptr = entry.as_mut_ptr();
        let loaded = unsafe {
            fill_l7_header(ctx, &mut (*ptr).header, flow, to_load as u32);
            (*ptr).segment = segment;
            // `bpf_skb_load_bytes` marks its destination region initialized
            // for the verifier, so no separate memset of the payload is
            // needed - an explicit memset of a RingBuf reservation explodes
            // verifier state on the byte-by-byte `compiler_builtins` lowering.
            bpf_skb_load_bytes(
                raw_skb(ctx) as *const _,
                l7_offset as u32,
                (*ptr).payload.as_mut_ptr() as *mut _,
                to_load as u32,
            )
        };
        // Skipping the memset is what makes a failed load dangerous: the
        // payload would still hold whatever the ring last carried, and the
        // header would advertise it as `to_load` bytes of this packet. Drop
        // the record rather than hand userspace someone else's traffic.
        if loaded < 0 {
            entry.discard(0);
            increment_metric(false, METRIC_ERRORS);
        } else {
            entry.submit(submit_flags(avail_data(ring)));
        }
    } else {
        increment_metric(false, METRIC_EVENTS_DROPPED);
    }
}

/// Full L7 event (2160 bytes): for packets with > 512 bytes TCP payload.
///
/// Emitted via `RingBuf`. TC programs are not sleepable, so the
/// sleepable arena-alloc kfunc is unavailable here; the copy-based
/// `RingBuf` path is the sole transport.
#[inline(always)]
fn emit_l7_full<const N: usize>(
    ring: &RingBuf<PacketEvent, N>,
    ctx: &TcContext,
    flow: &FlowMeta,
    l7_offset: usize,
    payload_avail: usize,
    segment: L7Segment,
) {
    // Bound the copy to what the packet actually carries, capped at the
    // buffer size. The clamp gives the verifier a known upper bound for
    // the `bpf_skb_load_bytes` length, and loading the exact available
    // length avoids the fixed-size load failing on packets shorter than
    // the full buffer.
    let to_load = if payload_avail > MAX_L7_PAYLOAD {
        MAX_L7_PAYLOAD
    } else {
        payload_avail
    };
    // A segment with no L7 payload carries nothing to inspect, so skip it.
    if to_load == 0 {
        return;
    }
    // The verifier snapshots a register's range into its spill slot *at spill
    // time* and never back-propagates a later refinement. The RingBuf reserve
    // below spills `to_load`, and LLVM places that spill before the `== 0`
    // guard above - so the reloaded length feeding `bpf_skb_load_bytes` carries
    // `[0, CAP]` and the helper rejects the zero case ("R4 invalid zero-sized
    // read"). Route the value through a barrier (so LLVM cannot re-prove it
    // non-zero and elide the lower clamp) then clamp to `[1, CAP]`: the stored
    // value now carries the lower bound, which survives the spill/reload.
    let to_load = opaque_usize(to_load).clamp(1, MAX_L7_PAYLOAD);
    if let Some(mut entry) = ring.reserve_untyped::<L7EventBuf>(0) {
        let ptr = entry.as_mut_ptr();
        let loaded = unsafe {
            fill_l7_header(ctx, &mut (*ptr).header, flow, to_load as u32);
            (*ptr).segment = segment;
            // `bpf_skb_load_bytes` marks its destination region initialized
            // for the verifier, so no separate memset of the payload is
            // needed - an explicit memset of a RingBuf reservation explodes
            // verifier state on the byte-by-byte `compiler_builtins` lowering.
            bpf_skb_load_bytes(
                raw_skb(ctx) as *const _,
                l7_offset as u32,
                (*ptr).payload.as_mut_ptr() as *mut _,
                to_load as u32,
            )
        };
        // See `emit_l7_small`: with no memset, a failed load would ship the
        // ring's previous contents to userspace under this packet's header.
        if loaded < 0 {
            entry.discard(0);
            increment_metric(false, METRIC_ERRORS);
        } else {
            entry.submit(submit_flags(avail_data(ring)));
        }
    } else {
        increment_metric(false, METRIC_EVENTS_DROPPED);
    }
}

/// Hand the packet up whole, from its IP header on, for the rules decided on
/// each packet. A lost or cut packet is counted by reason, apart from lost
/// alerts and lost payloads.
#[inline(always)]
fn emit_packet(ctx: &TcContext, flow: &FlowMeta, l3_offset: usize, protocol: u8) {
    if trace::tc(ctx) {
        return;
    }
    if ring_has_backpressure(&CAPTURE_EVENTS) {
        increment_metric(false, METRIC_PACKETS_LOST);
        return;
    }
    let pkt_len = unsafe { skb_packet_size(raw_skb(ctx) as *mut _) }
        .map_or(ctx.len() as usize, |total| total as usize);
    let wire_len = pkt_len.saturating_sub(l3_offset);
    if wire_len == 0 {
        return;
    }
    let capture = PacketCapture {
        wire_len: wire_len as u32,
        _pad: 0,
    };
    let sent = if wire_len <= SMALL_PACKET_CAPTURE {
        emit_packet_small(ctx, flow, l3_offset, wire_len, capture, protocol)
    } else {
        emit_packet_full(ctx, flow, l3_offset, wire_len, capture, protocol)
    };
    if sent {
        increment_metric(false, METRIC_PACKETS_CAPTURED);
        if wire_len > MAX_PACKET_CAPTURE {
            increment_metric(false, METRIC_PACKETS_TRUNCATED);
        }
    }
}

/// Small packet record. Same loading discipline as `emit_l7_small`: the
/// length clamped to `[1, CAP]` through a barrier, no memset, the entry
/// discarded when the load fails.
#[inline(always)]
fn emit_packet_small(
    ctx: &TcContext,
    flow: &FlowMeta,
    l3_offset: usize,
    wire_len: usize,
    capture: PacketCapture,
    protocol: u8,
) -> bool {
    let to_load = opaque_usize(wire_len).clamp(1, SMALL_PACKET_CAPTURE);
    let Some(mut entry) = CAPTURE_EVENTS.reserve_untyped::<PacketEventSmall>(0) else {
        increment_metric(false, METRIC_PACKETS_LOST);
        return false;
    };
    let ptr = entry.as_mut_ptr();
    let loaded = unsafe {
        fill_l7_header(ctx, &mut (*ptr).header, flow, to_load as u32);
        (*ptr).header.protocol = protocol;
        (*ptr).header.event_type = EVENT_TYPE_PACKET;
        (*ptr).capture = capture;
        bpf_skb_load_bytes(
            raw_skb(ctx) as *const _,
            l3_offset as u32,
            (*ptr).bytes.as_mut_ptr() as *mut _,
            to_load as u32,
        )
    };
    if loaded < 0 {
        entry.discard(0);
        increment_metric(false, METRIC_ERRORS);
        return false;
    }
    entry.submit(submit_flags(avail_data(&CAPTURE_EVENTS)));
    true
}

/// Full packet record, cut at `MAX_PACKET_CAPTURE` bytes.
#[inline(always)]
fn emit_packet_full(
    ctx: &TcContext,
    flow: &FlowMeta,
    l3_offset: usize,
    wire_len: usize,
    capture: PacketCapture,
    protocol: u8,
) -> bool {
    let to_load = opaque_usize(wire_len).clamp(1, MAX_PACKET_CAPTURE);
    let Some(mut entry) = CAPTURE_EVENTS.reserve_untyped::<PacketEventBuf>(0) else {
        increment_metric(false, METRIC_PACKETS_LOST);
        return false;
    };
    let ptr = entry.as_mut_ptr();
    let loaded = unsafe {
        fill_l7_header(ctx, &mut (*ptr).header, flow, to_load as u32);
        (*ptr).header.protocol = protocol;
        (*ptr).header.event_type = EVENT_TYPE_PACKET;
        (*ptr).capture = capture;
        bpf_skb_load_bytes(
            raw_skb(ctx) as *const _,
            l3_offset as u32,
            (*ptr).bytes.as_mut_ptr() as *mut _,
            to_load as u32,
        )
    };
    if loaded < 0 {
        entry.discard(0);
        increment_metric(false, METRIC_ERRORS);
        return false;
    }
    entry.submit(submit_flags(avail_data(&CAPTURE_EVENTS)));
    true
}

/// Fill the L7 event header fields (shared by both tiers).
///
/// `payload_len` is the number of payload bytes actually copied into the
/// event by `bpf_skb_load_bytes`. It is carried in the otherwise-unused
/// `rule_id` field (L7 events have no kernel rule id) so userspace can
/// trim the fixed-size RingBuf buffer to the real length and never read
/// the uninitialised tail.
#[inline(always)]
unsafe fn fill_l7_header(
    ctx: &TcContext,
    header: &mut PacketEvent,
    flow: &FlowMeta,
    payload_len: u32,
) {
    let src_addr = &flow.src_addr;
    let dst_addr = &flow.dst_addr;
    let src_port = flow.src_port;
    let dst_port = flow.dst_port;
    let flags = flow.flags;
    let vlan_id = flow.vlan_id;
    unsafe {
        header.timestamp_ns = bpf_ktime_get_boot_ns();
        header.src_addr = *src_addr;
        header.dst_addr = *dst_addr;
        header.src_port = src_port;
        header.dst_port = dst_port;
        header.protocol = PROTO_TCP;
        header.event_type = EVENT_TYPE_L7;
        header.action = flow.l7_action;
        header.flags = flags;
        header.rule_id = payload_len;
        header.vlan_id = vlan_id;
        header.cpu_id = bpf_get_smp_processor_id() as u16;
        // Populate socket cookie for TC context (not available in XDP).
        header.socket_cookie = bpf_get_socket_cookie(raw_skb(ctx) as *mut _);
        // The skb's socket cgroup on egress (container that sent it), or
        // the current task as a fallback; 0 when neither applies.
        header.cgroup_id = resolve_skb_cgroup_id(ctx);
        header.cgroup1_id = 0;
        // RSS hash + RX timestamp are XDP-only metadata, populated by
        // xdp-firewall on the ingress path. TC programs leave them at 0.
        header.rss_hash = 0;
        header.rss_hash_type = 0;
        header.rx_hw_timestamp_ns = 0;
        header.pkt_len = ctx.len();
        header._pad = 0;
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
