pub use crate::firewall::VLAN_ANY;

/// Maximum number of `QoS` pipe configurations.
pub const MAX_QOS_PIPES: u32 = 64;
/// Maximum number of `QoS` queue configurations.
pub const MAX_QOS_QUEUES: u32 = 256;
/// Maximum number of `QoS` classifier entries.
pub const MAX_QOS_CLASSIFIERS: u32 = 1024;
/// Maximum number of per-flow `QoS` states.
pub const MAX_QOS_FLOW_STATES: u32 = 65536;

// ── Metric indices ───────────────────────────────────────────────────

/// Metric index: total packets seen by `QoS`.
pub const QOS_METRIC_TOTAL_SEEN: u32 = 0;
/// Metric index: packets shaped (delayed or rate-limited).
pub const QOS_METRIC_SHAPED: u32 = 1;
/// Metric index: packets dropped due to configured loss rate.
pub const QOS_METRIC_DROPPED_LOSS: u32 = 2;
/// Metric index: packets dropped due to queue overflow.
pub const QOS_METRIC_DROPPED_QUEUE: u32 = 3;
/// Metric index: packets delayed by pipe configuration.
pub const QOS_METRIC_DELAYED: u32 = 4;
/// Metric index: internal errors.
pub const QOS_METRIC_ERRORS: u32 = 5;
/// Total number of `QoS` metric slots.
///
/// There is no events-dropped slot: tc-qos emits no per-packet event, so
/// these counters are the whole of what it reports.
pub const QOS_METRIC_COUNT: u32 = 6;

// ── Shared eBPF map types ────────────────────────────────────────────

/// `QoS` pipe configuration written by userspace, read by eBPF.
///
/// Models a dummynet-style pipe: bandwidth limit, propagation delay, and
/// random packet loss.
///
/// Size: 40 bytes (aligned to 8 bytes due to u64 fields).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QosPipeConfig {
    /// Bandwidth expressed as nanoseconds per byte (`8e9 / bw_bps`).
    /// The token bucket grants one byte of credit every `ns_per_byte`
    /// nanoseconds. 0 = unlimited (rate too high to represent, or unset).
    pub ns_per_byte: u64,
    /// Maximum burst size in bytes (token bucket capacity).
    pub burst_bytes: u64,
    /// Propagation delay in nanoseconds.
    pub delay_ns: u64,
    /// Random loss rate in basis points (0-10000 = 0%-100%).
    pub loss_rate: u16,
    /// Pipe identifier (0-63).
    pub pipe_id: u8,
    /// Whether this pipe is enabled (1) or disabled (0).
    pub enabled: u8,
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
    /// Which hook this pipe shapes: [`QOS_DIR_EGRESS`], [`QOS_DIR_INGRESS`]
    /// or [`QOS_DIR_BOTH`]. The program is attached to both TC hooks, so a
    /// pipe that does not name the hook it is running on must be skipped;
    /// without this every pipe would be applied twice, once per direction.
    pub direction: u8,
    /// How traffic past the rate is treated: [`QOS_MODE_POLICE`] drops it,
    /// [`QOS_MODE_SHAPE`] holds it back with a departure time the fq qdisc
    /// honours. Zero is policing, so a pipe written by a userspace that
    /// predates the field keeps the behaviour it was written for.
    pub mode: u8,
    /// How far ahead of now a shaped packet's departure may be scheduled
    /// before it is dropped instead, in milliseconds. Zero reads as
    /// [`QOS_DEFAULT_HORIZON_MS`]. Ignored when policing.
    pub horizon_ms: u16,
}

/// [`QosPipeConfig::mode`]: traffic past the rate is dropped (token bucket).
pub const QOS_MODE_POLICE: u8 = 0;
/// [`QosPipeConfig::mode`]: traffic past the rate is paced with an earliest
/// departure time, on an interface whose qdisc honours one; elsewhere the
/// pipe polices.
pub const QOS_MODE_SHAPE: u8 = 1;
/// The horizon a shaped pipe uses when none is written.
pub const QOS_DEFAULT_HORIZON_MS: u16 = 2000;

/// The horizon of `cfg` in nanoseconds, the default standing for zero.
#[must_use]
pub const fn qos_pipe_horizon_ns(cfg: &QosPipeConfig) -> u64 {
    let ms = if cfg.horizon_ms == 0 {
        QOS_DEFAULT_HORIZON_MS
    } else {
        cfg.horizon_ms
    };
    ms as u64 * 1_000_000
}

/// When a shaped packet leaves, and whether it leaves at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosPace {
    /// Leaves at `departure`; the queue's next free slot becomes `next`.
    /// `congested` is set once the wait passes half the horizon, the point
    /// at which the packet carries an ECN mark.
    Leave {
        departure: u64,
        next: u64,
        congested: bool,
    },
    /// The departure would land beyond the horizon: the packet is dropped
    /// and the queue's clock is left where it stood.
    Drop,
}

/// Earliest-departure-time pacing of one queue.
///
/// `next` is the queue's next free slot, `now` the monotonic clock, `floor`
/// a departure already on the packet (zero for none), `len` the bytes on the
/// wire and `ps_per_byte` the queue's rate. The packet leaves at the latest
/// of the three times and moves the slot on by the time its bytes take, so
/// the queue's departures are spaced at its rate whatever the burst.
#[must_use]
pub const fn qos_pace(
    next: u64,
    now: u64,
    floor: u64,
    len: u32,
    ps_per_byte: u64,
    horizon_ns: u64,
) -> QosPace {
    let mut departure = if next > now { next } else { now };
    if floor > departure {
        departure = floor;
    }
    let wait = departure - now;
    if wait > horizon_ns {
        return QosPace::Drop;
    }
    QosPace::Leave {
        departure,
        next: departure.saturating_add(qos_spacing_ns(len, ps_per_byte)),
        congested: wait > horizon_ns / 2,
    }
}

// ── Pipe direction ───────────────────────────────────────────────────

/// [`QosPipeConfig::direction`]: shape packets leaving the interface.
pub const QOS_DIR_EGRESS: u8 = 0;
/// [`QosPipeConfig::direction`]: shape packets arriving on the interface.
pub const QOS_DIR_INGRESS: u8 = 1;
/// [`QosPipeConfig::direction`]: shape both directions.
pub const QOS_DIR_BOTH: u8 = 2;

/// Whether a pipe with `direction` shapes packets on the hook described by
/// `is_ingress`.
///
/// Egress is the encoding of the default, so an unknown value shapes egress
/// rather than nothing: a pipe whose direction userspace failed to translate
/// still does the thing its configuration most likely asked for.
#[must_use]
pub const fn qos_direction_matches(direction: u8, is_ingress: bool) -> bool {
    match direction {
        QOS_DIR_BOTH => true,
        QOS_DIR_INGRESS => is_ingress,
        _ => !is_ingress,
    }
}

/// `QoS` queue configuration written by userspace, read by eBPF.
///
/// A queue names the pipe that shapes the traffic reaching it and the share of
/// that pipe it is owed. Userspace turns the queue's weight into a rate and a
/// burst of its own, `weight / sum of the weights` of the pipe's rate and
/// burst, so the datapath divides nothing.
///
/// Size: 24 bytes (aligned to 8 bytes due to u64 fields).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QosQueueConfig {
    /// The queue's share of the pipe as nanoseconds per byte. 0 = the pipe
    /// has no rate, so there is nothing to share.
    pub ns_per_byte: u64,
    /// The queue's share of the pipe's burst, in bytes.
    pub burst_bytes: u64,
    /// The configured weight, kept for whoever reads the map back.
    pub weight: u16,
    /// Pipe this queue is attached to.
    pub pipe_id: u8,
    /// Whether this queue is enabled (1) or disabled (0).
    pub enabled: u8,
    /// The queue's share as picoseconds per byte, the precision the pacing
    /// of a shaped pipe reads (whole nanoseconds lose a third of the rate
    /// at 3 Gbps). Held to `u32::MAX`, a rate near 1.9 kbit/s, which is
    /// below anything a pipe is allowed. 0 = no rate.
    pub ps_per_byte: u32,
}

/// Per-queue token bucket managed by the eBPF program: the credit for the
/// queue's own share of its pipe.
///
/// Size: 16 bytes (aligned to 8 bytes due to u64 fields).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QosQueueState {
    /// Current token count (bytes) of the queue's share. Read as signed by
    /// the shaper: a charge another CPU is giving back can hold it below
    /// zero for the few instructions in between.
    pub tokens: u64,
    /// Time the credit was refilled up to, from `bpf_ktime_get_boot_ns()`:
    /// the refill time minus the fraction of a byte it did not pay for.
    pub last_refill_ns: u64,
}

/// Key for the `QoS` classifier `HashMap`.
///
/// Identifies a flow by 5-tuple plus DSCP and VLAN.
///
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QosClassifierKey {
    /// Source IPv4 address (0 = wildcard).
    pub src_ip: u32,
    /// Destination IPv4 address (0 = wildcard).
    pub dst_ip: u32,
    /// Source port (0 = wildcard).
    pub src_port: u16,
    /// Destination port (0 = wildcard).
    pub dst_port: u16,
    /// IP protocol number (0 = wildcard).
    pub protocol: u8,
    /// DSCP value (0 = wildcard).
    pub dscp: u8,
    /// 802.1Q VLAN ID: [`VLAN_ANY`] = any, 0 = untagged only, 1-4094 = exact.
    ///
    /// Unlike the other fields, 0 cannot mean "wildcard" here: an untagged
    /// frame is reported as VLAN 0, so 0 is a value an operator may legitimately
    /// want to single out. Hence the out-of-band sentinel.
    pub vlan_id: u16,
}

/// Value for the `QoS` classifier `HashMap`.
///
/// Maps a classified flow to the queue that carries it.
///
/// Size: 12 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosClassifierValue {
    /// Queue ID this flow is assigned to.
    pub queue_id: u8,
    /// The DSCP the classifier writes into the packet, as
    /// [`QOS_DSCP_SET`] `|` the code point (0-63); 0 leaves the packet's own.
    pub dscp_set: u8,
    /// Explicit padding before the 4-byte-aligned fields below.
    pub _padding: [u8; 2],
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
}

/// [`QosClassifierValue::dscp_set`]: the flag saying a code point is set,
/// so DSCP 0 (best effort) can be written too.
pub const QOS_DSCP_SET: u8 = 0x80;
/// The six DSCP bits of a [`QosClassifierValue::dscp_set`].
pub const QOS_DSCP_MASK: u8 = 0x3f;
/// Interfaces whose arriving DSCP is not trusted, at once.
pub const MAX_QOS_DSCP_UNTRUSTED: u32 = 256;

/// The DSCP a classifier writes, if it writes one.
#[must_use]
pub const fn qos_dscp_to_set(value: &QosClassifierValue) -> Option<u8> {
    if value.dscp_set & QOS_DSCP_SET == 0 {
        None
    } else {
        Some(value.dscp_set & QOS_DSCP_MASK)
    }
}

/// The traffic class byte (IPv4 TOS, IPv6 traffic class) carrying `dscp`,
/// the two ECN bits of `tos` kept: a rewrite never clears a congestion mark.
#[must_use]
pub const fn qos_tos_with_dscp(tos: u8, dscp: u8) -> u8 {
    ((dscp & QOS_DSCP_MASK) << 2) | (tos & 0x03)
}

/// Per-pipe token bucket state managed by the eBPF program.
///
/// The bucket belongs to the pipe, not to the flow: a pipe declaring 100 Mbps
/// caps the traffic reaching it at 100 Mbps in total, however many flows are
/// classified into it. The entry is shared by every CPU and charged through
/// [`qos_charge_shared`], whose atomic adds and exchanges keep every byte
/// accounted however many CPUs of a multi-queue NIC charge it at once.
///
/// Size: 16 bytes (aligned to 8 bytes due to u64 fields).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QosPipeState {
    /// Current token count (bytes). Zero on a never-used pipe, which the
    /// first packet turns into a full bucket via the elapsed-time refill.
    /// Signed because a queue sending within its own share is charged here
    /// even when the pipe's credit was lent to another queue: the pipe then
    /// owes, at most one burst, and lends nothing until the debt is repaid,
    /// so the shares and the ceiling hold together.
    pub tokens: i64,
    /// Time the credit was refilled up to, from `bpf_ktime_get_boot_ns()`:
    /// the refill time minus the fraction of a byte it did not pay for.
    pub last_refill_ns: u64,
}

/// Per-flow `QoS` state managed by the eBPF program.
///
/// Pacing is the one thing that has to be tracked per flow: the departure
/// time of the next packet is only meaningful relative to the previous packet
/// of the same flow. Bandwidth lives on [`QosPipeState`].
///
/// Size: 16 bytes (aligned to 8 bytes due to the u64 field).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QosFlowState {
    /// Earliest departure time for next packet (monotonic ns).
    /// Used by EDT pacing to space out packets according to `delay_ns`.
    pub last_edt_ns: u64,
    /// Pipe this flow is using.
    pub pipe_id: u8,
    /// Queue this flow is assigned to.
    pub queue_id: u8,
    pub _padding: [u8; 6],
}

/// Key of the per-flow pacing state: the whole 5-tuple, so two flows never
/// share a departure time.
///
/// A key folded to a hash lets two flows collide, and the one then waits
/// behind the other's departure time: a slow flow pushed out by a fast one
/// it shares nothing with. An IPv4 address sits in `src_addr[0]` and
/// `dst_addr[0]` with the rest zero; `is_ipv6` keeps it apart from the IPv6
/// address with the same first word.
///
/// Size: 40 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QosFlowKey {
    /// Source address, as the program read it from the header.
    pub src_addr: [u32; 4],
    /// Destination address, as the program read it from the header.
    pub dst_addr: [u32; 4],
    /// Source port, 0 for a protocol without one.
    pub src_port: u16,
    /// Destination port, 0 for a protocol without one.
    pub dst_port: u16,
    /// IP protocol number.
    pub protocol: u8,
    /// 1 for an IPv6 packet, 0 for IPv4.
    pub is_ipv6: u8,
    /// Explicit padding, always zero so equal flows hash equal.
    pub _padding: [u8; 2],
}

// SAFETY: All types are #[repr(C)], Copy, 'static, and contain only primitive types
// with explicit padding. Safe for zero-copy eBPF map operations via aya.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosPipeConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosQueueConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosClassifierKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosClassifierValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosFlowState {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosFlowKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosPipeState {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosQueueState {}

// ── Classifier shapes ────────────────────────────────────────────────

// Which classifier shapes hold no rule, one bit each.
//
// The shaper's classification ladder is the widest lookup in the datapath: a
// classifier encodes "any" as a zero, so a rule is found by rebuilding its key
// from the packet with the fields it left open zeroed out, and the ladder has
// to walk every shape a rule could have been written in. That is eight hash
// lookups per VLAN scope for an unmarked packet and fifteen for a marked one,
// and it walks both scopes, so sixteen and thirty. An estate shaping on
// destination port alone pays twenty-nine misses for one hit.
//
// Userspace knows which shapes were actually loaded, so it publishes them and
// the datapath walks only those. The sense is inverted exactly as
// `FW_EMPTY_FEATURES` is: a bit *set* means that shape holds nothing, so a map
// that was never written reads zero and every step of the ladder still runs.
// A stale mask can only be slower, never wrong.
//
// The bits are laid out as two scopes of [`QOS_SCOPE_STRIDE`], the rules
// naming a VLAN first and the rules naming none second, because the ladder
// walks the two in that order and a scope whose every bit is set is a scope it
// can skip whole.
/// Shape: source and destination host, both ports.
pub const QOS_SHAPE_FULL: u32 = 0;
/// Shape: both hosts, destination port.
pub const QOS_SHAPE_HOSTS_DPORT: u32 = 1;
/// Shape: both hosts, no port.
pub const QOS_SHAPE_HOSTS: u32 = 2;
/// Shape: both ports, any host.
pub const QOS_SHAPE_PORTS: u32 = 3;
/// Shape: destination port, any host.
pub const QOS_SHAPE_DPORT: u32 = 4;
/// Shape: source port, any host.
pub const QOS_SHAPE_SPORT: u32 = 5;
/// Shape: a DSCP marking and nothing else.
pub const QOS_SHAPE_DSCP: u32 = 6;
/// Shape: a protocol and nothing else.
pub const QOS_SHAPE_PROTO: u32 = 7;
/// Shape: the catch-all that names nothing.
pub const QOS_SHAPE_CATCHALL: u32 = 8;

/// How many shapes the ladder walks in one scope.
pub const QOS_SHAPE_COUNT: u32 = 9;

/// Bit saying no rule in this scope names a DSCP.
///
/// Not a shape: it cuts the whole first pass of the ladder rather than one of
/// its steps. Every one of the six host and port shapes is probed twice, once
/// at the packet's own DSCP and once with the DSCP left open, and when no rule
/// names a DSCP the first pass can only miss.
pub const QOS_SHAPE_NO_DSCP: u32 = 9;

/// Bits one scope occupies.
pub const QOS_SCOPE_STRIDE: u32 = 10;

/// Every bit one scope occupies, the DSCP bit included.
pub const QOS_SCOPE_MASK: u32 = (1u32 << QOS_SCOPE_STRIDE) - 1;

/// The shape bits of one scope, which is the mask of a scope holding nothing.
///
/// [`QOS_SHAPE_NO_DSCP`] is deliberately left out: it says something about the
/// rules a scope holds rather than that it holds none, so a scope carrying it
/// alone is a scope full of rules that name no marking.
pub const QOS_SCOPE_SHAPES_EMPTY: u32 = (1u32 << QOS_SHAPE_COUNT) - 1;

/// The bit for `shape` in the scope of rules naming a VLAN.
#[must_use]
pub const fn qos_shape_bit_vlan(shape: u32) -> u32 {
    1u32 << shape
}

/// The bit for `shape` in the scope of rules naming no VLAN.
#[must_use]
pub const fn qos_shape_bit_any(shape: u32) -> u32 {
    1u32 << (shape + QOS_SCOPE_STRIDE)
}

/// Every bit of both scopes, which is the mask of a table holding nothing.
pub const QOS_SHAPES_ALL_EMPTY: u32 =
    ((1u32 << QOS_SCOPE_STRIDE) - 1) | (((1u32 << QOS_SCOPE_STRIDE) - 1) << QOS_SCOPE_STRIDE);

/// Which shape a classifier key has, where the ladder probes it at all.
///
/// `None` is a key no step of the ladder ever builds, so a rule holding it is
/// unreachable today and publishing anything about it would be a claim about a
/// shape that is never looked up. The caller treats it as "this set is not
/// understood" and publishes an empty mask, which leaves the ladder walking
/// every step exactly as it does now.
#[must_use]
pub const fn qos_shape_of(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    dscp: u8,
) -> Option<u32> {
    match (src_ip != 0, dst_ip != 0) {
        // Both hosts named: the ladder probes three of the four port shapes.
        // A rule naming a source port and no destination port is not one of
        // them.
        (true, true) => match (src_port != 0, dst_port != 0) {
            (true, true) => Some(QOS_SHAPE_FULL),
            (false, true) => Some(QOS_SHAPE_HOSTS_DPORT),
            (false, false) => Some(QOS_SHAPE_HOSTS),
            (true, false) => None,
        },
        // One host named and not the other. Every step of the ladder that
        // carries a host carries both, taken from the packet, so such a key is
        // never built.
        (true, false) | (false, true) => None,
        (false, false) => match (src_port != 0, dst_port != 0) {
            (true, true) => Some(QOS_SHAPE_PORTS),
            (false, true) => Some(QOS_SHAPE_DPORT),
            (true, false) => Some(QOS_SHAPE_SPORT),
            // Nothing but a protocol, a marking, or neither. A rule naming
            // both a protocol and a marking and nothing else is not probed:
            // the ladder's two bottom steps each leave the other field open.
            (false, false) => match (protocol != 0, dscp != 0) {
                (false, true) => Some(QOS_SHAPE_DSCP),
                (true, false) => Some(QOS_SHAPE_PROTO),
                (false, false) => Some(QOS_SHAPE_CATCHALL),
                (true, true) => None,
            },
        },
    }
}

// ── Shaping per cgroup ───────────────────────────────────────────────

/// Host-side links whose traffic is attributed to the cgroup behind them.
///
/// A container's packets leave the node through the uplink after being
/// forwarded from its veth, by which time the socket that sent them is gone
/// and `bpf_skb_cgroup_id` answers nothing useful. The packet still carries
/// the index of the link it came in on, so the agent publishes which cgroup
/// owns each host-side end and the shaper reads that first.
pub const MAX_QOS_CGROUP_LINKS: u32 = 4096;
/// Cgroups that carry a shaping rule at once.
pub const MAX_QOS_CGROUP_SHAPES: u32 = 4096;
/// Interfaces the shaper may set a departure time on: those whose qdisc
/// holds a packet until it.
pub const MAX_QOS_EDT_INTERFACES: u32 = 256;

/// The rate one cgroup is shaped to, as the datapath reads it.
///
/// The rate is stored as picoseconds per byte rather than bits per second so
/// the pacing step is one multiplication and no division: a 1 Gbps rule is
/// 8000 ps per byte, and the slowest rate a 64-bit field can describe is far
/// below anything a configuration would ask for.
///
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosCgroupShape {
    /// Time one byte occupies on the wire at the configured rate, in
    /// picoseconds. Zero is never written: a cgroup without a rate is a
    /// cgroup without an entry.
    pub ps_per_byte: u64,
    /// How far ahead of now a departure time may be scheduled before the
    /// packet is dropped instead, in nanoseconds. It bounds the queue the
    /// fq qdisc holds for this cgroup.
    pub horizon_ns: u64,
}

/// What the shaper did for one cgroup, counted on each CPU.
///
/// Size: 24 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QosCgroupCounters {
    /// Bytes handed on with a departure time, the bytes the achieved rate is
    /// measured from.
    pub bytes: u64,
    /// Packets handed on.
    pub packets: u64,
    /// Packets dropped because their departure time fell beyond the horizon.
    pub dropped_horizon: u64,
}

/// Picoseconds a byte occupies on the wire at `rate_bps`, never zero.
#[must_use]
pub const fn qos_ps_per_byte(rate_bps: u64) -> u64 {
    if rate_bps == 0 {
        return 0;
    }
    let ps = 8_000_000_000_000u64 / rate_bps;
    if ps == 0 { 1 } else { ps }
}

/// Nanoseconds `len` bytes occupy on the wire at `ps_per_byte`.
///
/// Written so that no product can overflow, rather than with an overflow
/// check: `u64::saturating_mul`, and a hand-written `len > u64::MAX / ps`
/// guard just the same, are recognised by LLVM as a checked multiply and
/// lowered to a 128-bit one, which the BPF target emits as a call to the
/// `__multi3` libcall, a symbol no kernel provides, so the program would not
/// load. Splitting the rate into whole nanoseconds and the picosecond
/// remainder keeps both products inside 64 bits once the whole part is held
/// to `u32::MAX` nanoseconds per byte, which only a rate under 2 bit/s
/// reaches, and such a rate is paced as 2 bit/s.
#[must_use]
pub const fn qos_spacing_ns(len: u32, ps_per_byte: u64) -> u64 {
    let len = len as u64;
    let whole = ps_per_byte / 1000;
    let whole = if whole > u32::MAX as u64 {
        u32::MAX as u64
    } else {
        whole
    };
    let rest = ps_per_byte % 1000;
    len * whole + len * rest / 1000
}

// ── Shares of a pipe ─────────────────────────────────────────────────

/// What a packet costs its pipe and its queue, as the shaper decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosCharge {
    /// Paid from the queue's own share; the pipe is charged too, and may owe.
    Share,
    /// Paid from credit the pipe had left over, which no queue was using.
    Borrow,
    /// Neither the queue's share nor the pipe had the credit: dropped.
    Drop,
}

/// One 64-bit word of a bucket shared by every CPU, read and written only
/// through two atomic instructions the BPF target runs on a map value
/// without a lock: an exchange and an add. The bucket arithmetic below is
/// built from these two alone, so no CPU ever writes back a value it read
/// before another CPU changed it.
pub trait QosWord {
    /// Store `value` and answer the value it replaced.
    fn exchange(&self, value: u64) -> u64;
    /// Add `delta`, a negative one as its two's complement, and answer the
    /// value before the add.
    fn fetch_add(&self, delta: u64) -> u64;
}

/// The plain word a single caller owns: a trace's copy of the buckets, a
/// test, a benchmark.
impl QosWord for core::cell::Cell<u64> {
    #[inline(always)]
    fn exchange(&self, value: u64) -> u64 {
        self.replace(value)
    }

    #[inline(always)]
    fn fetch_add(&self, delta: u64) -> u64 {
        let was = self.get();
        self.set(was.wrapping_add(delta));
        was
    }
}

/// The two words of one token bucket: its credit and the time it was
/// refilled up to. The credit is read as signed whatever the struct field
/// says, because a CPU takes its charge before it knows the credit was
/// there and gives it back after, so another CPU may see the word briefly
/// below zero.
pub struct QosBucketWords<'a, W: QosWord> {
    /// [`QosPipeState::tokens`] or [`QosQueueState::tokens`].
    pub tokens: &'a W,
    /// The bucket's `last_refill_ns`.
    pub stamp: &'a W,
}

/// What [`qos_charge_shared`] decided, and the credit left in the bucket
/// the packet was paid from, as that CPU saw it right after its charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosCharged {
    /// The verdict.
    pub verdict: QosCharge,
    /// Credit left in the queue's share after a [`QosCharge::Share`], in
    /// the pipe after a [`QosCharge::Borrow`], in the pipe as it stood for a
    /// [`QosCharge::Drop`].
    pub left: i64,
}

impl QosCharged {
    /// Whether the credit the packet was paid from ran below a quarter of
    /// its burst, the point the shaper marks ECN Congestion Experienced so
    /// TCP slows before the bucket drops it. A packet within its share is
    /// judged on its share: the pipe running dry because another queue
    /// borrowed it says nothing about this queue's pace.
    #[must_use]
    pub const fn running_low(&self, pipe_cfg: &QosPipeConfig, queue_cfg: &QosQueueConfig) -> bool {
        match self.verdict {
            QosCharge::Share => self.left < as_credit(queue_cfg.burst_bytes / 4),
            QosCharge::Borrow => self.left < as_credit(pipe_cfg.burst_bytes / 4),
            QosCharge::Drop => false,
        }
    }
}

/// A byte count as signed credit, held to `i64::MAX`.
#[inline(always)]
const fn as_credit(bytes: u64) -> i64 {
    if bytes > i64::MAX as u64 {
        i64::MAX
    } else {
        bytes as i64
    }
}

/// The credit a bucket must hold to pass a packet costing `cost`: the cost
/// itself, or the whole burst for a packet larger than the bucket can ever
/// hold. A segmentation-offloaded packet of 64 KiB under a 16 KiB burst
/// passes once the bucket is full and leaves it owing the rest, so the rate
/// holds over time instead of the packet never passing.
#[inline(always)]
const fn payable(cost: i64, burst: i64) -> i64 {
    if cost > burst { burst } else { cost }
}

/// Refill a bucket for the time since its stamp at `ns_per_byte`, capped at
/// `burst`, safe against every other CPU refilling and charging it at once.
///
/// The stamp is moved to `now_ns` by an exchange, so the time between the
/// old stamp and `now_ns` is claimed by exactly one CPU. What that time does
/// not pay for in whole bytes is handed back to the stamp, so a refill every
/// few nanoseconds still earns the rate instead of losing the fraction each
/// time. A CPU whose clock read is older than the stamp it replaced puts the
/// difference back, so time is never claimed twice. The credit is added,
/// then whatever went past the burst is taken back, never more than this
/// CPU added.
#[inline(always)]
fn qos_refill_shared<W: QosWord>(
    bucket: &QosBucketWords<'_, W>,
    now_ns: u64,
    ns_per_byte: u64,
    burst: u64,
) {
    let prev = bucket.stamp.exchange(now_ns);
    if prev > now_ns {
        bucket.stamp.fetch_add(prev - now_ns);
        return;
    }
    let elapsed = now_ns - prev;
    let earned = match elapsed.checked_div(ns_per_byte) {
        // A free rate refills the whole bucket.
        None => burst,
        Some(earned) if earned < burst => {
            let fraction = elapsed % ns_per_byte;
            if fraction != 0 {
                bucket.stamp.fetch_add(fraction.wrapping_neg());
            }
            earned
        }
        // A full bucket forfeits the time beyond it, fraction included.
        Some(_) => burst,
    };
    if earned == 0 {
        return;
    }
    let earned = as_credit(earned);
    let before = bucket.tokens.fetch_add(earned as u64) as i64;
    let after = before.saturating_add(earned);
    let burst = as_credit(burst);
    if after > burst {
        let excess = after - burst;
        let back = if excess < earned { excess } else { earned };
        bucket.tokens.fetch_add((back as u64).wrapping_neg());
    }
}

/// Charge one packet of `len` bytes to its queue and its pipe at `now_ns`,
/// on buckets every CPU charges at once.
///
/// The arithmetic is [`qos_charge`]'s, made of exchanges and adds so it
/// holds without a lock: a charge is taken first and given back when the
/// credit was not there, so two CPUs never both spend the same last bytes.
/// A third CPU looking while a charge is on its way back may find less
/// credit than there is and drop a packet it could have passed; it never
/// passes one the bucket could not pay for.
#[inline(always)]
pub fn qos_charge_shared<W: QosWord>(
    pipe: &QosBucketWords<'_, W>,
    pipe_cfg: &QosPipeConfig,
    queue: &QosBucketWords<'_, W>,
    queue_cfg: &QosQueueConfig,
    now_ns: u64,
    len: u64,
) -> QosCharged {
    let pipe_burst = as_credit(pipe_cfg.burst_bytes);
    qos_refill_shared(pipe, now_ns, pipe_cfg.ns_per_byte, pipe_cfg.burst_bytes);
    let cost = as_credit(len);
    let take = (cost as u64).wrapping_neg();

    if queue_cfg.ns_per_byte != 0 {
        qos_refill_shared(queue, now_ns, queue_cfg.ns_per_byte, queue_cfg.burst_bytes);
        let had = queue.tokens.fetch_add(take) as i64;
        if had >= payable(cost, as_credit(queue_cfg.burst_bytes)) {
            // Within its share: the pipe is charged too and may owe, at
            // most one burst. What would go past that is given back.
            let pipe_had = pipe.tokens.fetch_add(take) as i64;
            let owed = pipe_had.saturating_sub(cost);
            let floor = -pipe_burst;
            if owed < floor {
                let over = floor.saturating_sub(owed);
                let back = if over < cost { over } else { cost };
                pipe.tokens.fetch_add(back as u64);
            }
            return QosCharged {
                verdict: QosCharge::Share,
                left: had - cost,
            };
        }
        queue.tokens.fetch_add(cost as u64);
    } else {
        // No share of its own, so nothing to refill; the stamp still moves
        // so a share given later starts from now.
        queue.stamp.exchange(now_ns);
    }

    let pipe_had = pipe.tokens.fetch_add(take) as i64;
    if pipe_had >= payable(cost, pipe_burst) {
        return QosCharged {
            verdict: QosCharge::Borrow,
            left: pipe_had - cost,
        };
    }
    pipe.tokens.fetch_add(cost as u64);
    QosCharged {
        verdict: QosCharge::Drop,
        left: pipe_had,
    }
}

/// Charge one packet of `len` bytes to its queue and its pipe at `now_ns`.
///
/// A queue owns `weight / sum of the weights` of its pipe, as a token bucket
/// of its own. A packet within that share passes whatever the other queues
/// are doing, and is charged to the pipe as well; the pipe may go into debt
/// by at most one burst for it. A packet beyond its queue's share passes only
/// on credit the pipe still holds, which exists only when some queue is
/// sending under its share, so a saturated pipe splits by weight and an idle
/// queue's share goes to whoever is sending. Over any interval the pipe
/// passes its rate plus its own burst plus the debt, which is one burst or
/// one packet larger than the burst (a GSO aggregate), whichever is more.
///
/// A queue whose `ns_per_byte` is zero owns no share, so every packet of it
/// borrows. Both states are refilled and stamped whatever the verdict, so a
/// dropped packet leaves no credit behind. This is [`qos_charge_shared`] on
/// states the caller owns alone, which it writes back, or does not, for a
/// trace.
#[inline(always)]
pub fn qos_charge(
    pipe: &mut QosPipeState,
    pipe_cfg: &QosPipeConfig,
    queue: &mut QosQueueState,
    queue_cfg: &QosQueueConfig,
    now_ns: u64,
    len: u64,
) -> QosCharged {
    use core::cell::Cell;

    let pipe_tokens = Cell::new(pipe.tokens as u64);
    let pipe_stamp = Cell::new(pipe.last_refill_ns);
    let queue_tokens = Cell::new(queue.tokens);
    let queue_stamp = Cell::new(queue.last_refill_ns);
    let charged = qos_charge_shared(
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
        len,
    );
    pipe.tokens = pipe_tokens.get() as i64;
    pipe.last_refill_ns = pipe_stamp.get();
    queue.tokens = queue_tokens.get();
    queue.last_refill_ns = queue_stamp.get();
    charged
}

// SAFETY: both are #[repr(C)], Copy, 'static and made of u64 fields only, so
// they hold no padding and every bit pattern is a valid value.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosCgroupShape {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for QosCgroupCounters {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn every_shape_has_a_bit_of_its_own_in_each_scope() {
        let mut seen = 0u32;
        for shape in 0..=QOS_SHAPE_NO_DSCP {
            let vlan = qos_shape_bit_vlan(shape);
            let any = qos_shape_bit_any(shape);
            assert_eq!(seen & vlan, 0, "shape {shape} reuses a VLAN-scope bit");
            assert_eq!(seen & any, 0, "shape {shape} reuses a VLAN-agnostic bit");
            seen |= vlan | any;
        }
        assert_eq!(seen, QOS_SHAPES_ALL_EMPTY);
    }

    #[test]
    fn the_shape_count_leaves_room_for_the_dscp_bit() {
        const {
            assert!(QOS_SHAPE_NO_DSCP >= QOS_SHAPE_COUNT);
            assert!(QOS_SHAPE_NO_DSCP < QOS_SCOPE_STRIDE);
        }
    }

    #[test]
    fn a_key_the_ladder_builds_has_a_shape() {
        // One per step of the ladder, in the order it walks them.
        assert_eq!(qos_shape_of(1, 2, 3, 4, 6, 0), Some(QOS_SHAPE_FULL));
        assert_eq!(qos_shape_of(1, 2, 0, 4, 6, 0), Some(QOS_SHAPE_HOSTS_DPORT));
        assert_eq!(qos_shape_of(1, 2, 0, 0, 6, 0), Some(QOS_SHAPE_HOSTS));
        assert_eq!(qos_shape_of(0, 0, 3, 4, 6, 0), Some(QOS_SHAPE_PORTS));
        assert_eq!(qos_shape_of(0, 0, 0, 4, 6, 0), Some(QOS_SHAPE_DPORT));
        assert_eq!(qos_shape_of(0, 0, 3, 0, 6, 0), Some(QOS_SHAPE_SPORT));
        assert_eq!(qos_shape_of(0, 0, 0, 0, 0, 46), Some(QOS_SHAPE_DSCP));
        assert_eq!(qos_shape_of(0, 0, 0, 0, 6, 0), Some(QOS_SHAPE_PROTO));
        assert_eq!(qos_shape_of(0, 0, 0, 0, 0, 0), Some(QOS_SHAPE_CATCHALL));
    }

    #[test]
    fn a_key_the_ladder_never_builds_has_none() {
        // A source port with both hosts and no destination port: the ladder
        // wildcards the source port before the destination one and never the
        // other way round.
        assert_eq!(qos_shape_of(1, 2, 3, 0, 6, 0), None);
        // One host and not the other: every step carrying a host carries both.
        assert_eq!(qos_shape_of(1, 0, 0, 0, 6, 0), None);
        assert_eq!(qos_shape_of(0, 2, 0, 0, 6, 0), None);
        // A protocol and a marking and nothing else: the two bottom steps each
        // leave the other field open.
        assert_eq!(qos_shape_of(0, 0, 0, 0, 6, 46), None);
    }

    #[test]
    fn the_shape_ignores_the_marking_wherever_a_host_or_a_port_is_named() {
        // The six host and port shapes are probed at the packet's DSCP and
        // again with it left open, so a rule naming one is the same shape
        // whether or not it names a marking.
        assert_eq!(qos_shape_of(1, 2, 3, 4, 6, 46), Some(QOS_SHAPE_FULL));
        assert_eq!(qos_shape_of(0, 0, 0, 4, 6, 46), Some(QOS_SHAPE_DPORT));
    }

    // ── Shares of a pipe ─────────────────────────────────────────────

    const PIPE_BPS: u64 = 10_000_000;
    const BURST: u64 = 64_000;
    const PACKET: u64 = 1_500;
    const SECONDS: u64 = 10;

    fn pipe_cfg() -> QosPipeConfig {
        QosPipeConfig {
            ns_per_byte: 8_000_000_000 / PIPE_BPS,
            burst_bytes: BURST,
            delay_ns: 0,
            loss_rate: 0,
            pipe_id: 0,
            enabled: 1,
            group_mask: 0,
            tenant_id: 0,
            direction: QOS_DIR_EGRESS,
            mode: QOS_MODE_POLICE,
            horizon_ms: 0,
        }
    }

    /// The share userspace writes for `weight` out of `total`.
    fn queue_cfg(weight: u64, total: u64) -> QosQueueConfig {
        QosQueueConfig {
            ns_per_byte: 8_000_000_000 * total / (PIPE_BPS * weight),
            burst_bytes: BURST * weight / total,
            weight: weight as u16,
            pipe_id: 0,
            enabled: 1,
            ps_per_byte: 0,
        }
    }

    /// Run two queues into one pipe for [`SECONDS`], each offering
    /// `offered_bps`, and answer the bits per second each got through.
    fn run(queues: [QosQueueConfig; 2], offered_bps: [u64; 2]) -> [u64; 2] {
        let pipe_cfg = pipe_cfg();
        let mut pipe = QosPipeState {
            tokens: 0,
            last_refill_ns: 0,
        };
        let mut states = [QosQueueState {
            tokens: 0,
            last_refill_ns: 0,
        }; 2];
        let mut next = [0u64, 1];
        let mut passed = [0u64; 2];
        let end = SECONDS * 1_000_000_000;
        loop {
            let q = if next[0] <= next[1] { 0 } else { 1 };
            if next[q] >= end {
                break;
            }
            let verdict = qos_charge(
                &mut pipe,
                &pipe_cfg,
                &mut states[q],
                &queues[q],
                next[q],
                PACKET,
            )
            .verdict;
            if verdict != QosCharge::Drop {
                passed[q] += PACKET;
            }
            next[q] = match offered_bps[q] {
                0 => u64::MAX,
                bps => next[q] + PACKET * 8 * 1_000_000_000 / bps,
            };
        }
        passed.map(|bytes| bytes * 8 / SECONDS)
    }

    fn within(got: u64, want: u64, percent: u64) -> bool {
        got.abs_diff(want) * 100 <= want * percent
    }

    #[test]
    fn a_saturated_pipe_splits_three_to_one_by_weight() {
        let [a, b] = run([queue_cfg(3, 4), queue_cfg(1, 4)], [50_000_000, 50_000_000]);
        assert!(within(a, 7_500_000, 3), "weight 3 got {a} bit/s");
        assert!(within(b, 2_500_000, 3), "weight 1 got {b} bit/s");
        assert!(
            a + b <= PIPE_BPS + 2 * BURST * 8 / SECONDS,
            "ceiling: {}",
            a + b
        );
    }

    #[test]
    fn an_idle_queue_leaves_its_share_to_the_one_sending() {
        let [a, b] = run([queue_cfg(3, 4), queue_cfg(1, 4)], [0, 50_000_000]);
        assert_eq!(a, 0);
        assert!(within(b, PIPE_BPS, 3), "the only sender got {b} bit/s");
    }

    #[test]
    fn a_queue_under_its_share_keeps_it_and_the_rest_is_lent() {
        let [a, b] = run([queue_cfg(3, 4), queue_cfg(1, 4)], [5_000_000, 50_000_000]);
        assert!(within(a, 5_000_000, 3), "under its share, got {a} bit/s");
        assert!(within(b, 5_000_000, 3), "the leftover, got {b} bit/s");
    }

    #[test]
    fn one_queue_alone_is_the_pipe() {
        let [a, _] = run([queue_cfg(1, 1), queue_cfg(1, 1)], [50_000_000, 0]);
        assert!(within(a, PIPE_BPS, 3), "got {a} bit/s");
    }

    #[test]
    fn the_debt_a_share_runs_up_is_bounded_by_one_burst() {
        let pipe_cfg = pipe_cfg();
        let queue = queue_cfg(1, 1);
        let mut pipe = QosPipeState {
            tokens: -(BURST as i64),
            last_refill_ns: 1_000,
        };
        let mut state = QosQueueState {
            tokens: BURST,
            last_refill_ns: 1_000,
        };
        let verdict = qos_charge(&mut pipe, &pipe_cfg, &mut state, &queue, 1_000, PACKET).verdict;
        assert_eq!(verdict, QosCharge::Share);
        assert_eq!(pipe.tokens, -(BURST as i64));
        let verdict = qos_charge(
            &mut pipe,
            &pipe_cfg,
            &mut queue_state(0),
            &queue,
            1_000,
            PACKET,
        )
        .verdict;
        assert_eq!(verdict, QosCharge::Drop, "a pipe in debt lends nothing");
    }

    #[test]
    fn a_packet_larger_than_the_burst_passes_on_a_full_bucket_and_leaves_a_debt() {
        let pipe_cfg = pipe_cfg();
        let queue = queue_cfg(1, 1);
        let big = BURST * 4;
        let mut pipe = QosPipeState {
            tokens: BURST as i64,
            last_refill_ns: 1_000,
        };
        let verdict = qos_charge(
            &mut pipe,
            &pipe_cfg,
            &mut queue_state(0),
            &queue,
            1_000,
            big,
        )
        .verdict;
        assert_eq!(
            verdict,
            QosCharge::Borrow,
            "a full pipe pays an oversized packet"
        );
        assert_eq!(pipe.tokens, BURST as i64 - big as i64);
        let verdict = qos_charge(
            &mut pipe,
            &pipe_cfg,
            &mut queue_state(0),
            &queue,
            1_000,
            PACKET,
        )
        .verdict;
        assert_eq!(
            verdict,
            QosCharge::Drop,
            "the debt is paid before anything else passes"
        );
        let mut pipe = QosPipeState {
            tokens: BURST as i64 - 1,
            last_refill_ns: 1_000,
        };
        let verdict = qos_charge(
            &mut pipe,
            &pipe_cfg,
            &mut queue_state(0),
            &queue,
            1_000,
            big,
        )
        .verdict;
        assert_eq!(verdict, QosCharge::Drop, "short of a full bucket it waits");
    }

    fn queue_state(tokens: u64) -> QosQueueState {
        QosQueueState {
            tokens,
            last_refill_ns: 1_000,
        }
    }

    /// A queue that owns no share, so a charge of it reads the pipe alone.
    fn no_share() -> QosQueueConfig {
        QosQueueConfig {
            ns_per_byte: 0,
            burst_bytes: 0,
            weight: 1,
            pipe_id: 0,
            enabled: 1,
            ps_per_byte: 0,
        }
    }

    #[test]
    fn a_refill_keeps_the_fraction_of_a_byte_it_did_not_pay_for() {
        // 800 ns a byte, refilled every 1200 ns: each refill pays one byte
        // and leaves 400 ns, which the next one must still count.
        let pipe_cfg = pipe_cfg();
        let mut pipe = QosPipeState {
            tokens: 0,
            last_refill_ns: 1_000,
        };
        let mut queue = queue_state(0);
        for k in 1..=100u64 {
            let charged = qos_charge(
                &mut pipe,
                &pipe_cfg,
                &mut queue,
                &no_share(),
                1_000 + 1_200 * k,
                0,
            );
            assert_eq!(charged.verdict, QosCharge::Borrow);
        }
        assert_eq!(pipe.tokens, 150, "120 us at 800 ns a byte");
        assert_eq!(pipe.last_refill_ns, 1_000 + 120_000);
    }

    #[test]
    fn a_full_bucket_forfeits_the_time_beyond_it() {
        let pipe_cfg = pipe_cfg();
        let mut pipe = QosPipeState {
            tokens: BURST as i64 - 1,
            last_refill_ns: 1_000,
        };
        let mut queue = queue_state(0);
        qos_charge(
            &mut pipe,
            &pipe_cfg,
            &mut queue,
            &no_share(),
            1_000_000_000,
            0,
        );
        assert_eq!(pipe.tokens, BURST as i64);
        assert_eq!(pipe.last_refill_ns, 1_000_000_000);
    }

    #[test]
    fn a_clock_read_older_than_the_stamp_claims_no_time() {
        let pipe_cfg = pipe_cfg();
        let mut pipe = QosPipeState {
            tokens: 0,
            last_refill_ns: 2_000,
        };
        let mut queue = queue_state(0);
        qos_charge(&mut pipe, &pipe_cfg, &mut queue, &no_share(), 1_000, 0);
        assert_eq!(pipe.tokens, 0);
        assert_eq!(pipe.last_refill_ns, 2_000, "the later stamp stands");
        qos_charge(&mut pipe, &pipe_cfg, &mut queue, &no_share(), 2_800, 0);
        assert_eq!(pipe.tokens, 1, "800 ns after the later stamp, one byte");
    }

    #[test]
    fn a_dropped_packet_leaves_both_balances_as_they_were() {
        let pipe_cfg = pipe_cfg();
        let queue_cfg = queue_cfg(1, 4);
        let mut pipe = QosPipeState {
            tokens: 100,
            last_refill_ns: 1_000,
        };
        let mut queue = queue_state(50);
        let charged = qos_charge(&mut pipe, &pipe_cfg, &mut queue, &queue_cfg, 1_000, PACKET);
        assert_eq!(charged.verdict, QosCharge::Drop);
        assert_eq!(pipe.tokens, 100);
        assert_eq!(queue.tokens, 50);
    }

    #[test]
    fn the_credit_left_is_the_bucket_the_packet_was_paid_from() {
        let pipe_cfg = pipe_cfg();
        let queue_cfg = queue_cfg(1, 4);
        let mut pipe = QosPipeState {
            tokens: 10_000,
            last_refill_ns: 1_000,
        };
        let mut queue = queue_state(2_000);
        let charged = qos_charge(&mut pipe, &pipe_cfg, &mut queue, &queue_cfg, 1_000, PACKET);
        assert_eq!(charged.verdict, QosCharge::Share);
        assert_eq!(charged.left, 500);
        assert!(
            charged.running_low(&pipe_cfg, &queue_cfg),
            "500 is under a quarter of the share's burst"
        );
        let charged = qos_charge(&mut pipe, &pipe_cfg, &mut queue, &queue_cfg, 1_000, PACKET);
        assert_eq!(charged.verdict, QosCharge::Borrow);
        assert_eq!(charged.left, 10_000 - 2 * PACKET as i64);
        assert!(
            charged.running_low(&pipe_cfg, &queue_cfg),
            "7000 is under a quarter of 64000"
        );
    }

    /// The word every CPU charges, as the kernel's atomic instructions do.
    impl QosWord for std::sync::atomic::AtomicU64 {
        fn exchange(&self, value: u64) -> u64 {
            self.swap(value, std::sync::atomic::Ordering::SeqCst)
        }

        fn fetch_add(&self, delta: u64) -> u64 {
            std::sync::atomic::AtomicU64::fetch_add(
                self,
                delta,
                std::sync::atomic::Ordering::SeqCst,
            )
        }
    }

    /// Rounds of each race: one under Miri, which runs threads slowly.
    const RACE_ROUNDS: usize = if cfg!(miri) { 1 } else { 20 };

    /// Eight threads charge one bucket at once at a frozen clock, so no
    /// refill comes in: answer how many packets passed, and the two
    /// balances left.
    fn race(pipe_tokens: i64, queue_tokens: u64, queue_cfg: QosQueueConfig) -> (u64, i64, i64) {
        use std::sync::atomic::{AtomicU64, Ordering};

        let pipe_cfg = pipe_cfg();
        let pipe_words = [AtomicU64::new(pipe_tokens as u64), AtomicU64::new(1_000)];
        let queue_words = [AtomicU64::new(queue_tokens), AtomicU64::new(1_000)];
        let passed = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let pipe = QosBucketWords {
                        tokens: &pipe_words[0],
                        stamp: &pipe_words[1],
                    };
                    let queue = QosBucketWords {
                        tokens: &queue_words[0],
                        stamp: &queue_words[1],
                    };
                    for _ in 0..50 {
                        let charged =
                            qos_charge_shared(&pipe, &pipe_cfg, &queue, &queue_cfg, 1_000, PACKET);
                        if charged.verdict != QosCharge::Drop {
                            passed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        (
            passed.load(Ordering::SeqCst),
            pipe_words[0].load(Ordering::SeqCst) as i64,
            queue_words[0].load(Ordering::SeqCst) as i64,
        )
    }

    #[test]
    fn cpus_borrowing_at_once_pass_exactly_the_credit_the_pipe_holds() {
        for _ in 0..RACE_ROUNDS {
            let (passed, pipe, _) = race(10 * PACKET as i64, 0, no_share());
            assert_eq!(passed, 10);
            assert_eq!(pipe, 0);
        }
    }

    #[test]
    fn cpus_spending_one_share_at_once_pass_exactly_that_share() {
        // The pipe holds nothing to lend, so only the share passes, and the
        // pipe owes exactly what the share sent.
        for _ in 0..RACE_ROUNDS {
            let (passed, pipe, queue) = race(0, 5 * PACKET, queue_cfg(1, 4));
            assert_eq!(passed, 5);
            assert_eq!(queue, 0);
            assert_eq!(pipe, -5 * PACKET as i64);
        }
    }

    // ── Size tests ───────────────────────────────────────────────────

    #[test]
    fn qos_pipe_config_size() {
        assert_eq!(mem::size_of::<QosPipeConfig>(), 40);
    }

    #[test]
    fn qos_pipe_config_alignment() {
        assert_eq!(mem::align_of::<QosPipeConfig>(), 8);
    }

    #[test]
    fn qos_queue_config_size() {
        assert_eq!(mem::size_of::<QosQueueConfig>(), 24);
    }

    #[test]
    fn qos_queue_config_alignment() {
        assert_eq!(mem::align_of::<QosQueueConfig>(), 8);
    }

    #[test]
    fn qos_queue_state_size() {
        assert_eq!(mem::size_of::<QosQueueState>(), 16);
    }

    #[test]
    fn qos_classifier_key_size() {
        assert_eq!(mem::size_of::<QosClassifierKey>(), 16);
    }

    #[test]
    fn qos_classifier_key_alignment() {
        assert_eq!(mem::align_of::<QosClassifierKey>(), 4);
    }

    #[test]
    fn qos_classifier_value_size() {
        assert_eq!(mem::size_of::<QosClassifierValue>(), 12);
    }

    #[test]
    fn qos_classifier_value_alignment() {
        assert_eq!(mem::align_of::<QosClassifierValue>(), 4);
    }

    #[test]
    fn qos_flow_state_size() {
        assert_eq!(mem::size_of::<QosFlowState>(), 16);
    }

    #[test]
    fn qos_flow_state_alignment() {
        assert_eq!(mem::align_of::<QosFlowState>(), 8);
    }

    #[test]
    fn qos_flow_key_size() {
        assert_eq!(mem::size_of::<QosFlowKey>(), 40);
    }

    #[test]
    fn qos_flow_key_alignment() {
        assert_eq!(mem::align_of::<QosFlowKey>(), 4);
    }

    #[test]
    fn qos_pipe_state_size() {
        assert_eq!(mem::size_of::<QosPipeState>(), 16);
    }

    #[test]
    fn qos_pipe_state_alignment() {
        assert_eq!(mem::align_of::<QosPipeState>(), 8);
    }

    // ── Field offset tests ───────────────────────────────────────────

    #[test]
    fn qos_pipe_config_field_offsets() {
        assert_eq!(mem::offset_of!(QosPipeConfig, ns_per_byte), 0);
        assert_eq!(mem::offset_of!(QosPipeConfig, burst_bytes), 8);
        assert_eq!(mem::offset_of!(QosPipeConfig, delay_ns), 16);
        assert_eq!(mem::offset_of!(QosPipeConfig, loss_rate), 24);
        assert_eq!(mem::offset_of!(QosPipeConfig, pipe_id), 26);
        assert_eq!(mem::offset_of!(QosPipeConfig, enabled), 27);
        assert_eq!(mem::offset_of!(QosPipeConfig, group_mask), 28);
        assert_eq!(mem::offset_of!(QosPipeConfig, tenant_id), 32);
        assert_eq!(mem::offset_of!(QosPipeConfig, direction), 36);
        assert_eq!(mem::offset_of!(QosPipeConfig, mode), 37);
        assert_eq!(mem::offset_of!(QosPipeConfig, horizon_ms), 38);
    }

    // ── Direction ────────────────────────────────────────────────────

    #[test]
    fn egress_pipes_only_shape_the_egress_hook() {
        assert!(qos_direction_matches(QOS_DIR_EGRESS, false));
        assert!(!qos_direction_matches(QOS_DIR_EGRESS, true));
    }

    #[test]
    fn ingress_pipes_only_shape_the_ingress_hook() {
        assert!(qos_direction_matches(QOS_DIR_INGRESS, true));
        assert!(!qos_direction_matches(QOS_DIR_INGRESS, false));
    }

    #[test]
    fn bidirectional_pipes_shape_both_hooks() {
        assert!(qos_direction_matches(QOS_DIR_BOTH, true));
        assert!(qos_direction_matches(QOS_DIR_BOTH, false));
    }

    #[test]
    fn an_unknown_direction_falls_back_to_egress() {
        assert!(qos_direction_matches(u8::MAX, false));
        assert!(!qos_direction_matches(u8::MAX, true));
    }

    #[test]
    fn qos_queue_config_field_offsets() {
        assert_eq!(mem::offset_of!(QosQueueConfig, ns_per_byte), 0);
        assert_eq!(mem::offset_of!(QosQueueConfig, burst_bytes), 8);
        assert_eq!(mem::offset_of!(QosQueueConfig, weight), 16);
        assert_eq!(mem::offset_of!(QosQueueConfig, pipe_id), 18);
        assert_eq!(mem::offset_of!(QosQueueConfig, enabled), 19);
        assert_eq!(mem::offset_of!(QosQueueConfig, ps_per_byte), 20);
    }

    #[test]
    fn qos_classifier_key_field_offsets() {
        assert_eq!(mem::offset_of!(QosClassifierKey, src_ip), 0);
        assert_eq!(mem::offset_of!(QosClassifierKey, dst_ip), 4);
        assert_eq!(mem::offset_of!(QosClassifierKey, src_port), 8);
        assert_eq!(mem::offset_of!(QosClassifierKey, dst_port), 10);
        assert_eq!(mem::offset_of!(QosClassifierKey, protocol), 12);
        assert_eq!(mem::offset_of!(QosClassifierKey, dscp), 13);
        assert_eq!(mem::offset_of!(QosClassifierKey, vlan_id), 14);
    }

    #[test]
    fn qos_classifier_value_field_offsets() {
        assert_eq!(mem::offset_of!(QosClassifierValue, queue_id), 0);
        assert_eq!(mem::offset_of!(QosClassifierValue, dscp_set), 1);
        assert_eq!(mem::offset_of!(QosClassifierValue, _padding), 2);
        assert_eq!(mem::offset_of!(QosClassifierValue, group_mask), 4);
        assert_eq!(mem::offset_of!(QosClassifierValue, tenant_id), 8);
    }

    #[test]
    fn qos_flow_state_field_offsets() {
        assert_eq!(mem::offset_of!(QosFlowState, last_edt_ns), 0);
        assert_eq!(mem::offset_of!(QosFlowState, pipe_id), 8);
        assert_eq!(mem::offset_of!(QosFlowState, queue_id), 9);
        assert_eq!(mem::offset_of!(QosFlowState, _padding), 10);
    }

    #[test]
    fn qos_flow_key_field_offsets() {
        assert_eq!(mem::offset_of!(QosFlowKey, src_addr), 0);
        assert_eq!(mem::offset_of!(QosFlowKey, dst_addr), 16);
        assert_eq!(mem::offset_of!(QosFlowKey, src_port), 32);
        assert_eq!(mem::offset_of!(QosFlowKey, dst_port), 34);
        assert_eq!(mem::offset_of!(QosFlowKey, protocol), 36);
        assert_eq!(mem::offset_of!(QosFlowKey, is_ipv6), 37);
        assert_eq!(mem::offset_of!(QosFlowKey, _padding), 38);
    }

    #[test]
    fn qos_pipe_state_field_offsets() {
        assert_eq!(mem::offset_of!(QosPipeState, tokens), 0);
        assert_eq!(mem::offset_of!(QosPipeState, last_refill_ns), 8);
    }

    // ── Constant tests ───────────────────────────────────────────────

    #[test]
    fn cgroup_shape_layout_is_what_the_datapath_reads() {
        assert_eq!(mem::size_of::<QosCgroupShape>(), 16);
        assert_eq!(mem::offset_of!(QosCgroupShape, horizon_ns), 8);
        assert_eq!(mem::size_of::<QosCgroupCounters>(), 24);
        assert_eq!(mem::offset_of!(QosCgroupCounters, dropped_horizon), 16);
    }

    #[test]
    fn a_rate_becomes_the_time_a_byte_occupies() {
        assert_eq!(qos_ps_per_byte(1_000_000_000), 8_000);
        assert_eq!(qos_ps_per_byte(100_000_000), 80_000);
        assert_eq!(qos_ps_per_byte(8_000_000_000_000), 1);
        assert_eq!(qos_ps_per_byte(u64::MAX), 1);
        assert_eq!(qos_ps_per_byte(0), 0);
    }

    #[test]
    fn a_packet_is_spaced_by_the_time_its_bytes_occupy() {
        // 1500 bytes at 1 Gbit/s take 12 microseconds.
        assert_eq!(qos_spacing_ns(1500, qos_ps_per_byte(1_000_000_000)), 12_000);
        // Sub-nanosecond bytes still add up: 1500 bytes at 10 Gbit/s.
        assert_eq!(qos_spacing_ns(1500, qos_ps_per_byte(10_000_000_000)), 1_200);
        assert_eq!(qos_spacing_ns(1, 1), 0);
        assert_eq!(qos_spacing_ns(1000, 1), 1);
        assert_eq!(qos_spacing_ns(1500, 0), 0);
        assert_eq!(qos_spacing_ns(0, 8_000), 0);
        // The largest skb at the slowest rate stays inside 64 bits.
        let slowest = qos_ps_per_byte(1);
        let expected = u64::from(u32::MAX) * u64::from(u32::MAX)
            + u64::from(u32::MAX) * (slowest % 1000) / 1000;
        assert_eq!(qos_spacing_ns(u32::MAX, slowest), expected);
        // A rate under 2 bit/s is paced as 2 bit/s rather than wrapping.
        let held = u64::from(u32::MAX) * u64::from(u32::MAX)
            + u64::from(u32::MAX) * (u64::MAX % 1000) / 1000;
        assert_eq!(qos_spacing_ns(u32::MAX, u64::MAX), held);
    }

    #[test]
    fn map_size_constants() {
        assert_eq!(MAX_QOS_PIPES, 64);
        assert_eq!(MAX_QOS_QUEUES, 256);
        assert_eq!(MAX_QOS_CLASSIFIERS, 1024);
        assert_eq!(MAX_QOS_FLOW_STATES, 65536);
    }

    #[test]
    fn metric_constants() {
        assert_eq!(QOS_METRIC_TOTAL_SEEN, 0);
        assert_eq!(QOS_METRIC_SHAPED, 1);
        assert_eq!(QOS_METRIC_DROPPED_LOSS, 2);
        assert_eq!(QOS_METRIC_DROPPED_QUEUE, 3);
        assert_eq!(QOS_METRIC_DELAYED, 4);
        assert_eq!(QOS_METRIC_ERRORS, 5);
        assert_eq!(QOS_METRIC_COUNT, 6);
    }

    #[test]
    fn metric_count_covers_all() {
        // QOS_METRIC_COUNT should be one past the last index
        const _: () = assert!(QOS_METRIC_ERRORS + 1 == QOS_METRIC_COUNT);
    }

    // ── Shaping ──────────────────────────────────────────────────────

    #[test]
    fn a_zero_horizon_reads_as_the_default() {
        let mut cfg = pipe_cfg();
        assert_eq!(qos_pipe_horizon_ns(&cfg), 2_000_000_000);
        cfg.horizon_ms = 50;
        assert_eq!(qos_pipe_horizon_ns(&cfg), 50_000_000);
    }

    #[test]
    fn an_idle_queue_sends_now_and_books_the_bytes() {
        // 10 Mbit/s is 800 ns a byte, 800_000 ps.
        let pace = qos_pace(0, 1_000, 0, 1_500, 800_000, 1_000_000);
        assert_eq!(
            pace,
            QosPace::Leave {
                departure: 1_000,
                next: 1_000 + 1_200_000,
                congested: false,
            }
        );
    }

    #[test]
    fn a_busy_queue_holds_the_packet_until_its_slot() {
        let pace = qos_pace(5_000, 1_000, 0, 100, 1_000, 1_000_000);
        assert!(matches!(
            pace,
            QosPace::Leave {
                departure: 5_000,
                next: 5_100,
                ..
            }
        ));
    }

    #[test]
    fn a_departure_already_on_the_packet_is_never_brought_forward() {
        let pace = qos_pace(0, 1_000, 9_000, 100, 1_000, 1_000_000);
        assert!(matches!(
            pace,
            QosPace::Leave {
                departure: 9_000,
                ..
            }
        ));
    }

    #[test]
    fn past_the_horizon_the_packet_is_dropped() {
        assert_eq!(
            qos_pace(2_000_001, 0, 0, 100, 1_000, 2_000_000),
            QosPace::Drop
        );
        assert!(matches!(
            qos_pace(2_000_000, 0, 0, 100, 1_000, 2_000_000),
            QosPace::Leave { .. }
        ));
    }

    #[test]
    fn past_half_the_horizon_the_packet_is_marked() {
        assert!(matches!(
            qos_pace(1_000_001, 0, 0, 100, 1_000, 2_000_000),
            QosPace::Leave {
                congested: true,
                ..
            }
        ));
        assert!(matches!(
            qos_pace(1_000_000, 0, 0, 100, 1_000, 2_000_000),
            QosPace::Leave {
                congested: false,
                ..
            }
        ));
    }

    /// A sender offering twice a 10 Mbit/s pipe for ten seconds, its packets
    /// leaving at the departure the pacer gives them: what leaves is the
    /// rate within 1%, and nothing is dropped while the sender's backlog
    /// stays under the horizon (TCP's window does that; here the offer
    /// stops once the wait reaches it, as a sender blocked on its window).
    #[test]
    fn pacing_holds_a_greedy_sender_to_the_rate() {
        const RATE_BPS: u64 = 10_000_000;
        const LEN: u32 = 1_500;
        let ps = qos_ps_per_byte(RATE_BPS);
        let horizon = 200_000_000;
        let mut next = 0u64;
        let mut now = 0u64;
        let mut sent_bytes = 0u64;
        let mut last_departure = 0u64;
        let mut drops = 0u32;
        let gap = qos_spacing_ns(LEN, ps) / 2;
        while now < SECONDS * 1_000_000_000 {
            match qos_pace(next, now, 0, LEN, ps, horizon) {
                QosPace::Leave {
                    departure,
                    next: after,
                    ..
                } => {
                    next = after;
                    last_departure = departure;
                    sent_bytes += u64::from(LEN);
                }
                QosPace::Drop => drops += 1,
            }
            now += gap;
            // The window: never more than half the horizon queued.
            if next > now + horizon / 2 {
                now = next - horizon / 2;
            }
        }
        assert_eq!(drops, 0);
        let achieved = sent_bytes * 8 * 1_000_000_000 / last_departure.max(1);
        let lo = RATE_BPS * 99 / 100;
        let hi = RATE_BPS * 101 / 100;
        assert!((lo..=hi).contains(&achieved), "achieved {achieved} bps");
    }

    // ── Marking ──────────────────────────────────────────────────────

    #[test]
    fn a_classifier_value_without_the_flag_sets_no_dscp() {
        let mut value = QosClassifierValue {
            queue_id: 0,
            dscp_set: 0,
            _padding: [0; 2],
            group_mask: 0,
            tenant_id: 0,
        };
        assert_eq!(qos_dscp_to_set(&value), None);
        value.dscp_set = QOS_DSCP_SET;
        assert_eq!(qos_dscp_to_set(&value), Some(0));
        value.dscp_set = QOS_DSCP_SET | 46;
        assert_eq!(qos_dscp_to_set(&value), Some(46));
    }

    #[test]
    fn a_rewrite_keeps_the_ecn_bits() {
        // EF (46) over a CE-marked best-effort byte.
        assert_eq!(qos_tos_with_dscp(0x03, 46), 0xbb);
        assert_eq!(qos_tos_with_dscp(0xb8, 0), 0x00);
        assert_eq!(qos_tos_with_dscp(0x01, 63), 0xfd);
    }
}
