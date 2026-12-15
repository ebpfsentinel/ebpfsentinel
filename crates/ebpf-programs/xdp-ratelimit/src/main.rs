#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    btf_maps::{
        Array, HashMap, LpmTrie, LruHashMap, LruPerCpuHashMap, PerCpuArray, ProgramArray, RingBuf,
        lpm_trie::Key,
    },
    helpers::{
        bpf_check_mtu, bpf_get_smp_processor_id, bpf_ktime_get_boot_ns, bpf_loop,
        bpf_map_lookup_percpu_elem,
    },
    macros::{btf_map, xdp},
    programs::XdpContext,
};
// bpf_ktime_get_coarse_ns: ~10x faster than bpf_ktime_get_boot_ns by reading
// the coarse-grained kernel clock (CLOCK_MONOTONIC_COARSE, ~1-4ms precision).
// Sufficient for rate limiting (window checks, token bucket refill) where
// sub-millisecond precision is not required. Syncookie generation and event
// timestamps continue to use bpf_ktime_get_boot_ns for monotonic accuracy.
use aya_ebpf::bindings::{iphdr, ipv6hdr, tcphdr};
use aya_ebpf::helpers::generated::{
    bpf_ktime_get_coarse_ns, bpf_tcp_raw_check_syncookie_ipv4, bpf_tcp_raw_check_syncookie_ipv6,
};
use core::ffi::c_void;
use ebpf_common::{
    ddos::{
        AmpBucketKey, AmpProtectConfig, AmpProtectKey, CONN_CLOSING, CONN_ESTABLISHED, CONN_NEW,
        CONNTRACK_SUB_ACK_FLOOD, CONNTRACK_SUB_FIN_FLOOD, CONNTRACK_SUB_HALF_OPEN,
        CONNTRACK_SUB_RST_FLOOD, DDOS_ACTION_DROP, DDOS_ACTION_SYNCOOKIE,
        DDOS_METRIC_ACK_FLOOD_DROPS, DDOS_METRIC_AMP_DROPPED, DDOS_METRIC_AMP_PASSED,
        DDOS_METRIC_CONN_TRACKED, DDOS_METRIC_COUNT, DDOS_METRIC_EVENTS_DROPPED,
        DDOS_METRIC_FIN_FLOOD_DROPS, DDOS_METRIC_HALF_OPEN_DROPS, DDOS_METRIC_ICMP_DROPPED,
        DDOS_METRIC_ICMP_PASSED, DDOS_METRIC_OVERSIZED_ICMP, DDOS_METRIC_RST_FLOOD_DROPS,
        DDOS_METRIC_SYN_RECEIVED, DDOS_METRIC_SYNCOOKIE_INVALID, DDOS_METRIC_SYNCOOKIE_VALID,
        DdosConnTrackConfig, DdosConnTrackKey, DdosConnTrackValue, DdosSynConfig,
        EVENT_TYPE_DDOS_AMP, EVENT_TYPE_DDOS_CONNTRACK, EVENT_TYPE_DDOS_ICMP, EVENT_TYPE_DDOS_SYN,
        FLOOD_TYPE_ACK, FLOOD_TYPE_FIN, FLOOD_TYPE_RST, FloodCounterKey, HALF_OPEN_HALF_LIFE_NS,
        HalfOpenCounter, IcmpConfig, MAX_DDOS_CONN_TABLE_ENTRIES, MAX_DDOS_TRACKED_SOURCES,
        SynRateState, SyncookieCtx, half_open_aged,
    },
    event::{EVENT_TYPE_RATELIMIT, FLAG_IPV6, FLAG_VLAN, PacketEvent},
    firewall::{
        FW_EMPTY_AMP_PORTS, FW_EMPTY_IFACE_GROUPS, FW_EMPTY_RL_TIERS_V4, FW_EMPTY_RL_TIERS_V6,
        FW_EMPTY_TENANTS,
    },
    ratelimit::{
        ALGO_FIXED_WINDOW, ALGO_LEAKY_BUCKET, ALGO_SLIDING_WINDOW, ALGO_TOKEN_BUCKET,
        FixedWindowValue, LeakyBucketValue, MAX_RL_BUCKET_ENTRIES, MAX_RL_LPM_ENTRIES,
        MAX_RL_TIERS, RATELIMIT_ACTION_PASS, RATELIMIT_METRIC_COUNT, RATELIMIT_METRIC_ERRORS,
        RATELIMIT_METRIC_EVENTS_DROPPED, RATELIMIT_METRIC_MTU_EXCEEDED, RATELIMIT_METRIC_PASSED,
        RATELIMIT_METRIC_THROTTLED, RATELIMIT_METRIC_THROTTLED_PASSED, RATELIMIT_METRIC_TOTAL_SEEN,
        RateLimitBucketUnion, RateLimitConfig, RateLimitKey, RateLimitKeyV6, RateLimitTierValue,
        RateLimitValue, SLIDING_WINDOW_NUM_SLOTS, SlidingWindowValue,
    },
    tenant::{MAX_TENANT_SUBNET_LPM_ENTRIES, MAX_TENANT_SUBNET_V6_LPM_ENTRIES},
};
use ebpf_helpers::frag::{self, FRAG_LATER};
use ebpf_helpers::gate::{EventGate, EventGateKey, EventGateScratch, event_due, flow_event_due};
use ebpf_helpers::kfuncs::{xdp_rx_hash, xdp_rx_timestamp};
use ebpf_helpers::net::{
    ETH_P_IP, ETH_P_IPV6, IPV6_HDR_LEN, Ipv6Hdr, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
    ipv6_addr_to_u32x4, u32_from_be_bytes, u32x4_to_bytes,
};
use ebpf_helpers::parse_vlan_tags;
use ebpf_helpers::ringbuf::{avail_data, submit_flags};
use ebpf_helpers::trace::{self, NO_RULE, reason, stage};
use ebpf_helpers::xdp::{L4_OFFSET_MASK, ipv6_chain, ptr_at};
use ebpf_helpers::{increment_metric, ringbuf_has_backpressure};
use network_types::{eth::EthHdr, ip::Ipv4Hdr};

// ── Constants ───────────────────────────────────────────────────────
// Network constants and header structs imported from ebpf_helpers.

/// ICMP Echo Request type (IPv4).
const ICMP_ECHO_REQUEST: u8 = 8;
/// ICMPv6 Echo Request type.
const ICMPV6_ECHO_REQUEST: u8 = 128;

/// ICMPv6 the link itself runs on: multicast listener queries and reports
/// (130 to 132, 143) and neighbour discovery (133 to 137). No limit applies to
/// them, since starving them cuts the link for every host behind it.
#[inline(always)]
fn icmpv6_link_control(icmp_type: u8) -> bool {
    matches!(icmp_type, 130..=137 | 143)
}
/// ICMP header size (type + code + checksum + id + seq).
const ICMP_HDR_LEN: usize = 8;

/// TCP flag masks.
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_FIN: u8 = 0x01;

/// 1 second in nanoseconds.
const NS_PER_SEC: u64 = 1_000_000_000;

/// Fixed/sliding window duration: 1 second.
const WINDOW_NS: u64 = NS_PER_SEC;

/// Sliding window slot duration: 125ms (1s / 8 slots).
const SLOT_NS: u64 = WINDOW_NS / SLIDING_WINDOW_NUM_SLOTS as u64;

/// Maximum elapsed time considered for leaky bucket drain (10 seconds).
/// Prevents overflow for very long idle periods.
const LEAKY_MAX_ELAPSED_NS: u64 = 10 * NS_PER_SEC;

// ── Inline program-specific header types ─────────────────────────────

/// Inline TCP header for SYN detection (20 bytes minimum).
#[repr(C)]
struct TcpHdr {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    /// Data offset (top 4 bits) + reserved (bottom 4 bits).
    doff_reserved: u8,
    /// TCP flags byte (FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10).
    flags: u8,
    window: u16,
    checksum: u16,
    urgent_ptr: u16,
}

/// ICMP header (8 bytes).
#[repr(C)]
struct IcmpHdr {
    icmp_type: u8,
    code: u8,
    checksum: u16,
    /// Identifier (for echo) or unused.
    id: u16,
    /// Sequence number (for echo) or unused.
    seq: u16,
}

// ── Maps ────────────────────────────────────────────────────────────

/// Per-source-IP rate limit configuration. Key `{ src_ip: 0 }` = global default,
/// which serves IPv6 sources too.
#[btf_map]
static RATELIMIT_CONFIG: HashMap<RateLimitKey, RateLimitConfig, 10240> = HashMap::new();

/// Per-source rate limit configuration for IPv6 hosts, keyed by the full
/// address. Holds no default: an IPv6 source no entry names falls back to the
/// defaults in `RATELIMIT_CONFIG`.
#[btf_map]
static RATELIMIT_CONFIG_V6: HashMap<RateLimitKeyV6, RateLimitConfig, 10240> = HashMap::new();

/// Consolidated per-source-IP bucket state for all algorithms.
/// Per-CPU LRU eliminates cross-CPU contention; each CPU maintains
/// independent counters. A single flow is pinned to one RX queue/CPU by RSS,
/// so its limit is enforced exactly; but a source spreading many flows across
/// queues is counted independently per CPU, so the aggregate ceiling for that
/// source is up to `configured_limit × online_CPUs`. Operators sizing limits
/// against a multi-flow source must divide the intended rate by the CPU count.
/// Replaces 4 separate per-algorithm maps with a single discriminated union.
/// Keyed by the full source address of either family, an IPv4 source in its
/// mapped form, so two sources never share a bucket.
#[btf_map]
static RL_BUCKETS: LruPerCpuHashMap<
    RateLimitKeyV6,
    RateLimitBucketUnion,
    { MAX_RL_BUCKET_ENTRIES as usize },
> = LruPerCpuHashMap::new();

/// Per-CPU counters. Index: 0=passed, 1=throttled, 2=errors, 3=events_dropped, 4=total_seen.
#[btf_map]
static RATELIMIT_METRICS: PerCpuArray<u64, { RATELIMIT_METRIC_COUNT as usize }> =
    PerCpuArray::new();

/// Kernel->userspace event ring buffer, 1 MiB: about 7,500 packet events
/// before backpressure refuses new ones (sizing in `ebpf_helpers::ringbuf`).
#[btf_map]
static EVENTS: RingBuf<PacketEvent, { 256 * 4096 }> = RingBuf::new();

/// When each flow and verdict was last reported, so a flood of one flow is
/// one event a second rather than one per packet (`ebpf_helpers::gate`).
#[btf_map]
static RL_EVENT_GATE: EventGate = EventGate::new();

/// The key the gate is asked about, off the stack.
#[btf_map]
static RL_EVENT_GATE_SLOT: EventGateScratch = EventGateScratch::new();

// ── Country-Tier LPM Maps ──────────────────────────────────────────

/// IPv4 source LPM Trie for country-tier rate limiting.
/// Maps CIDR prefixes to tier IDs.
#[btf_map]
static RL_LPM_SRC_V4: LpmTrie<[u8; 4], RateLimitTierValue, { MAX_RL_LPM_ENTRIES as usize }> =
    LpmTrie::new();

/// IPv6 source LPM Trie for country-tier rate limiting.
#[btf_map]
static RL_LPM_SRC_V6: LpmTrie<[u8; 16], RateLimitTierValue, { MAX_RL_LPM_ENTRIES as usize }> =
    LpmTrie::new();

/// Tier configuration array. Index = tier_id (0-15).
#[btf_map]
static RL_TIER_CONFIG: Array<RateLimitConfig, { MAX_RL_TIERS as usize }> = Array::new();

// ── DDoS Protection Maps ────────────────────────────────────────────

/// SYN flood protection configuration (single entry, index 0).
#[btf_map]
static DDOS_SYN_CONFIG: Array<DdosSynConfig, 1> = Array::new();

/// Per-source SYN rate tracking for threshold mode (per-CPU LRU).
#[btf_map]
static SYN_RATE_TRACKER: LruPerCpuHashMap<
    RateLimitKeyV6,
    SynRateState,
    { MAX_DDOS_TRACKED_SOURCES as usize },
> = LruPerCpuHashMap::new();

/// ICMP flood protection configuration (single entry, index 0).
#[btf_map]
static ICMP_CONFIG: Array<IcmpConfig, 1> = Array::new();

/// Per-source ICMP rate tracking (per-CPU LRU, fixed window).
#[btf_map]
static ICMP_RATE_BUCKETS: LruPerCpuHashMap<
    RateLimitKeyV6,
    FixedWindowValue,
    { MAX_DDOS_TRACKED_SOURCES as usize },
> = LruPerCpuHashMap::new();

/// UDP amplification protection config per service port.
#[btf_map]
static AMP_PROTECT_CONFIG: HashMap<AmpProtectKey, AmpProtectConfig, 64> = HashMap::new();

/// Per-source-per-port UDP amplification rate tracking, keyed by the
/// source's tenant, full address and port.
#[btf_map]
static AMP_RATE_BUCKETS: LruPerCpuHashMap<
    AmpBucketKey,
    FixedWindowValue,
    { MAX_DDOS_TRACKED_SOURCES as usize },
> = LruPerCpuHashMap::new();

/// DDoS-specific per-CPU metrics (see `DDOS_METRIC_*` constants).
#[btf_map]
static DDOS_METRICS: PerCpuArray<u64, { DDOS_METRIC_COUNT as usize }> = PerCpuArray::new();

/// Per-CPU context for passing packet fields to the syncookie tail-call
/// program (`xdp-ratelimit-syncookie`). Shared via BPF filesystem pinning.
#[btf_map]
static SYNCOOKIE_CTX: PerCpuArray<SyncookieCtx, 1> = PerCpuArray::new();

/// XDP program array for tail-call chaining (ratelimit → syncookie).
/// Index 0: syncookie program fd (set by userspace if DDoS SYN protection is enabled).
#[btf_map]
static RL_PROG_ARRAY: ProgramArray<4> = ProgramArray::new();

const PROG_IDX_SYNCOOKIE: u32 = 0;
/// Index of the loadbalancer in `RL_PROG_ARRAY`.
const PROG_IDX_LOADBALANCER: u32 = 1;

/// Sentinel value returned by `check_syn_flood_v4/v6` to signal the
/// entry point to tail-call into `xdp-ratelimit-syncookie`.
const XDP_ACTION_SYNCOOKIE: u32 = 0xFE;

// ── Connection Tracking Maps ─────────────────────────────────────────

/// Connection tracking configuration (single entry, index 0).
#[btf_map]
static CONNTRACK_CONFIG: Array<DdosConnTrackConfig, 1> = Array::new();

/// When this node last answered a SYN with a cookie (coarse monotonic
/// nanoseconds). An ACK is checked as a cookie only while one it could carry
/// is still accepted by the kernel; outside that window no cookie is out.
#[btf_map]
static RL_COOKIE_ISSUED_NS: Array<u64, 1> = Array::new();

/// How long after its SYN-ACK the kernel still accepts a cookie: two whole
/// minutes of its one-minute counter plus the minute in progress.
const COOKIE_ACCEPTED_NS: u64 = 180 * NS_PER_SEC;

/// Lightweight connection tracking table, one entry per connection shared by
/// every CPU: a reply the NIC hashes to another queue than its SYN finds the
/// connection all the same. Tracks TCP connections with 3 states: NEW,
/// ESTABLISHED, CLOSING. A state leaves NEW only through
/// [`conn_moved`], so of two CPUs seeing one handshake complete or close at
/// once exactly one gives its half-open count back.
#[btf_map]
static CONN_TABLE: LruHashMap<
    DdosConnTrackKey,
    DdosConnTrackValue,
    { MAX_DDOS_CONN_TABLE_ENTRIES as usize },
> = LruHashMap::new();

/// `BPF_NOEXIST`: insert only when the key is absent.
const BPF_NOEXIST: u64 = 1;

/// Per-source half-open connection counter (per-CPU LRU).
/// Counts the SYNs of a source whose handshake has neither completed nor
/// closed; a retransmitted SYN is the handshake already counted, and the
/// count halves every `HALF_OPEN_HALF_LIFE_NS` for the ones never seen end.
#[btf_map]
static HALF_OPEN_COUNTERS: LruPerCpuHashMap<
    RateLimitKeyV6,
    HalfOpenCounter,
    { MAX_DDOS_TRACKED_SOURCES as usize },
> = LruPerCpuHashMap::new();

/// Per-source per-flood-type rate counter (per-CPU LRU, fixed window).
/// Tracks RST/FIN/ACK flood rates.
#[btf_map]
static FLOOD_COUNTERS: LruPerCpuHashMap<
    FloodCounterKey,
    FixedWindowValue,
    { MAX_DDOS_TRACKED_SOURCES as usize },
> = LruPerCpuHashMap::new();

// ── Counting a source over every CPU ────────────────────────────────
//
// Every tracker above is per CPU: a CPU counts the packets it sees, with no
// lock and no shared write. A source whose packets the NIC spreads over
// several queues is counted a share per CPU, so a ceiling read on one share
// alone lets through up to that ceiling on every CPU. The ceilings below are
// read on the sum: a CPU reads the other CPUs' shares of the same key, never
// writes them. Reading costs one lookup per CPU, so it is done only once this
// CPU's share could matter: if the sum has reached a ceiling, at least one
// share has reached the ceiling divided by the CPU count, and the CPU holding
// it is the one that reads.

/// How many CPUs the kernel reports, learned the first time a read of the
/// other CPUs ran off the last one; zero until then.
#[btf_map]
static RL_NCPU: Array<u32, 1> = Array::new();

/// Upper bound of a read over the CPUs; the read stops at the last one.
const MAX_CPU_SCAN: u32 = 8192;

/// What one read over the CPUs carries: the key, the clock, the sum so far,
/// and where the CPUs ended.
#[repr(C)]
struct CpuScan<K> {
    key: K,
    now: u64,
    total: i64,
    cpus: u32,
}

/// The CPU count, once learned.
#[inline(always)]
fn cpu_count() -> u64 {
    RL_NCPU.get(0).map_or(0, |n| u64::from(*n))
}

/// Keep the CPU count a read found, the largest seen.
#[inline(always)]
fn remember_cpus(traced: bool, cpus: u32) {
    if traced || cpus == 0 {
        return;
    }
    if let Some(slot) = RL_NCPU.get_ptr_mut(0)
        && unsafe { *slot } < cpus
    {
        unsafe { *slot = cpus };
    }
}

/// Whether this CPU's `share` could be the one that has reached `ceiling`.
#[inline(always)]
fn worth_reading_other_cpus(share: u64, ceiling: u64) -> bool {
    let cpus = cpu_count();
    // A division, not a product: a checked 64-bit product lowers to a
    // 128-bit multiply the target has no instruction for.
    cpus == 0 || share >= ceiling / cpus
}

/// One CPU's share of a fixed one-second window (`count`, `window_start`):
/// counted when its window is the current one.
macro_rules! window_reader {
    ($name:ident, $map:ident, $key:ty) => {
        #[inline(never)]
        unsafe extern "C" fn $name(index: u32, ctx: *mut c_void) -> i64 {
            let scan = unsafe { &mut *(ctx as *mut CpuScan<$key>) };
            let slot = unsafe {
                bpf_map_lookup_percpu_elem(
                    core::ptr::from_ref(&$map).cast_mut().cast(),
                    core::ptr::from_ref(&scan.key).cast(),
                    index,
                )
            };
            if slot.is_null() {
                scan.cpus = index;
                return 1;
            }
            let window = unsafe { &*(slot as *const [u64; 2]) };
            if scan.now.saturating_sub(window[1]) < NS_PER_SEC {
                let share = i64::try_from(window[0]).unwrap_or(i64::MAX);
                scan.total = scan.total.saturating_add(share);
            }
            0
        }
    };
}

window_reader!(read_syn_share, SYN_RATE_TRACKER, RateLimitKeyV6);
window_reader!(read_icmp_share, ICMP_RATE_BUCKETS, RateLimitKeyV6);
window_reader!(read_amp_share, AMP_RATE_BUCKETS, AmpBucketKey);
window_reader!(read_flood_share, FLOOD_COUNTERS, FloodCounterKey);

/// One CPU's share of a source's half-open handshakes, aged.
#[inline(never)]
unsafe extern "C" fn read_half_open_share(index: u32, ctx: *mut c_void) -> i64 {
    let scan = unsafe { &mut *(ctx as *mut CpuScan<RateLimitKeyV6>) };
    let slot = unsafe {
        bpf_map_lookup_percpu_elem(
            core::ptr::from_ref(&HALF_OPEN_COUNTERS).cast_mut().cast(),
            core::ptr::from_ref(&scan.key).cast(),
            index,
        )
    };
    if slot.is_null() {
        scan.cpus = index;
        return 1;
    }
    let counter = unsafe { &*(slot as *const HalfOpenCounter) };
    let share = half_open_aged(counter.count, scan.now.saturating_sub(counter.aged_ns));
    scan.total = scan.total.saturating_add(share);
    0
}

/// Run `reader` over every CPU for `key` and return what it gathered.
#[inline(always)]
fn read_cpus<K: Copy>(
    traced: bool,
    reader: unsafe extern "C" fn(u32, *mut c_void) -> i64,
    key: &K,
    now: u64,
) -> CpuScan<K> {
    let mut scan = CpuScan {
        key: *key,
        now,
        total: 0,
        cpus: 0,
    };
    unsafe {
        bpf_loop(
            MAX_CPU_SCAN,
            reader as *mut c_void,
            core::ptr::from_mut(&mut scan).cast(),
            0,
        );
    }
    remember_cpus(traced, scan.cpus);
    scan
}

/// The packets of `key` counted in the current window over every CPU.
#[inline(always)]
fn window_total<K: Copy>(
    traced: bool,
    reader: unsafe extern "C" fn(u32, *mut c_void) -> i64,
    key: &K,
    now: u64,
) -> u64 {
    u64::try_from(read_cpus(traced, reader, key, now).total).unwrap_or(0)
}

/// Whether `src`'s half-open handshakes, summed over every CPU, have reached
/// `threshold`; `share` is this CPU's.
#[inline(never)]
fn half_open_over(
    traced: bool,
    src: &RateLimitKeyV6,
    share: i64,
    threshold: u32,
    now: u64,
) -> bool {
    let ceiling = u64::from(threshold);
    let share = u64::try_from(share).unwrap_or(0);
    share > 0
        && worth_reading_other_cpus(share, ceiling)
        && u64::try_from(read_cpus(traced, read_half_open_share, src, now).total).unwrap_or(0)
            >= ceiling
}

/// Move the tracked connection at `entry` from state `from` to `to`; true
/// when this call made the move. The state shares its first word with
/// padding that is always zero, so the word is the state, and the atomic
/// compare-and-exchange on it lets exactly one CPU win a transition.
#[inline(always)]
fn conn_moved(entry: *mut DdosConnTrackValue, from: u8, to: u8) -> bool {
    // A plain read first: a connection long past `from` costs no locked
    // instruction on every segment.
    if unsafe { (*entry).state } != from {
        return false;
    }
    let from = u64::from(from);
    // SAFETY: `entry` is a live value of `CONN_TABLE`, whose first eight
    // bytes are the state and its padding.
    unsafe { ebpf_helpers::atomic::compare_exchange(entry.cast(), from, u64::from(to)) == from }
}

/// Track a new connection for `key`, unless another CPU just did: true when
/// this call is the one that recorded it, so a SYN copied onto two queues
/// counts one half-open handshake. A connection already tracked in another
/// state (a reused tuple) is taken back to NEW by the same rule.
#[inline(always)]
fn claim_new_conn(traced: bool, key: &DdosConnTrackKey, now: u64) -> bool {
    if traced {
        return true;
    }
    if let Some(entry) = CONN_TABLE.get_ptr_mut(key) {
        let state = unsafe { (*entry).state };
        if state == CONN_NEW || !conn_moved(entry, state, CONN_NEW) {
            return false;
        }
        unsafe {
            (*entry).first_seen_ns = now;
            (*entry).last_seen_ns = now;
        }
        return true;
    }
    let val = DdosConnTrackValue {
        state: CONN_NEW,
        _pad: [0; 7],
        first_seen_ns: now,
        last_seen_ns: now,
    };
    CONN_TABLE.insert(key, &val, BPF_NOEXIST).is_ok()
}

// ── Metric indices ──────────────────────────────────────────────────

// Owned by `ebpf-common` so the userspace label table is sized off the same
// constant this map is, and a slot added here without a label there fails
// the build rather than exporting a positional name.
const METRIC_PASSED: u32 = RATELIMIT_METRIC_PASSED;
const METRIC_THROTTLED: u32 = RATELIMIT_METRIC_THROTTLED;
const METRIC_ERRORS: u32 = RATELIMIT_METRIC_ERRORS;
const METRIC_EVENTS_DROPPED: u32 = RATELIMIT_METRIC_EVENTS_DROPPED;
const METRIC_TOTAL_SEEN: u32 = RATELIMIT_METRIC_TOTAL_SEEN;
const METRIC_MTU_EXCEEDED: u32 = RATELIMIT_METRIC_MTU_EXCEEDED;
const METRIC_THROTTLED_PASSED: u32 = RATELIMIT_METRIC_THROTTLED_PASSED;

// Local asm macros removed - using ebpf_helpers::copy_mac_asm! and copy_16b_asm!.

/// Returns `true` if the EVENTS RingBuf has backpressure (>75% full).
#[inline(always)]
fn ringbuf_has_backpressure() -> bool {
    ringbuf_has_backpressure!(EVENTS)
}

/// Which optional tables userspace has loaded nothing into.
///
/// The same map the firewall gates on, shared by pin because both programs
/// read the same tables: the tenant sources and the interface groups are one
/// kernel object across the two. Userspace publishes a bit per empty feature
/// and the lookup is skipped. The sense is inverted on purpose: an unwritten
/// map, or an object loaded by a userspace that never heard of it, reads 0
/// and every lookup still happens, so a stale value can only be slower,
/// never wrong.
#[btf_map]
static FW_EMPTY_FEATURES: Array<u32, 1> = Array::new();

/// The bitmask of features userspace has loaded nothing into.
///
/// An `Array` lookup is inlined by the verifier, so reading this costs a few
/// instructions against the tens of nanoseconds a hash or LPM miss costs.
#[inline(always)]
fn empty_features() -> u32 {
    match FW_EMPTY_FEATURES.get(0) {
        Some(&mask) => mask,
        None => 0,
    }
}

/// Whether the tables behind `bit` are known to be empty.
#[inline(always)]
fn feature_empty(gates: u32, bit: u32) -> bool {
    (gates & bit) != 0
}

/// Per-interface group membership bitmask. Key = ifindex (u32), Value = group bitmask (u32).
#[btf_map]
static INTERFACE_GROUPS: HashMap<u32, u32, 64> = HashMap::new();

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

/// Increment a DDoS-specific per-CPU metric counter.
#[inline(always)]
fn increment_ddos_metric(traced: bool, index: u32) {
    if traced {
        return;
    }
    increment_metric!(DDOS_METRICS, index);
}

/// Get the interface group membership for the current packet's ingress interface.
#[inline(always)]
fn get_iface_groups(ctx: &XdpContext, gates: u32) -> u32 {
    // With no interface assigned to a group, every rule is floating and the
    // lookup can only miss.
    if feature_empty(gates, FW_EMPTY_IFACE_GROUPS) {
        return 0;
    }
    let ifindex = ctx.ingress_ifindex() as u32;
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
unsafe fn resolve_tenant_id(ifindex: u32, vlan_id: u16, src_ip: u32, gates: u32) -> u32 {
    // Nothing maps a tenant, so the three lookups below can only miss and the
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
        // Default tenant
        0
    }
}

/// Resolve the tenant ID for an IPv6 packet.
/// Priority: VLAN-based > interface-based > subnet V6 (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id_v6(ifindex: u32, vlan_id: u16, src_addr: &[u32; 4], gates: u32) -> u32 {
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
        // Default tenant
        0
    }
}

// ── Entry point ─────────────────────────────────────────────────────

/// XDP entry point. Default-to-pass on internal error.
///
/// `#[xdp]` wraps this body in a separate function, and `#[inline(always)]`
/// is what keeps it inside the program's own section. Left to the compiler,
/// a body this large becomes a subprogram, the tail calls below then leave
/// from a bpf-to-bpf callee rather than from the entry, and the x86 JIT of
/// some kernels reads a stale tail-call counter there and oopses in softirq.
#[xdp(frags)]
#[inline(always)]
pub fn xdp_ratelimit(ctx: XdpContext) -> u32 {
    let traced = trace::xdp(&ctx);
    increment_metric(traced, METRIC_TOTAL_SEEN);
    let action = match try_xdp_ratelimit(&ctx) {
        Ok(action) => action,
        Err(()) => {
            increment_metric(traced, METRIC_ERRORS);
            xdp_action::XDP_PASS
        }
    };
    // A rate, a flood threshold or a size budget is what stops a packet here,
    // and a SYN answered with a cookie leaves as the forged reply.
    match action {
        XDP_ACTION_SYNCOOKIE => record(&ctx, xdp_action::XDP_TX, reason::RATE),
        xdp_action::XDP_DROP => record(&ctx, xdp_action::XDP_DROP, reason::RATE),
        _ => record(&ctx, xdp_action::XDP_PASS, reason::DEFAULT),
    }
    // Tail calls must happen in the XDP entry point (kernel 6.17+).
    if action == XDP_ACTION_SYNCOOKIE {
        // SYNCOOKIE_CTX already populated by check_syn_flood_v4/v6.
        // Falls back to DROP if the syncookie program is not loaded.
        unsafe {
            RL_PROG_ARRAY.tail_call(&ctx, PROG_IDX_SYNCOOKIE);
        }
        return xdp_action::XDP_DROP;
    }
    // Chain: on PASS, tail-call the loadbalancer (slot 1), and guard the MTU
    // only where the frame actually leaves the chain.
    if action == xdp_action::XDP_PASS {
        // No-op if LB is not loaded (slot empty).
        unsafe {
            RL_PROG_ARRAY.tail_call(&ctx, PROG_IDX_LOADBALANCER);
        }
        // The tail-call did not take, so this program is the tail and nothing
        // further will look at the frame. Running the helper before the call
        // meant checking an untouched frame that the firewall had already
        // checked and the loadbalancer would check again.
        let mut mtu: u32 = 0;
        let mtu_ret = unsafe { bpf_check_mtu(ctx.ctx as *mut _, 0, &mut mtu as *mut u32, 0, 0) };
        // Only drop on a genuine MTU violation (positive BPF_MTU_CHK_RET_*);
        // a negative return is a helper error → pass, otherwise
        // forwarded IPv6 transit packets get silently blackholed.
        if mtu_ret > 0 {
            record(&ctx, xdp_action::XDP_DROP, reason::MALFORMED);
            increment_metric(traced, METRIC_MTU_EXCEEDED);
            return xdp_action::XDP_DROP;
        }
    }
    action
}

/// Leave this stage's decision in a traced packet's metadata.
#[inline(always)]
fn record(ctx: &XdpContext, action: u32, why: u8) {
    trace::xdp_record(ctx, stage::RATELIMIT, action as u8, why, NO_RULE);
}

/// An IPv4 address in its IPv4-mapped IPv6 form (`::ffff:a.b.c.d`), the
/// form every per-source tracker keys an IPv4 source by.
#[inline(always)]
fn v4_mapped(ip: u32) -> [u32; 4] {
    [0, 0, 0x0000_ffff, ip]
}

// ── Packet processing ───────────────────────────────────────────────

#[inline(always)]
fn try_xdp_ratelimit(ctx: &XdpContext) -> Result<u32, ()> {
    let traced = trace::xdp(ctx);
    // Parse Ethernet header
    let ethhdr: *const EthHdr = unsafe { ptr_at(ctx, 0)? };
    let mut ether_type = u16::from_be(unsafe { (*ethhdr).ether_type });
    let mut l3_offset = EthHdr::LEN;
    let mut flags: u8 = 0;

    // 802.1Q / 802.1ad tags. The outer tag is the one carried onward: on a
    // QinQ frame that is the service provider's tag, which is what a policy
    // is written against, and the inner customer tag is left in the frame.
    let (vlan_id, vlan_tagged) = parse_vlan_tags!(ctx, ether_type, l3_offset);
    if vlan_tagged {
        flags |= FLAG_VLAN;
    }

    if ether_type == ETH_P_IP {
        process_ratelimit_v4(ctx, l3_offset, vlan_id, flags)
    } else if ether_type == ETH_P_IPV6 {
        process_ratelimit_v6(ctx, l3_offset, vlan_id, flags | FLAG_IPV6)
    } else {
        increment_metric(traced, METRIC_PASSED);
        Ok(xdp_action::XDP_PASS)
    }
}

/// IPv4 rate limit processing with DDoS protection checks.
#[inline(always)]
fn process_ratelimit_v4(
    ctx: &XdpContext,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
) -> Result<u32, ()> {
    let traced = trace::xdp(ctx);
    // Read the empty-feature bitmask once: every gate below reads this copy.
    let gates = empty_features();
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    let proto_raw = unsafe { (*ipv4hdr).proto };
    let protocol = proto_raw as u8;
    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    if ihl < IPV4_MIN_HDR_LEN {
        return Err(());
    }
    // Opaque past the check: knowing the transport header starts at least 20
    // bytes in, the compiler would drop the bound on the IPv4 header that the
    // SYN cookie check reads, and the verifier needs it.
    let l4_offset = l3_offset + ebpf_helpers::opaque_usize(ihl);
    // A later fragment carries no transport header: the protections that
    // read one are skipped for it, and the source's rate limit counts it.
    let later = frag::ipv4_fragment(u16::from_be_bytes(unsafe { (*ipv4hdr).frags })) == FRAG_LATER;
    let l4 = launder(u64::from(if later { NO_L4 } else { protocol })) as u8;

    // Resolve the packet's tenant once, before any tracker counts the
    // source: every per-source table is keyed by the tenant and the full
    // address, so two tenants reusing an address never share a count.
    let ifindex = ctx.ingress_ifindex() as u32;
    let tenant_id = unsafe { resolve_tenant_id(ifindex, vlan_id, src_ip, gates) };
    let src = RateLimitKeyV6::v4_mapped(tenant_id, src_ip);
    let dst = v4_mapped(dst_ip);

    // ── DDoS: ICMP flood protection ────────────────────────────────
    // With the protection off, ICMP is a packet like any other and the
    // source's rate-limit rule below counts it.
    // The protection limits echo requests; every other type falls through to
    // that rule as well.
    if l4 == PROTO_ICMP
        && let Some(cfg) = icmp_protection()
        && let Some(action) =
            process_icmp_v4(ctx, cfg, l4_offset, src_ip, dst_ip, &src, flags, vlan_id)?
    {
        return Ok(action);
    }

    // ── DDoS: SYN cookie ACK validation + SYN flood detection ─────
    if l4 == PROTO_TCP {
        // A bare ACK completing a cookie handshake skips the SYN and
        // connection checks, and the source's rate limit below still counts it.
        let cookie = syncookie_ack_valid_v4(ctx, l3_offset, l4_offset, &src, &dst);
        if !cookie
            && let Some(action) = check_syn_flood_v4(
                ctx, l3_offset, l4_offset, src_ip, dst_ip, &src, flags, vlan_id,
            )
        {
            return Ok(action);
        }
        // Connection tracking & flood detection (RST/FIN/ACK floods, half-open SYNs)
        if !cookie
            && let Some(action) =
                process_conntrack_v4(ctx, l4_offset, src_ip, dst_ip, &src, &dst, flags, vlan_id)
        {
            return Ok(action);
        }
    }

    // ── DDoS: UDP amplification protection ─────────────────────────
    // No vector port is armed, so the source-port probe can only miss.
    if l4 == PROTO_UDP
        && !feature_empty(gates, FW_EMPTY_AMP_PORTS)
        && let Some(action) =
            check_udp_amplification(ctx, l4_offset, src_ip, dst_ip, &src, flags, vlan_id)
    {
        return Ok(action);
    }

    // ── Country-tier LPM lookup (before per-IP) ────────────────────
    // No tier CIDR is loaded, so the trie can only miss and every packet
    // takes the generic path below.
    let lpm_key = Key::new(32, src_ip.to_be_bytes());
    if !feature_empty(gates, FW_EMPTY_RL_TIERS_V4)
        && let Some(tier_val) = RL_LPM_SRC_V4.get(&lpm_key)
        && let Some(tier_cfg) = RL_TIER_CONFIG.get(tier_val.tier_id as u32)
        && tier_cfg.ns_per_token > 0
    {
        let now = unsafe { bpf_ktime_get_coarse_ns() };
        let passed = dispatch_algorithm(traced, &src, tier_cfg, now);
        if passed {
            increment_metric(traced, METRIC_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        let src_addr = [src_ip, 0, 0, 0];
        let dst_addr = [dst_ip, 0, 0, 0];
        let (src_port, dst_port) = read_l4_ports_raw(ctx, l4_offset, l4);
        emit_ratelimit_event(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            protocol,
            flags,
            vlan_id,
            tier_cfg.action,
            tier_cfg.rule,
        );
        // A rule configured to pass counts the excess and forwards it: the
        // limit is being sized against real traffic, so the verdict the
        // operator asked for is the one taken.
        if tier_cfg.action == RATELIMIT_ACTION_PASS {
            increment_metric(traced, METRIC_THROTTLED_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        increment_metric(traced, METRIC_THROTTLED);
        return Ok(xdp_action::XDP_DROP);
    }

    // ── Existing: generic rate limiting ────────────────────────────
    let key = RateLimitKey { tenant_id, src_ip };
    // No rule for this source is a pass, already counted by the lookup.
    let Some(config) = lookup_config(traced, &key) else {
        return Ok(xdp_action::XDP_PASS);
    };
    let bucket = src;

    // Check interface group membership before applying rate limit.
    let iface_groups = get_iface_groups(ctx, gates);
    if !group_matches(config.group_mask, iface_groups) {
        increment_metric(traced, METRIC_PASSED);
        return Ok(xdp_action::XDP_PASS);
    }

    let now = unsafe { bpf_ktime_get_coarse_ns() };
    let passed = dispatch_algorithm(traced, &bucket, config, now);

    if passed {
        increment_metric(traced, METRIC_PASSED);
        Ok(xdp_action::XDP_PASS)
    } else {
        let src_addr = [src_ip, 0, 0, 0];
        let dst_addr = [dst_ip, 0, 0, 0];
        let (src_port, dst_port) = read_l4_ports_raw(ctx, l4_offset, l4);

        emit_ratelimit_event(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            protocol,
            flags,
            vlan_id,
            config.action,
            config.rule,
        );
        // A rule configured to pass counts the excess and forwards it: the
        // limit is being sized against real traffic, so the verdict the
        // operator asked for is the one taken.
        if config.action == RATELIMIT_ACTION_PASS {
            increment_metric(traced, METRIC_THROTTLED_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        increment_metric(traced, METRIC_THROTTLED);
        Ok(xdp_action::XDP_DROP)
    }
}

/// IPv6 rate limit processing with DDoS protection checks.
#[inline(always)]
fn process_ratelimit_v6(
    ctx: &XdpContext,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
) -> Result<u32, ()> {
    let traced = trace::xdp(ctx);
    let gates = empty_features();
    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).src_addr });
    let dst_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).dst_addr });
    let raw_next_hdr = unsafe { (*ipv6hdr).next_hdr };

    // Skip IPv6 extension headers to find the actual L4 protocol.
    // A later fragment stops on its Fragment header and carries no
    // transport header: the protections that read one are skipped for it,
    // and the source's rate limit counts it.
    let chain = ipv6_chain(ctx, l3_offset + IPV6_HDR_LEN, raw_next_hdr).ok_or(())?;
    let l4 = if chain.frag == FRAG_LATER {
        NO_L4
    } else {
        chain.proto
    };
    let l4_word =
        launder(u64::from(l4) | (u64::from(chain.proto) << 8) | ((chain.l4_off as u64) << 16));
    let (l4, next_hdr) = (l4_word as u8, (l4_word >> 8) as u8);
    let l4_offset = (l4_word >> 16) as usize & L4_OFFSET_MASK;

    // Resolve the packet's tenant once, before any tracker counts the
    // source: every per-source table is keyed by the tenant and the full
    // address.
    let ifindex = ctx.ingress_ifindex() as u32;
    let tenant_id = unsafe { resolve_tenant_id_v6(ifindex, vlan_id, &src_addr, gates) };
    let src = RateLimitKeyV6 {
        tenant_id,
        src_addr,
    };

    // ── DDoS: ICMPv6 flood protection ──────────────────────────────
    // Neighbour discovery and multicast listener messages are passed, since
    // starving them cuts the link. The protection limits echo requests; with
    // it off, or for any other type, the source's rate-limit rule below counts
    // the packet.
    if l4 == PROTO_ICMPV6 {
        let icmphdr: *const IcmpHdr = unsafe { ptr_at(ctx, l4_offset)? };
        if icmpv6_link_control(unsafe { (*icmphdr).icmp_type }) {
            increment_metric(traced, METRIC_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        if let Some(cfg) = icmp_protection()
            && let Some(action) = process_icmp_v6(
                ctx, cfg, l4_offset, &src_addr, &dst_addr, &src, flags, vlan_id,
            )?
        {
            return Ok(action);
        }
    }

    // ── DDoS: SYN cookie ACK validation + SYN flood detection (IPv6)
    if l4 == PROTO_TCP {
        // A bare ACK completing a cookie handshake skips the SYN and
        // connection checks, and the source's rate limit below still counts it.
        let cookie = syncookie_ack_valid_v6(ctx, l3_offset, l4_offset, &src, &dst_addr);
        if !cookie
            && let Some(action) = check_syn_flood_v6(
                ctx, l3_offset, l4_offset, &src_addr, &dst_addr, &src, flags, vlan_id,
            )
        {
            return Ok(action);
        }
        // Connection tracking & flood detection (IPv6)
        if !cookie
            && let Some(action) =
                process_conntrack_v6(ctx, l4_offset, &src_addr, &dst_addr, &src, flags, vlan_id)
        {
            return Ok(action);
        }
    }

    // ── DDoS: UDP amplification (IPv6) ─────────────────────────────
    if l4 == PROTO_UDP
        && !feature_empty(gates, FW_EMPTY_AMP_PORTS)
        && let Some(action) =
            check_udp_amp_v6(ctx, l4_offset, &src_addr, &dst_addr, &src, flags, vlan_id)
    {
        return Ok(action);
    }

    // ── Country-tier LPM lookup (IPv6, before per-IP) ──────────────
    let src_bytes = unsafe { (*ipv6hdr).src_addr };
    let lpm_key_v6 = Key::new(128, src_bytes);
    if !feature_empty(gates, FW_EMPTY_RL_TIERS_V6)
        && let Some(tier_val) = RL_LPM_SRC_V6.get(&lpm_key_v6)
        && let Some(tier_cfg) = RL_TIER_CONFIG.get(tier_val.tier_id as u32)
        && tier_cfg.ns_per_token > 0
    {
        let now = unsafe { bpf_ktime_get_coarse_ns() };
        let passed = dispatch_algorithm(traced, &src, tier_cfg, now);
        if passed {
            increment_metric(traced, METRIC_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        let (src_port, dst_port) = read_l4_ports_raw(ctx, l4_offset, l4);
        emit_ratelimit_event(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_hdr,
            flags,
            vlan_id,
            tier_cfg.action,
            tier_cfg.rule,
        );
        // A rule configured to pass counts the excess and forwards it: the
        // limit is being sized against real traffic, so the verdict the
        // operator asked for is the one taken.
        if tier_cfg.action == RATELIMIT_ACTION_PASS {
            increment_metric(traced, METRIC_THROTTLED_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        increment_metric(traced, METRIC_THROTTLED);
        return Ok(xdp_action::XDP_DROP);
    }

    // ── Existing: generic rate limiting ────────────────────────────
    let bucket = src;
    // No rule for this source is a pass, already counted by the lookup.
    let Some(config) = lookup_config_v6(traced, &bucket) else {
        return Ok(xdp_action::XDP_PASS);
    };

    // Check interface group membership before applying rate limit.
    let iface_groups = get_iface_groups(ctx, gates);
    if !group_matches(config.group_mask, iface_groups) {
        increment_metric(traced, METRIC_PASSED);
        return Ok(xdp_action::XDP_PASS);
    }

    let now = unsafe { bpf_ktime_get_coarse_ns() };
    let passed = dispatch_algorithm(traced, &bucket, config, now);

    if passed {
        increment_metric(traced, METRIC_PASSED);
        Ok(xdp_action::XDP_PASS)
    } else {
        let (src_port, dst_port) = read_l4_ports_raw(ctx, l4_offset, l4);

        emit_ratelimit_event(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_hdr,
            flags,
            vlan_id,
            config.action,
            config.rule,
        );
        // A rule configured to pass counts the excess and forwards it: the
        // limit is being sized against real traffic, so the verdict the
        // operator asked for is the one taken.
        if config.action == RATELIMIT_ACTION_PASS {
            increment_metric(traced, METRIC_THROTTLED_PASSED);
            return Ok(xdp_action::XDP_PASS);
        }
        increment_metric(traced, METRIC_THROTTLED);
        Ok(xdp_action::XDP_DROP)
    }
}

/// Look up rate limit config with the per-tenant rule contract. Lookup order:
/// `(tenant, src_ip)` → `(tenant, 0)` (tenant default) → `(0, src_ip)` (global
/// per-IP) → `(0, 0)` (global default). A standalone OSS agent only ever
/// resolves tenant 0, so this collapses to the original `src_ip → 0` chain.
/// Returns `None` when no rule applies, after counting the packet as passed:
/// a source without a rule is the common case, not an error.
///
/// `#[inline(never)]` keeps its four candidate keys out of the entry frame.
#[inline(never)]
fn lookup_config(traced: bool, key: &RateLimitKey) -> Option<&'static RateLimitConfig> {
    let config = match unsafe { RATELIMIT_CONFIG.get(key) } {
        Some(cfg) => cfg,
        None => {
            let candidates = [
                RateLimitKey {
                    tenant_id: key.tenant_id,
                    src_ip: 0,
                },
                RateLimitKey {
                    tenant_id: 0,
                    src_ip: key.src_ip,
                },
                RateLimitKey {
                    tenant_id: 0,
                    src_ip: 0,
                },
            ];
            let mut found: Option<&'static RateLimitConfig> = None;
            for cand in &candidates {
                if cand.tenant_id == key.tenant_id && cand.src_ip == key.src_ip {
                    continue; // already tried the exact key
                }
                if let Some(cfg) = unsafe { RATELIMIT_CONFIG.get(cand) } {
                    found = Some(cfg);
                    break;
                }
            }
            match found {
                Some(cfg) => cfg,
                None => {
                    increment_metric(traced, METRIC_PASSED);
                    return None;
                }
            }
        }
    };

    // Disabled config (ns_per_token == 0) → pass
    if config.ns_per_token == 0 {
        increment_metric(traced, METRIC_PASSED);
        return None;
    }

    Some(config)
}

/// Look up the rate limit config of an IPv6 source, with the same tenant
/// contract as [`lookup_config`]: `(tenant, src)` and `(0, src)` in the IPv6
/// map, keyed by the full address, then the tenant and global defaults, which
/// live in the IPv4 map under source 0. A rule written for an IPv4 host is
/// never matched by an IPv6 source.
/// Returns `None` when no rule applies, after counting the packet as passed:
/// a source without a rule is the common case, not an error.
///
/// `#[inline(never)]` keeps its four candidate keys out of the entry frame.
#[inline(never)]
fn lookup_config_v6(traced: bool, key: &RateLimitKeyV6) -> Option<&'static RateLimitConfig> {
    let tenant_default = RateLimitKey {
        tenant_id: key.tenant_id,
        src_ip: 0,
    };
    let global_host = RateLimitKeyV6 {
        tenant_id: 0,
        src_addr: key.src_addr,
    };
    let global_default = RateLimitKey {
        tenant_id: 0,
        src_ip: 0,
    };
    let mut found: Option<&'static RateLimitConfig> = unsafe { RATELIMIT_CONFIG_V6.get(key) };
    if found.is_none() {
        found = unsafe { RATELIMIT_CONFIG.get(&tenant_default) };
    }
    // With tenant 0 the global host entry is the exact key already tried.
    if found.is_none() && key.tenant_id != 0 {
        found = unsafe { RATELIMIT_CONFIG_V6.get(&global_host) };
    }
    if found.is_none() {
        found = unsafe { RATELIMIT_CONFIG.get(&global_default) };
    }
    let Some(config) = found else {
        increment_metric(traced, METRIC_PASSED);
        return None;
    };

    // Disabled config (ns_per_token == 0) → pass
    if config.ns_per_token == 0 {
        increment_metric(traced, METRIC_PASSED);
        return None;
    }

    Some(config)
}

/// Dispatch to the appropriate rate limiting algorithm.
#[inline(always)]
fn dispatch_algorithm(
    traced: bool,
    key: &RateLimitKeyV6,
    config: &RateLimitConfig,
    now: u64,
) -> bool {
    match config.algorithm {
        ALGO_FIXED_WINDOW => check_fixed_window(traced, key, config, now),
        ALGO_SLIDING_WINDOW => check_sliding_window(traced, key, config, now),
        ALGO_LEAKY_BUCKET => check_leaky_bucket(traced, key, config, now),
        _ => check_token_bucket(traced, key, config, now),
    }
}

/// Read the ports of a TCP or UDP header, 0 for any other protocol.
#[inline(always)]
fn read_l4_ports_raw(ctx: &XdpContext, l4_offset: usize, protocol: u8) -> (u16, u16) {
    if (protocol == PROTO_TCP || protocol == PROTO_UDP)
        && let Ok(ports) = unsafe { ptr_at::<[u8; 4]>(ctx, l4_offset) }
    {
        let ports = unsafe { &*ports };
        return (
            u16::from_be_bytes([ports[0], ports[1]]),
            u16::from_be_bytes([ports[2], ports[3]]),
        );
    }
    (0u16, 0u16)
}

/// The smallest IPv4 header: a smaller IHL puts the transport header inside
/// the addresses.
const IPV4_MIN_HDR_LEN: usize = 20;

/// Per-CPU slot the transport fields are laundered through: read back, they
/// are a value the verifier no longer follows path by path, so the
/// protections after them are walked once rather than once per fragment kind
/// and chain of IPv6 extension headers.
#[btf_map]
static RL_L4_SCRATCH: PerCpuArray<u64, 1> = PerCpuArray::new();

/// Write `value` to `RL_L4_SCRATCH` and read it back.
#[inline(always)]
fn launder(value: u64) -> u64 {
    let Some(slot) = RL_L4_SCRATCH.get_ptr_mut(0) else {
        return value;
    };
    unsafe {
        *slot = value;
    }
    RL_L4_SCRATCH.get(0).copied().unwrap_or(value)
}

/// The transport a later fragment is read as: none, since its first
/// fragment carried the header.
const NO_L4: u8 = 0;

// ── DDoS: SYN Flood Protection ──────────────────────────────────────

/// Check if a TCP packet is a SYN flood candidate (IPv4).
/// Returns `Some(action)` if DDoS protection handled the packet, `None` to
/// fall through to generic rate limiting.
///
/// When a SYN flood is detected, forges a SYN+ACK with a SYN cookie via
/// `XDP_TX` instead of dropping. The client must complete the handshake
/// with a valid ACK (validated by `validate_syncookie_ack_v4`).
#[inline(always)]
fn check_syn_flood_v4(
    ctx: &XdpContext,
    l3_offset: usize,
    l4_offset: usize,
    src_ip: u32,
    dst_ip: u32,
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let traced = trace::xdp(ctx);
    let cfg = DDOS_SYN_CONFIG.get(0)?;
    if cfg.enabled == 0 {
        return None;
    }

    let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset).ok()? };
    let tcp_flags = unsafe { (*tcphdr).flags };

    // Only intercept pure SYN packets (SYN=1, ACK=0, RST=0, FIN=0)
    if tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN) != TCP_FLAG_SYN {
        return None;
    }

    increment_ddos_metric(traced, DDOS_METRIC_SYN_RECEIVED);

    let src_port = u16::from_be(unsafe { (*tcphdr).src_port });
    let dst_port = u16::from_be(unsafe { (*tcphdr).dst_port });

    // Threshold mode: only activate when SYN rate exceeds threshold
    if cfg.threshold_mode != 0 {
        let now = unsafe { bpf_ktime_get_coarse_ns() };
        if !syn_rate_exceeds_threshold(traced, src, cfg.threshold_pps, now) {
            return None; // Below threshold - let kernel handle normally
        }
    }

    // SYN flood detected: forge SYN+ACK with SYN cookie via XDP_TX.
    let src_addr = [src_ip, 0, 0, 0];
    let dst_addr = [dst_ip, 0, 0, 0];
    emit_ddos_event(
        ctx,
        &src_addr,
        &dst_addr,
        src_port,
        dst_port,
        PROTO_TCP,
        EVENT_TYPE_DDOS_SYN,
        DDOS_ACTION_SYNCOOKIE,
        flags,
        vlan_id,
    );

    // Populate context for the syncookie tail-call program.
    let in_seq = u32::from_be(unsafe { (*tcphdr).seq_num });
    if let Some(sctx) = SYNCOOKIE_CTX.get_ptr_mut(0) {
        unsafe {
            (*sctx).src_ip = src_ip;
            (*sctx).dst_ip = dst_ip;
            (*sctx).src_port = src_port;
            (*sctx).dst_port = dst_port;
            (*sctx).in_seq = in_seq;
            (*sctx).in_src_port_be = (*tcphdr).src_port;
            (*sctx).in_dst_port_be = (*tcphdr).dst_port;
            (*sctx).mss_idx = 4; // default MSS 1460
            (*sctx).flags = flags;
            (*sctx).l3_off = syncookie_l3_off(l3_offset);
            (*sctx).l4_off = syncookie_l4_off(l4_offset);
            (*sctx).th_len = tcp_header_len(tcphdr);
        }
    }
    note_cookie_issued(traced);
    // Return sentinel - the entry point will tail-call to syncookie program.
    Some(XDP_ACTION_SYNCOOKIE)
}

/// Check if a TCP packet is a SYN flood candidate (IPv6).
/// Forges a SYN+ACK with SYN cookie via `XDP_TX` when flood is detected.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn check_syn_flood_v6(
    ctx: &XdpContext,
    l3_offset: usize,
    l4_offset: usize,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let traced = trace::xdp(ctx);
    let cfg = DDOS_SYN_CONFIG.get(0)?;
    if cfg.enabled == 0 {
        return None;
    }

    let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset).ok()? };
    let tcp_flags = unsafe { (*tcphdr).flags };

    if tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN) != TCP_FLAG_SYN {
        return None;
    }

    increment_ddos_metric(traced, DDOS_METRIC_SYN_RECEIVED);

    let src_port = u16::from_be(unsafe { (*tcphdr).src_port });
    let dst_port = u16::from_be(unsafe { (*tcphdr).dst_port });

    if cfg.threshold_mode != 0 {
        let now = unsafe { bpf_ktime_get_coarse_ns() };
        if !syn_rate_exceeds_threshold(traced, src, cfg.threshold_pps, now) {
            return None;
        }
    }

    emit_ddos_event(
        ctx,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        PROTO_TCP,
        EVENT_TYPE_DDOS_SYN,
        DDOS_ACTION_SYNCOOKIE,
        flags,
        vlan_id,
    );

    // Capture the raw 16-byte IPv6 addresses at the packet's true L3
    // offset (VLAN-aware) so the syncookie program never re-reads the
    // packet at a fixed offset to forge the reply.
    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset).ok()? };
    let raw_src_addr = unsafe { (*ipv6hdr).src_addr };
    let raw_dst_addr = unsafe { (*ipv6hdr).dst_addr };

    // Populate context for the syncookie tail-call program.
    let in_seq = u32::from_be(unsafe { (*tcphdr).seq_num });
    if let Some(sctx) = SYNCOOKIE_CTX.get_ptr_mut(0) {
        unsafe {
            // The reply is forged from the raw addresses below.
            (*sctx).src_ip = 0;
            (*sctx).dst_ip = 0;
            (*sctx).src_port = src_port;
            (*sctx).dst_port = dst_port;
            (*sctx).in_seq = in_seq;
            (*sctx).in_src_port_be = (*tcphdr).src_port;
            (*sctx).in_dst_port_be = (*tcphdr).dst_port;
            (*sctx).mss_idx = 4;
            (*sctx).flags = flags | FLAG_IPV6;
            (*sctx).in_src_addr = raw_src_addr;
            (*sctx).in_dst_addr = raw_dst_addr;
            (*sctx).l3_off = syncookie_l3_off(l3_offset);
            (*sctx).l4_off = syncookie_l4_off(l4_offset);
            (*sctx).th_len = tcp_header_len(tcphdr);
        }
    }
    note_cookie_issued(traced);
    Some(XDP_ACTION_SYNCOOKIE)
}

/// The IP header offset as the syncookie program reads it: at most two VLAN
/// tags past the Ethernet header, so it fits a byte; anything else reads as
/// 0, which the syncookie program refuses.
#[inline(always)]
fn syncookie_l3_off(l3_offset: usize) -> u8 {
    u8::try_from(l3_offset).unwrap_or(0)
}

/// The TCP header offset, bounded by the parser well inside a `u16`.
#[inline(always)]
fn syncookie_l4_off(l4_offset: usize) -> u16 {
    u16::try_from(l4_offset).unwrap_or(0)
}

/// The SYN's TCP header length with its options, from the data offset.
#[inline(always)]
fn tcp_header_len(tcphdr: *const TcpHdr) -> u8 {
    // SAFETY: `tcphdr` was bounds-checked for a whole base TCP header, and
    // the data offset is in its thirteenth byte.
    let doff = unsafe { *(tcphdr as *const u8).add(12) } >> 4;
    doff * 4
}

/// Check if the SYN rate for a source exceeds the configured threshold.
/// Uses a fixed 1-second window per source IP.
#[inline(never)]
fn syn_rate_exceeds_threshold(
    traced: bool,
    key: &RateLimitKeyV6,
    threshold_pps: u64,
    now: u64,
) -> bool {
    if let Some(state) = SYN_RATE_TRACKER.get_ptr_mut(key) {
        let mut state_shadow = unsafe { *state };
        let state = if traced {
            &mut state_shadow
        } else {
            unsafe { &mut *state }
        };
        if now.saturating_sub(state.window_start) >= NS_PER_SEC {
            // New window
            state.count = 1;
            state.window_start = now;
            false
        } else {
            state.count += 1;
            if state.count >= threshold_pps {
                return true;
            }
            if !worth_reading_other_cpus(state.count, threshold_pps)
                || window_total(traced, read_syn_share, key, now) < threshold_pps
            {
                return false;
            }
            // Over the threshold on the sum: this share says so on its own
            // for the rest of the window, here and to the other CPUs.
            state.count = threshold_pps;
            true
        }
    } else {
        let new_state = SynRateState {
            count: 1,
            window_start: now,
        };
        if !traced {
            let _ = SYN_RATE_TRACKER.insert(key, &new_state, 0);
        }
        false
    }
}

// ── DDoS: ICMP Flood Protection ────────────────────────────────────

/// The ICMP flood protection, when it is configured and switched on.
#[inline(always)]
fn icmp_protection() -> Option<&'static IcmpConfig> {
    ICMP_CONFIG.get(0).filter(|cfg| cfg.enabled != 0)
}

/// Process ICMP packets (IPv4). Rate limits echo requests per source.
#[inline(always)]
fn process_icmp_v4(
    ctx: &XdpContext,
    cfg: &IcmpConfig,
    l4_offset: usize,
    src_ip: u32,
    dst_ip: u32,
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Result<Option<u32>, ()> {
    let traced = trace::xdp(ctx);

    let icmphdr: *const IcmpHdr = unsafe { ptr_at(ctx, l4_offset)? };
    let icmp_type = unsafe { (*icmphdr).icmp_type };

    // Echo requests only: every other type is left to the source's rate limit.
    if icmp_type != ICMP_ECHO_REQUEST {
        return Ok(None);
    }

    // Check payload size - drop oversized ICMP echo
    let payload_start = l4_offset + ICMP_HDR_LEN;
    let pkt_end = ctx.data_end();
    let pkt_start = ctx.data();
    let payload_len = pkt_end.saturating_sub(pkt_start + payload_start);
    if payload_len > cfg.max_payload_size as usize {
        let src_addr = [src_ip, 0, 0, 0];
        let dst_addr = [dst_ip, 0, 0, 0];
        emit_ddos_event(
            ctx,
            &src_addr,
            &dst_addr,
            0,
            0,
            PROTO_ICMP,
            EVENT_TYPE_DDOS_ICMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_OVERSIZED_ICMP);
        return Ok(Some(xdp_action::XDP_DROP));
    }

    // Per-source rate limiting for ICMP echo
    let now = unsafe { bpf_ktime_get_coarse_ns() };
    if icmp_rate_check(traced, src, cfg.max_pps as u64, now) {
        increment_ddos_metric(traced, DDOS_METRIC_ICMP_PASSED);
        Ok(Some(xdp_action::XDP_PASS))
    } else {
        let src_addr = [src_ip, 0, 0, 0];
        let dst_addr = [dst_ip, 0, 0, 0];
        emit_ddos_event(
            ctx,
            &src_addr,
            &dst_addr,
            0,
            0,
            PROTO_ICMP,
            EVENT_TYPE_DDOS_ICMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_ICMP_DROPPED);
        Ok(Some(xdp_action::XDP_DROP))
    }
}

/// Process ICMPv6 packets. Rate limits echo requests per source.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn process_icmp_v6(
    ctx: &XdpContext,
    cfg: &IcmpConfig,
    l4_offset: usize,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Result<Option<u32>, ()> {
    let traced = trace::xdp(ctx);

    let icmphdr: *const IcmpHdr = unsafe { ptr_at(ctx, l4_offset)? };
    let icmp_type = unsafe { (*icmphdr).icmp_type };

    // Echo requests only: every other type is left to the source's rate limit.
    if icmp_type != ICMPV6_ECHO_REQUEST {
        return Ok(None);
    }

    // Oversized payload check
    let payload_start = l4_offset + ICMP_HDR_LEN;
    let pkt_end = ctx.data_end();
    let pkt_start = ctx.data();
    let payload_len = pkt_end.saturating_sub(pkt_start + payload_start);
    if payload_len > cfg.max_payload_size as usize {
        emit_ddos_event(
            ctx,
            src_addr,
            dst_addr,
            0,
            0,
            PROTO_ICMPV6,
            EVENT_TYPE_DDOS_ICMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_OVERSIZED_ICMP);
        return Ok(Some(xdp_action::XDP_DROP));
    }

    let now = unsafe { bpf_ktime_get_coarse_ns() };
    if icmp_rate_check(traced, src, cfg.max_pps as u64, now) {
        increment_ddos_metric(traced, DDOS_METRIC_ICMP_PASSED);
        Ok(Some(xdp_action::XDP_PASS))
    } else {
        emit_ddos_event(
            ctx,
            src_addr,
            dst_addr,
            0,
            0,
            PROTO_ICMPV6,
            EVENT_TYPE_DDOS_ICMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_ICMP_DROPPED);
        Ok(Some(xdp_action::XDP_DROP))
    }
}

/// Fixed-window rate check for ICMP. Returns `true` if under limit.
#[inline(never)]
fn icmp_rate_check(traced: bool, key: &RateLimitKeyV6, max_pps: u64, now: u64) -> bool {
    if let Some(bucket) = ICMP_RATE_BUCKETS.get_ptr_mut(key) {
        let mut bucket_shadow = unsafe { *bucket };
        let bucket = if traced {
            &mut bucket_shadow
        } else {
            unsafe { &mut *bucket }
        };
        if now.saturating_sub(bucket.window_start) >= NS_PER_SEC {
            bucket.pkt_count = 1;
            bucket.window_start = now;
            true
        } else if bucket.pkt_count >= max_pps
            || (worth_reading_other_cpus(bucket.pkt_count + 1, max_pps)
                && window_total(traced, read_icmp_share, key, now) >= max_pps)
        {
            // Full on the sum: this share says so on its own for the rest of
            // the window, here and to the other CPUs.
            bucket.pkt_count = max_pps;
            false
        } else {
            bucket.pkt_count += 1;
            true
        }
    } else {
        let new_val = FixedWindowValue {
            pkt_count: 1,
            window_start: now,
        };
        if !traced {
            let _ = ICMP_RATE_BUCKETS.insert(key, &new_val, 0);
        }
        true
    }
}

// ── DDoS: UDP Amplification Protection ─────────────────────────────

/// Check if a UDP packet originates from a known amplification port (IPv4).
/// Returns `Some(action)` if dropped, `None` to continue processing.
#[inline(always)]
fn check_udp_amplification(
    ctx: &XdpContext,
    l4_offset: usize,
    src_ip: u32,
    dst_ip: u32,
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let traced = trace::xdp(ctx);
    let ports = unsafe { ptr_at::<[u8; 4]>(ctx, l4_offset).ok()? };
    let ports = unsafe { &*ports };
    let src_port = u16::from_be_bytes([ports[0], ports[1]]);
    let dst_port = u16::from_be_bytes([ports[2], ports[3]]);

    // Look up if the source port is a known amplification vector
    let amp_key = AmpProtectKey {
        port: src_port,
        protocol: PROTO_UDP,
        _pad: 0,
    };
    let amp_cfg = unsafe { AMP_PROTECT_CONFIG.get(&amp_key)? };
    if amp_cfg.enabled == 0 {
        return None;
    }

    // Per-source-per-port rate limiting
    let bucket_key = amp_bucket_key(src, src_port);
    let now = unsafe { bpf_ktime_get_coarse_ns() };

    if amp_rate_check(traced, &bucket_key, amp_cfg.max_pps as u64, now) {
        increment_ddos_metric(traced, DDOS_METRIC_AMP_PASSED);
        None // Under limit - fall through
    } else {
        let src_addr = [src_ip, 0, 0, 0];
        let dst_addr = [dst_ip, 0, 0, 0];
        emit_ddos_event(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            PROTO_UDP,
            EVENT_TYPE_DDOS_AMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_AMP_DROPPED);
        Some(xdp_action::XDP_DROP)
    }
}

/// Check UDP amplification for IPv6. Returns `Some(action)` if dropped.
#[inline(always)]
fn check_udp_amp_v6(
    ctx: &XdpContext,
    l4_offset: usize,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let traced = trace::xdp(ctx);
    let ports = unsafe { ptr_at::<[u8; 4]>(ctx, l4_offset).ok()? };
    let ports = unsafe { &*ports };
    let src_port = u16::from_be_bytes([ports[0], ports[1]]);
    let dst_port = u16::from_be_bytes([ports[2], ports[3]]);

    let amp_key = AmpProtectKey {
        port: src_port,
        protocol: PROTO_UDP,
        _pad: 0,
    };
    let amp_cfg = unsafe { AMP_PROTECT_CONFIG.get(&amp_key)? };
    if amp_cfg.enabled == 0 {
        return None;
    }

    let bucket_key = amp_bucket_key(src, src_port);
    let now = unsafe { bpf_ktime_get_coarse_ns() };

    if amp_rate_check(traced, &bucket_key, amp_cfg.max_pps as u64, now) {
        increment_ddos_metric(traced, DDOS_METRIC_AMP_PASSED);
        None
    } else {
        emit_ddos_event(
            ctx,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            PROTO_UDP,
            EVENT_TYPE_DDOS_AMP,
            DDOS_ACTION_DROP,
            flags,
            vlan_id,
        );
        increment_ddos_metric(traced, DDOS_METRIC_AMP_DROPPED);
        Some(xdp_action::XDP_DROP)
    }
}

/// The per-source-per-port amplification bucket of `src` and `src_port`.
#[inline(always)]
fn amp_bucket_key(src: &RateLimitKeyV6, src_port: u16) -> AmpBucketKey {
    AmpBucketKey {
        tenant_id: src.tenant_id,
        src_addr: src.src_addr,
        src_port,
        _pad: 0,
    }
}

/// Fixed-window rate check for amplification. Returns `true` if under limit.
#[inline(never)]
fn amp_rate_check(traced: bool, key: &AmpBucketKey, max_pps: u64, now: u64) -> bool {
    if let Some(bucket) = AMP_RATE_BUCKETS.get_ptr_mut(key) {
        let mut bucket_shadow = unsafe { *bucket };
        let bucket = if traced {
            &mut bucket_shadow
        } else {
            unsafe { &mut *bucket }
        };
        if now.saturating_sub(bucket.window_start) >= NS_PER_SEC {
            bucket.pkt_count = 1;
            bucket.window_start = now;
            true
        } else if bucket.pkt_count >= max_pps
            || (worth_reading_other_cpus(bucket.pkt_count + 1, max_pps)
                && window_total(traced, read_amp_share, key, now) >= max_pps)
        {
            // Full on the sum: this share says so on its own for the rest of
            // the window, here and to the other CPUs.
            bucket.pkt_count = max_pps;
            false
        } else {
            bucket.pkt_count += 1;
            true
        }
    } else {
        let new_val = FixedWindowValue {
            pkt_count: 1,
            window_start: now,
        };
        if !traced {
            let _ = AMP_RATE_BUCKETS.insert(key, &new_val, 0);
        }
        true
    }
}

// ── DDoS: Connection Tracking & Flood Detection ────────────────────

/// Process TCP connection tracking and flood detection (IPv4).
/// Returns `Some(action)` if the packet should be dropped, `None` to continue.
#[inline(always)]
fn process_conntrack_v4(
    ctx: &XdpContext,
    l4_offset: usize,
    src_ip: u32,
    dst_ip: u32,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let cfg = CONNTRACK_CONFIG.get(0)?;
    if cfg.enabled == 0 {
        return None;
    }

    let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset).ok()? };
    let tcp_flags = unsafe { (*tcphdr).flags };
    let src_port = u16::from_be(unsafe { (*tcphdr).src_port });
    let dst_port = u16::from_be(unsafe { (*tcphdr).dst_port });
    let now = unsafe { bpf_ktime_get_coarse_ns() };

    let src_addr = [src_ip, 0, 0, 0];
    let dst_addr = [dst_ip, 0, 0, 0];

    process_conntrack_tcp(
        ctx, cfg, tcp_flags, src, dst, src_port, dst_port, now, &src_addr, &dst_addr, PROTO_TCP,
        flags, vlan_id,
    )
}

/// Process TCP connection tracking and flood detection (IPv6).
#[inline(always)]
fn process_conntrack_v6(
    ctx: &XdpContext,
    l4_offset: usize,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src: &RateLimitKeyV6,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let cfg = CONNTRACK_CONFIG.get(0)?;
    if cfg.enabled == 0 {
        return None;
    }

    let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset).ok()? };
    let tcp_flags = unsafe { (*tcphdr).flags };
    let src_port = u16::from_be(unsafe { (*tcphdr).src_port });
    let dst_port = u16::from_be(unsafe { (*tcphdr).dst_port });
    let now = unsafe { bpf_ktime_get_coarse_ns() };

    process_conntrack_tcp(
        ctx, cfg, tcp_flags, src, dst_addr, src_port, dst_port, now, src_addr, dst_addr, PROTO_TCP,
        flags, vlan_id,
    )
}

/// Core connection tracking state machine and flood detection.
/// Shared between IPv4 and IPv6 paths: `src` is the source's tenant and full
/// address, `dst` the full destination address, an IPv4 one in its mapped
/// form; `src_addr` and `dst_addr` are the addresses as events carry them.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn process_conntrack_tcp(
    ctx: &XdpContext,
    cfg: &DdosConnTrackConfig,
    tcp_flags: u8,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    now: u64,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    protocol: u8,
    flags: u8,
    vlan_id: u16,
) -> Option<u32> {
    let traced = trace::xdp(ctx);
    let is_syn = tcp_flags & TCP_FLAG_SYN != 0 && tcp_flags & TCP_FLAG_ACK == 0;
    let is_ack = tcp_flags & TCP_FLAG_ACK != 0 && tcp_flags & TCP_FLAG_SYN == 0;
    let is_rst = tcp_flags & TCP_FLAG_RST != 0;
    let is_fin = tcp_flags & TCP_FLAG_FIN != 0;

    // ── RST flood detection ──────────────────────────────────────
    if is_rst {
        if check_flood_rate(traced, src, FLOOD_TYPE_RST, cfg.rst_threshold as u64, now) {
            emit_ddos_event(
                ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                protocol,
                EVENT_TYPE_DDOS_CONNTRACK,
                CONNTRACK_SUB_RST_FLOOD,
                flags,
                vlan_id,
            );
            increment_ddos_metric(traced, DDOS_METRIC_RST_FLOOD_DROPS);
            return Some(xdp_action::XDP_DROP);
        }
        close_tracked(traced, src, dst, src_port, dst_port);
        return None;
    }

    // ── FIN flood detection ──────────────────────────────────────
    if is_fin {
        if check_flood_rate(traced, src, FLOOD_TYPE_FIN, cfg.fin_threshold as u64, now) {
            emit_ddos_event(
                ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                protocol,
                EVENT_TYPE_DDOS_CONNTRACK,
                CONNTRACK_SUB_FIN_FLOOD,
                flags,
                vlan_id,
            );
            increment_ddos_metric(traced, DDOS_METRIC_FIN_FLOOD_DROPS);
            return Some(xdp_action::XDP_DROP);
        }
        close_tracked(traced, src, dst, src_port, dst_port);
        return None;
    }

    // ── SYN: create NEW connection entry, track half-open ────────
    if is_syn {
        let key = DdosConnTrackKey {
            src_addr: src.src_addr,
            dst_addr: *dst,
            src_port,
            dst_port,
        };
        // A retransmitted SYN is the handshake already counted: it neither
        // counts again nor is refused for a ceiling its first copy passed.
        if let Some(entry) = CONN_TABLE.get_ptr_mut(&key)
            && unsafe { (*entry).state } == CONN_NEW
        {
            if !traced {
                unsafe { (*entry).last_seen_ns = now };
            }
            return None;
        }

        // Check half-open threshold before adding
        if let Some(counter) = HALF_OPEN_COUNTERS.get_ptr_mut(src) {
            let mut counter_shadow = unsafe { *counter };
            let counter = if traced {
                &mut counter_shadow
            } else {
                unsafe { &mut *counter }
            };
            let elapsed = now.saturating_sub(counter.aged_ns);
            if elapsed >= HALF_OPEN_HALF_LIFE_NS {
                counter.count = half_open_aged(counter.count, elapsed);
                counter.aged_ns = now;
            }
            if half_open_over(traced, src, counter.count, cfg.half_open_threshold, now) {
                // Too many half-open connections from this source
                emit_ddos_event(
                    ctx,
                    src_addr,
                    dst_addr,
                    src_port,
                    dst_port,
                    protocol,
                    EVENT_TYPE_DDOS_CONNTRACK,
                    CONNTRACK_SUB_HALF_OPEN,
                    flags,
                    vlan_id,
                );
                increment_ddos_metric(traced, DDOS_METRIC_HALF_OPEN_DROPS);
                return Some(xdp_action::XDP_DROP);
            }
            if !claim_new_conn(traced, &key, now) {
                return None;
            }
            counter.count += 1;
        } else {
            if !claim_new_conn(traced, &key, now) {
                return None;
            }
            if !traced {
                let initial = HalfOpenCounter {
                    count: 1,
                    aged_ns: now,
                };
                let _ = HALF_OPEN_COUNTERS.insert(src, &initial, 0);
            }
        }
        increment_ddos_metric(traced, DDOS_METRIC_CONN_TRACKED);
        return None;
    }

    // ── ACK: transition NEW→ESTABLISHED or detect ACK flood ─────
    if is_ack {
        let key = DdosConnTrackKey {
            src_addr: src.src_addr,
            dst_addr: *dst,
            src_port,
            dst_port,
        };
        // Also check reverse direction (server-side ACK)
        let rev_key = DdosConnTrackKey {
            src_addr: *dst,
            dst_addr: src.src_addr,
            src_port: dst_port,
            dst_port: src_port,
        };

        // Try forward key first, then reverse
        let found_forward = if let Some(entry) = CONN_TABLE.get_ptr_mut(&key) {
            // The handshake is given back once, by the CPU that moves the
            // connection out of NEW.
            if !traced {
                unsafe { (*entry).last_seen_ns = now };
                if conn_moved(entry, CONN_NEW, CONN_ESTABLISHED) {
                    release_half_open(traced, src);
                }
            }
            true
        } else {
            false
        };

        if !found_forward {
            // Check reverse direction
            if let Some(entry) = CONN_TABLE.get_ptr_mut(&rev_key) {
                if !traced {
                    unsafe { (*entry).last_seen_ns = now };
                    // The original SYN sender is this packet's destination.
                    if conn_moved(entry, CONN_NEW, CONN_ESTABLISHED) {
                        release_half_open(traced, &peer_of(src, dst));
                    }
                }
            } else {
                // ACK to non-existent connection - potential ACK flood
                if check_flood_rate(traced, src, FLOOD_TYPE_ACK, cfg.ack_threshold as u64, now) {
                    emit_ddos_event(
                        ctx,
                        src_addr,
                        dst_addr,
                        src_port,
                        dst_port,
                        protocol,
                        EVENT_TYPE_DDOS_CONNTRACK,
                        CONNTRACK_SUB_ACK_FLOOD,
                        flags,
                        vlan_id,
                    );
                    increment_ddos_metric(traced, DDOS_METRIC_ACK_FLOOD_DROPS);
                    return Some(xdp_action::XDP_DROP);
                }
            }
        }

        return None;
    }

    // Other TCP packets: update last_seen_ns if connection exists
    let key = DdosConnTrackKey {
        src_addr: src.src_addr,
        dst_addr: *dst,
        src_port,
        dst_port,
    };
    if !traced && let Some(entry) = CONN_TABLE.get_ptr_mut(&key) {
        unsafe { (*entry).last_seen_ns = now };
    }

    None
}

/// The half-open key of `dst`, the far end of a packet from `src`: a
/// handshake's opener seen on its way back, under the tenant the packet was
/// resolved to.
#[inline(always)]
fn peer_of(src: &RateLimitKeyV6, dst: &[u32; 4]) -> RateLimitKeyV6 {
    RateLimitKeyV6 {
        tenant_id: src.tenant_id,
        src_addr: *dst,
    }
}

/// Give `syn_sender` back one half-open handshake: it completed or closed.
#[inline(never)]
fn release_half_open(traced: bool, syn_sender: &RateLimitKeyV6) {
    if traced {
        return;
    }
    if let Some(counter) = HALF_OPEN_COUNTERS.get_ptr_mut(syn_sender) {
        // The SYN may have been counted on another CPU: this share goes
        // below zero and the sum stays right.
        let counter = unsafe { &mut *counter };
        counter.count = counter.count.saturating_sub(1);
    }
}

/// Forget the tracked connection a RST or FIN ends.
///
/// From the side that opened it the entry goes whatever its state, as it
/// always has. From the other side only a handshake still half open goes:
/// that is the server refusing it, and an established connection keeps its
/// entry until its opener closes. A handshake that never completed gives its
/// opener its half-open count back.
#[inline(always)]
fn close_tracked(traced: bool, src: &RateLimitKeyV6, dst: &[u32; 4], src_port: u16, dst_port: u16) {
    if traced {
        return;
    }
    let key = DdosConnTrackKey {
        src_addr: src.src_addr,
        dst_addr: *dst,
        src_port,
        dst_port,
    };
    // Of two CPUs closing one handshake at once, the one that moves it out
    // of NEW gives it back.
    if let Some(entry) = CONN_TABLE.get_ptr_mut(&key) {
        if conn_moved(entry, CONN_NEW, CONN_CLOSING) {
            release_half_open(traced, src);
        }
        let _ = CONN_TABLE.remove(&key);
        return;
    }
    let rev_key = DdosConnTrackKey {
        src_addr: *dst,
        dst_addr: src.src_addr,
        src_port: dst_port,
        dst_port: src_port,
    };
    if let Some(entry) = CONN_TABLE.get_ptr_mut(&rev_key)
        && conn_moved(entry, CONN_NEW, CONN_CLOSING)
    {
        release_half_open(traced, &peer_of(src, dst));
        let _ = CONN_TABLE.remove(&rev_key);
    }
}

/// Check if a flood rate threshold is exceeded for a given source and flood type.
/// Uses fixed 1-second window. Returns `true` if rate exceeds threshold (should drop).
#[inline(never)]
fn check_flood_rate(
    traced: bool,
    src: &RateLimitKeyV6,
    flood_type: u8,
    threshold: u64,
    now: u64,
) -> bool {
    if threshold == 0 {
        return false; // Disabled
    }

    let key = FloodCounterKey {
        tenant_id: src.tenant_id,
        src_addr: src.src_addr,
        flood_type,
        _pad: [0; 3],
    };

    if let Some(bucket) = FLOOD_COUNTERS.get_ptr_mut(&key) {
        let mut bucket_shadow = unsafe { *bucket };
        let bucket = if traced {
            &mut bucket_shadow
        } else {
            unsafe { &mut *bucket }
        };
        if now.saturating_sub(bucket.window_start) >= NS_PER_SEC {
            // New window
            bucket.pkt_count = 1;
            bucket.window_start = now;
            false
        } else if bucket.pkt_count >= threshold
            || (worth_reading_other_cpus(bucket.pkt_count + 1, threshold)
                && window_total(traced, read_flood_share, &key, now) >= threshold)
        {
            // Exceeded on the sum: this share says so on its own for the rest
            // of the window, here and to the other CPUs.
            bucket.pkt_count = threshold;
            true
        } else {
            bucket.pkt_count += 1;
            false
        }
    } else {
        let new_val = FixedWindowValue {
            pkt_count: 1,
            window_start: now,
        };
        if !traced {
            let _ = FLOOD_COUNTERS.insert(&key, &new_val, 0);
        }
        false
    }
}

// SYN cookie generation/validation now uses the kernel
// `bpf_tcp_raw_gen_syncookie` / `bpf_tcp_raw_check_syncookie` helpers
// (forging lives in xdp-ratelimit-syncookie; validation in
// `syncookie_ack_valid_v4/v6` below), so no custom cookie PRF is needed.

// ── SYN Cookie: ACK Validation ──────────────────────────────────────

/// Records that a cookie went out now, at most once a second so the shared
/// slot is not written by every CPU on every SYN of a flood.
#[inline(always)]
fn note_cookie_issued(traced: bool) {
    if traced {
        return;
    }
    let now = unsafe { bpf_ktime_get_coarse_ns() };
    if let Some(slot) = RL_COOKIE_ISSUED_NS.get_ptr_mut(0)
        && now.saturating_sub(unsafe { *slot }) >= NS_PER_SEC
    {
        unsafe { *slot = now };
    }
}

/// Whether this TCP segment could carry a cookie this node issued: SYN
/// protection on, a bare ACK, a cookie sent within the time the kernel still
/// accepts one, and no connection the node already tracks for the flow. Only
/// such an ACK is checked, and only its failure counts as an invalid cookie.
#[inline(always)]
fn cookie_candidate(
    ctx: &XdpContext,
    l4_off: usize,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
) -> Option<()> {
    let cfg = DDOS_SYN_CONFIG.get(0)?;
    if cfg.enabled == 0 {
        return None;
    }
    let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_off).ok()? };
    if unsafe { (*tcphdr).flags } != TCP_FLAG_ACK {
        return None;
    }
    let issued = *RL_COOKIE_ISSUED_NS.get(0)?;
    let now = unsafe { bpf_ktime_get_coarse_ns() };
    if issued == 0 || now.saturating_sub(issued) >= COOKIE_ACCEPTED_NS {
        return None;
    }
    let key = cookie_flow(src, dst, tcphdr);
    if unsafe { CONN_TABLE.get(&key) }.is_some() {
        return None;
    }
    Some(())
}

/// The connection-table key of the flow a TCP segment belongs to.
#[inline(always)]
fn cookie_flow(src: &RateLimitKeyV6, dst: &[u32; 4], tcphdr: *const TcpHdr) -> DdosConnTrackKey {
    DdosConnTrackKey {
        src_addr: src.src_addr,
        dst_addr: *dst,
        src_port: u16::from_be(unsafe { (*tcphdr).src_port }),
        dst_port: u16::from_be(unsafe { (*tcphdr).dst_port }),
    }
}

/// Counts the cookie check's outcome and, for a valid one, records the flow
/// established, so its next segments are a connection the node knows rather
/// than ACKs to nothing.
#[inline(always)]
fn cookie_checked(
    traced: bool,
    valid: bool,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
    tcphdr: *const TcpHdr,
) -> bool {
    if !valid {
        increment_ddos_metric(traced, DDOS_METRIC_SYNCOOKIE_INVALID);
        return false;
    }
    increment_ddos_metric(traced, DDOS_METRIC_SYNCOOKIE_VALID);
    if !traced {
        let now = unsafe { bpf_ktime_get_coarse_ns() };
        let val = DdosConnTrackValue {
            state: CONN_ESTABLISHED,
            _pad: [0; 7],
            first_seen_ns: now,
            last_seen_ns: now,
        };
        let _ = CONN_TABLE.insert(&cookie_flow(src, dst, tcphdr), &val, 0);
    }
    true
}

/// Whether this IPv4 segment is an ACK carrying a valid cookie this node
/// issued. On success the kernel (with `net.ipv4.tcp_syncookies` enabled)
/// rebuilds the socket from the passed ACK.
#[inline(never)]
fn syncookie_ack_valid_v4(
    ctx: &XdpContext,
    l3_off: usize,
    l4_off: usize,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
) -> bool {
    if cookie_candidate(ctx, l4_off, src, dst).is_none() {
        return false;
    }
    let traced = trace::xdp(ctx);
    let Ok(iphdr) = (unsafe { ptr_at::<Ipv4Hdr>(ctx, l3_off) }) else {
        return false;
    };
    let Ok(tcphdr) = (unsafe { ptr_at::<TcpHdr>(ctx, l4_off) }) else {
        return false;
    };
    let valid = unsafe {
        bpf_tcp_raw_check_syncookie_ipv4(iphdr as *mut iphdr, tcphdr as *mut tcphdr) >= 0
    };
    cookie_checked(traced, valid, src, dst, tcphdr)
}

/// Whether this IPv6 segment is an ACK carrying a valid cookie this node
/// issued (see the IPv4 check).
#[inline(never)]
fn syncookie_ack_valid_v6(
    ctx: &XdpContext,
    l3_off: usize,
    l4_off: usize,
    src: &RateLimitKeyV6,
    dst: &[u32; 4],
) -> bool {
    if cookie_candidate(ctx, l4_off, src, dst).is_none() {
        return false;
    }
    let traced = trace::xdp(ctx);
    let Ok(ipv6hdr) = (unsafe { ptr_at::<Ipv6Hdr>(ctx, l3_off) }) else {
        return false;
    };
    let Ok(tcphdr) = (unsafe { ptr_at::<TcpHdr>(ctx, l4_off) }) else {
        return false;
    };
    let valid = unsafe {
        bpf_tcp_raw_check_syncookie_ipv6(ipv6hdr as *mut ipv6hdr, tcphdr as *mut tcphdr) >= 0
    };
    cookie_checked(traced, valid, src, dst, tcphdr)
}

// ── DDoS Event Emission ────────────────────────────────────────────

/// Emit a DDoS-specific event to the EVENTS RingBuf, at most once a second
/// per flow, attack kind and verdict: a flood is reported by its sources,
/// not by its packets, and the DDoS counters stay exact.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit_ddos_event(
    ctx: &XdpContext,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    event_type: u8,
    action: u8,
    flags: u8,
    vlan_id: u16,
) {
    let traced = trace::xdp(ctx);
    if traced {
        return;
    }
    if !flow_event_due(
        &RL_EVENT_GATE,
        &RL_EVENT_GATE_SLOT,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        protocol,
        action,
        u32::from(event_type),
    ) {
        return;
    }
    if ringbuf_has_backpressure() {
        increment_ddos_metric(traced, DDOS_METRIC_EVENTS_DROPPED);
        return;
    }
    let (rss_hash, rss_hash_type) = unsafe { xdp_rx_hash(ctx.ctx.cast()) }.unwrap_or((0, 0));
    let rx_hw_ts = unsafe { xdp_rx_timestamp(ctx.ctx.cast()) }.unwrap_or(0);
    if let Some(mut entry) = EVENTS.reserve_untyped::<PacketEvent>(0) {
        let ptr = entry.as_mut_ptr();
        unsafe {
            (*ptr).timestamp_ns = bpf_ktime_get_boot_ns();
            (*ptr).src_addr = *src_addr;
            (*ptr).dst_addr = *dst_addr;
            (*ptr).src_port = src_port;
            (*ptr).dst_port = dst_port;
            (*ptr).protocol = protocol;
            (*ptr).event_type = event_type;
            (*ptr).action = action;
            (*ptr).flags = flags;
            (*ptr).rule_id = 0;
            (*ptr).vlan_id = vlan_id;
            (*ptr).cpu_id = bpf_get_smp_processor_id() as u16;
            (*ptr).socket_cookie = 0;
            (*ptr).cgroup_id = 0;
            (*ptr).cgroup1_id = 0;
            (*ptr).rss_hash = rss_hash;
            (*ptr).rss_hash_type = rss_hash_type;
            (*ptr).rx_hw_timestamp_ns = rx_hw_ts;
            (*ptr).pkt_len = ctx.data_end().saturating_sub(ctx.data()) as u32;
            (*ptr)._pad = 0;
        }
        entry.submit(submit_flags(avail_data(&EVENTS)));
    } else {
        increment_ddos_metric(traced, DDOS_METRIC_EVENTS_DROPPED);
    }
}

// ── Token Bucket ────────────────────────────────────────────────────

/// Token bucket algorithm: refill tokens based on elapsed time, consume 1.
/// Returns `true` if packet should pass, `false` if throttled.
#[inline(always)]
fn check_token_bucket(
    traced: bool,
    key: &RateLimitKeyV6,
    config: &RateLimitConfig,
    now: u64,
) -> bool {
    if let Some(union_ptr) = RL_BUCKETS.get_ptr_mut(key) {
        let mut union_bucket_shadow = unsafe { *union_ptr };
        let union_bucket = if traced {
            &mut union_bucket_shadow
        } else {
            unsafe { &mut *union_ptr }
        };
        // If algorithm changed, treat as new bucket
        if union_bucket.algorithm != ALGO_TOKEN_BUCKET {
            let val = RateLimitValue {
                tokens: config.burst.saturating_sub(1),
                last_refill_ns: now,
            };
            let new_bucket = RateLimitBucketUnion::new_token_bucket(&val);
            if !traced {
                let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
            }
            return true;
        }
        let bucket = unsafe { &mut *(union_bucket.data.as_mut_ptr() as *mut RateLimitValue) };
        token_bucket_check(bucket, config, now)
    } else {
        let val = RateLimitValue {
            tokens: config.burst.saturating_sub(1),
            last_refill_ns: now,
        };
        let new_bucket = RateLimitBucketUnion::new_token_bucket(&val);
        if !traced {
            let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
        }
        true
    }
}

/// Token bucket core logic.
#[inline(always)]
fn token_bucket_check(bucket: &mut RateLimitValue, config: &RateLimitConfig, now: u64) -> bool {
    let elapsed = now.saturating_sub(bucket.last_refill_ns);
    // Guard against divide-by-zero: Rust emits panic_const_div_by_zero
    // which the BPF linker places at address 0 (overlapping the entry
    // wrapper), causing the verifier to follow a recursive call path.
    if config.ns_per_token == 0 {
        return false;
    }
    let new_tokens = elapsed / config.ns_per_token;

    if new_tokens > 0 {
        let filled = bucket.tokens.saturating_add(new_tokens);
        if filled >= config.burst {
            // A full bucket holds no credit towards the next token.
            bucket.tokens = config.burst;
            bucket.last_refill_ns = now;
        } else {
            // Advance by the tokens granted only, keeping the part of a token
            // already earned: resetting to `now` dropped it on every refill,
            // so a source sending just under one packet per interval was held
            // well below its configured rate.
            bucket.tokens = filled;
            bucket.last_refill_ns = bucket
                .last_refill_ns
                .wrapping_add(new_tokens.wrapping_mul(config.ns_per_token));
        }
    }

    if bucket.tokens > 0 {
        bucket.tokens -= 1;
        true
    } else {
        false
    }
}

// ── Fixed Window ────────────────────────────────────────────────────

#[inline(always)]
fn check_fixed_window(
    traced: bool,
    key: &RateLimitKeyV6,
    config: &RateLimitConfig,
    now: u64,
) -> bool {
    let limit = config.ns_per_token;

    if let Some(union_ptr) = RL_BUCKETS.get_ptr_mut(key) {
        let mut union_bucket_shadow = unsafe { *union_ptr };
        let union_bucket = if traced {
            &mut union_bucket_shadow
        } else {
            unsafe { &mut *union_ptr }
        };
        if union_bucket.algorithm != ALGO_FIXED_WINDOW {
            let val = FixedWindowValue {
                pkt_count: 1,
                window_start: now,
            };
            let new_bucket = RateLimitBucketUnion::new_fixed_window(&val);
            if !traced {
                let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
            }
            return true;
        }
        let bucket = unsafe { &mut *(union_bucket.data.as_mut_ptr() as *mut FixedWindowValue) };

        if now.saturating_sub(bucket.window_start) >= WINDOW_NS {
            bucket.pkt_count = 1;
            bucket.window_start = now;
            return true;
        }

        if bucket.pkt_count >= limit {
            return false;
        }
        bucket.pkt_count += 1;
        true
    } else {
        let val = FixedWindowValue {
            pkt_count: 1,
            window_start: now,
        };
        let new_bucket = RateLimitBucketUnion::new_fixed_window(&val);
        if !traced {
            let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
        }
        true
    }
}

// ── Sliding Window ──────────────────────────────────────────────────

#[inline(always)]
fn check_sliding_window(
    traced: bool,
    key: &RateLimitKeyV6,
    config: &RateLimitConfig,
    now: u64,
) -> bool {
    let max_packets = config.ns_per_token;

    if let Some(union_ptr) = RL_BUCKETS.get_ptr_mut(key) {
        let mut union_bucket_shadow = unsafe { *union_ptr };
        let union_bucket = if traced {
            &mut union_bucket_shadow
        } else {
            unsafe { &mut *union_ptr }
        };
        if union_bucket.algorithm != ALGO_SLIDING_WINDOW {
            let mut sw = SlidingWindowValue {
                slots: [0; SLIDING_WINDOW_NUM_SLOTS],
                current_slot: 0,
                _pad: 0,
                slot_start_ns: now,
                window_total: 1,
            };
            sw.slots[0] = 1;
            let mut new_bucket = RateLimitBucketUnion {
                algorithm: ALGO_SLIDING_WINDOW,
                _pad: [0; 7],
                data: [0u64; 7],
            };
            // SAFETY: SlidingWindowValue is 56 bytes, fits in data (56 bytes), aligned to 8.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    &sw as *const SlidingWindowValue as *const u8,
                    new_bucket.data.as_mut_ptr() as *mut u8,
                    core::mem::size_of::<SlidingWindowValue>(),
                );
            }
            if !traced {
                let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
            }
            return true;
        }
        let bucket = unsafe { &mut *(union_bucket.data.as_mut_ptr() as *mut SlidingWindowValue) };
        sliding_window_update(bucket, now);

        if bucket.window_total >= max_packets {
            return false;
        }

        let slot_idx = bucket.current_slot as usize;
        if slot_idx < SLIDING_WINDOW_NUM_SLOTS {
            bucket.slots[slot_idx] += 1;
        }
        bucket.window_total += 1;
        true
    } else {
        let mut sw = SlidingWindowValue {
            slots: [0; SLIDING_WINDOW_NUM_SLOTS],
            current_slot: 0,
            _pad: 0,
            slot_start_ns: now,
            window_total: 1,
        };
        sw.slots[0] = 1;
        let mut new_bucket = RateLimitBucketUnion {
            algorithm: ALGO_SLIDING_WINDOW,
            _pad: [0; 7],
            data: [0u64; 7],
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                &sw as *const SlidingWindowValue as *const u8,
                new_bucket.data.as_mut_ptr() as *mut u8,
                core::mem::size_of::<SlidingWindowValue>(),
            );
        }
        if !traced {
            let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
        }
        true
    }
}

#[inline(always)]
fn sliding_window_update(bucket: &mut SlidingWindowValue, now: u64) {
    let elapsed = now.saturating_sub(bucket.slot_start_ns);
    let slots_elapsed = elapsed / SLOT_NS;

    if slots_elapsed == 0 {
        return;
    }

    if slots_elapsed >= SLIDING_WINDOW_NUM_SLOTS as u64 {
        let mut i: usize = 0;
        while i < SLIDING_WINDOW_NUM_SLOTS {
            bucket.slots[i] = 0;
            i += 1;
        }
        bucket.window_total = 0;
        bucket.current_slot = 0;
        bucket.slot_start_ns = now;
        return;
    }

    let mut cleared: u64 = 0;
    while cleared < slots_elapsed && cleared < SLIDING_WINDOW_NUM_SLOTS as u64 {
        let next_slot =
            (bucket.current_slot + 1 + cleared as u32) as usize % SLIDING_WINDOW_NUM_SLOTS;
        if next_slot < SLIDING_WINDOW_NUM_SLOTS {
            bucket.window_total = bucket
                .window_total
                .saturating_sub(bucket.slots[next_slot] as u64);
            bucket.slots[next_slot] = 0;
        }
        cleared += 1;
    }

    bucket.current_slot =
        (bucket.current_slot + slots_elapsed as u32) % SLIDING_WINDOW_NUM_SLOTS as u32;
    bucket.slot_start_ns += slots_elapsed * SLOT_NS;
}

// ── Leaky Bucket ────────────────────────────────────────────────────

#[inline(always)]
fn check_leaky_bucket(
    traced: bool,
    key: &RateLimitKeyV6,
    config: &RateLimitConfig,
    now: u64,
) -> bool {
    let drain_rate = config.ns_per_token;
    let capacity = config.burst;

    if let Some(union_ptr) = RL_BUCKETS.get_ptr_mut(key) {
        let mut union_bucket_shadow = unsafe { *union_ptr };
        let union_bucket = if traced {
            &mut union_bucket_shadow
        } else {
            unsafe { &mut *union_ptr }
        };
        if union_bucket.algorithm != ALGO_LEAKY_BUCKET {
            let val = LeakyBucketValue {
                level: 1,
                last_update_ns: now,
            };
            let new_bucket = RateLimitBucketUnion::new_leaky_bucket(&val);
            if !traced {
                let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
            }
            return true;
        }
        let bucket = unsafe { &mut *(union_bucket.data.as_mut_ptr() as *mut LeakyBucketValue) };

        let elapsed_ns = now.saturating_sub(bucket.last_update_ns);

        if elapsed_ns >= LEAKY_MAX_ELAPSED_NS {
            bucket.level = 0;
        } else {
            let drained = elapsed_ns * drain_rate / NS_PER_SEC;
            bucket.level = bucket.level.saturating_sub(drained);
        }
        bucket.last_update_ns = now;

        if bucket.level + 1 > capacity {
            return false;
        }
        bucket.level += 1;
        true
    } else {
        let val = LeakyBucketValue {
            level: 1,
            last_update_ns: now,
        };
        let new_bucket = RateLimitBucketUnion::new_leaky_bucket(&val);
        if !traced {
            let _ = RL_BUCKETS.insert(key, &new_bucket, 0);
        }
        true
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

// ptr_at, ipv6_chain imported from ebpf_helpers::xdp

/// Increment a per-CPU metric counter.
#[inline(always)]
fn increment_metric(traced: bool, index: u32) {
    if traced {
        return;
    }
    increment_metric!(RATELIMIT_METRICS, index);
}

/// Emit a rate-limit `PacketEvent` via the EVENTS `RingBuf`, at most one a
/// second per flow and verdict (the counters stay exact). Skips
/// emission under backpressure (>75% full); increments the dropped
/// metric when the ring is saturated. At 104 B per event the 4 MiB
/// ring holds ~40k drops, outperforming a same-size arena.
///
/// `action` is the verdict the configuration asked for, carried through so
/// userspace can tell an enforced drop from a `pass` rule that only counted
/// the excess.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit_ratelimit_event(
    ctx: &XdpContext,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    flags: u8,
    vlan_id: u16,
    action: u8,
    rule: u32,
) {
    let traced = trace::xdp(ctx);
    if traced {
        return;
    }
    let Some(slot) = RL_EVENT_GATE_SLOT.get_ptr_mut(0) else {
        return;
    };
    let due = unsafe {
        (*slot).key = EventGateKey {
            src_addr: *src_addr,
            dst_addr: *dst_addr,
            src_port,
            dst_port,
            protocol,
            action,
            _pad: [0; 2],
            detail: 0,
        };
        (*slot).now_ns = bpf_ktime_get_boot_ns();
        event_due(&RL_EVENT_GATE, &*slot)
    };
    if !due {
        return;
    }
    if ringbuf_has_backpressure() {
        increment_metric(traced, METRIC_EVENTS_DROPPED);
        return;
    }

    let (rss_hash, rss_hash_type) = unsafe { xdp_rx_hash(ctx.ctx.cast()) }.unwrap_or((0, 0));
    let rx_hw_ts = unsafe { xdp_rx_timestamp(ctx.ctx.cast()) }.unwrap_or(0);
    if let Some(mut entry) = EVENTS.reserve_untyped::<PacketEvent>(0) {
        let ptr = entry.as_mut_ptr();
        unsafe {
            (*ptr).timestamp_ns = bpf_ktime_get_boot_ns();
            (*ptr).src_addr = *src_addr;
            (*ptr).dst_addr = *dst_addr;
            (*ptr).src_port = src_port;
            (*ptr).dst_port = dst_port;
            (*ptr).protocol = protocol;
            (*ptr).event_type = EVENT_TYPE_RATELIMIT;
            (*ptr).action = action;
            (*ptr).flags = flags;
            (*ptr).rule_id = rule;
            (*ptr).vlan_id = vlan_id;
            (*ptr).cpu_id = bpf_get_smp_processor_id() as u16;
            (*ptr).socket_cookie = 0;
            (*ptr).cgroup_id = 0;
            (*ptr).cgroup1_id = 0;
            (*ptr).rss_hash = rss_hash;
            (*ptr).rss_hash_type = rss_hash_type;
            (*ptr).rx_hw_timestamp_ns = rx_hw_ts;
            (*ptr).pkt_len = ctx.data_end().saturating_sub(ctx.data()) as u32;
            (*ptr)._pad = 0;
        }
        entry.submit(submit_flags(avail_data(&EVENTS)));
    } else {
        increment_metric(traced, METRIC_EVENTS_DROPPED);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
