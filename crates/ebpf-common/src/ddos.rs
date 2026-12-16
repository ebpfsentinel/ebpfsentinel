/// DDoS event type constants - stored as u8 in `PacketEvent.event_type`.
pub const EVENT_TYPE_DDOS_SYN: u8 = 10;
pub const EVENT_TYPE_DDOS_ICMP: u8 = 11;
pub const EVENT_TYPE_DDOS_AMP: u8 = 12;
pub const EVENT_TYPE_DDOS_CONNTRACK: u8 = 13;

/// DDoS action constants for `PacketEvent.action`.
pub const DDOS_ACTION_SYNCOOKIE: u8 = 10;
pub const DDOS_ACTION_DROP: u8 = 11;
pub const DDOS_ACTION_PASS: u8 = 12;

/// Capacity each per-source guard table (SYN rate, ICMP rate, amplification
/// rate, half-open counts, RST/FIN/ACK flood counters) is declared with. The
/// loader re-sizes the five from `ddos.max_tracked_sources` at every agent
/// start; each is per CPU.
pub const MAX_DDOS_TRACKED_SOURCES: u32 = 16_384;
/// Capacity the DDoS connection table is declared with; re-sized from
/// `ddos.connection_tracking.max_entries` at every agent start, per CPU.
pub const MAX_DDOS_CONN_TABLE_ENTRIES: u32 = 65_536;

// ── SYN Protection Config ────────────────────────────────────────

/// Configuration flags for DDoS SYN protection.
/// Written by userspace, read by eBPF. Stored in `DDOS_SYN_CONFIG` Array map.
///
/// Size: 16 bytes (aligned to 8 bytes due to `threshold_pps` u64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdosSynConfig {
    /// 1 = SYN cookie protection enabled, 0 = disabled.
    pub enabled: u8,
    /// 0 = always generate cookies, 1 = threshold mode (cookies only when rate >= threshold).
    pub threshold_mode: u8,
    pub _pad: [u8; 6],
    /// SYN packets per second threshold to activate cookies (only in threshold mode).
    pub threshold_pps: u64,
}

/// Per-source SYN rate tracking state for threshold mode.
/// Managed by eBPF in `SYN_RATE_TRACKER` LRU map.
///
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SynRateState {
    /// SYN packet count in the current 1-second window.
    pub count: u64,
    /// Timestamp (ns) when the current window started.
    pub window_start: u64,
}

// SYN cookies are issued and validated by the kernel
// `bpf_tcp_raw_*_syncookie` helpers, so there is no userspace secret key or
// MSS table to model here.

/// Per-CPU context passed from `xdp-ratelimit` to `xdp-ratelimit-syncookie`
/// via a shared `PerCpuArray` map. Contains all packet fields needed to
/// forge the SYN+ACK response without re-reading from the packet.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyncookieCtx {
    /// IPv4 source address; zero for IPv6, whose addresses are in
    /// `in_src_addr` and `in_dst_addr`.
    pub src_ip: u32,
    /// IPv4 destination address; zero for IPv6.
    pub dst_ip: u32,
    /// Source port (host byte order).
    pub src_port: u16,
    /// Destination port (host byte order).
    pub dst_port: u16,
    /// Incoming TCP sequence number (host byte order).
    pub in_seq: u32,
    /// Source port (network byte order, for header write).
    pub in_src_port_be: u16,
    /// Destination port (network byte order, for header write).
    pub in_dst_port_be: u16,
    /// MSS table index (0-7).
    pub mss_idx: u8,
    /// Flags: FLAG_IPV6 if IPv6 packet.
    pub flags: u8,
    /// Offset of the IP header: the Ethernet header and up to two VLAN tags,
    /// which the reply keeps so it leaves on the SYN's VLAN.
    pub l3_off: u8,
    /// Length of the SYN's TCP header, options included (20 to 60), so the
    /// kernel reads the MSS the client offered.
    pub th_len: u8,
    /// Raw IPv6 source address (network byte order). Only valid when
    /// `FLAG_IPV6` is set. Captured at the packet's true L3 offset by the
    /// ratelimit program so the syncookie program never re-reads the packet
    /// at a fixed offset (which would be wrong for VLAN-tagged frames).
    pub in_src_addr: [u8; 16],
    /// Raw IPv6 destination address (network byte order). Only valid when
    /// `FLAG_IPV6` is set.
    pub in_dst_addr: [u8; 16],
    /// Offset of the TCP header, past IPv4 options or IPv6 extension headers.
    pub l4_off: u16,
    pub _pad: [u8; 2],
}

/// Per-CPU copy of the SYN's IP and TCP headers the cookie is computed over:
/// copied out of the packet whatever their offset, so the kernel helper is
/// handed a fixed-size buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyncookieHdrs {
    /// IPv4 header (first 20 bytes) or IPv6 fixed header (40 bytes).
    pub ip: [u8; 40],
    /// TCP header with its options, `SyncookieCtx::th_len` bytes of it.
    pub tcp: [u8; 60],
}

// ── ICMP Protection Config ───────────────────────────────────────

/// Configuration for ICMP flood protection.
/// Written by userspace, read by eBPF. Stored in `ICMP_CONFIG` Array map.
///
/// Size: 8 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpConfig {
    /// 1 = ICMP protection enabled, 0 = disabled.
    pub enabled: u8,
    pub _pad: u8,
    /// Maximum ICMP payload size in bytes (packets exceeding this are dropped).
    pub max_payload_size: u16,
    /// Maximum ICMP echo requests per second per source IP.
    pub max_pps: u32,
}

// ── UDP Amplification Protection ─────────────────────────────────

/// Key for the `AMP_PROTECT_CONFIG` HashMap - identifies a service port.
///
/// Size: 4 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmpProtectKey {
    /// UDP source port (the reflected port from the amplifier).
    pub port: u16,
    /// IP protocol (17 = UDP).
    pub protocol: u8,
    pub _pad: u8,
}

/// Per-source per-port amplification bucket key (`AMP_RATE_BUCKETS`): the
/// source whole and scoped to its tenant, as in
/// [`crate::ratelimit::RateLimitKeyV6`].
///
/// Size: 24 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmpBucketKey {
    /// Tenant the source was resolved to (0 = global).
    pub tenant_id: u32,
    /// Source address, an IPv4 source in its IPv4-mapped form.
    pub src_addr: [u32; 4],
    /// UDP source port the reflected traffic comes from.
    pub src_port: u16,
    pub _pad: u16,
}

/// Configuration for a specific amplification vector.
/// Written by userspace, read by eBPF.
///
/// Size: 8 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmpProtectConfig {
    /// 1 = protection enabled for this port, 0 = disabled.
    pub enabled: u8,
    pub _pad: [u8; 3],
    /// Maximum packets per second from this source port per destination IP.
    pub max_pps: u32,
}

// ── Connection Tracking ──────────────────────────────────────────

/// Connection tracking configuration.
/// Written by userspace, read by eBPF.
///
/// Size: 20 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdosConnTrackConfig {
    /// 1 = connection tracking enabled, 0 = disabled.
    pub enabled: u8,
    pub _pad: [u8; 3],
    /// Max half-open connections per source before dropping new SYNs.
    pub half_open_threshold: u32,
    /// Max RST packets per source per second before dropping.
    pub rst_threshold: u32,
    /// Max FIN packets per source per second before dropping.
    pub fin_threshold: u32,
    /// Max ACK packets (to non-existent connections) per source per second.
    pub ack_threshold: u32,
}

/// Connection tracking 4-tuple key, both addresses whole: an IPv4 address
/// in its IPv4-mapped form (`::ffff:a.b.c.d`), so connections of either
/// family never share an entry.
///
/// Size: 36 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdosConnTrackKey {
    /// Source address as four words, each read from four header bytes in
    /// network order.
    pub src_addr: [u32; 4],
    /// Destination address, same layout.
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

/// Connection tracking state value.
///
/// Size: 24 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DdosConnTrackValue {
    /// Connection state: `CONN_NEW`, `CONN_ESTABLISHED`, `CONN_CLOSING`.
    pub state: u8,
    pub _pad: [u8; 7],
    /// Timestamp when connection was first seen.
    pub first_seen_ns: u64,
    /// When the connection last changed state; a segment that changes none
    /// writes nothing, so the entry shared by every CPU stays read-only.
    pub last_seen_ns: u64,
}

/// Per-source count of SYNs whose handshake has neither completed nor
/// closed, as one CPU saw them (`HALF_OPEN_COUNTERS`, a per-CPU map).
///
/// A handshake is counted on the CPU that saw its SYN and given back on the
/// CPU that sees it complete or close, so one CPU's share goes below zero
/// when the two differ. The source's count is the sum over every CPU.
///
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalfOpenCounter {
    /// This CPU's share of the handshakes outstanding.
    pub count: i64,
    /// When the count was last aged.
    pub aged_ns: u64,
}

/// How long a half-open count takes to halve. The datapath releases a
/// handshake when it sees it complete or close, and some it never sees end:
/// a reset leaving by another path, a lost SYN-ACK, a client that gave up.
/// Ageing lets those go instead of keeping the source refused for good.
pub const HALF_OPEN_HALF_LIFE_NS: u64 = 10_000_000_000;

/// The half-open count once `elapsed_ns` has passed since it was last aged:
/// halved once per [`HALF_OPEN_HALF_LIFE_NS`].
#[inline(always)]
#[must_use]
pub fn half_open_aged(count: i64, elapsed_ns: u64) -> i64 {
    let halvings = elapsed_ns / HALF_OPEN_HALF_LIFE_NS;
    if halvings >= 63 {
        return 0;
    }
    // A share below zero halves towards zero as a positive one does.
    let magnitude = count.unsigned_abs() >> halvings;
    let magnitude = i64::try_from(magnitude).unwrap_or(i64::MAX);
    if count < 0 { -magnitude } else { magnitude }
}

/// Connection state: SYN received, awaiting ACK.
pub const CONN_NEW: u8 = 0;
/// Connection state: SYN+ACK exchange complete.
pub const CONN_ESTABLISHED: u8 = 1;
/// Connection state: FIN or RST received.
pub const CONN_CLOSING: u8 = 2;

/// Flood counter key - tracks per-source per-flood-type rate, the source
/// whole and scoped to its tenant, as in [`crate::ratelimit::RateLimitKeyV6`].
///
/// Size: 24 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloodCounterKey {
    /// Tenant the source was resolved to (0 = global).
    pub tenant_id: u32,
    /// Source address, an IPv4 source in its IPv4-mapped form.
    pub src_addr: [u32; 4],
    /// Flood type: 0=RST, 1=FIN, 2=ACK.
    pub flood_type: u8,
    pub _pad: [u8; 3],
}

/// Flood type constants.
pub const FLOOD_TYPE_RST: u8 = 0;
pub const FLOOD_TYPE_FIN: u8 = 1;
pub const FLOOD_TYPE_ACK: u8 = 2;

/// Conntrack event sub-type: half-open SYN threshold exceeded.
pub const CONNTRACK_SUB_HALF_OPEN: u8 = 0;
/// Conntrack event sub-type: RST flood detected.
pub const CONNTRACK_SUB_RST_FLOOD: u8 = 1;
/// Conntrack event sub-type: FIN flood detected.
pub const CONNTRACK_SUB_FIN_FLOOD: u8 = 2;
/// Conntrack event sub-type: ACK flood detected.
pub const CONNTRACK_SUB_ACK_FLOOD: u8 = 3;

// ── DDoS Metric Indices ──────────────────────────────────────────

/// Metric index: SYN packets received.
pub const DDOS_METRIC_SYN_RECEIVED: u32 = 0;
/// Metric index: SYN flood drops (SYN packets dropped by flood protection).
pub const DDOS_METRIC_SYN_FLOOD_DROPS: u32 = 1;
/// Metric index: ICMP packets passed.
pub const DDOS_METRIC_ICMP_PASSED: u32 = 2;
/// Metric index: ICMP packets dropped.
pub const DDOS_METRIC_ICMP_DROPPED: u32 = 3;
/// Metric index: UDP amplification packets passed.
pub const DDOS_METRIC_AMP_PASSED: u32 = 4;
/// Metric index: UDP amplification packets dropped.
pub const DDOS_METRIC_AMP_DROPPED: u32 = 5;
/// Metric index: oversized ICMP packets dropped.
pub const DDOS_METRIC_OVERSIZED_ICMP: u32 = 6;
/// Metric index: errors.
pub const DDOS_METRIC_ERRORS: u32 = 7;
/// Metric index: events dropped (RingBuf backpressure).
pub const DDOS_METRIC_EVENTS_DROPPED: u32 = 8;
/// Metric index: connections tracked (inserted into CONN_TABLE).
pub const DDOS_METRIC_CONN_TRACKED: u32 = 9;
/// Metric index: half-open SYN drops (per-source threshold exceeded).
pub const DDOS_METRIC_HALF_OPEN_DROPS: u32 = 10;
/// Metric index: RST flood drops.
pub const DDOS_METRIC_RST_FLOOD_DROPS: u32 = 11;
/// Metric index: FIN flood drops.
pub const DDOS_METRIC_FIN_FLOOD_DROPS: u32 = 12;
/// Metric index: ACK flood drops (ACK to non-existent connection).
pub const DDOS_METRIC_ACK_FLOOD_DROPS: u32 = 13;
/// Metric index: total packets seen (unconditional, first instruction).
pub const DDOS_METRIC_TOTAL_SEEN: u32 = 14;
/// Metric index: SYN+ACK cookies forged and sent via `XDP_TX`.
pub const DDOS_METRIC_SYNCOOKIE_SENT: u32 = 15;
/// Metric index: ACKs with valid SYN cookies (handshake completed).
pub const DDOS_METRIC_SYNCOOKIE_VALID: u32 = 16;
/// Metric index: ACKs with invalid SYN cookies.
pub const DDOS_METRIC_SYNCOOKIE_INVALID: u32 = 17;
/// Total number of DDoS metric slots.
pub const DDOS_METRIC_COUNT: u32 = 18;

// ── Pod impls ────────────────────────────────────────────────────

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DdosSynConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SynRateState {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IcmpConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for AmpProtectKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for AmpProtectConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DdosConnTrackConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DdosConnTrackKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DdosConnTrackValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FloodCounterKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for AmpBucketKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn syncookie_ctx_keeps_its_layout() {
        assert_eq!(mem::size_of::<SyncookieCtx>(), 60);
        assert_eq!(mem::offset_of!(SyncookieCtx, l3_off), 22);
        assert_eq!(mem::offset_of!(SyncookieCtx, th_len), 23);
        assert_eq!(mem::offset_of!(SyncookieCtx, l4_off), 56);
        assert_eq!(mem::size_of::<SyncookieHdrs>(), 100);
    }

    #[test]
    fn ddos_syn_config_size() {
        assert_eq!(mem::size_of::<DdosSynConfig>(), 16);
    }

    #[test]
    fn ddos_syn_config_alignment() {
        assert_eq!(mem::align_of::<DdosSynConfig>(), 8);
    }

    #[test]
    fn ddos_syn_config_field_offsets() {
        assert_eq!(mem::offset_of!(DdosSynConfig, enabled), 0);
        assert_eq!(mem::offset_of!(DdosSynConfig, threshold_mode), 1);
        assert_eq!(mem::offset_of!(DdosSynConfig, threshold_pps), 8);
    }

    #[test]
    fn syn_rate_state_size() {
        assert_eq!(mem::size_of::<SynRateState>(), 16);
    }

    #[test]
    fn syn_rate_state_field_offsets() {
        assert_eq!(mem::offset_of!(SynRateState, count), 0);
        assert_eq!(mem::offset_of!(SynRateState, window_start), 8);
    }

    #[test]
    fn icmp_config_size() {
        assert_eq!(mem::size_of::<IcmpConfig>(), 8);
    }

    #[test]
    fn icmp_config_field_offsets() {
        assert_eq!(mem::offset_of!(IcmpConfig, enabled), 0);
        assert_eq!(mem::offset_of!(IcmpConfig, max_payload_size), 2);
        assert_eq!(mem::offset_of!(IcmpConfig, max_pps), 4);
    }

    #[test]
    fn amp_protect_key_size() {
        assert_eq!(mem::size_of::<AmpProtectKey>(), 4);
    }

    #[test]
    fn amp_protect_config_size() {
        assert_eq!(mem::size_of::<AmpProtectConfig>(), 8);
    }

    #[test]
    fn amp_protect_config_field_offsets() {
        assert_eq!(mem::offset_of!(AmpProtectConfig, enabled), 0);
        assert_eq!(mem::offset_of!(AmpProtectConfig, max_pps), 4);
    }

    #[test]
    fn ddos_conntrack_config_size() {
        assert_eq!(mem::size_of::<DdosConnTrackConfig>(), 20);
    }

    #[test]
    fn ddos_conntrack_config_alignment() {
        assert_eq!(mem::align_of::<DdosConnTrackConfig>(), 4);
    }

    #[test]
    fn ddos_conntrack_config_field_offsets() {
        assert_eq!(mem::offset_of!(DdosConnTrackConfig, enabled), 0);
        assert_eq!(mem::offset_of!(DdosConnTrackConfig, half_open_threshold), 4);
        assert_eq!(mem::offset_of!(DdosConnTrackConfig, rst_threshold), 8);
        assert_eq!(mem::offset_of!(DdosConnTrackConfig, fin_threshold), 12);
        assert_eq!(mem::offset_of!(DdosConnTrackConfig, ack_threshold), 16);
    }

    #[test]
    fn ddos_conntrack_key_size() {
        assert_eq!(mem::size_of::<DdosConnTrackKey>(), 36);
    }

    #[test]
    fn ddos_conntrack_value_size() {
        assert_eq!(mem::size_of::<DdosConnTrackValue>(), 24);
    }

    #[test]
    fn ddos_conntrack_value_field_offsets() {
        assert_eq!(mem::offset_of!(DdosConnTrackValue, state), 0);
        assert_eq!(mem::offset_of!(DdosConnTrackValue, first_seen_ns), 8);
        assert_eq!(mem::offset_of!(DdosConnTrackValue, last_seen_ns), 16);
    }

    #[test]
    fn half_open_counter_layout() {
        assert_eq!(mem::size_of::<HalfOpenCounter>(), 16);
        assert_eq!(mem::offset_of!(HalfOpenCounter, count), 0);
        assert_eq!(mem::offset_of!(HalfOpenCounter, aged_ns), 8);
    }

    #[test]
    fn a_half_open_count_halves_once_per_half_life() {
        assert_eq!(half_open_aged(100, 0), 100);
        assert_eq!(half_open_aged(100, HALF_OPEN_HALF_LIFE_NS - 1), 100);
        assert_eq!(half_open_aged(100, HALF_OPEN_HALF_LIFE_NS), 50);
        assert_eq!(half_open_aged(100, 3 * HALF_OPEN_HALF_LIFE_NS), 12);
        assert_eq!(half_open_aged(100, 7 * HALF_OPEN_HALF_LIFE_NS), 0);
    }

    #[test]
    fn a_long_idle_source_has_no_half_open_left() {
        assert_eq!(half_open_aged(i64::MAX, 63 * HALF_OPEN_HALF_LIFE_NS), 0);
        assert_eq!(half_open_aged(i64::MIN, u64::MAX), 0);
    }

    #[test]
    fn a_share_below_zero_halves_towards_zero() {
        assert_eq!(half_open_aged(-100, HALF_OPEN_HALF_LIFE_NS), -50);
        assert_eq!(half_open_aged(-1, HALF_OPEN_HALF_LIFE_NS), 0);
        assert_eq!(half_open_aged(i64::MIN, 0), -i64::MAX);
    }

    #[test]
    fn flood_counter_key_size() {
        assert_eq!(mem::size_of::<FloodCounterKey>(), 24);
        assert_eq!(mem::offset_of!(FloodCounterKey, flood_type), 20);
    }

    #[test]
    fn amp_bucket_key_layout() {
        assert_eq!(mem::size_of::<AmpBucketKey>(), 24);
        assert_eq!(mem::offset_of!(AmpBucketKey, src_port), 20);
    }

    #[test]
    fn event_type_constants() {
        assert_eq!(EVENT_TYPE_DDOS_SYN, 10);
        assert_eq!(EVENT_TYPE_DDOS_ICMP, 11);
        assert_eq!(EVENT_TYPE_DDOS_AMP, 12);
        assert_eq!(EVENT_TYPE_DDOS_CONNTRACK, 13);
    }

    #[test]
    fn ddos_metric_indices() {
        assert_eq!(DDOS_METRIC_SYN_RECEIVED, 0);
        assert_eq!(DDOS_METRIC_SYN_FLOOD_DROPS, 1);
        assert_eq!(DDOS_METRIC_ICMP_PASSED, 2);
        assert_eq!(DDOS_METRIC_ICMP_DROPPED, 3);
        assert_eq!(DDOS_METRIC_AMP_PASSED, 4);
        assert_eq!(DDOS_METRIC_AMP_DROPPED, 5);
        assert_eq!(DDOS_METRIC_OVERSIZED_ICMP, 6);
        assert_eq!(DDOS_METRIC_ERRORS, 7);
        assert_eq!(DDOS_METRIC_EVENTS_DROPPED, 8);
        assert_eq!(DDOS_METRIC_CONN_TRACKED, 9);
        assert_eq!(DDOS_METRIC_HALF_OPEN_DROPS, 10);
        assert_eq!(DDOS_METRIC_RST_FLOOD_DROPS, 11);
        assert_eq!(DDOS_METRIC_FIN_FLOOD_DROPS, 12);
        assert_eq!(DDOS_METRIC_ACK_FLOOD_DROPS, 13);
        assert_eq!(DDOS_METRIC_TOTAL_SEEN, 14);
        assert_eq!(DDOS_METRIC_SYNCOOKIE_SENT, 15);
        assert_eq!(DDOS_METRIC_SYNCOOKIE_VALID, 16);
        assert_eq!(DDOS_METRIC_SYNCOOKIE_INVALID, 17);
        assert_eq!(DDOS_METRIC_COUNT, 18);
    }

    #[test]
    fn conn_state_constants() {
        assert_eq!(CONN_NEW, 0);
        assert_eq!(CONN_ESTABLISHED, 1);
        assert_eq!(CONN_CLOSING, 2);
    }

    #[test]
    fn flood_type_constants() {
        assert_eq!(FLOOD_TYPE_RST, 0);
        assert_eq!(FLOOD_TYPE_FIN, 1);
        assert_eq!(FLOOD_TYPE_ACK, 2);
    }

    #[test]
    fn conntrack_sub_type_constants() {
        assert_eq!(CONNTRACK_SUB_HALF_OPEN, 0);
        assert_eq!(CONNTRACK_SUB_RST_FLOOD, 1);
        assert_eq!(CONNTRACK_SUB_FIN_FLOOD, 2);
        assert_eq!(CONNTRACK_SUB_ACK_FLOOD, 3);
    }
}
