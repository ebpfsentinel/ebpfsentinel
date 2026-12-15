//! Connection tracking shared types for kernel (eBPF) and userspace.
//!
//! Used by: tc-conntrack (state update), xdp-firewall (fast-path read),
//! tc-nat-ingress/egress (NAT integration), and userspace monitoring.

/// Runtime-resolved `nf_conn` field offsets pushed from userspace
/// after parsing vmlinux BTF. Used by `bpf_probe_read_kernel` to
/// read kernel CT fields portably across kernel configs.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NfConnOffsets {
    /// Byte offset of `nf_conn.status` (`unsigned long`).
    pub status_offset: u32,
    /// Byte offset of `nf_conn.mark` (`u32`).
    pub mark_offset: u32,
    /// 1 = offsets resolved and valid, 0 = not yet populated.
    pub valid: u32,
    pub _pad: u32,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NfConnOffsets {}

/// Maximum conntrack table entries (IPv4).
pub const CT_MAX_ENTRIES_V4: u32 = 262_144;

/// Maximum per-source state counter entries.
pub const CT_SRC_COUNTER_MAX: u32 = 65_536;

/// Maximum conntrack table entries (IPv6).
pub const CT_MAX_ENTRIES_V6: u32 = 65_536;

/// Conntrack metric indices (PerCpuArray).
pub const CT_METRIC_NEW: u32 = 0;
pub const CT_METRIC_ESTABLISHED: u32 = 1;
pub const CT_METRIC_CLOSED: u32 = 2;
pub const CT_METRIC_INVALID: u32 = 3;
pub const CT_METRIC_EVICTED: u32 = 4;
pub const CT_METRIC_ERRORS: u32 = 5;
pub const CT_METRIC_LOOKUPS: u32 = 6;
pub const CT_METRIC_HITS: u32 = 7;
/// Metric index: total packets seen (unconditional, first instruction).
pub const CT_METRIC_TOTAL_SEEN: u32 = 8;
/// Kernel netfilter CT lookup attempted via `bpf_skb_ct_lookup` kfunc.
pub const CT_METRIC_KFUNC_LOOKUPS: u32 = 9;
/// Kernel netfilter CT lookup returned a live `nf_conn` (hit).
pub const CT_METRIC_KFUNC_HITS: u32 = 10;
/// Kernel netfilter CT lookup returned null (miss).
pub const CT_METRIC_KFUNC_MISSES: u32 = 11;
/// Kernel CT entry carried no `IPS_*` state bit yet (unconfirmed, no reply).
pub const CT_METRIC_KFUNC_STATE_NEW: u32 = 12;
/// Kernel CT entry was confirmed or had seen a reply.
pub const CT_METRIC_KFUNC_STATE_ESTABLISHED: u32 = 13;
/// Kernel CT entry came from an expectation (`IPS_EXPECTED`).
pub const CT_METRIC_KFUNC_STATE_RELATED: u32 = 14;
/// Kernel CT entry was dying (`IPS_DYING`).
pub const CT_METRIC_KFUNC_STATE_INVALID: u32 = 15;
/// Kernel CT entry carried a non-zero `nf_conn.mark`, meaning some other
/// netfilter policy on the host has tagged the flow.
pub const CT_METRIC_KFUNC_MARKED: u32 = 16;
/// `bpf_probe_read_kernel` of an `nf_conn` field failed. Non-zero here means
/// the BTF offsets are stale for the running kernel and the state counters
/// above are undercounting.
pub const CT_METRIC_KFUNC_READ_ERRORS: u32 = 17;
pub const CT_METRIC_COUNT: u32 = 18;

// ── Kernel netfilter `nf_conn.status` bits ───────────────────────────
//
// Read out of a live `nf_conn` with `bpf_probe_read_kernel`, so these must
// match the kernel's `enum ip_conntrack_status`. Only the bits the datapath
// classifies on are listed.

/// Entry was expected by a helper (an FTP data channel, for instance).
pub const IPS_EXPECTED: u64 = 0x0001;
/// Traffic has been seen in the reply direction.
pub const IPS_SEEN_REPLY: u64 = 0x0002;
/// Entry is confirmed and published in the kernel CT table.
pub const IPS_CONFIRMED: u64 = 0x0008;
/// Entry is being torn down.
pub const IPS_DYING: u64 = 0x0200;

// ── Connection states ────────────────────────────────────────────────

pub const CT_STATE_NEW: u8 = 0;
pub const CT_STATE_ESTABLISHED: u8 = 1;
pub const CT_STATE_RELATED: u8 = 2;
pub const CT_STATE_INVALID: u8 = 3;
pub const CT_STATE_SYN_SENT: u8 = 4;
pub const CT_STATE_SYN_RECV: u8 = 5;
pub const CT_STATE_FIN_WAIT: u8 = 6;
pub const CT_STATE_CLOSE_WAIT: u8 = 7;
pub const CT_STATE_TIME_WAIT: u8 = 8;

/// Direction of the tuple a kernel conntrack lookup matched, as the lookup
/// writes it back into `bpf_ct_opts.dir`: the packet travels the way the
/// connection's first packet did.
pub const CT_DIR_ORIGINAL: u8 = 0;
/// The packet travels against the connection's first packet: it answers it.
pub const CT_DIR_REPLY: u8 = 1;

/// The state of a packet from the `nf_conn.status` of its kernel entry and the
/// direction its tuple matched, as netfilter's own `ctinfo` would read it.
///
/// A confirmed entry only says that one packet was let through. A packet in
/// the original direction is established once the other side has answered
/// (`IPS_SEEN_REPLY`), so a flow seen one way only, a spoofed stream or a
/// scan retrying its probe, stays new and is judged by the rules and the
/// default policy rather than waved through. A packet in the reply direction
/// answers a connection the host let through, so it is established before
/// netfilter has marked the reply as seen: that first reply reaches XDP before
/// the stack sets the bit.
#[must_use]
pub const fn ct_state_from_status(status: u64, dir: u8) -> u8 {
    if status & IPS_DYING != 0 {
        CT_STATE_INVALID
    } else if status & IPS_EXPECTED != 0 {
        CT_STATE_RELATED
    } else if status & IPS_SEEN_REPLY != 0 {
        CT_STATE_ESTABLISHED
    } else if dir == CT_DIR_REPLY && status & IPS_CONFIRMED != 0 {
        CT_STATE_ESTABLISHED
    } else {
        CT_STATE_NEW
    }
}

// ── Connection flags ─────────────────────────────────────────────────

pub const CT_FLAG_SEEN_REPLY: u8 = 0x01;
pub const CT_FLAG_ASSURED: u8 = 0x02;
pub const CT_FLAG_NAT_SRC: u8 = 0x04;
pub const CT_FLAG_NAT_DST: u8 = 0x08;
pub const CT_FLAG_NAT_HAIRPIN: u8 = 0x10;

// ── Conntrack key (IPv4) - 16 bytes ─────────────────────────────────

/// Normalized 5-tuple key for IPv4 connections.
///
/// The key is normalized so that the lower IP:port pair is always "src",
/// ensuring both directions of a connection map to the same entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

// ── Conntrack key (IPv6) - 40 bytes ─────────────────────────────────

/// Normalized 5-tuple key for IPv6 connections.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnKeyV6 {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

// ── Conntrack value - 48 bytes ──────────────────────────────────────

/// Connection state and counters stored in the conntrack table.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnValue {
    /// Current connection state (CT_STATE_*).
    pub state: u8,
    /// Connection flags (CT_FLAG_*).
    pub flags: u8,
    /// NAT type: 0=none, 1=SNAT, 2=DNAT.
    pub nat_type: u8,
    pub _pad: u8,
    /// Forward direction packet count.
    pub packets_fwd: u32,
    /// Reverse direction packet count.
    pub packets_rev: u32,
    /// Forward direction byte count.
    pub bytes_fwd: u32,
    /// Reverse direction byte count.
    pub bytes_rev: u32,
    /// Timestamp of first packet (ktime_get_boot_ns).
    pub first_seen_ns: u64,
    /// Timestamp of most recent packet.
    pub last_seen_ns: u64,
    /// NAT translated address (Phase 4).
    pub nat_addr: u32,
    /// NAT translated port (Phase 4).
    pub nat_port: u16,
    pub _pad2: [u8; 2],
}

// ── Conntrack value (IPv6) - 64 bytes ──────────────────────────────

/// Connection state and counters for IPv6 connections.
///
/// Identical layout to `ConnValue` for the first 40 bytes (`state`..`last_seen_ns`)
/// so the TCP state machine works on both. The `nat_addr` field is widened to
/// 128-bit (`[u32; 4]`) for IPv6 NAT addresses.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnValueV6 {
    /// Current connection state (CT_STATE_*).
    pub state: u8,
    /// Connection flags (CT_FLAG_*).
    pub flags: u8,
    /// NAT type: 0=none, 1=SNAT, 2=DNAT.
    pub nat_type: u8,
    pub _pad: u8,
    /// Forward direction packet count.
    pub packets_fwd: u32,
    /// Reverse direction packet count.
    pub packets_rev: u32,
    /// Forward direction byte count.
    pub bytes_fwd: u32,
    /// Reverse direction byte count.
    pub bytes_rev: u32,
    /// Timestamp of first packet (ktime_get_boot_ns).
    pub first_seen_ns: u64,
    /// Timestamp of most recent packet.
    pub last_seen_ns: u64,
    /// NAT translated IPv6 address.
    pub nat_addr: [u32; 4],
    /// NAT translated port.
    pub nat_port: u16,
    pub _pad2: [u8; 2],
}

// ── Conntrack configuration - 72 bytes ──────────────────────────────

/// Global conntrack configuration, stored in a single-element Array map.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnTrackConfig {
    /// Master enable flag (0=disabled, 1=enabled).
    pub enabled: u8,
    pub _pad: [u8; 3],
    /// Max concurrent connections per source (0 = unlimited).
    pub max_src_states: u32,
    /// TCP ESTABLISHED timeout in nanoseconds (default: 432000s = 5 days).
    pub tcp_established_timeout_ns: u64,
    /// TCP SYN timeout in nanoseconds (default: 120s).
    pub tcp_syn_timeout_ns: u64,
    /// TCP FIN/TIME_WAIT timeout in nanoseconds (default: 120s).
    pub tcp_fin_timeout_ns: u64,
    /// UDP timeout in nanoseconds (default: 30s).
    pub udp_timeout_ns: u64,
    /// UDP "stream" (bidirectional) timeout in nanoseconds (default: 120s).
    pub udp_stream_timeout_ns: u64,
    /// ICMP timeout in nanoseconds (default: 30s).
    pub icmp_timeout_ns: u64,
    /// Max connection rate per source within `conn_rate_window_secs` (0 = unlimited).
    pub max_src_conn_rate: u32,
    /// Rate window duration in seconds (default: 5).
    pub conn_rate_window_secs: u32,
    /// How long a source stays marked overloaded, in seconds (0 = for ever).
    pub overload_ttl_secs: u32,
    pub _pad2: [u8; 4],
}

impl ConnTrackConfig {
    /// Default timeouts matching Linux nf_conntrack defaults.
    pub const fn defaults() -> Self {
        Self {
            enabled: 1,
            _pad: [0; 3],
            max_src_states: 0,
            tcp_established_timeout_ns: 432_000 * 1_000_000_000, // 5 days
            tcp_syn_timeout_ns: 120 * 1_000_000_000,             // 120s
            tcp_fin_timeout_ns: 120 * 1_000_000_000,             // 120s
            udp_timeout_ns: 30 * 1_000_000_000,                  // 30s
            udp_stream_timeout_ns: 120 * 1_000_000_000,          // 120s
            icmp_timeout_ns: 30 * 1_000_000_000,                 // 30s
            max_src_conn_rate: 0,
            conn_rate_window_secs: 5,
            overload_ttl_secs: 3600,
            _pad2: [0; 4],
        }
    }
}

// ── Per-source state counter ────────────────────────────────────────

/// Third word of an IPv4-mapped [`SrcCounterKey`]: the bytes `00 00 ff ff`
/// read the way the datapath reads a packet word, natively and without a byte
/// swap.
pub const SRC_COUNTER_V4_MAPPED: u32 = u32::from_ne_bytes([0x00, 0x00, 0xff, 0xff]);

/// Key of the per-source connection counter map.
///
/// A source is its own counter whichever family it arrived on, so the key is
/// the whole address rather than one word of it: two IPv6 sources sharing a
/// /32 prefix - which is every address in a single provider allocation - are
/// one counter under a 32-bit key, so one of them exhausts the limit for all
/// of them and the guard turns into a denial of service against the customer's
/// own traffic.
///
/// The words are held exactly as the datapath read them out of the packet, and
/// an IPv4 source is encoded the way IPv6 encodes one, `::ffff:a.b.c.d`, so a
/// single map serves both families and an IPv4 address can never collide with
/// an IPv6 address that happens to start with the same word.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrcCounterKey {
    /// The source address, four packet words.
    pub addr: [u32; 4],
}

impl SrcCounterKey {
    /// Key for an IPv4 source, held as `::ffff:a.b.c.d`.
    #[must_use]
    pub const fn from_v4(addr: u32) -> Self {
        Self {
            addr: [0, 0, SRC_COUNTER_V4_MAPPED, addr],
        }
    }

    /// Key for an IPv6 source.
    #[must_use]
    pub const fn from_v6(addr: [u32; 4]) -> Self {
        Self { addr }
    }
}

/// Per-source-IP connection counter for overload protection.
///
/// Tracks concurrent connections and connection rate per source.
/// Stored in the `CT_SRC_COUNTERS` HashMap, keyed by [`SrcCounterKey`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrcStateCounter {
    /// Current concurrent connection count for this source.
    pub conn_count: u32,
    /// Connections opened within the current rate window.
    pub conn_rate: u32,
    /// Window start timestamp in nanoseconds (`bpf_ktime_get_boot_ns`).
    pub window_start_ns: u64,
    /// Flags: 0x01 = overloaded (source added to blacklist).
    pub flags: u8,
    pub _pad: [u8; 7],
    /// When the overload mark was set, in nanoseconds
    /// (`bpf_ktime_get_boot_ns`). Meaningless while the flag is clear.
    pub overloaded_at_ns: u64,
}

impl SrcStateCounter {
    /// Whether this source is still to be refused.
    ///
    /// The overload mark is a decision taken at one instant, so it needs an
    /// end: without one, a source that tripped the rate limit once is refused
    /// until the agent restarts, which is a permanent ban earned by a burst.
    /// A zero TTL is the deliberate way to ask for exactly that, and any other
    /// value is a window measured from the moment the mark was set.
    #[must_use]
    pub const fn is_overloaded(&self, overload_ttl_secs: u32, now_ns: u64) -> bool {
        if self.flags & SRC_COUNTER_FLAG_OVERLOADED == 0 {
            return false;
        }
        if overload_ttl_secs == 0 {
            return true;
        }
        let ttl_ns = (overload_ttl_secs as u64) * 1_000_000_000;
        now_ns.saturating_sub(self.overloaded_at_ns) < ttl_ns
    }
}

/// Flag indicating the source has been added to the overload table.
pub const SRC_COUNTER_FLAG_OVERLOADED: u8 = 0x01;

// ── Admitted-flow holds ──────────────────────────────────────────────

/// Default capacity of the admitted-flow table, overridden at load from
/// `conntrack.max_src_states`.
pub const CT_LIMIT_HOLD_MAX: u32 = 262_144;

/// No rule admitted the flow through a per-rule ceiling.
pub const LIMIT_HOLD_NO_RULE: i32 = -1;

/// One flow a connection ceiling admitted, keyed by its original tuple.
///
/// A ceiling counts connections that are open, so every admission it counts
/// must be uncounted when the connection ends. The datapath never sees the
/// end of a connection, so it records here which flow it counted and against
/// what; userspace reads the kernel conntrack table, drops the holds whose
/// connection is gone and recomputes the counters from what is left. A flow
/// already held is never counted twice, which is also what keeps a packet
/// that reaches the check without a conntrack verdict from counting again.
///
/// Addresses are the words the datapath reads off the packet, host order; an
/// IPv4 flow is held with the address in the first word and the other three
/// zero, ports in host order, zero for a protocol without ports.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitHoldKey {
    pub src: [u32; 4],
    pub dst: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    /// 4 or 6.
    pub family: u8,
    pub _pad: [u8; 2],
}

/// What one admitted flow was counted against.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitHold {
    /// Index of the rule whose per-rule ceiling counted the flow, or
    /// [`LIMIT_HOLD_NO_RULE`].
    pub rule_idx: i32,
    /// 1 when the flow was counted against its source.
    pub counted_src: u8,
    pub _pad: [u8; 3],
    /// When the flow was admitted (`bpf_ktime_get_boot_ns`).
    pub admitted_ns: u64,
}

// ── Key normalization helper ─────────────────────────────────────────

/// Normalize a 5-tuple so the lower IP:port is always "src".
/// This ensures both directions of a connection use the same key.
#[inline]
pub const fn normalize_key_v4(
    ip_a: u32,
    ip_b: u32,
    port_a: u16,
    port_b: u16,
    protocol: u8,
) -> ConnKey {
    if ip_a < ip_b || (ip_a == ip_b && port_a <= port_b) {
        ConnKey {
            src_ip: ip_a,
            dst_ip: ip_b,
            src_port: port_a,
            dst_port: port_b,
            protocol,
            _pad: [0; 3],
        }
    } else {
        ConnKey {
            src_ip: ip_b,
            dst_ip: ip_a,
            src_port: port_b,
            dst_port: port_a,
            protocol,
            _pad: [0; 3],
        }
    }
}

/// Normalize an IPv6 5-tuple.
#[inline]
pub fn normalize_key_v6(
    addr_a: &[u32; 4],
    addr_b: &[u32; 4],
    port_a: u16,
    port_b: u16,
    protocol: u8,
) -> ConnKeyV6 {
    let a_lower = ipv6_less_than(addr_a, addr_b) || (*addr_a == *addr_b && port_a <= port_b);
    if a_lower {
        ConnKeyV6 {
            src_addr: *addr_a,
            dst_addr: *addr_b,
            src_port: port_a,
            dst_port: port_b,
            protocol,
            _pad: [0; 3],
        }
    } else {
        ConnKeyV6 {
            src_addr: *addr_b,
            dst_addr: *addr_a,
            src_port: port_b,
            dst_port: port_a,
            protocol,
            _pad: [0; 3],
        }
    }
}

/// Lexicographic comparison of two IPv6 addresses stored as `[u32; 4]`.
#[inline]
fn ipv6_less_than(a: &[u32; 4], b: &[u32; 4]) -> bool {
    let mut i = 0;
    while i < 4 {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        i += 1;
    }
    false
}

// ── Pod impls ────────────────────────────────────────────────────────

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ConnKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ConnKeyV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ConnValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ConnValueV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ConnTrackConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SrcStateCounter {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SrcCounterKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LimitHoldKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LimitHold {}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    // ── Kernel status to packet state ──────────────────────────────

    #[test]
    fn a_flow_seen_one_way_stays_new() {
        assert_eq!(
            ct_state_from_status(IPS_CONFIRMED, CT_DIR_ORIGINAL),
            CT_STATE_NEW
        );
        assert_eq!(ct_state_from_status(0, CT_DIR_ORIGINAL), CT_STATE_NEW);
    }

    #[test]
    fn a_flow_answered_is_established_both_ways() {
        let status = IPS_CONFIRMED | IPS_SEEN_REPLY;
        assert_eq!(
            ct_state_from_status(status, CT_DIR_ORIGINAL),
            CT_STATE_ESTABLISHED
        );
        assert_eq!(
            ct_state_from_status(status, CT_DIR_REPLY),
            CT_STATE_ESTABLISHED
        );
    }

    #[test]
    fn the_first_reply_is_established_before_the_stack_marks_it() {
        assert_eq!(
            ct_state_from_status(IPS_CONFIRMED, CT_DIR_REPLY),
            CT_STATE_ESTABLISHED
        );
        // An entry not yet confirmed is not one the host let through.
        assert_eq!(ct_state_from_status(0, CT_DIR_REPLY), CT_STATE_NEW);
    }

    #[test]
    fn dying_and_expected_entries_keep_their_state() {
        let answered = IPS_CONFIRMED | IPS_SEEN_REPLY;
        assert_eq!(
            ct_state_from_status(answered | IPS_DYING, CT_DIR_REPLY),
            CT_STATE_INVALID
        );
        assert_eq!(
            ct_state_from_status(IPS_CONFIRMED | IPS_EXPECTED, CT_DIR_ORIGINAL),
            CT_STATE_RELATED
        );
    }

    // ── Per-source counter key ─────────────────────────────────────

    #[test]
    fn src_counter_key_is_sixteen_bytes() {
        assert_eq!(mem::size_of::<SrcCounterKey>(), 16);
        assert_eq!(mem::size_of::<LimitHoldKey>(), 40);
        assert_eq!(mem::align_of::<LimitHoldKey>(), 4);
        assert_eq!(mem::size_of::<LimitHold>(), 16);
        assert_eq!(mem::offset_of!(LimitHold, admitted_ns), 8);
        assert_eq!(mem::align_of::<SrcCounterKey>(), 4);
    }

    #[test]
    fn an_ipv4_source_round_trips_through_the_mapped_form() {
        let addr = u32::from_ne_bytes([203, 0, 113, 7]);
        let key = SrcCounterKey::from_v4(addr);
        assert_eq!(key.addr, [0, 0, SRC_COUNTER_V4_MAPPED, addr]);
        assert_eq!(key.addr[0], 0);
        assert_eq!(key.addr[1], 0);
    }

    #[test]
    fn an_ipv6_source_is_not_taken_for_an_ipv4_one() {
        // A global unicast address whose last word looks like an IPv4 address.
        let addr = u32::from_ne_bytes([203, 0, 113, 7]);
        let key = SrcCounterKey::from_v6([1, 2, 3, addr]);
        assert_ne!(key, SrcCounterKey::from_v4(addr));
    }

    #[test]
    fn an_ipv6_mapped_source_is_the_ipv4_source_it_names() {
        // ::ffff:203.0.113.7 arriving on the wire keys the same counter as
        // 203.0.113.7 arriving on IPv4, which is what it is.
        let addr = u32::from_ne_bytes([203, 0, 113, 7]);
        let on_the_wire = SrcCounterKey::from_v6([0, 0, SRC_COUNTER_V4_MAPPED, addr]);
        assert_eq!(on_the_wire, SrcCounterKey::from_v4(addr));
    }

    #[test]
    fn two_sources_in_one_prefix_are_two_counters() {
        // The failure the whole-address key exists to stop: every address in
        // a provider allocation shares its first word.
        let a = SrcCounterKey::from_v6([0x2001_0db8, 0, 0, 1]);
        let b = SrcCounterKey::from_v6([0x2001_0db8, 0, 0, 2]);
        assert_ne!(a, b);

        let c = SrcCounterKey::from_v6([0x2001_0db8, 0xdead_beef, 0, 1]);
        assert_ne!(a, c);
    }

    #[test]
    fn a_v4_address_never_collides_with_a_v6_one_starting_with_it() {
        let addr = u32::from_ne_bytes([198, 51, 100, 4]);
        assert_ne!(
            SrcCounterKey::from_v4(addr),
            SrcCounterKey::from_v6([addr, 0, 0, 0])
        );
    }

    fn overloaded_at(at_ns: u64) -> SrcStateCounter {
        SrcStateCounter {
            conn_count: 1,
            conn_rate: 1,
            window_start_ns: at_ns,
            flags: SRC_COUNTER_FLAG_OVERLOADED,
            _pad: [0; 7],
            overloaded_at_ns: at_ns,
        }
    }

    #[test]
    fn a_source_that_was_never_marked_is_not_overloaded() {
        let mut counter = overloaded_at(0);
        counter.flags = 0;
        assert!(!counter.is_overloaded(3600, 0));
        assert!(!counter.is_overloaded(0, 0));
    }

    #[test]
    fn a_mark_holds_for_the_length_of_its_window() {
        let counter = overloaded_at(1_000_000_000);
        assert!(counter.is_overloaded(10, 1_000_000_000));
        assert!(counter.is_overloaded(10, 10_000_000_000));
    }

    #[test]
    fn a_mark_runs_out_once_the_window_has_passed() {
        let counter = overloaded_at(1_000_000_000);
        // Exactly one window later the mark is spent: a source refused for
        // the whole of its TTL and one nanosecond more is refused for ever.
        assert!(!counter.is_overloaded(10, 11_000_000_000));
        assert!(!counter.is_overloaded(10, 60_000_000_000));
    }

    #[test]
    fn a_zero_ttl_is_a_mark_that_never_runs_out() {
        let counter = overloaded_at(1_000_000_000);
        assert!(counter.is_overloaded(0, u64::MAX));
    }

    #[test]
    fn a_clock_that_went_backwards_does_not_clear_a_mark() {
        // bpf_ktime_get_boot_ns does not go backwards, but a counter written
        // by one CPU and read by another can be read at an earlier instant.
        let counter = overloaded_at(10_000_000_000);
        assert!(counter.is_overloaded(10, 9_000_000_000));
    }

    #[test]
    fn conn_key_size() {
        assert_eq!(mem::size_of::<ConnKey>(), 16);
    }

    #[test]
    fn conn_key_alignment() {
        assert_eq!(mem::align_of::<ConnKey>(), 4);
    }

    #[test]
    fn conn_key_v6_size() {
        assert_eq!(mem::size_of::<ConnKeyV6>(), 40);
    }

    #[test]
    fn conn_key_v6_alignment() {
        assert_eq!(mem::align_of::<ConnKeyV6>(), 4);
    }

    #[test]
    fn conn_value_size() {
        assert_eq!(mem::size_of::<ConnValue>(), 48);
    }

    #[test]
    fn conn_value_alignment() {
        assert_eq!(mem::align_of::<ConnValue>(), 8);
    }

    #[test]
    fn conn_value_v6_size() {
        assert_eq!(mem::size_of::<ConnValueV6>(), 64);
    }

    #[test]
    fn conn_value_v6_alignment() {
        assert_eq!(mem::align_of::<ConnValueV6>(), 8);
    }

    #[test]
    fn conn_value_v6_field_offsets() {
        assert_eq!(mem::offset_of!(ConnValueV6, state), 0);
        assert_eq!(mem::offset_of!(ConnValueV6, flags), 1);
        assert_eq!(mem::offset_of!(ConnValueV6, nat_type), 2);
        assert_eq!(mem::offset_of!(ConnValueV6, packets_fwd), 4);
        assert_eq!(mem::offset_of!(ConnValueV6, packets_rev), 8);
        assert_eq!(mem::offset_of!(ConnValueV6, bytes_fwd), 12);
        assert_eq!(mem::offset_of!(ConnValueV6, bytes_rev), 16);
        assert_eq!(mem::offset_of!(ConnValueV6, first_seen_ns), 24);
        assert_eq!(mem::offset_of!(ConnValueV6, last_seen_ns), 32);
        assert_eq!(mem::offset_of!(ConnValueV6, nat_addr), 40);
        assert_eq!(mem::offset_of!(ConnValueV6, nat_port), 56);
    }

    #[test]
    fn conn_value_v6_state_same_offset_as_v4() {
        // Ensures TCP state machine works on both types
        assert_eq!(
            mem::offset_of!(ConnValue, state),
            mem::offset_of!(ConnValueV6, state)
        );
        assert_eq!(
            mem::offset_of!(ConnValue, flags),
            mem::offset_of!(ConnValueV6, flags)
        );
    }

    #[test]
    fn conn_track_config_size() {
        assert_eq!(mem::size_of::<ConnTrackConfig>(), 72);
    }

    #[test]
    fn conn_track_config_alignment() {
        assert_eq!(mem::align_of::<ConnTrackConfig>(), 8);
    }

    #[test]
    fn src_state_counter_size() {
        assert_eq!(mem::size_of::<SrcStateCounter>(), 32);
    }

    #[test]
    fn src_state_counter_alignment() {
        assert_eq!(mem::align_of::<SrcStateCounter>(), 8);
    }

    #[test]
    fn src_state_counter_field_offsets() {
        assert_eq!(mem::offset_of!(SrcStateCounter, conn_count), 0);
        assert_eq!(mem::offset_of!(SrcStateCounter, conn_rate), 4);
        assert_eq!(mem::offset_of!(SrcStateCounter, window_start_ns), 8);
        assert_eq!(mem::offset_of!(SrcStateCounter, flags), 16);
        assert_eq!(mem::offset_of!(SrcStateCounter, overloaded_at_ns), 24);
    }

    #[test]
    fn conn_key_field_offsets() {
        assert_eq!(mem::offset_of!(ConnKey, src_ip), 0);
        assert_eq!(mem::offset_of!(ConnKey, dst_ip), 4);
        assert_eq!(mem::offset_of!(ConnKey, src_port), 8);
        assert_eq!(mem::offset_of!(ConnKey, dst_port), 10);
        assert_eq!(mem::offset_of!(ConnKey, protocol), 12);
    }

    #[test]
    fn conn_value_field_offsets() {
        assert_eq!(mem::offset_of!(ConnValue, state), 0);
        assert_eq!(mem::offset_of!(ConnValue, flags), 1);
        assert_eq!(mem::offset_of!(ConnValue, nat_type), 2);
        assert_eq!(mem::offset_of!(ConnValue, packets_fwd), 4);
        assert_eq!(mem::offset_of!(ConnValue, packets_rev), 8);
        assert_eq!(mem::offset_of!(ConnValue, bytes_fwd), 12);
        assert_eq!(mem::offset_of!(ConnValue, bytes_rev), 16);
        assert_eq!(mem::offset_of!(ConnValue, first_seen_ns), 24);
        assert_eq!(mem::offset_of!(ConnValue, last_seen_ns), 32);
        assert_eq!(mem::offset_of!(ConnValue, nat_addr), 40);
        assert_eq!(mem::offset_of!(ConnValue, nat_port), 44);
    }

    #[test]
    fn normalize_key_v4_lower_first() {
        let k = normalize_key_v4(1, 2, 100, 200, 6);
        assert_eq!(k.src_ip, 1);
        assert_eq!(k.dst_ip, 2);
        assert_eq!(k.src_port, 100);
        assert_eq!(k.dst_port, 200);
    }

    #[test]
    fn normalize_key_v4_higher_first() {
        let k = normalize_key_v4(2, 1, 200, 100, 6);
        assert_eq!(k.src_ip, 1);
        assert_eq!(k.dst_ip, 2);
        assert_eq!(k.src_port, 100);
        assert_eq!(k.dst_port, 200);
    }

    #[test]
    fn normalize_key_v4_same_ip_port_order() {
        let k = normalize_key_v4(5, 5, 300, 100, 17);
        assert_eq!(k.src_ip, 5);
        assert_eq!(k.src_port, 100);
        assert_eq!(k.dst_port, 300);
    }

    #[test]
    fn normalize_key_v4_symmetric() {
        let k1 = normalize_key_v4(0xC0A80001, 0x0A000001, 12345, 80, 6);
        let k2 = normalize_key_v4(0x0A000001, 0xC0A80001, 80, 12345, 6);
        assert_eq!(k1, k2);
    }

    #[test]
    fn normalize_key_v6_symmetric() {
        let a = [1, 0, 0, 0];
        let b = [2, 0, 0, 0];
        let k1 = normalize_key_v6(&a, &b, 100, 200, 6);
        let k2 = normalize_key_v6(&b, &a, 200, 100, 6);
        assert_eq!(k1, k2);
    }

    #[test]
    fn state_constants_distinct() {
        let states = [
            CT_STATE_NEW,
            CT_STATE_ESTABLISHED,
            CT_STATE_RELATED,
            CT_STATE_INVALID,
            CT_STATE_SYN_SENT,
            CT_STATE_SYN_RECV,
            CT_STATE_FIN_WAIT,
            CT_STATE_CLOSE_WAIT,
            CT_STATE_TIME_WAIT,
        ];
        for (i, &a) in states.iter().enumerate() {
            for &b in &states[i + 1..] {
                assert_ne!(a, b, "states {a} and {b} collide");
            }
        }
    }

    #[test]
    fn flag_bits_distinct() {
        let flags = [
            CT_FLAG_SEEN_REPLY,
            CT_FLAG_ASSURED,
            CT_FLAG_NAT_SRC,
            CT_FLAG_NAT_DST,
            CT_FLAG_NAT_HAIRPIN,
        ];
        for (i, &a) in flags.iter().enumerate() {
            for &b in &flags[i + 1..] {
                assert_eq!(a & b, 0, "flags 0x{a:02x} and 0x{b:02x} overlap");
            }
        }
    }

    #[test]
    fn default_config_values() {
        let cfg = ConnTrackConfig::defaults();
        assert_eq!(cfg.enabled, 1);
        assert_eq!(cfg.tcp_established_timeout_ns, 432_000_000_000_000);
        assert_eq!(cfg.tcp_syn_timeout_ns, 120_000_000_000);
        assert_eq!(cfg.udp_timeout_ns, 30_000_000_000);
        assert_eq!(cfg.icmp_timeout_ns, 30_000_000_000);
        assert_eq!(cfg.conn_rate_window_secs, 5);
        assert_eq!(cfg.overload_ttl_secs, 3600);
    }
}
