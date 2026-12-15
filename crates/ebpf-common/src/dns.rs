// Re-export EVENT_TYPE_DNS from the canonical location in event.rs
// for backward compatibility with code that imports it from dns::.
pub use crate::event::EVENT_TYPE_DNS;

/// DNS direction: packet is a query (dst_port == 53).
pub const DNS_DIRECTION_QUERY: u8 = 0;
/// DNS direction: packet is a response (src_port == 53).
pub const DNS_DIRECTION_RESPONSE: u8 = 1;

/// Maximum DNS payload bytes captured per event (standard UDP DNS).
pub const DNS_MAX_PAYLOAD: usize = 512;

/// Small DNS payload tier. A query carrying one name fits well inside this,
/// and queries are the bulk of DNS traffic, so reserving the full
/// `DNS_MAX_PAYLOAD` for them wastes two thirds of every ring-buffer record.
pub const DNS_SMALL_PAYLOAD: usize = 128;

/// DNS port number.
pub const DNS_PORT: u16 = 53;

/// DNS metric indices for the DNS_METRICS PerCpuArray.
pub const DNS_METRIC_PACKETS_INSPECTED: u32 = 0;
pub const DNS_METRIC_EVENTS_EMITTED: u32 = 1;
pub const DNS_METRIC_ERRORS: u32 = 2;
pub const DNS_METRIC_EVENTS_DROPPED: u32 = 3;
/// Metric index: total packets seen (unconditional, first instruction).
pub const DNS_METRIC_TOTAL_SEEN: u32 = 4;
/// Metric index: queries left out of the ring because it had filled past
/// the share queries may take, keeping the rest for responses.
pub const DNS_METRIC_QUERIES_SHED: u32 = 5;
/// Total number of DNS metric slots (one past the last index).
pub const DNS_METRIC_COUNT: u32 = 6;

/// Size of the `DNS_EVENTS` ring, in bytes.
pub const DNS_RING_BYTES: u64 = 64 * 4096;

/// Backlog past which a query is no longer put on the ring: half of it.
/// Queries are most of DNS traffic and any host can send them, while a
/// response feeds the domain-to-address cache domain rules enforce against,
/// so a burst of queries is held to half the ring and the other quarter
/// below the drop line stays for responses.
pub const DNS_QUERY_BACKLOG_CEILING: u64 = DNS_RING_BYTES / 2;

/// Backlog past which no record is put on the ring: three quarters of it,
/// the line every other ring drops at.
pub const DNS_BACKLOG_CEILING: u64 = DNS_RING_BYTES / 4 * 3;

/// Whether a record of `direction` goes on the ring with `backlog` bytes
/// unread. `None` admits it; otherwise the metric slot that counts it left
/// out: `DNS_METRIC_QUERIES_SHED` for a query held back so responses keep
/// room, `DNS_METRIC_EVENTS_DROPPED` once the ring is full for everyone.
#[inline(always)]
#[must_use]
pub const fn dns_ring_refusal(direction: u8, backlog: u64) -> Option<u32> {
    if backlog > DNS_BACKLOG_CEILING {
        Some(DNS_METRIC_EVENTS_DROPPED)
    } else if direction == DNS_DIRECTION_QUERY && backlog > DNS_QUERY_BACKLOG_CEILING {
        Some(DNS_METRIC_QUERIES_SHED)
    } else {
        None
    }
}

/// DNS event header emitted from the tc-dns eBPF program to userspace
/// via the DNS_EVENTS RingBuf.
///
/// The actual DNS payload follows immediately after this header in the
/// RingBuf entry. Use `dns_payload_len` to determine how many payload
/// bytes are valid.
///
/// Addresses are stored as `[u32; 4]`:
/// - IPv4: `[v4_addr, 0, 0, 0]`
/// - IPv6: full 128-bit address in network order
///
/// Size: 64 bytes (aligned to 8 bytes due to `timestamp_ns`/`cgroup_id` u64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsEvent {
    pub timestamp_ns: u64,
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    /// Number of valid DNS payload bytes following this header.
    pub dns_payload_len: u16,
    /// Offset from the start of this struct to the payload (always 64).
    pub dns_payload_offset: u16,
    /// `DNS_DIRECTION_QUERY` (0) or `DNS_DIRECTION_RESPONSE` (1).
    pub direction: u8,
    /// Bit flags: `FLAG_IPV6` (0x01), `FLAG_VLAN` (0x02), `FLAG_TCP` (0x04).
    pub flags: u8,
    /// 802.1Q VLAN ID (0 = no VLAN).
    pub vlan_id: u16,
    /// Source port, host order.
    pub src_port: u16,
    /// Destination port, host order.
    pub dst_port: u16,
    /// Explicit padding so `cgroup_id` is 8-byte aligned.
    pub _padding: [u8; 4],
    /// cgroup v2 ID of the socket the skb carries (`bpf_skb_cgroup_id`).
    /// 0 = not available: an ingress packet (a response) has no socket bound
    /// yet when the classifier sees it, so only egress queries carry one.
    pub cgroup_id: u64,
}

/// Fixed-size buffer for DNS events in the RingBuf: header + raw payload.
/// Userspace extracts the DNS payload from bytes[64..64+dns_payload_len].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsEventBuf {
    pub header: DnsEvent,
    pub payload: [u8; DNS_MAX_PAYLOAD],
}

/// Small-tier DNS ring-buffer record: the same header, a shorter payload.
///
/// The kernel reserves this instead of [`DnsEventBuf`] when the captured
/// payload fits, which is the common case for queries. Userspace needs no
/// knowledge of the tier: the header is byte-identical and the reader already
/// bounds the payload by `dns_payload_len` against the record length.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsEventSmall {
    pub header: DnsEvent,
    pub payload: [u8; DNS_SMALL_PAYLOAD],
}

// SAFETY: all three types are #[repr(C)], Copy, 'static, and contain only
// primitive types. Safe for zero-copy eBPF RingBuf operations via aya.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DnsEvent {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DnsEventBuf {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DnsEventSmall {}

impl DnsEvent {
    /// Size of the DnsEvent header in bytes (payload offset).
    pub const HEADER_SIZE: u16 = 64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn test_dns_event_size() {
        assert_eq!(mem::size_of::<DnsEvent>(), 64);
    }

    #[test]
    fn test_dns_event_alignment() {
        assert_eq!(mem::align_of::<DnsEvent>(), 8);
    }

    #[test]
    fn test_dns_event_buf_size() {
        assert_eq!(mem::size_of::<DnsEventBuf>(), 64 + DNS_MAX_PAYLOAD);
        assert_eq!(mem::size_of::<DnsEventBuf>(), 576);
    }

    #[test]
    fn test_dns_event_field_offsets() {
        assert_eq!(mem::offset_of!(DnsEvent, timestamp_ns), 0);
        assert_eq!(mem::offset_of!(DnsEvent, src_addr), 8);
        assert_eq!(mem::offset_of!(DnsEvent, dst_addr), 24);
        assert_eq!(mem::offset_of!(DnsEvent, dns_payload_len), 40);
        assert_eq!(mem::offset_of!(DnsEvent, dns_payload_offset), 42);
        assert_eq!(mem::offset_of!(DnsEvent, direction), 44);
        assert_eq!(mem::offset_of!(DnsEvent, flags), 45);
        assert_eq!(mem::offset_of!(DnsEvent, vlan_id), 46);
        assert_eq!(mem::offset_of!(DnsEvent, src_port), 48);
        assert_eq!(mem::offset_of!(DnsEvent, dst_port), 50);
        assert_eq!(mem::offset_of!(DnsEvent, cgroup_id), 56);
    }

    #[test]
    fn test_dns_event_header_size_constant() {
        assert_eq!(DnsEvent::HEADER_SIZE as usize, mem::size_of::<DnsEvent>());
    }

    #[test]
    fn test_dns_direction_constants() {
        assert_eq!(DNS_DIRECTION_QUERY, 0);
        assert_eq!(DNS_DIRECTION_RESPONSE, 1);
    }

    #[test]
    fn test_dns_metric_indices() {
        assert_eq!(DNS_METRIC_PACKETS_INSPECTED, 0);
        assert_eq!(DNS_METRIC_EVENTS_EMITTED, 1);
        assert_eq!(DNS_METRIC_ERRORS, 2);
        assert_eq!(DNS_METRIC_EVENTS_DROPPED, 3);
        assert_eq!(DNS_METRIC_TOTAL_SEEN, 4);
        assert_eq!(DNS_METRIC_QUERIES_SHED, 5);
        assert_eq!(DNS_METRIC_COUNT, 6);
    }

    #[test]
    fn dns_metric_count_covers_all() {
        // DNS_METRIC_COUNT must be one past the last index
        const _: () = assert!(DNS_METRIC_QUERIES_SHED + 1 == DNS_METRIC_COUNT);
    }

    #[test]
    fn a_query_flood_leaves_room_for_responses() {
        let half = DNS_QUERY_BACKLOG_CEILING;
        assert_eq!(dns_ring_refusal(DNS_DIRECTION_QUERY, half), None);
        assert_eq!(
            dns_ring_refusal(DNS_DIRECTION_QUERY, half + 1),
            Some(DNS_METRIC_QUERIES_SHED)
        );
        // Where queries are shed, a response still goes on the ring.
        assert_eq!(dns_ring_refusal(DNS_DIRECTION_RESPONSE, half + 1), None);
        assert_eq!(
            dns_ring_refusal(DNS_DIRECTION_RESPONSE, DNS_BACKLOG_CEILING),
            None
        );
    }

    #[test]
    fn a_full_ring_refuses_both_directions_as_a_drop() {
        for direction in [DNS_DIRECTION_QUERY, DNS_DIRECTION_RESPONSE] {
            assert_eq!(
                dns_ring_refusal(direction, DNS_BACKLOG_CEILING + 1),
                Some(DNS_METRIC_EVENTS_DROPPED)
            );
        }
    }

    #[test]
    fn the_drop_line_is_the_one_every_other_ring_uses() {
        // ebpf_helpers::ringbuf::backpressure_threshold: three quarters.
        assert_eq!(DNS_BACKLOG_CEILING * 4, DNS_RING_BYTES * 3);
        const { assert!(DNS_QUERY_BACKLOG_CEILING < DNS_BACKLOG_CEILING) };
    }

    #[test]
    fn test_dns_max_payload() {
        assert_eq!(DNS_MAX_PAYLOAD, 512);
    }

    #[test]
    fn test_dns_event_small_size() {
        assert_eq!(mem::size_of::<DnsEventSmall>(), 64 + DNS_SMALL_PAYLOAD);
        assert_eq!(mem::size_of::<DnsEventSmall>(), 192);
        assert_eq!(mem::align_of::<DnsEventSmall>(), 8);
    }

    #[test]
    fn test_dns_small_tier_is_a_strict_saving() {
        const { assert!(DNS_SMALL_PAYLOAD < DNS_MAX_PAYLOAD) };
        assert!(mem::size_of::<DnsEventSmall>() < mem::size_of::<DnsEventBuf>());
    }

    #[test]
    fn test_dns_event_small_header_compatible() {
        // Userspace reads one header layout whatever the tier, so the header
        // must sit at the same offset and the payload must start where
        // `dns_payload_offset` says it does.
        assert_eq!(
            mem::offset_of!(DnsEventSmall, header),
            mem::offset_of!(DnsEventBuf, header)
        );
        assert_eq!(
            mem::offset_of!(DnsEventSmall, payload),
            mem::offset_of!(DnsEventBuf, payload)
        );
        assert_eq!(
            mem::offset_of!(DnsEventSmall, payload),
            DnsEvent::HEADER_SIZE as usize
        );
    }

    #[test]
    fn test_event_type_dns() {
        assert_eq!(EVENT_TYPE_DNS, 7);
    }
}
