/// IDS action constants - used in `IdsPatternValue.action`.
pub const IDS_ACTION_ALERT: u8 = 0; // Log event, pass packet (TC_ACT_OK)
pub const IDS_ACTION_DROP: u8 = 1; // Log event, drop packet (TC_ACT_SHOT)

/// L7 protocol detection constants - used by kernel-side payload inspection.
pub const L7_PROTO_UNKNOWN: u8 = 0;
pub const L7_PROTO_HTTP: u8 = 1;
pub const L7_PROTO_TLS: u8 = 2;
pub const L7_PROTO_SSH: u8 = 3;
pub const L7_PROTO_DNS: u8 = 4;

/// IDS sampling mode constants - used in `IdsSamplingConfig.mode`.
pub const IDS_SAMPLING_NONE: u8 = 0; // No sampling - emit all events
pub const IDS_SAMPLING_RANDOM: u8 = 1; // Random sampling via `bpf_get_prandom_u32`

// ── IDS metric indices ──────────────────────────────────────────────

/// Metric index: packets matching an IDS pattern.
pub const IDS_METRIC_MATCHED: u32 = 0;
/// Metric index: packets dropped by an `IDS_ACTION_DROP` pattern.
pub const IDS_METRIC_DROPPED: u32 = 1;
/// Metric index: errors.
pub const IDS_METRIC_ERRORS: u32 = 2;
/// Metric index: events dropped (`RingBuf` backpressure).
pub const IDS_METRIC_EVENTS_DROPPED: u32 = 3;
/// Metric index: total packets seen (unconditional, first instruction).
pub const IDS_METRIC_TOTAL_SEEN: u32 = 4;
/// Metric index: tenant resolved from the packet's cgroup id.
pub const IDS_METRIC_CGROUP_TENANT_RESOLVED: u32 = 5;
/// Metric index: classified packet attributed to the cgroup that sent it.
/// Distinct from the tenant counter above, which needs a map entry.
pub const IDS_METRIC_CGROUP_ATTRIBUTED: u32 = 6;
/// Metric index: the kernel confirmed a flow kill.
///
/// Distinct from `IDS_METRIC_DROPPED`, which counts the packets a drop rule
/// shot: this one counts the times the conntrack entry behind such a packet
/// was found and marked, which is what the kernel actually applied. The two
/// differ whenever the flow has no conntrack entry to mark, so folding them
/// into one slot would report a decision as an enforcement.
pub const IDS_METRIC_CT_KILL_CONFIRMED: u32 = 7;
/// Metric index: a packet of a connection an L7 rule refused, shot by the
/// datapath. Counted apart from `IDS_METRIC_DROPPED`, which counts the
/// packets an IDS pattern dropped, so each enforcement reads on its own.
pub const IDS_METRIC_L7_FLOW_DROPPED: u32 = 8;
/// Metric index: a packet captured whole for the rules decided on it.
pub const IDS_METRIC_PACKETS_CAPTURED: u32 = 9;
/// Metric index: a packet the capture tables asked for and the ring had no
/// room for. Counted apart from `IDS_METRIC_EVENTS_DROPPED` so a lost packet
/// is told from a lost alert.
pub const IDS_METRIC_PACKETS_LOST: u32 = 10;
/// Metric index: a captured packet longer than the record, cut at
/// `MAX_PACKET_CAPTURE` bytes.
pub const IDS_METRIC_PACKETS_TRUNCATED: u32 = 11;
/// Metric index: a packet carrying `IDS_MIRROR_COPY_MARK`, passed on without
/// being inspected. Counted so a host whose own traffic happens to carry that
/// mark, and so escapes the IDS, shows it rather than going quiet.
pub const IDS_METRIC_MIRROR_COPIES_PASSED: u32 = 12;
/// Total number of IDS metric slots (one past the last index).
pub const IDS_METRIC_COUNT: u32 = 13;

/// Entries the `IDS_CAPTURE_PORTS` table holds.
pub const IDS_CAPTURE_PORT_ENTRIES: u32 = 4096;

/// Key of the `IDS_CAPTURE_PORTS` table: a packet of this protocol with this
/// port at either end is captured whole.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdsCaptureKey {
    pub port: u16,
    pub protocol: u8,
    pub _pad: u8,
}

/// `skb->mark` of a forensics mirror copy.
///
/// The copy leaves through the mirror target's egress, and a target carrying
/// the agent's own chain, a configured interface or a veth or tap the link
/// watcher attached to, runs the IDS program on it again; so does the
/// target's veth peer when it sits in the host namespace too. A copy that
/// cannot be told from traffic matches the rule that mirrored it and is
/// cloned again: inside the target's own transmit path until the kernel's
/// recursion limit, and around the veth pair for as long as the mirror is on.
///
/// The mark is written on the copy only, and the packet's own mark is put
/// back before it goes on. A workload cannot forge it, because a packet
/// leaving its network namespace has its mark cleared on the way out; on the
/// host only `CAP_NET_ADMIN` sets one, which already holds the power to
/// detach the programs. The value differs from the trace mark, so a copy is
/// never read as a trace.
pub const IDS_MIRROR_COPY_MARK: u32 = 0x4D49_5252;

/// Whether a packet with this `skb->mark` is a forensics mirror copy rather
/// than traffic.
#[inline(always)]
#[must_use]
pub const fn is_mirror_copy(mark: u32) -> bool {
    mark == IDS_MIRROR_COPY_MARK
}

/// Kernel-side IDS sampling configuration.
/// Stored in a single-entry Array map (`IDS_SAMPLING_CONFIG`).
/// Size: 8 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdsSamplingConfig {
    /// Sampling mode: `IDS_SAMPLING_NONE` or `IDS_SAMPLING_RANDOM`.
    pub mode: u8,
    pub _padding: [u8; 3],
    /// For `IDS_SAMPLING_RANDOM`: threshold in `0..=u32::MAX`.
    /// A packet is emitted when `bpf_get_prandom_u32() <= rate_threshold`.
    /// 0 = drop all events, `u32::MAX` = emit all events.
    /// To sample at N%, set to `(N / 100.0 * u32::MAX as f64) as u32`.
    pub rate_threshold: u32,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IdsSamplingConfig {}

/// Key for the IDS_PATTERNS HashMap.
///
/// Tenant-scoped: the key is `(tenant_id, dst_port, protocol)`. `tenant_id == 0`
/// is the global/floating tenant and preserves the standalone OSS behaviour (a
/// standalone agent only ever resolves tenant 0). The kernel looks up the
/// tenant-specific entry first, then falls back to the `tenant_id == 0` entry,
/// so a per-tenant rule overrides a global one without breaking it.
/// Size: 8 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdsPatternKey {
    /// Tenant identifier (0 = global/floating, applies when no tenant entry).
    pub tenant_id: u32,
    pub dst_port: u16,
    pub protocol: u8,
    pub _padding: u8,
}

/// Value for the IDS_PATTERNS HashMap.
/// Encodes the action, severity, rule_id, and group_mask for matched packets.
/// Size: 16 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdsPatternValue {
    pub action: u8,
    pub severity: u8,
    /// `IDS_SCOPE_ALL`, or `IDS_SCOPE_WORKLOAD` for a rule that applies only
    /// to the workloads its selector names, decided through
    /// `IDS_WORKLOAD_SCOPE`.
    pub scope: u8,
    pub _padding: u8,
    pub rule_id: u32,
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
}

// SAFETY: Both types are #[repr(C)], Copy, 'static, and contain only primitive types
// with explicit padding. Safe for zero-copy eBPF map operations via aya.
/// The rule applies to every packet its key matches.
pub const IDS_SCOPE_ALL: u8 = 0;
/// The rule applies only when `IDS_WORKLOAD_SCOPE` holds an entry for the
/// workload's cgroup and the rule's id.
pub const IDS_SCOPE_WORKLOAD: u8 = 1;

/// Capacity of `IDS_WORKLOAD_SCOPE`: one entry per (cgroup, scoped rule)
/// pair that matched. A node with 512 workloads and 32 scoped rules matching
/// every one of them fills half of it.
pub const IDS_WORKLOAD_SCOPE_MAX_ENTRIES: u32 = 16384;

/// Capacity of `WORKLOAD_LINKS`: one entry per workload link the agent has
/// attached to, which is one per container network namespace.
pub const WORKLOAD_LINK_MAX_ENTRIES: u32 = 4096;

/// Key for the `IDS_WORKLOAD_SCOPE` HashMap: a scoped rule applies to the
/// workload in `cgroup_id` when this key is present. The value is a single
/// byte nothing reads; presence is the answer.
///
/// Keyed on the cgroup rather than on an interface group, so the number of
/// scopes is bounded by the map's capacity and not by the width of a mask.
/// Size: 16 bytes (aligned to 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdsWorkloadScopeKey {
    /// cgroup v2 id of the workload.
    pub cgroup_id: u64,
    /// Rule id as carried in `IdsPatternValue::rule_id`.
    pub rule_id: u32,
    pub _padding: u32,
}

/// Capacity of `L7_DENIED_FLOWS`. Each refused connection takes two entries,
/// one per direction, so 32768 entries hold 16384 refused connections at
/// once; past that the least recently used entry goes first.
pub const L7_DENIED_FLOWS_MAX_ENTRIES: u32 = 32768;

/// How long a refused connection stays refused once an L7 rule denied it,
/// in nanoseconds (ten minutes). A connection still sending past this is
/// judged again on its next captured request. Only this expiry lifts a
/// refusal: a SYN on the same addresses and ports is refused with the rest,
/// since nothing the datapath sees proves the refused connection is closed
/// at the server.
pub const L7_DENIED_FLOW_TTL_NS: u64 = 600 * 1_000_000_000;

/// Key of `L7_DENIED_FLOWS`: one direction of a TCP connection, as the
/// packet carries it. Addresses use the layout of `PacketEvent`: an IPv4
/// address in the first word, host byte order, the other three zero.
/// Size: 40 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct L7FlowKey {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    /// `1` for IPv6, `0` for IPv4, so an IPv4 address never collides with
    /// the IPv6 address whose first word it equals.
    pub ipv6: u8,
    pub _padding: [u8; 3],
}

impl L7FlowKey {
    /// The key of the opposite direction of the same connection.
    pub const fn reversed(&self) -> Self {
        Self {
            src_addr: self.dst_addr,
            dst_addr: self.src_addr,
            src_port: self.dst_port,
            dst_port: self.src_port,
            ipv6: self.ipv6,
            _padding: [0; 3],
        }
    }
}

/// Value of `L7_DENIED_FLOWS`: until when the connection is refused, on the
/// kernel's boot clock (`bpf_ktime_get_boot_ns`), and which rule refused it.
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L7FlowVerdict {
    pub expires_boot_ns: u64,
    /// Stable hash of the L7 rule id, for a reader of the map.
    pub rule_hash: u32,
    pub _padding: u32,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for L7FlowKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for L7FlowVerdict {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IdsPatternKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IdsCaptureKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IdsPatternValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for IdsWorkloadScopeKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn l7_flow_key_and_verdict_have_the_layout_the_kernel_reads() {
        assert_eq!(mem::size_of::<L7FlowKey>(), 40);
        assert_eq!(mem::offset_of!(L7FlowKey, src_port), 32);
        assert_eq!(mem::offset_of!(L7FlowKey, ipv6), 36);
        assert_eq!(mem::size_of::<L7FlowVerdict>(), 16);
    }

    #[test]
    fn a_reversed_key_is_the_other_direction_and_reverses_back() {
        let key = L7FlowKey {
            src_addr: [0x0a00_0001, 0, 0, 0],
            dst_addr: [0x0a00_0002, 0, 0, 0],
            src_port: 40000,
            dst_port: 8888,
            ipv6: 0,
            _padding: [0; 3],
        };
        let back = key.reversed();
        assert_eq!(back.src_addr, key.dst_addr);
        assert_eq!(back.dst_port, key.src_port);
        assert_eq!(back.reversed(), key);
    }

    #[test]
    fn a_capture_key_is_one_word() {
        assert_eq!(mem::size_of::<IdsCaptureKey>(), 4);
        assert_eq!(mem::offset_of!(IdsCaptureKey, protocol), 2);
    }

    #[test]
    fn test_ids_pattern_key_size() {
        assert_eq!(mem::size_of::<IdsPatternKey>(), 8);
    }

    #[test]
    fn test_ids_pattern_key_alignment() {
        assert_eq!(mem::align_of::<IdsPatternKey>(), 4);
    }

    #[test]
    fn test_ids_pattern_key_field_offsets() {
        assert_eq!(mem::offset_of!(IdsPatternKey, tenant_id), 0);
        assert_eq!(mem::offset_of!(IdsPatternKey, dst_port), 4);
        assert_eq!(mem::offset_of!(IdsPatternKey, protocol), 6);
    }

    #[test]
    fn test_ids_pattern_value_size() {
        assert_eq!(mem::size_of::<IdsPatternValue>(), 16);
    }

    #[test]
    fn test_ids_pattern_value_alignment() {
        assert_eq!(mem::align_of::<IdsPatternValue>(), 4);
    }

    #[test]
    fn test_ids_pattern_value_field_offsets() {
        assert_eq!(mem::offset_of!(IdsPatternValue, action), 0);
        assert_eq!(mem::offset_of!(IdsPatternValue, severity), 1);
        assert_eq!(mem::offset_of!(IdsPatternValue, scope), 2);
        assert_eq!(mem::offset_of!(IdsPatternValue, rule_id), 4);
        assert_eq!(mem::offset_of!(IdsPatternValue, group_mask), 8);
        assert_eq!(mem::offset_of!(IdsPatternValue, tenant_id), 12);
    }

    #[test]
    fn test_ids_workload_scope_key_layout() {
        assert_eq!(mem::size_of::<IdsWorkloadScopeKey>(), 16);
        assert_eq!(mem::align_of::<IdsWorkloadScopeKey>(), 8);
        assert_eq!(mem::offset_of!(IdsWorkloadScopeKey, cgroup_id), 0);
        assert_eq!(mem::offset_of!(IdsWorkloadScopeKey, rule_id), 8);
    }

    #[test]
    fn test_ids_scope_constants() {
        assert_eq!(IDS_SCOPE_ALL, 0);
        assert_eq!(IDS_SCOPE_WORKLOAD, 1);
    }

    #[test]
    fn mirror_copy_is_told_from_traffic_and_from_a_trace() {
        assert!(is_mirror_copy(IDS_MIRROR_COPY_MARK));
        // An unmarked packet, and a packet whose mark was cleared leaving a
        // workload's namespace, is traffic.
        assert!(!is_mirror_copy(0));
        assert!(!is_mirror_copy(crate::trace::TC_TRACE_MARK));
        assert_ne!(IDS_MIRROR_COPY_MARK, crate::trace::TC_TRACE_MARK);
    }

    #[test]
    fn a_passed_mirror_copy_has_a_slot_of_its_own() {
        // The last slot, inside the array the kernel sizes from the count.
        assert_eq!(IDS_METRIC_MIRROR_COPIES_PASSED, IDS_METRIC_COUNT - 1);
        for other in [
            IDS_METRIC_MATCHED,
            IDS_METRIC_DROPPED,
            IDS_METRIC_ERRORS,
            IDS_METRIC_EVENTS_DROPPED,
            IDS_METRIC_TOTAL_SEEN,
            IDS_METRIC_CGROUP_TENANT_RESOLVED,
            IDS_METRIC_CGROUP_ATTRIBUTED,
            IDS_METRIC_CT_KILL_CONFIRMED,
            IDS_METRIC_L7_FLOW_DROPPED,
            IDS_METRIC_PACKETS_CAPTURED,
            IDS_METRIC_PACKETS_LOST,
            IDS_METRIC_PACKETS_TRUNCATED,
        ] {
            assert_ne!(IDS_METRIC_MIRROR_COPIES_PASSED, other);
        }
    }

    #[test]
    fn test_ids_action_constants() {
        assert_eq!(IDS_ACTION_ALERT, 0);
        assert_eq!(IDS_ACTION_DROP, 1);
    }

    #[test]
    fn test_ids_sampling_config_size() {
        assert_eq!(mem::size_of::<IdsSamplingConfig>(), 8);
    }

    #[test]
    fn test_ids_sampling_config_alignment() {
        assert_eq!(mem::align_of::<IdsSamplingConfig>(), 4);
    }

    #[test]
    fn test_ids_sampling_constants() {
        assert_eq!(IDS_SAMPLING_NONE, 0);
        assert_eq!(IDS_SAMPLING_RANDOM, 1);
    }

    #[test]
    fn test_l7_proto_constants() {
        assert_eq!(L7_PROTO_UNKNOWN, 0);
        assert_eq!(L7_PROTO_HTTP, 1);
        assert_eq!(L7_PROTO_TLS, 2);
        assert_eq!(L7_PROTO_SSH, 3);
        assert_eq!(L7_PROTO_DNS, 4);
    }
}
