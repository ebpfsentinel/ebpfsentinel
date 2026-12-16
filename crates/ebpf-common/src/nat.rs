//! NAT shared types for kernel (eBPF) and userspace.
//!
//! Used by: tc-nat-ingress (DNAT), tc-nat-egress (SNAT/masquerade),
//! and userspace configuration.

/// Maximum NAT rules per direction.
pub const MAX_NAT_RULES: u32 = 256;

// ── NAT type constants ──────────────────────────────────────────────

pub const NAT_TYPE_NONE: u8 = 0;
pub const NAT_TYPE_SNAT: u8 = 1;
pub const NAT_TYPE_DNAT: u8 = 2;
pub const NAT_TYPE_MASQUERADE: u8 = 3;
pub const NAT_TYPE_REDIRECT: u8 = 4;
pub const NAT_TYPE_ONETOONE: u8 = 5;
pub const NAT_TYPE_NPTV6: u8 = 6;

/// Maximum NPTv6 (RFC 6296) prefix translation rules.
pub const MAX_NPTV6_RULES: u32 = 64;

// ── NAT metric indices ──────────────────────────────────────────────

pub const NAT_METRIC_SNAT_APPLIED: u32 = 0;
pub const NAT_METRIC_DNAT_APPLIED: u32 = 1;
pub const NAT_METRIC_MASQ_APPLIED: u32 = 2;
/// Metric index: a translated flow landed on the reply tuple another flow
/// already held, so the older flow's replies are no longer translated back.
/// Only destination translation still does this, when two rules send one
/// client port to the same server port; source translation claims its reply
/// tuple and drops the flow instead (`NAT_METRIC_PORT_EXHAUSTED`).
pub const NAT_METRIC_PORT_ALLOC_FAIL: u32 = 3;
pub const NAT_METRIC_ERRORS: u32 = 4;
/// Metric index: total packets seen (unconditional, first instruction).
pub const NAT_METRIC_TOTAL_SEEN: u32 = 5;
/// Metric index: NPTv6 prefix translations applied.
pub const NAT_METRIC_NPTV6_TRANSLATED: u32 = 6;
/// Metric index: hairpin NAT (NAT reflection) applied.
pub const NAT_METRIC_HAIRPIN_APPLIED: u32 = 7;
/// Metric index: a reply of a translated flow translated back, so the peer
/// sees the address and port it spoke to.
pub const NAT_METRIC_REVERSE_APPLIED: u32 = 8;
/// Metric index: a translated flow whose reply tuple could not be recorded,
/// so its replies leave untranslated.
pub const NAT_METRIC_REVERSE_UNTRACKED: u32 = 9;
/// Packets steered to an IPsec `xfrmi` device via `skb_set_xfrm_info`.
pub const NAT_METRIC_XFRM_STEERED: u32 = 10;
/// Packets wrapped with FOU/GUE encapsulation via `skb_set_fou_encap`.
pub const NAT_METRIC_FOU_ENCAP: u32 = 11;
/// Metric index: a packet dropped because a write into it failed after the
/// decision to translate it, so it would have left half translated.
pub const NAT_METRIC_REWRITE_DROPPED: u32 = 12;
/// Metric index: a packet of a rule that steers it into an IPsec `xfrmi`
/// device, dropped because `skb_set_xfrm_info` failed: it would otherwise
/// have left in clear on the plain route.
pub const NAT_METRIC_XFRM_FAILED: u32 = 13;
/// Metric index: a new flow dropped because every source port it could be
/// given was held by another flow, through source translation or hairpin.
/// Taking one over would send the other flow's replies to this one.
pub const NAT_METRIC_PORT_EXHAUSTED: u32 = 14;
/// Metric index: a packet of a rule that wraps it in FOU or GUE, dropped
/// because `skb_set_fou_encap` failed: it would otherwise have left bare,
/// outside the tunnel the rule names.
pub const NAT_METRIC_FOU_FAILED: u32 = 15;
pub const NAT_METRIC_COUNT: u32 = 16;

// ── NAT match flags ─────────────────────────────────────────────────

pub const NAT_MATCH_SRC_IP: u8 = 0x01;
pub const NAT_MATCH_DST_IP: u8 = 0x02;
pub const NAT_MATCH_DST_PORT: u8 = 0x04;
pub const NAT_MATCH_PROTO: u8 = 0x08;
/// Match only packets arriving through a specific IPsec `xfrmi`
/// device (identified by `NatRuleEntry.xfrm_if_id`).
pub const NAT_MATCH_XFRM: u8 = 0x10;

// ── NAT rule entry - 44 bytes ───────────────────────────────────────

/// NAT rule stored in Array maps, scanned linearly.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatRuleEntry {
    /// Source IP to match (pre-masked).
    pub match_src_ip: u32,
    /// Source IP mask.
    pub match_src_mask: u32,
    /// Destination IP to match (pre-masked).
    pub match_dst_ip: u32,
    /// Destination IP mask.
    pub match_dst_mask: u32,
    /// Destination port range start.
    pub match_dst_port_start: u16,
    /// Destination port range end.
    pub match_dst_port_end: u16,
    /// IP protocol (6=TCP, 17=UDP, 0=any).
    pub match_protocol: u8,
    /// Bitmask of active NAT_MATCH_* flags.
    pub match_flags: u8,
    /// NAT type (NAT_TYPE_*).
    pub nat_type: u8,
    pub _pad: u8,
    /// Translated address.
    pub nat_addr: u32,
    /// Translated port range start.
    pub nat_port_start: u16,
    /// Translated port range end.
    pub nat_port_end: u16,
    /// Interface index for masquerade.
    pub nat_interface: u32,
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
    /// IPsec `xfrm` interface id for steering matched egress traffic
    /// through a specific `xfrmi` device. 0 = disabled.
    pub xfrm_if_id: u32,
    /// IPsec `xfrm` link index. 0 = unconstrained.
    pub xfrm_link: i32,
    /// FOU/GUE source UDP port (network byte order). 0 = disabled.
    pub fou_sport: u16,
    /// FOU/GUE destination UDP port (network byte order). 0 = disabled.
    pub fou_dport: u16,
    /// FOU/GUE encap type: 0 = FOU, 1 = GUE. Only used when
    /// `fou_dport != 0`.
    pub fou_type: u8,
    pub _pad2: [u8; 3],
}

/// Maximum NAT rules per direction (IPv6).
pub const MAX_NAT_RULES_V6: u32 = 128;

// ── NAT rule entry (IPv6) - 100 bytes ──────────────────────────────

/// NAT rule for IPv6 traffic, stored in Array maps and scanned linearly.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatRuleEntryV6 {
    /// Source IPv6 address to match (pre-masked).
    pub match_src_addr: [u32; 4],
    /// Source IPv6 address mask.
    pub match_src_mask: [u32; 4],
    /// Destination IPv6 address to match (pre-masked).
    pub match_dst_addr: [u32; 4],
    /// Destination IPv6 address mask.
    pub match_dst_mask: [u32; 4],
    /// Destination port range start.
    pub match_dst_port_start: u16,
    /// Destination port range end.
    pub match_dst_port_end: u16,
    /// IP protocol (6=TCP, 17=UDP, 58=ICMPv6, 0=any).
    pub match_protocol: u8,
    /// Bitmask of active NAT_MATCH_* flags.
    pub match_flags: u8,
    /// NAT type (NAT_TYPE_*).
    pub nat_type: u8,
    pub _pad: u8,
    /// Translated IPv6 address.
    pub nat_addr: [u32; 4],
    /// Translated port range start.
    pub nat_port_start: u16,
    /// Translated port range end.
    pub nat_port_end: u16,
    /// Interface index for masquerade.
    pub nat_interface: u32,
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
    /// IPsec `xfrm` interface id. 0 = disabled.
    pub xfrm_if_id: u32,
    /// IPsec `xfrm` link index. 0 = unconstrained.
    pub xfrm_link: i32,
    /// FOU/GUE source UDP port. 0 = disabled.
    pub fou_sport: u16,
    /// FOU/GUE destination UDP port. 0 = disabled.
    pub fou_dport: u16,
    /// FOU/GUE encap type: 0 = FOU, 1 = GUE.
    pub fou_type: u8,
    pub _pad2: [u8; 3],
}

// ── NPTv6 rule entry - 40 bytes ─────────────────────────────────────

/// NPTv6 rule entry - stateless IPv6 prefix translation (RFC 6296).
/// Bidirectional: egress rewrites src (internal->external),
/// ingress rewrites dst (external->internal).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NptV6RuleEntry {
    /// Internal (site-local) prefix, host byte order.
    pub internal_prefix: [u32; 4],
    /// External (provider) prefix, host byte order.
    pub external_prefix: [u32; 4],
    /// Prefix length in bits: 16, 32, 48 or 64.
    pub prefix_len: u8,
    /// 1 = enabled, 0 = disabled.
    pub enabled: u8,
    /// Pre-computed RFC 6296 checksum adjustment.
    pub adjustment: u16,
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
}

// ── Hairpin NAT (NAT reflection) ─────────────────────────────────────

/// Hairpin NAT configuration. 16 bytes, 4-byte aligned.
///
/// When a client on the internal subnet accesses the external (public) IP of
/// the firewall for a service that is DNAT'd back to the same subnet, hairpin
/// NAT rewrites the source to the firewall's internal IP so the reply goes
/// through the firewall instead of being routed directly (which would be
/// dropped as asymmetric).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HairpinConfig {
    /// Internal subnet address (host byte order, pre-masked).
    pub internal_subnet: u32,
    /// Internal subnet mask (host byte order).
    pub internal_mask: u32,
    /// Firewall's internal IP for SNAT (host byte order).
    pub hairpin_snat_ip: u32,
    /// 1 = enabled, 0 = disabled.
    pub enabled: u8,
    pub _pad: [u8; 3],
}

/// Hairpin reverse-mapping value. 12 bytes.
///
/// Stored in the hairpin conntrack table so that return traffic from the
/// internal server can be un-SNATed (restore original client src) and
/// un-DNATed (restore the external address and port the client spoke to)
/// before forwarding back to the client.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HairpinCtValue {
    /// Original source IP before hairpin SNAT.
    pub orig_src_ip: u32,
    /// Original destination IP before DNAT (external IP).
    pub orig_dst_ip: u32,
    /// Original source port.
    pub orig_src_port: u16,
    /// Original destination port before DNAT. A rule that changes the port
    /// leaves the server answering from the translated one, and the client
    /// only accepts a reply from the port it sent to.
    pub orig_dst_port: u16,
}

/// Maximum hairpin conntrack entries.
pub const MAX_HAIRPIN_CT: u32 = 16_384;

// ── Pod impls ────────────────────────────────────────────────────────

/// Reply tuple of a translated IPv4 flow, exactly as the reply appears on
/// the wire. 16 bytes.
///
/// Direction matters: the key is the reply's own source and destination,
/// never a normalized pair, so a packet of the forward leg can never hit an
/// entry written for the reply leg of another flow.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatReverseKeyV4 {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

/// What a reply's translated side is restored to. 8 bytes.
///
/// For a DNAT or redirect flow it is the address and port the client sent
/// to, written back into the reply's source; for an SNAT flow it is the
/// original source, written back into the reply's destination.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatReverseValueV4 {
    pub addr: u32,
    pub port: u16,
    pub _pad: u16,
}

/// IPv6 variant of [`NatReverseKeyV4`]. 40 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatReverseKeyV6 {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

/// IPv6 variant of [`NatReverseValueV4`]. 20 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatReverseValueV6 {
    pub addr: [u32; 4],
    pub port: u16,
    pub _pad: u16,
}

/// Capacity of each reverse translation table: one entry per live
/// translated flow, evicted least recently used.
pub const MAX_NAT_REVERSE_ENTRIES: u32 = 65_536;

/// Candidate source ports a source-translated flow tries before it is
/// dropped.
pub const SNAT_PORT_PROBES: u32 = 16;

/// Where a rule with no port range moves a flow whose own port is held:
/// above the default Linux ephemeral range (32768-60999), so a moved flow
/// does not land on a port the host's own sockets pick for the same
/// address. Nothing reads `ip_local_port_range`: a host that widens it past
/// 61000 can still collide, as can a rule whose range overlaps it.
pub const SNAT_SPILL_FLOOR: u32 = 61_000;

/// Spread a source address (an IPv6 one folded to 32 bits) and port over the
/// candidate ports, so one flow meets the same candidates on every packet and
/// two sources rarely start on the same one.
#[inline(always)]
#[must_use]
pub const fn snat_port_spread(addr: u32, port: u16) -> u32 {
    addr.wrapping_mul(2_654_435_761) ^ (port as u32).wrapping_mul(2_246_822_519)
}

/// Candidate `i` of a source-translated flow. With a range, the candidates
/// walk the range from the point `spread` picks, so the first is the port
/// the flow was always given. Without one, the first is the flow's own port,
/// which a rule without a range keeps whenever it can, and the others sit
/// above `SNAT_SPILL_FLOOR`.
#[inline(always)]
#[must_use]
pub const fn snat_candidate_port(i: u32, spread: u32, own_port: u16, start: u16, end: u16) -> u16 {
    if start != 0 && end >= start {
        let size = (end - start) as u32 + 1;
        start + (spread.wrapping_add(i) % size) as u16
    } else if i == 0 {
        own_port
    } else {
        (SNAT_SPILL_FLOOR + spread.wrapping_add(i) % (65_536 - SNAT_SPILL_FLOOR)) as u16
    }
}

/// Rule decisions each translation program keeps, least recently used out.
pub const NAT_DECISION_ENTRIES: u32 = 16_384;

/// Fewest rules for which a program looks its decision up before scanning:
/// below it, walking the rules costs less than the lookup and its update.
pub const NAT_DECISION_MIN_RULES: u32 = 8;

/// A decision recording that no rule matched.
pub const NAT_DECISION_NONE: u32 = u32::MAX;

/// What an IPv4 rule is matched on: a packet carrying the same values meets
/// the same first rule while the rule set stays the same. The source port is
/// left out because no rule names it. 24 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatDecisionKeyV4 {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub iface_groups: u32,
    pub tenant_id: u32,
    /// The xfrm interface the packet came through; 0 on the source side,
    /// where no rule matches on it.
    pub xfrm_if_id: u32,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: u8,
}

/// IPv6 variant of [`NatDecisionKeyV4`]. 48 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatDecisionKeyV6 {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub iface_groups: u32,
    pub tenant_id: u32,
    pub xfrm_if_id: u32,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: u8,
}

/// The first rule a key met, under the rule set generation it was met in.
/// Userspace moves the generation on before and after it rewrites a rule
/// table, so a decision taken under any other one is taken again. 8 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatDecision {
    pub generation: u32,
    /// Index of the rule, or [`NAT_DECISION_NONE`].
    pub rule: u32,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatRuleEntry {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatRuleEntryV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NptV6RuleEntry {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HairpinConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HairpinCtValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatReverseKeyV4 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatReverseValueV4 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatReverseKeyV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for NatReverseValueV6 {}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn nat_rule_entry_size() {
        assert_eq!(mem::size_of::<NatRuleEntry>(), 60);
    }

    #[test]
    fn nat_rule_entry_alignment() {
        assert_eq!(mem::align_of::<NatRuleEntry>(), 4);
    }

    #[test]
    fn nat_rule_entry_field_offsets() {
        assert_eq!(mem::offset_of!(NatRuleEntry, match_src_ip), 0);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_src_mask), 4);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_dst_ip), 8);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_dst_mask), 12);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_dst_port_start), 16);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_dst_port_end), 18);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_protocol), 20);
        assert_eq!(mem::offset_of!(NatRuleEntry, match_flags), 21);
        assert_eq!(mem::offset_of!(NatRuleEntry, nat_type), 22);
        assert_eq!(mem::offset_of!(NatRuleEntry, nat_addr), 24);
        assert_eq!(mem::offset_of!(NatRuleEntry, nat_port_start), 28);
        assert_eq!(mem::offset_of!(NatRuleEntry, nat_port_end), 30);
        assert_eq!(mem::offset_of!(NatRuleEntry, nat_interface), 32);
        assert_eq!(mem::offset_of!(NatRuleEntry, group_mask), 36);
        assert_eq!(mem::offset_of!(NatRuleEntry, tenant_id), 40);
    }

    #[test]
    fn nat_rule_entry_v6_size() {
        assert_eq!(mem::size_of::<NatRuleEntryV6>(), 120);
    }

    #[test]
    fn nat_rule_entry_v6_alignment() {
        assert_eq!(mem::align_of::<NatRuleEntryV6>(), 4);
    }

    #[test]
    fn nat_rule_entry_v6_field_offsets() {
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_src_addr), 0);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_src_mask), 16);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_dst_addr), 32);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_dst_mask), 48);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_dst_port_start), 64);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_dst_port_end), 66);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_protocol), 68);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, match_flags), 69);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, nat_type), 70);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, nat_addr), 72);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, nat_port_start), 88);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, nat_port_end), 90);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, nat_interface), 92);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, group_mask), 96);
        assert_eq!(mem::offset_of!(NatRuleEntryV6, tenant_id), 100);
    }

    #[test]
    fn nptv6_rule_entry_size() {
        assert_eq!(mem::size_of::<NptV6RuleEntry>(), 44);
    }

    #[test]
    fn nptv6_rule_entry_alignment() {
        assert_eq!(mem::align_of::<NptV6RuleEntry>(), 4);
    }

    #[test]
    fn nptv6_rule_entry_field_offsets() {
        assert_eq!(mem::offset_of!(NptV6RuleEntry, internal_prefix), 0);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, external_prefix), 16);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, prefix_len), 32);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, enabled), 33);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, adjustment), 34);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, group_mask), 36);
        assert_eq!(mem::offset_of!(NptV6RuleEntry, tenant_id), 40);
    }

    #[test]
    fn nat_type_constants_distinct() {
        let types = [
            NAT_TYPE_NONE,
            NAT_TYPE_SNAT,
            NAT_TYPE_DNAT,
            NAT_TYPE_MASQUERADE,
            NAT_TYPE_REDIRECT,
            NAT_TYPE_ONETOONE,
            NAT_TYPE_NPTV6,
        ];
        for (i, &a) in types.iter().enumerate() {
            for &b in &types[i + 1..] {
                assert_ne!(a, b, "NAT types {a} and {b} collide");
            }
        }
    }

    #[test]
    fn hairpin_config_size() {
        assert_eq!(mem::size_of::<HairpinConfig>(), 16);
    }

    #[test]
    fn hairpin_config_alignment() {
        assert_eq!(mem::align_of::<HairpinConfig>(), 4);
    }

    #[test]
    fn hairpin_config_field_offsets() {
        assert_eq!(mem::offset_of!(HairpinConfig, internal_subnet), 0);
        assert_eq!(mem::offset_of!(HairpinConfig, internal_mask), 4);
        assert_eq!(mem::offset_of!(HairpinConfig, hairpin_snat_ip), 8);
        assert_eq!(mem::offset_of!(HairpinConfig, enabled), 12);
        assert_eq!(mem::offset_of!(HairpinConfig, _pad), 13);
    }

    #[test]
    fn hairpin_ct_value_size() {
        assert_eq!(mem::size_of::<HairpinCtValue>(), 12);
    }

    #[test]
    fn hairpin_ct_value_alignment() {
        assert_eq!(mem::align_of::<HairpinCtValue>(), 4);
    }

    #[test]
    fn hairpin_ct_value_field_offsets() {
        assert_eq!(mem::offset_of!(HairpinCtValue, orig_src_ip), 0);
        assert_eq!(mem::offset_of!(HairpinCtValue, orig_dst_ip), 4);
        assert_eq!(mem::offset_of!(HairpinCtValue, orig_src_port), 8);
        assert_eq!(mem::offset_of!(HairpinCtValue, orig_dst_port), 10);
    }

    #[test]
    fn nat_reverse_v4_layout() {
        assert_eq!(mem::size_of::<NatReverseKeyV4>(), 16);
        assert_eq!(mem::align_of::<NatReverseKeyV4>(), 4);
        assert_eq!(mem::offset_of!(NatReverseKeyV4, src_ip), 0);
        assert_eq!(mem::offset_of!(NatReverseKeyV4, dst_ip), 4);
        assert_eq!(mem::offset_of!(NatReverseKeyV4, src_port), 8);
        assert_eq!(mem::offset_of!(NatReverseKeyV4, dst_port), 10);
        assert_eq!(mem::offset_of!(NatReverseKeyV4, protocol), 12);
        assert_eq!(mem::size_of::<NatReverseValueV4>(), 8);
        assert_eq!(mem::offset_of!(NatReverseValueV4, addr), 0);
        assert_eq!(mem::offset_of!(NatReverseValueV4, port), 4);
    }

    #[test]
    fn nat_reverse_v6_layout() {
        assert_eq!(mem::size_of::<NatReverseKeyV6>(), 40);
        assert_eq!(mem::align_of::<NatReverseKeyV6>(), 4);
        assert_eq!(mem::offset_of!(NatReverseKeyV6, src_addr), 0);
        assert_eq!(mem::offset_of!(NatReverseKeyV6, dst_addr), 16);
        assert_eq!(mem::offset_of!(NatReverseKeyV6, src_port), 32);
        assert_eq!(mem::offset_of!(NatReverseKeyV6, dst_port), 34);
        assert_eq!(mem::offset_of!(NatReverseKeyV6, protocol), 36);
        assert_eq!(mem::size_of::<NatReverseValueV6>(), 20);
        assert_eq!(mem::offset_of!(NatReverseValueV6, addr), 0);
        assert_eq!(mem::offset_of!(NatReverseValueV6, port), 16);
    }

    #[test]
    fn decision_layouts_match_the_programs() {
        assert_eq!(mem::size_of::<NatDecisionKeyV4>(), 24);
        assert_eq!(mem::size_of::<NatDecisionKeyV6>(), 48);
        assert_eq!(mem::size_of::<NatDecision>(), 8);
        assert_eq!(mem::offset_of!(NatDecisionKeyV4, dst_port), 20);
        assert_eq!(mem::offset_of!(NatDecisionKeyV6, dst_port), 44);
    }

    #[test]
    fn a_ranged_flow_starts_on_its_hashed_port_and_never_leaves_the_range() {
        let spread = snat_port_spread(0x0A00_0005, 40_000);
        // The first candidate is the port the hash always gave this source.
        assert_eq!(
            snat_candidate_port(0, spread, 40_000, 20_000, 20_099),
            20_000 + (spread % 100) as u16
        );
        let mut seen = [false; 100];
        for i in 0..SNAT_PORT_PROBES {
            let port = snat_candidate_port(i, spread, 40_000, 20_000, 20_099);
            assert!(
                (20_000..=20_099).contains(&port),
                "{port} outside the range"
            );
            let slot = usize::from(port - 20_000);
            assert!(!seen[slot], "candidate {i} repeats port {port}");
            seen[slot] = true;
        }
    }

    #[test]
    fn a_range_smaller_than_the_probe_count_stays_inside_it() {
        let spread = snat_port_spread(7, 1);
        for i in 0..SNAT_PORT_PROBES {
            let port = snat_candidate_port(i, spread, 1, 5_000, 5_002);
            assert!((5_000..=5_002).contains(&port));
        }
        // A one-port range offers that port alone.
        for i in 0..SNAT_PORT_PROBES {
            assert_eq!(snat_candidate_port(i, spread, 1, 65_535, 65_535), 65_535);
        }
    }

    #[test]
    fn a_flow_without_a_range_keeps_its_port_first_then_spills_above_the_ephemeral_range() {
        let spread = snat_port_spread(0xC0A8_0102, 33_000);
        assert_eq!(snat_candidate_port(0, spread, 33_000, 0, 0), 33_000);
        for i in 1..SNAT_PORT_PROBES {
            let port = snat_candidate_port(i, spread, 33_000, 0, 0);
            assert!(
                u32::from(port) >= SNAT_SPILL_FLOOR,
                "{port} below the spill floor"
            );
        }
        // An inverted range is no range.
        assert_eq!(snat_candidate_port(0, spread, 33_000, 9, 3), 33_000);
    }

    #[test]
    fn the_spread_tells_sources_apart_and_is_stable() {
        assert_eq!(snat_port_spread(1, 2), snat_port_spread(1, 2));
        assert_ne!(snat_port_spread(1, 2), snat_port_spread(1, 3));
        assert_ne!(snat_port_spread(1, 2), snat_port_spread(2, 2));
    }

    #[test]
    fn nat_metric_indices_are_distinct_and_inside_the_map() {
        let indices = [
            NAT_METRIC_SNAT_APPLIED,
            NAT_METRIC_DNAT_APPLIED,
            NAT_METRIC_MASQ_APPLIED,
            NAT_METRIC_PORT_ALLOC_FAIL,
            NAT_METRIC_ERRORS,
            NAT_METRIC_TOTAL_SEEN,
            NAT_METRIC_NPTV6_TRANSLATED,
            NAT_METRIC_HAIRPIN_APPLIED,
            NAT_METRIC_REVERSE_APPLIED,
            NAT_METRIC_REVERSE_UNTRACKED,
            NAT_METRIC_XFRM_STEERED,
            NAT_METRIC_FOU_ENCAP,
            NAT_METRIC_REWRITE_DROPPED,
            NAT_METRIC_XFRM_FAILED,
            NAT_METRIC_PORT_EXHAUSTED,
            NAT_METRIC_FOU_FAILED,
        ];
        assert_eq!(indices.len(), NAT_METRIC_COUNT as usize);
        for (i, &a) in indices.iter().enumerate() {
            assert!(a < NAT_METRIC_COUNT, "metric {a} past the map");
            for &b in &indices[i + 1..] {
                assert_ne!(a, b, "NAT metrics {a} and {b} share a slot");
            }
        }
    }

    #[test]
    fn nat_match_flags_distinct() {
        let flags = [
            NAT_MATCH_SRC_IP,
            NAT_MATCH_DST_IP,
            NAT_MATCH_DST_PORT,
            NAT_MATCH_PROTO,
        ];
        for (i, &a) in flags.iter().enumerate() {
            for &b in &flags[i + 1..] {
                assert_eq!(a & b, 0, "flags 0x{a:02x} and 0x{b:02x} overlap");
            }
        }
    }
}
