/// Firewall action constants - used in `FirewallRuleEntry.action`
pub const ACTION_PASS: u8 = 0;
pub const ACTION_DROP: u8 = 1;
pub const ACTION_LOG: u8 = 2;
/// Reject: drop the packet and send TCP RST (for TCP) or ICMP Unreachable (for UDP).
pub const ACTION_REJECT: u8 = 3;

/// Maximum number of firewall rules per address family (V4 / V6).
///
/// Uses the `bpf_loop` helper, present on every kernel the agent supports, so the
/// XDP firewall can iterate over this many rules without hitting verifier
/// complexity limits.
pub const MAX_FIREWALL_RULES: u32 = 4096;

/// Each rule array holds two banks of [`MAX_FIREWALL_RULES`] entries. The
/// datapath reads one, a reload writes the other, and one write of the
/// generation word moves every reader from the old set to the new one, so no
/// packet is ever judged against half of each.
pub const FIREWALL_RULE_BANKS: u32 = 2;

/// Slots of the per-rule connection counter: one per array slot of either
/// family, so an IPv4 rule and an IPv6 rule never share a counter, and a
/// reload, which writes the other bank, starts its rules on counters of
/// their own rather than inheriting what the old rule at that index held.
pub const RULE_STATE_SLOTS: u32 = 2 * FIREWALL_RULE_BANKS * MAX_FIREWALL_RULES;

/// The per-rule connection counter slot of the rule at `index` in the bank
/// starting at `base`, for the IPv4 array or the IPv6 one.
#[must_use]
pub const fn rule_state_slot(v6: bool, base: u32, index: u32) -> u32 {
    let family = if v6 {
        FIREWALL_RULE_BANKS * MAX_FIREWALL_RULES
    } else {
        0
    };
    family + base + index
}

/// Fast-path entries of one bank that carry a hit counter of their own. An
/// entry past this many is enforced all the same and counted nowhere.
pub const FAST_HIT_SLOTS_PER_BANK: u32 = MAX_FIREWALL_RULES;

/// The hit index a fast-path entry carries when it has no counter.
pub const FAST_HIT_NONE: u16 = u16::MAX;

/// Slots of the per-rule hit counter: the array slots of both families, as
/// for the connection counter, then one region per family and bank for the
/// fast-path entries. A reload counts its rules in the other bank, so a
/// packet judged by the old set during the swap is never added to a rule of
/// the new one, and the two families flip their banks apart, so neither ever
/// counts into the other's region.
pub const RULE_HIT_SLOTS: u32 =
    RULE_STATE_SLOTS + 2 * FIREWALL_RULE_BANKS * FAST_HIT_SLOTS_PER_BANK;

/// The hit counter slot of the fast-path entry carrying `hit` in `bank` of
/// the IPv4 set or the IPv6 one, or `None` for an entry with no counter.
#[must_use]
pub const fn fast_hit_slot(v6: bool, bank: u32, hit: u16) -> Option<u32> {
    if hit == FAST_HIT_NONE || hit as u32 >= FAST_HIT_SLOTS_PER_BANK || bank >= FIREWALL_RULE_BANKS
    {
        return None;
    }
    let region = v6 as u32 * FIREWALL_RULE_BANKS + bank;
    Some(RULE_STATE_SLOTS + region * FAST_HIT_SLOTS_PER_BANK + hit as u32)
}

/// Whether a per-rule counter slot belongs to the bank starting at `base`, of
/// either family.
#[must_use]
pub const fn rule_state_slot_in_bank(slot: u32, base: u32) -> bool {
    let within = slot % (FIREWALL_RULE_BANKS * MAX_FIREWALL_RULES);
    within >= base && within < base + MAX_FIREWALL_RULES
}

/// Bit of the generation word naming the bank the datapath reads.
const RULE_BANK_BIT: u32 = 1 << 31;

/// The generation word a reload publishes: the bank to read and how many
/// array rules it holds, in one `u32` so a reader never pairs the count of
/// one set with the entries of another.
#[must_use]
pub const fn rule_generation(bank: u32, count: u32) -> u32 {
    if bank & 1 == 1 {
        RULE_BANK_BIT | (count & !RULE_BANK_BIT)
    } else {
        count & !RULE_BANK_BIT
    }
}

/// The bank a generation word names, 0 or 1.
#[must_use]
pub const fn generation_bank(generation: u32) -> u32 {
    generation >> 31
}

/// How many array rules the bank of a generation word holds.
#[must_use]
pub const fn generation_count(generation: u32) -> u32 {
    generation & !RULE_BANK_BIT
}

/// The first array slot of a bank.
#[must_use]
pub const fn bank_base(bank: u32) -> u32 {
    (bank & 1) * MAX_FIREWALL_RULES
}

/// Default policy constants for `FIREWALL_DEFAULT_POLICY` map.
pub const DEFAULT_POLICY_PASS: u8 = 0;
pub const DEFAULT_POLICY_DROP: u8 = 1;

// ── Firewall metric indices (FIREWALL_METRICS PerCpuArray) ──────

/// Metric index: packets passed by firewall rules.
pub const FIREWALL_METRIC_PASSED: u32 = 0;
/// Metric index: packets dropped by firewall rules.
pub const FIREWALL_METRIC_DROPPED: u32 = 1;
/// Metric index: processing errors.
pub const FIREWALL_METRIC_ERRORS: u32 = 2;
/// Metric index: events dropped (ring buffer full).
pub const FIREWALL_METRIC_EVENTS_DROPPED: u32 = 3;
/// Metric index: total packets seen.
pub const FIREWALL_METRIC_TOTAL_SEEN: u32 = 4;
/// Metric index: packets rejected (TCP RST / ICMP Unreachable sent).
pub const FIREWALL_METRIC_REJECTED: u32 = 5;
/// Metric index: packets dropped because they exceeded the interface MTU.
pub const FIREWALL_METRIC_MTU_EXCEEDED: u32 = 6;
/// Metric index: reject responses suppressed by the per-source rate limit
/// (dropped silently instead of forging a TCP RST / ICMP reply, to bound the
/// program's use as a spoofed-source reflection vector).
pub const FIREWALL_METRIC_REJECT_THROTTLED: u32 = 7;
/// Metric index: frames larger than one buffer whose headers lay past the
/// first fragment and were pulled into it so the rules could read them.
pub const FIREWALL_METRIC_FRAGS_PULLED: u32 = 8;
/// Metric index: reject responses suppressed because the host-wide reply
/// budget was spent, whatever the source: a flood from many forged sources
/// is answered up to the budget and dropped silently past it.
pub const FIREWALL_METRIC_REJECT_GLOBAL_THROTTLED: u32 = 9;
/// Metric index: rejected packets dropped without a reply because none is
/// owed to them: an ICMP error, a RST, a frame to or from a group address,
/// or a packet whose IP source or destination is not a single host.
pub const FIREWALL_METRIC_REJECT_UNANSWERABLE: u32 = 10;
/// Total number of firewall metric slots.
pub const FIREWALL_METRIC_COUNT: u32 = 11;

// ── Per-packet context (shared between xdp-firewall and xdp-firewall-reject) ──

/// Per-packet context stored in a `PerCpuArray` map to keep addresses and
/// metadata off the 512-byte BPF stack. Populated once per packet by
/// `xdp-firewall`, consumed by `xdp-firewall` (events, actions) and
/// `xdp-firewall-reject` (TCP RST / ICMP Unreachable forging via tail call).
/// Shared between programs via BPF filesystem pinning.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketCtx {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    /// Raw IPv6 source bytes (network order) for LPM trie lookup.
    /// Unused in the IPv4 path.
    pub src_bytes_v6: [u8; 16],
    /// Raw IPv6 destination bytes (network order) for LPM trie lookup.
    /// Unused in the IPv4 path.
    pub dst_bytes_v6: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub flags: u8,
    pub vlan_id: u16,
    /// Byte offset of L3 header from start of packet (for reject).
    pub l3_offset: u16,
    /// Byte offset of L4 header from start of packet (for reject).
    pub l4_offset: u16,
    /// Where the packet sits in its datagram: `frag::FRAG_NONE`,
    /// `FRAG_FIRST` or `FRAG_LATER`.
    pub frag: u8,
    pub _pad: u8,
    /// The identification its fragments share; zero when not a fragment.
    pub frag_id: u32,
}

/// Maximum LPM Trie entries per map (4 maps: src/dst × v4/v6).
///
/// A single country (e.g. CN ≈ 8 000 CIDRs, US ≈ 70 000) may require tens
/// of thousands of entries. 131 072 accommodates multi-country GeoIP blocking.
pub const MAX_LPM_RULES: u32 = 131_072;

/// Match-flag bitmask: which fields of a rule are active (non-wildcard).
pub const MATCH_SRC_IP: u8 = 0x01;
pub const MATCH_DST_IP: u8 = 0x02;
pub const MATCH_SRC_PORT: u8 = 0x04;
pub const MATCH_DST_PORT: u8 = 0x08;
pub const MATCH_PROTO: u8 = 0x10;
/// Match on conntrack state (ct_state_mask field).
pub const MATCH_CT_STATE: u8 = 0x20;
/// Match source IP against an IP set (src_set_id field).
pub const MATCH_SRC_SET: u8 = 0x40;
/// Match destination IP against an IP set (dst_set_id field).
pub const MATCH_DST_SET: u8 = 0x80;

// ── Extended match flags (match_flags2) ─────────────────────────────

/// Match TCP flags (tcp_flags_match/tcp_flags_mask fields).
pub const MATCH2_TCP_FLAGS: u8 = 0x01;
/// Match ICMP type (icmp_type field).
pub const MATCH2_ICMP_TYPE: u8 = 0x02;
/// Match ICMP code (icmp_code field).
pub const MATCH2_ICMP_CODE: u8 = 0x04;
/// Negate source IP match (match if CIDR does NOT match).
pub const MATCH2_NEGATE_SRC: u8 = 0x08;
/// Negate destination IP match (match if CIDR does NOT match).
pub const MATCH2_NEGATE_DST: u8 = 0x10;
/// Match DSCP value (dscp_match field).
pub const MATCH2_DSCP: u8 = 0x20;
/// Match source MAC address (src_mac field).
pub const MATCH2_SRC_MAC: u8 = 0x40;
/// Match destination MAC address (dst_mac field).
pub const MATCH2_DST_MAC: u8 = 0x80;

/// Wildcard value for ICMP type/code: skip comparison.
pub const ICMP_WILDCARD: u8 = 0xFF;

/// `dscp_mark` value meaning "leave the DSCP as it arrived".
pub const DSCP_MARK_NONE: u8 = 0xFF;

/// Wildcard value for a VLAN filter: match tagged and untagged alike.
///
/// 802.1Q leaves VID 0 meaning "no VLAN, priority only", which the parsers
/// report as `vlan_id == 0` exactly as they do for an untagged frame. So 0 is
/// a real, matchable value and cannot double as "any" - a rule asking for
/// VLAN 0 wants untagged traffic and nothing else. Outside the 12-bit VID
/// space, `0xFFFF` can never come off the wire, which is what makes it usable
/// as the wildcard.
pub const VLAN_ANY: u16 = 0xFFFF;

// ── Conntrack state match bitmask (for ct_state_mask field) ─────────

/// Bitmask: match packets in NEW state.
pub const CT_MATCH_NEW: u8 = 0x01;
/// Bitmask: match packets in ESTABLISHED state.
pub const CT_MATCH_ESTABLISHED: u8 = 0x02;
/// Bitmask: match packets in RELATED state.
pub const CT_MATCH_RELATED: u8 = 0x04;
/// Bitmask: match packets in INVALID state.
pub const CT_MATCH_INVALID: u8 = 0x08;

// ── IP/Port set types ───────────────────────────────────────────────

/// Maximum sources the firewall refuses at once for their connection rate,
/// either family; past it the least recently seen refusal is the one
/// dropped.
pub const MAX_OVERLOAD_ENTRIES: u32 = 65_536;

/// Maximum prefixes, every set together, of each family's set trie.
pub const MAX_IPSET_PREFIXES: u32 = 65_536;

/// Bits of a set trie key ahead of the address: the set id, big-endian, which
/// every lookup and every entry matches in full.
pub const IPSET_ID_BITS: u32 = 16;

/// The data of an IPv4 set trie key: the set id, then the address in network
/// order, so a prefix of the address is a prefix of the key.
#[inline(always)]
pub fn ipset_key_v4(set_id: u8, addr: [u8; 4]) -> [u8; 6] {
    [0, set_id, addr[0], addr[1], addr[2], addr[3]]
}

/// The data of an IPv6 set trie key, laid out as [`ipset_key_v4`].
#[inline(always)]
pub fn ipset_key_v6(set_id: u8, addr: [u8; 16]) -> [u8; 18] {
    let mut key = [0u8; 18];
    key[1] = set_id;
    let mut i = 0;
    while i < 16 {
        key[2 + i] = addr[i];
        i += 1;
    }
    key
}

// ── HashMap fast-path key types ─────────────────────────────────────

/// Maximum entries in the 5-tuple exact-match HashMap.
pub const MAX_FW_HASH_5TUPLE: u32 = 65_536;
/// Destination ports of one protocol in the port table.
pub const PORT_TABLE_PORTS: u32 = 65_536;
/// Protocols the port table holds a slot per port for: TCP and UDP. A rule on
/// one port of another protocol is scanned with the array rules.
pub const PORT_TABLE_PROTOCOLS: u32 = 2;
/// Slots of the port table: one per address family, bank, protocol and
/// destination port.
pub const PORT_TABLE_ENTRIES: u32 =
    2 * FIREWALL_RULE_BANKS * PORT_TABLE_PROTOCOLS * PORT_TABLE_PORTS;

/// Slots of one bank of one family.
pub const PORT_TABLE_BANK_SLOTS: u32 = PORT_TABLE_PROTOCOLS * PORT_TABLE_PORTS;

/// The first slot of `bank` of the IPv4 set or the IPv6 one.
#[inline(always)]
#[must_use]
pub const fn port_table_bank_start(v6: bool, bank: u32) -> u32 {
    (v6 as u32 * FIREWALL_RULE_BANKS + (bank & 1)) * PORT_TABLE_BANK_SLOTS
}

/// The port table slot of `protocol` and `dst_port` in `bank` of the IPv4
/// set or the IPv6 one, or `None` for a protocol the table does not hold.
///
/// The table is an array rather than a hash: a lookup is an index computed
/// from the packet, with no key to hash and no bucket to walk, and every one
/// of the 65 536 ports of both protocols has its slot in both banks of both
/// families, so a reload never runs out of room while the old bank is still
/// enforced, and the two families, which flip their banks apart, never share
/// a slot.
#[inline(always)]
#[must_use]
pub const fn port_table_index(v6: bool, bank: u32, protocol: u8, dst_port: u16) -> Option<u32> {
    let class = match protocol {
        6 => 0,
        17 => 1,
        _ => return None,
    };
    Some(port_table_bank_start(v6, bank) + class * PORT_TABLE_PORTS + dst_port as u32)
}

/// Key for 5-tuple exact-match firewall HashMap lookup (O(1) fast path).
///
/// Rules that specify exact (proto, src_ip, dst_ip, src_port, dst_port)
/// with no wildcards, ranges, or extended match flags are inserted here.
///
/// Size: 16 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FwHashKey5Tuple {
    /// Source IPv4 address (host byte order).
    pub src_ip: u32,
    /// Destination IPv4 address (host byte order).
    pub dst_ip: u32,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// IP protocol (6=TCP, 17=UDP).
    pub protocol: u8,
    /// Bank of the rule set this entry belongs to, as named by the
    /// generation word: a reload inserts the new bank's keys before it
    /// publishes them and removes the old bank's after.
    pub bank: u8,
    pub _pad: [u8; 2],
}

/// Value of the fast paths: the five-tuple hash and the port table.
///
/// Size: 4 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FwHashValue {
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
    /// `1` on an entry the agent wrote. A port table slot nothing was written
    /// to reads `0` here, and the datapath passes over it.
    pub set: u8,
    /// Index of the entry's hit counter within its bank's fast-path region
    /// (see [`fast_hit_slot`]), or [`FAST_HIT_NONE`].
    pub hit: u16,
}

/// Array-based IPv4 firewall rule entry (64 bytes).
///
/// Stored in the `FIREWALL_RULES` `Array` map, indexed 0..count.
/// Each field that is a wildcard has its corresponding `MATCH_*` flag unset
/// in `match_flags`, so the XDP program skips that comparison.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallRuleEntry {
    /// Source IPv4 address pre-masked (host byte order). 0 if wildcard.
    pub src_ip: u32,
    /// CIDR mask for source (e.g. `0xFFFF_FF00` for /24, 0 for wildcard).
    pub src_mask: u32,
    /// Destination IPv4 address pre-masked (host byte order). 0 if wildcard.
    pub dst_ip: u32,
    /// CIDR mask for destination.
    pub dst_mask: u32,
    /// Source port range start (0 if wildcard).
    pub src_port_start: u16,
    /// Source port range end.
    pub src_port_end: u16,
    /// Destination port range start (0 if wildcard).
    pub dst_port_start: u16,
    /// Destination port range end.
    pub dst_port_end: u16,
    /// IP protocol number (6=TCP, 17=UDP, 0=any).
    pub protocol: u8,
    /// Bitmask of active `MATCH_*` flags.
    pub match_flags: u8,
    /// 802.1Q VLAN ID filter: `VLAN_ANY` = any, 0 = untagged only, 1-4094 = exact.
    pub vlan_id: u16,
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
    /// Bitmask of allowed conntrack states (CT_MATCH_*). 0 = ignore state.
    pub ct_state_mask: u8,
    /// IP set ID for source matching (used with MATCH_SRC_SET).
    pub src_set_id: u8,
    /// IP set ID for destination matching (used with MATCH_DST_SET).
    pub dst_set_id: u8,
    // ── Extended fields ─────────────────────────────────────────────
    /// TCP flags that must be SET for a match (e.g. SYN=0x02).
    pub tcp_flags_match: u8,
    /// Which TCP flag bits to inspect (e.g. SYN+ACK mask=0x12).
    pub tcp_flags_mask: u8,
    /// ICMP type to match (0xFF = wildcard).
    pub icmp_type: u8,
    /// ICMP code to match (0xFF = wildcard).
    pub icmp_code: u8,
    /// Extended match flags (`MATCH2_*` constants).
    pub match_flags2: u8,
    /// DSCP value to match (0-63, 0xFF = wildcard). Used with `MATCH2_DSCP`.
    pub dscp_match: u8,
    /// Maximum states allowed for this rule (0 = unlimited).
    pub max_states: u16,
    /// Source MAC address for L2 matching (all zeros = wildcard).
    pub src_mac: [u8; 6],
    /// Destination MAC address for L2 matching (all zeros = wildcard).
    pub dst_mac: [u8; 6],
    /// DSCP value to mark on matched packets (0xFF = no marking).
    pub dscp_mark: u8,
    /// Unused, kept zero so the fields after it keep their offsets.
    pub _reserved: [u8; 3],
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
}

/// Array-based IPv6 firewall rule entry (112 bytes).
///
/// Same semantics as [`FirewallRuleEntry`] but with 128-bit addresses
/// stored as `[u32; 4]` in network byte order.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallRuleEntryV6 {
    /// Source IPv6 address pre-masked, as `[u32; 4]` in network byte order.
    pub src_addr: [u32; 4],
    /// Source CIDR mask as `[u32; 4]`.
    pub src_mask: [u32; 4],
    /// Destination IPv6 address pre-masked, as `[u32; 4]` in network byte order.
    pub dst_addr: [u32; 4],
    /// Destination CIDR mask as `[u32; 4]`.
    pub dst_mask: [u32; 4],
    /// Source port range start (0 if wildcard).
    pub src_port_start: u16,
    /// Source port range end.
    pub src_port_end: u16,
    /// Destination port range start (0 if wildcard).
    pub dst_port_start: u16,
    /// Destination port range end.
    pub dst_port_end: u16,
    /// IP protocol number (6=TCP, 17=UDP, 0=any).
    pub protocol: u8,
    /// Bitmask of active `MATCH_*` flags.
    pub match_flags: u8,
    /// 802.1Q VLAN ID filter: `VLAN_ANY` = any, 0 = untagged only, 1-4094 = exact.
    pub vlan_id: u16,
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
    /// Bitmask of allowed conntrack states (CT_MATCH_*). 0 = ignore state.
    pub ct_state_mask: u8,
    /// IP set ID for source matching (used with MATCH_SRC_SET).
    pub src_set_id: u8,
    /// IP set ID for destination matching (used with MATCH_DST_SET).
    pub dst_set_id: u8,
    // ── Extended fields ─────────────────────────────────────────────
    /// TCP flags that must be SET for a match (e.g. SYN=0x02).
    pub tcp_flags_match: u8,
    /// Which TCP flag bits to inspect (e.g. SYN+ACK mask=0x12).
    pub tcp_flags_mask: u8,
    /// ICMP type to match (0xFF = wildcard).
    pub icmp_type: u8,
    /// ICMP code to match (0xFF = wildcard).
    pub icmp_code: u8,
    /// Extended match flags (`MATCH2_*` constants).
    pub match_flags2: u8,
    /// DSCP value to match (0-63, 0xFF = wildcard). Used with `MATCH2_DSCP`.
    pub dscp_match: u8,
    /// Maximum states allowed for this rule (0 = unlimited).
    pub max_states: u16,
    /// Source MAC address for L2 matching (all zeros = wildcard).
    pub src_mac: [u8; 6],
    /// Destination MAC address for L2 matching (all zeros = wildcard).
    pub dst_mac: [u8; 6],
    /// DSCP value to mark on matched packets (0xFF = no marking).
    pub dscp_mark: u8,
    /// Unused, kept zero so the fields after it keep their offsets.
    pub _reserved: [u8; 3],
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
}

/// Value stored in firewall LPM Trie maps (12 bytes, 4-aligned).
///
/// Used as the value type in `FW_LPM_SRC_V4`, `FW_LPM_DST_V4`,
/// `FW_LPM_SRC_V6`, `FW_LPM_DST_V6` maps.
///
/// A timed block (an IPS blacklist entry, a manual response) carries its
/// deadline, so the datapath stops honouring it at its time whether or not
/// the agent is still running to take it out; the program deletes an entry
/// it finds past its deadline. The prefix length is carried because a
/// lookup answers with the value alone, and deleting needs the exact key.
///
/// The deadline is two 32-bit halves rather than one `u64`: a trie keyed on
/// four bytes refuses a value aligned on eight.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpmValue {
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
    /// Prefix length of the key this value is stored under (0-128).
    pub prefix_len: u8,
    /// Padding to 4 bytes.
    pub _padding: [u8; 2],
    /// Low half of the `bpf_ktime_get_boot_ns()` instant from which the entry
    /// no longer applies; both halves zero ([`LPM_NO_DEADLINE`]) for an entry
    /// that holds until removed.
    pub expires_at_lo: u32,
    /// High half of the same instant.
    pub expires_at_hi: u32,
}

/// `LpmValue::expires_at_ns` of an entry that holds until it is removed.
pub const LPM_NO_DEADLINE: u64 = 0;

impl LpmValue {
    /// A value for a key of `prefix_len` bits, honoured until
    /// `expires_at_ns` ([`LPM_NO_DEADLINE`] for good).
    #[inline(always)]
    pub fn new(action: u8, prefix_len: u8, expires_at_ns: u64) -> Self {
        Self {
            action,
            prefix_len,
            _padding: [0; 2],
            expires_at_lo: expires_at_ns as u32,
            expires_at_hi: (expires_at_ns >> 32) as u32,
        }
    }

    /// The boot-time instant from which the entry no longer applies, or
    /// [`LPM_NO_DEADLINE`].
    #[inline(always)]
    pub fn expires_at_ns(&self) -> u64 {
        (u64::from(self.expires_at_hi) << 32) | u64::from(self.expires_at_lo)
    }

    /// Whether the entry no longer applies at `now_ns` (boot-time
    /// nanoseconds, the clock of `bpf_ktime_get_boot_ns()`).
    #[inline(always)]
    pub fn expired_at(&self, now_ns: u64) -> bool {
        let deadline = self.expires_at_ns();
        deadline != LPM_NO_DEADLINE && now_ns >= deadline
    }
}

/// IPv4 CIDR rule for LPM Trie-based firewall lookup.
///
/// Used in the port trait to pass CIDR-only rules from domain to adapter.
/// The adapter converts these to `Key<[u8; 4]>` + `LpmValue` for the eBPF map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallLpmEntryV4 {
    /// CIDR prefix length (0-32).
    pub prefix_len: u32,
    /// IPv4 address in network byte order, pre-masked to prefix.
    pub addr: [u8; 4],
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
}

/// IPv6 CIDR rule for LPM Trie-based firewall lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallLpmEntryV6 {
    /// CIDR prefix length (0-128).
    pub prefix_len: u32,
    /// IPv6 address in network byte order, pre-masked to prefix.
    pub addr: [u8; 16],
    /// Action: `ACTION_PASS`, `ACTION_DROP`, `ACTION_LOG`, or `ACTION_REJECT`.
    pub action: u8,
}

// SAFETY: All types are #[repr(C)], Copy, 'static, and contain only primitive types
// with explicit padding. Safe for zero-copy eBPF map operations via aya.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FirewallRuleEntry {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FirewallRuleEntryV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LpmValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FwHashKey5Tuple {}
#[cfg(feature = "userspace")]
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FwHashValue {}

// ── FW_EMPTY_FEATURES: what userspace has loaded nothing into ──────

// A bit set in `FW_EMPTY_FEATURES` means the tables behind that feature hold
// no entry, so the datapath reaches the same verdict without looking them up.
//
// The sense is inverted on purpose: zero means nothing has been published, so
// an unwritten map, or an object loaded by a userspace that never heard of
// this map, reads 0 and every lookup still happens. A stale value can only be
// slower, never wrong.

/// The two v4 LPM tries (source and destination) hold no prefix.
pub const FW_EMPTY_LPM_V4: u32 = 1 << 0;
/// The two v6 LPM tries (source and destination) hold no prefix.
pub const FW_EMPTY_LPM_V6: u32 = 1 << 1;
/// The 5-tuple exact-match fast path holds no rule.
pub const FW_EMPTY_HASH_5TUPLE: u32 = 1 << 2;
/// The destination-port fast path holds no rule.
pub const FW_EMPTY_HASH_PORT: u32 = 1 << 3;
/// No interface is assigned to a zone, so the default policy needs no zone.
pub const FW_EMPTY_ZONES: u32 = 1 << 4;
/// No tenant is mapped by VLAN, interface or subnet, so every packet is tenant 0.
pub const FW_EMPTY_TENANTS: u32 = 1 << 5;
/// No interface carries a group bitmask, so every packet matches group 0.
pub const FW_EMPTY_IFACE_GROUPS: u32 = 1 << 6;
/// Neither per-source connection limit is configured, so nothing writes the
/// overload set and probing it can only miss.
pub const FW_EMPTY_SRC_LIMITS: u32 = 1 << 7;
/// The v4 country-tier LPM trie holds no prefix, so the rate limiter reaches
/// its generic path without looking a tier up.
///
/// Read by `xdp-ratelimit`, which shares this array by pin: the tenant sources
/// and the interface groups are one kernel object across the two programs, so
/// the same bitmask answers for both and a second array would be a second
/// thing to keep in step.
pub const FW_EMPTY_RL_TIERS_V4: u32 = 1 << 8;
/// The v6 country-tier LPM trie holds no prefix.
pub const FW_EMPTY_RL_TIERS_V6: u32 = 1 << 9;
/// No amplification vector port is armed, so the rate limiter's per-packet
/// UDP source-port probe can only miss.
pub const FW_EMPTY_AMP_PORTS: u32 = 1 << 10;
/// `IDS_PATTERNS` holds no rule, so the classifier's destination-port lookup
/// can only miss.
///
/// Read by `tc-ids`, which shares this array by pin like the rate limiter
/// does: the tenant sources and the interface groups it resolves through are
/// the same kernel objects the firewall reads, so one bitmask answers for all
/// three programs.
pub const FW_EMPTY_IDS_PATTERNS: u32 = 1 << 11;
/// `IDS_SRC_PATTERNS` holds no rule, so the reply-leg lookup can only miss.
pub const FW_EMPTY_IDS_SRC_PATTERNS: u32 = 1 << 12;
/// No L7 service port is configured, so the two-ended port probe that decides
/// whether to capture a payload can only miss.
pub const FW_EMPTY_L7_PORTS: u32 = 1 << 13;
/// The active v4 threat-intelligence address table holds no indicator, so
/// the hash lookup the classifier runs on both addresses of every packet can
/// only miss.
pub const FW_EMPTY_THREAT_IOCS_V4: u32 = 1 << 14;
/// The active v6 threat-intelligence address table holds no indicator.
pub const FW_EMPTY_THREAT_IOCS_V6: u32 = 1 << 15;
/// `QOS_CLASSIFIERS` holds no rule, so the shaper's classification ladder can
/// only miss. It is the widest lookup in the chain: the ladder walks a rule
/// shape at a time from the exact five-tuple down to the catch-all, and it
/// walks it twice, once scoped to the packet's VLAN and once for the rules
/// naming none, so an unmarked packet costs sixteen hash lookups and a marked
/// one thirty, every one of them against an empty table. Nothing below the
/// match in that program fires either, so the gate also saves the
/// interface-group read and the tenant resolution behind it.
pub const FW_EMPTY_QOS_CLASSIFIERS: u32 = 1 << 16;
/// The active v4 threat-intelligence range trie holds no prefix, so the
/// longest-prefix lookup behind a missed address can only miss.
pub const FW_EMPTY_THREAT_NETS_V4: u32 = 1 << 17;
/// The active v6 threat-intelligence range trie holds no prefix.
pub const FW_EMPTY_THREAT_NETS_V6: u32 = 1 << 18;
/// No protocol is captured whole for the IDS, so the protocol table read
/// every packet would make can only miss.
pub const FW_EMPTY_IDS_CAPTURE_PROTOS: u32 = 1 << 19;
/// `IDS_CAPTURE_PORTS` holds no port, so the two-ended port probe can only
/// miss.
pub const FW_EMPTY_IDS_CAPTURE_PORTS: u32 = 1 << 20;

// ── Shadow rules ───────────────────────────────────────────────────

// A shadow rule is read by the datapath after the verdict is taken and never
// changes it. It sits in arrays of its own, so no live scan ever walks one,
// and what it would have done is counted per rule against what the packet
// actually got.

/// Shadow rules per address family.
pub const MAX_SHADOW_RULES: u32 = 64;
/// Counter slots: the v4 shadow rules first, the v6 ones after them.
pub const SHADOW_STAT_SLOTS: u32 = MAX_SHADOW_RULES * 2;
/// Flows remembered so a flow is counted once rather than once per packet.
/// Least recently used, so a flow evicted and seen again counts twice: the
/// flow figure is a floor on a busy node, never an overcount of distinct
/// traffic in a quiet one.
pub const MAX_SHADOW_FLOWS: u32 = 16_384;
/// Flows kept as the sample of what a shadow rule would have changed.
pub const MAX_SHADOW_SAMPLE: u32 = 256;
/// Index of the v4 count in `FW_SHADOW_COUNT`.
pub const SHADOW_FAMILY_V4: u32 = 0;
/// Index of the v6 count in `FW_SHADOW_COUNT`.
pub const SHADOW_FAMILY_V6: u32 = 1;
/// The packet passed, or a shadow rule would have let it pass.
pub const SHADOW_VERDICT_ALLOW: u8 = 0;
/// The packet was dropped or rejected, or a shadow rule would have done so.
pub const SHADOW_VERDICT_DENY: u8 = 1;

/// What one shadow rule matched, summed per CPU.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShadowRuleStats {
    /// Packets the rule matched.
    pub packets: u64,
    /// Flows the rule matched, counted on first sight.
    pub flows: u64,
    /// Matched packets whose live verdict differs from the rule's.
    pub changed_packets: u64,
    /// Flows entered into the sample, which holds changed flows only.
    pub changed_flows: u64,
}

/// What the shadow scan needs that `PacketCtx` does not carry, written by the
/// packet path for the entry point to read once the verdict is known.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShadowMeta {
    /// Non-zero while the packet in hand still has to be settled.
    pub armed: u8,
    pub ct_state: u8,
    pub tcp_flags: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub dscp: u8,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub _pad: [u8; 2],
    pub iface_groups: u32,
    pub tenant_id: u32,
    /// The verdict in hand while the shadow rules are read. It travels
    /// through here rather than in a register so the verifier reads the
    /// shadow scan once, not once per verdict the packet path can reach.
    pub verdict: u32,
}

/// One flow as one shadow rule saw it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShadowFlowKey {
    /// Counter slot of the rule (`MAX_SHADOW_RULES` and up for v6).
    pub slot: u16,
    pub protocol: u8,
    pub _pad: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// Host-order words; only the first is used for v4.
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
}

/// A flow the shadow rule would have decided otherwise.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShadowSample {
    /// Boot-clock nanoseconds of the first packet sampled.
    pub first_seen_ns: u64,
    /// Boot-clock nanoseconds of the latest one.
    pub last_seen_ns: u64,
    /// Packets of the flow seen since it entered the sample.
    pub packets: u64,
    /// What the packet actually got (`SHADOW_VERDICT_*`).
    pub live_verdict: u8,
    pub _pad: [u8; 7],
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ShadowRuleStats {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ShadowFlowKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ShadowSample {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn shadow_types_keep_their_kernel_sizes() {
        assert_eq!(mem::size_of::<ShadowRuleStats>(), 32);
        assert_eq!(mem::size_of::<ShadowMeta>(), 32);
        assert_eq!(mem::size_of::<ShadowFlowKey>(), 40);
        assert_eq!(mem::size_of::<ShadowSample>(), 32);
    }

    #[test]
    fn fast_path_hits_sit_past_the_array_slots_one_region_per_family_and_bank() {
        assert_eq!(fast_hit_slot(false, 0, 0), Some(RULE_STATE_SLOTS));
        assert_eq!(
            fast_hit_slot(false, 1, 7),
            Some(RULE_STATE_SLOTS + FAST_HIT_SLOTS_PER_BANK + 7)
        );
        assert_eq!(
            fast_hit_slot(true, 0, 0),
            Some(RULE_STATE_SLOTS + 2 * FAST_HIT_SLOTS_PER_BANK)
        );
        assert_eq!(fast_hit_slot(true, 1, 4095), Some(RULE_HIT_SLOTS - 1));
        assert_eq!(fast_hit_slot(false, 0, FAST_HIT_NONE), None);
        assert_eq!(fast_hit_slot(false, 0, 4096), None);
        assert_eq!(fast_hit_slot(true, 2, 0), None);
    }

    // ── FirewallRuleEntry (V4) ──────────────────────────────────────

    #[test]
    fn test_firewall_rule_entry_size() {
        assert_eq!(mem::size_of::<FirewallRuleEntry>(), 64);
    }

    #[test]
    fn test_firewall_rule_entry_alignment() {
        assert_eq!(mem::align_of::<FirewallRuleEntry>(), 4);
    }

    #[test]
    fn test_firewall_rule_entry_field_offsets() {
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_ip), 0);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_mask), 4);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_ip), 8);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_mask), 12);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_port_start), 16);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_port_end), 18);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_port_start), 20);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_port_end), 22);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, protocol), 24);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, match_flags), 25);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, vlan_id), 26);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, action), 28);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, ct_state_mask), 29);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_set_id), 30);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_set_id), 31);
        // Extended fields
        assert_eq!(mem::offset_of!(FirewallRuleEntry, tcp_flags_match), 32);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, tcp_flags_mask), 33);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, icmp_type), 34);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, icmp_code), 35);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, match_flags2), 36);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dscp_match), 37);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, max_states), 38);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, src_mac), 40);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dst_mac), 46);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, dscp_mark), 52);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, _reserved), 53);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, group_mask), 56);
        assert_eq!(mem::offset_of!(FirewallRuleEntry, tenant_id), 60);
    }

    // ── FirewallRuleEntryV6 ─────────────────────────────────────────

    #[test]
    fn test_firewall_rule_entry_v6_size() {
        assert_eq!(mem::size_of::<FirewallRuleEntryV6>(), 112);
    }

    #[test]
    fn test_firewall_rule_entry_v6_alignment() {
        assert_eq!(mem::align_of::<FirewallRuleEntryV6>(), 4);
    }

    #[test]
    fn test_firewall_rule_entry_v6_field_offsets() {
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_addr), 0);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_mask), 16);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_addr), 32);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_mask), 48);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_port_start), 64);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_port_end), 66);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_port_start), 68);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_port_end), 70);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, protocol), 72);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, match_flags), 73);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, vlan_id), 74);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, action), 76);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, ct_state_mask), 77);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_set_id), 78);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_set_id), 79);
        // Extended fields
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, tcp_flags_match), 80);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, tcp_flags_mask), 81);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, icmp_type), 82);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, icmp_code), 83);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, match_flags2), 84);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dscp_match), 85);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, max_states), 86);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, src_mac), 88);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dst_mac), 94);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, dscp_mark), 100);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, _reserved), 101);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, group_mask), 104);
        assert_eq!(mem::offset_of!(FirewallRuleEntryV6, tenant_id), 108);
    }

    // ── LpmValue ─────────────────────────────────────────────────────

    #[test]
    fn test_lpm_value_size() {
        assert_eq!(mem::size_of::<LpmValue>(), 12);
    }

    #[test]
    fn test_lpm_value_alignment() {
        // A trie keyed on four bytes refuses a value aligned on more.
        assert_eq!(mem::align_of::<LpmValue>(), 4);
    }

    #[test]
    fn test_lpm_value_field_offsets() {
        assert_eq!(mem::offset_of!(LpmValue, action), 0);
        assert_eq!(mem::offset_of!(LpmValue, prefix_len), 1);
        assert_eq!(mem::offset_of!(LpmValue, _padding), 2);
        assert_eq!(mem::offset_of!(LpmValue, expires_at_lo), 4);
        assert_eq!(mem::offset_of!(LpmValue, expires_at_hi), 8);
    }

    fn lpm_value_until(expires_at_ns: u64) -> LpmValue {
        LpmValue::new(ACTION_DROP, 32, expires_at_ns)
    }

    #[test]
    fn an_lpm_deadline_survives_its_two_halves() {
        for deadline in [0, 1, u64::from(u32::MAX), u64::from(u32::MAX) + 1, u64::MAX] {
            assert_eq!(lpm_value_until(deadline).expires_at_ns(), deadline);
        }
    }

    #[test]
    fn an_lpm_entry_without_a_deadline_never_expires() {
        assert!(!lpm_value_until(LPM_NO_DEADLINE).expired_at(u64::MAX));
    }

    #[test]
    fn an_lpm_entry_expires_at_its_deadline_and_not_before() {
        let value = lpm_value_until(5_000);
        assert!(!value.expired_at(4_999));
        assert!(value.expired_at(5_000));
        assert!(value.expired_at(5_001));
    }

    // ── Constants ───────────────────────────────────────────────────

    #[test]
    fn test_action_constants() {
        assert_eq!(ACTION_PASS, 0);
        assert_eq!(ACTION_DROP, 1);
        assert_eq!(ACTION_LOG, 2);
        assert_eq!(ACTION_REJECT, 3);
    }

    #[test]
    fn test_firewall_metric_constants() {
        assert_eq!(FIREWALL_METRIC_PASSED, 0);
        assert_eq!(FIREWALL_METRIC_DROPPED, 1);
        assert_eq!(FIREWALL_METRIC_ERRORS, 2);
        assert_eq!(FIREWALL_METRIC_EVENTS_DROPPED, 3);
        assert_eq!(FIREWALL_METRIC_TOTAL_SEEN, 4);
        assert_eq!(FIREWALL_METRIC_REJECTED, 5);
        assert_eq!(FIREWALL_METRIC_MTU_EXCEEDED, 6);
        assert_eq!(FIREWALL_METRIC_REJECT_THROTTLED, 7);
        assert_eq!(FIREWALL_METRIC_FRAGS_PULLED, 8);
        assert_eq!(FIREWALL_METRIC_REJECT_GLOBAL_THROTTLED, 9);
        assert_eq!(FIREWALL_METRIC_REJECT_UNANSWERABLE, 10);
        assert_eq!(FIREWALL_METRIC_COUNT, 11);
    }

    #[test]
    fn test_default_policy_constants() {
        assert_eq!(DEFAULT_POLICY_PASS, 0);
        assert_eq!(DEFAULT_POLICY_DROP, 1);
    }

    #[test]
    fn test_match_flag_bits_are_distinct() {
        let flags = [
            MATCH_SRC_IP,
            MATCH_DST_IP,
            MATCH_SRC_PORT,
            MATCH_DST_PORT,
            MATCH_PROTO,
            MATCH_CT_STATE,
            MATCH_SRC_SET,
            MATCH_DST_SET,
        ];
        for (i, &a) in flags.iter().enumerate() {
            for &b in &flags[i + 1..] {
                assert_eq!(a & b, 0, "flags 0x{a:02x} and 0x{b:02x} overlap");
            }
        }
    }

    #[test]
    fn test_match2_flag_bits_are_distinct() {
        let flags = [
            MATCH2_TCP_FLAGS,
            MATCH2_ICMP_TYPE,
            MATCH2_ICMP_CODE,
            MATCH2_NEGATE_SRC,
            MATCH2_NEGATE_DST,
            MATCH2_DSCP,
            MATCH2_SRC_MAC,
            MATCH2_DST_MAC,
        ];
        for (i, &a) in flags.iter().enumerate() {
            for &b in &flags[i + 1..] {
                assert_eq!(a & b, 0, "match2 flags 0x{a:02x} and 0x{b:02x} overlap");
            }
        }
    }

    #[test]
    fn test_ct_match_bits_are_distinct() {
        let bits = [
            CT_MATCH_NEW,
            CT_MATCH_ESTABLISHED,
            CT_MATCH_RELATED,
            CT_MATCH_INVALID,
        ];
        for (i, &a) in bits.iter().enumerate() {
            for &b in &bits[i + 1..] {
                assert_eq!(a & b, 0, "ct match bits 0x{a:02x} and 0x{b:02x} overlap");
            }
        }
    }

    // ── IP Set types ─────────────────────────────────────────────────

    #[test]
    fn a_set_trie_key_puts_the_set_id_ahead_of_the_address() {
        assert_eq!(ipset_key_v4(3, [10, 0, 0, 1]), [0, 3, 10, 0, 0, 1]);
        let key = ipset_key_v6(
            7,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        assert_eq!(key[..4], [0, 7, 0x20, 0x01]);
        assert_eq!(key[17], 1);
    }

    // ── HashMap fast-path types ─────────────────────────────────────

    #[test]
    fn test_fw_hash_key_5tuple_size() {
        assert_eq!(mem::size_of::<FwHashKey5Tuple>(), 16);
    }

    #[test]
    fn test_fw_hash_key_5tuple_alignment() {
        assert_eq!(mem::align_of::<FwHashKey5Tuple>(), 4);
    }

    #[test]
    fn test_fw_hash_key_5tuple_offsets() {
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, src_ip), 0);
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, dst_ip), 4);
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, src_port), 8);
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, dst_port), 10);
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, protocol), 12);
        assert_eq!(mem::offset_of!(FwHashKey5Tuple, bank), 13);
    }

    #[test]
    fn every_port_of_both_protocols_has_a_slot_in_each_bank_of_each_family() {
        let mut seen = [0u32; 32];
        let mut n = 0;
        for v6 in [false, true] {
            for bank in 0..FIREWALL_RULE_BANKS {
                for protocol in [6, 17] {
                    for port in [0, 1, 443, u16::MAX] {
                        let slot = port_table_index(v6, bank, protocol, port).expect("held");
                        assert!(slot < PORT_TABLE_ENTRIES);
                        let start = port_table_bank_start(v6, bank);
                        assert!(slot >= start && slot < start + PORT_TABLE_BANK_SLOTS);
                        assert!(!seen[..n].contains(&slot));
                        seen[n] = slot;
                        n += 1;
                    }
                }
            }
        }
        assert_eq!(
            port_table_index(true, 1, 17, u16::MAX),
            Some(PORT_TABLE_ENTRIES - 1)
        );
        assert_eq!(port_table_index(false, 0, 132, 80), None);
        assert_eq!(port_table_index(true, 0, 1, 0), None);
    }

    #[test]
    fn a_generation_word_carries_its_bank_and_count_apart() {
        for bank in [0, 1] {
            for count in [0, 1, MAX_FIREWALL_RULES] {
                let word = rule_generation(bank, count);
                assert_eq!(generation_bank(word), bank);
                assert_eq!(generation_count(word), count);
            }
        }
        // An empty bank 0 is the word a freshly created map holds.
        assert_eq!(rule_generation(0, 0), 0);
    }

    #[test]
    fn the_two_banks_never_share_a_slot() {
        assert_eq!(bank_base(0), 0);
        assert_eq!(bank_base(1), MAX_FIREWALL_RULES);
        assert_eq!(
            bank_base(1) + MAX_FIREWALL_RULES,
            FIREWALL_RULE_BANKS * MAX_FIREWALL_RULES
        );
    }

    #[test]
    fn test_fw_hash_value_size() {
        assert_eq!(mem::size_of::<FwHashValue>(), 4);
    }
}
