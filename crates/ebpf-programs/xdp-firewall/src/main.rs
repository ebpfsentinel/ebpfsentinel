#![no_std]
#![no_main]
#![cfg_attr(target_arch = "bpf", feature(asm_experimental_arch))]

use aya_ebpf::bindings::{
    BPF_F_MMAPABLE, BPF_FIB_LKUP_RET_SUCCESS, BPF_FIB_LOOKUP_SKIP_NEIGH, BPF_NOEXIST,
    bpf_fib_lookup as BpfFibLookupParams,
};
use aya_ebpf::helpers::generated::{bpf_fib_lookup, bpf_probe_read_kernel};
use aya_ebpf::{
    bindings::xdp_action,
    btf_maps::{
        Array, HashMap, LruHashMap, PerCpuArray, ProgramArray, RingBuf,
        lpm_trie::{Key, LpmTrie},
    },
    cty::c_void,
    helpers::{bpf_check_mtu, bpf_get_smp_processor_id, bpf_ktime_get_boot_ns, bpf_loop},
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use ebpf_common::{
    conntrack::{
        CT_LIMIT_HOLD_MAX, CT_SRC_COUNTER_MAX, CT_STATE_ESTABLISHED, CT_STATE_NEW,
        CT_STATE_RELATED, ConnTrackConfig, LIMIT_HOLD_NO_RULE, LimitHold, LimitHoldKey,
        NfConnOffsets, SRC_COUNTER_FLAG_OVERLOADED, SrcCounterKey, SrcStateCounter,
        ct_state_from_status,
    },
    event::{EVENT_TYPE_FIREWALL, FLAG_FRAGMENT, FLAG_IPV6, FLAG_VLAN, PacketEvent},
    firewall::{
        ACTION_DROP, ACTION_LOG, ACTION_PASS, ACTION_REJECT, CT_MATCH_ESTABLISHED,
        CT_MATCH_INVALID, CT_MATCH_NEW, CT_MATCH_RELATED, DEFAULT_POLICY_DROP, DSCP_MARK_NONE,
        FIREWALL_METRIC_COUNT, FIREWALL_RULE_BANKS, FW_EMPTY_HASH_5TUPLE, FW_EMPTY_HASH_PORT,
        FW_EMPTY_IFACE_GROUPS, FW_EMPTY_LPM_V4, FW_EMPTY_LPM_V6, FW_EMPTY_SRC_LIMITS,
        FW_EMPTY_TENANTS, FW_EMPTY_ZONES, FirewallRuleEntry, FirewallRuleEntryV6, FwHashKey5Tuple,
        FwHashValue, ICMP_WILDCARD, IPSET_ID_BITS, LPM_NO_DEADLINE, LpmValue, MATCH_CT_STATE,
        MATCH_DST_IP, MATCH_DST_PORT, MATCH_DST_SET, MATCH_PROTO, MATCH_SRC_IP, MATCH_SRC_PORT,
        MATCH_SRC_SET, MATCH2_DSCP, MATCH2_DST_MAC, MATCH2_ICMP_CODE, MATCH2_ICMP_TYPE,
        MATCH2_NEGATE_DST, MATCH2_NEGATE_SRC, MATCH2_SRC_MAC, MATCH2_TCP_FLAGS, MAX_FIREWALL_RULES,
        MAX_FW_HASH_5TUPLE, MAX_IPSET_PREFIXES, MAX_LPM_RULES, MAX_OVERLOAD_ENTRIES,
        MAX_SHADOW_FLOWS, MAX_SHADOW_RULES, MAX_SHADOW_SAMPLE, PORT_TABLE_ENTRIES, PacketCtx,
        RULE_HIT_SLOTS, RULE_STATE_SLOTS, SHADOW_FAMILY_V4, SHADOW_FAMILY_V6, SHADOW_STAT_SLOTS,
        SHADOW_VERDICT_ALLOW, SHADOW_VERDICT_DENY, ShadowFlowKey, ShadowMeta, ShadowRuleStats,
        ShadowSample, VLAN_ANY, bank_base, fast_hit_slot, generation_bank, generation_count,
        ipset_key_v4, port_table_index, rule_state_slot,
    },
    zone::{
        MAX_ZONE_ENTRIES, MAX_ZONE_POLICIES, ZONE_METRIC_SLOTS, ZONE_NONE, ZONE_POLICY_DENY,
        zone_pair_key,
    },
};
use ebpf_helpers::frag::{self, FRAG_FIRST, FRAG_LATER, FRAG_NESTED, FragPorts};
use ebpf_helpers::gate::{EventGate, EventGateKey, EventGateScratch, event_due, over_budget};
use ebpf_helpers::kfuncs::{
    BpfCtOpts, CtTuple, kill_flow_via_xdp_ct, with_xdp_ct_lookup, xdp_frame_size, xdp_rx_hash,
    xdp_rx_timestamp, xdp_rx_vlan_tag,
};
use ebpf_helpers::net::{
    ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, IPV6_HDR_LEN, IcmpHdr, Ipv6Hdr, PROTO_ICMPV6, PROTO_TCP,
    PROTO_UDP, ipv6_addr_to_u32x4, u16_from_be_bytes, u32_from_be_bytes,
};
use ebpf_helpers::parse_vlan_tags;
use ebpf_helpers::ringbuf::{avail_data, submit_flags};
use ebpf_helpers::tenant::{
    InterfaceGroups, TenantIfindexMap, TenantSubnetV4, TenantSubnetV6, TenantVlanMap,
    group_matches, interface_groups, tenant_v4, tenant_v6,
};
use ebpf_helpers::trace::{self, NO_RULE, fast_path, reason, stage};
use ebpf_helpers::xdp::{ipv6_chain_unpack, ptr_at, ptr_at_mut, pull_past_first_buffer};
use ebpf_helpers::{copy_mac_asm, increment_metric, ringbuf_has_backpressure};
use network_types::{
    eth::EthHdr,
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

// ── Constants / types from ebpf-helpers ─────────────────────────────
// Network constants, header structs, ptr_at, ipv6_chain_unpack,
// byte helpers, and metric/ringbuf macros are imported from ebpf_helpers.

// ── Per-user firewall capability note ───────────────────────────────
// `bpf_get_socket_uid()` is available in TC classifier context for per-user
// firewall rules.  In XDP context, socket metadata is not yet populated by
// the kernel.  For process-aware (UID-based) firewall enforcement, consider a
// TC classifier companion program that uses `bpf_get_socket_uid()` and carries
// the UID to this program through a map keyed on the flow.

// ── Multi-tenancy via HASH_OF_MAPS (kernel 4.12+) ──────────────────
//
// Current approach: single shared rule maps with tenant_id field per entry.
// Upgrade path: BPF_MAP_TYPE_HASH_OF_MAPS enables per-tenant rule tables.
//
// Architecture:
//   TENANT_RULE_MAPS: HashMap<tenant_id, inner_map_fd>
//   Each inner map is a complete rule table for one tenant.
//
// Benefits:
//   - Atomic per-tenant rule table swap (replace inner map FD)
//   - No cross-tenant interference during rule updates
//   - Natural isolation - one tenant's lookup never touches another's data
//
// aya-ebpf support: aya::maps::HashMap can be used as outer map.
// Inner maps are created by userspace and inserted as values.
//
// NOTE(future): HASH_OF_MAPS for per-tenant rule tables - requires aya map-in-map API.

// ── Maps ────────────────────────────────────────────────────────────

/// IPv4 firewall rules: two banks of `MAX_FIREWALL_RULES`, each indexed
/// 0..count in priority order. The generation word names the bank read.
#[btf_map]
static FIREWALL_RULES: Array<
    FirewallRuleEntry,
    { (MAX_FIREWALL_RULES * FIREWALL_RULE_BANKS) as usize },
> = Array::new();

/// IPv4 generation word (single element at index 0): the bank the packet
/// path reads and how many rules it holds, see `rule_generation`. Read once
/// per packet, so the fast-path keys and the array scan answer from one set.
#[btf_map]
static FIREWALL_RULE_COUNT: Array<u32, 1> = Array::new();

/// IPv6 firewall rules, banked as the IPv4 ones.
#[btf_map]
static FIREWALL_RULES_V6: Array<
    FirewallRuleEntryV6,
    { (MAX_FIREWALL_RULES * FIREWALL_RULE_BANKS) as usize },
> = Array::new();

/// IPv6 generation word, as `FIREWALL_RULE_COUNT`.
#[btf_map]
static FIREWALL_RULE_COUNT_V6: Array<u32, 1> = Array::new();

/// Default policy when no rule matches (0=pass, 1=drop).
#[btf_map]
static FIREWALL_DEFAULT_POLICY: Array<u8, 1> = Array::new();

/// Whether this packet's verdict can depend on its conntrack state.
///
/// The kernel CT probe costs a kfunc call plus a `bpf_probe_read_kernel`, and
/// its result reaches a verdict through exactly three paths: a rule carrying
/// `MATCH_CT_STATE`, a rule carrying a connection ceiling, and the
/// ESTABLISHED/RELATED bypass that keeps a default-deny from tearing down live
/// flows. Userspace knows at load time whether any of the three is reachable,
/// so it writes 0 here when none is and the probe is skipped. The map is read
/// as 1 when it is absent or unwritten, so the costly path is the safe default
/// and a stale object can only be slower, never wrong.
#[btf_map]
static FW_CT_GATE: Array<u8, 1> = Array::new();

/// Which of this program's optional tables userspace has loaded nothing into.
///
/// Every feature below the fast paths costs a map lookup that a deployment not
/// using it pays on every packet and that can only miss: no interface in a
/// zone, no tenant mapped, no CIDR rule, no exact-match rule, no per-source
/// connection ceiling. Userspace knows what it wrote, so it publishes a bit
/// per empty feature here and the lookup is skipped. The sense is inverted on
/// purpose: an unwritten map, or an object loaded by a userspace that never
/// heard of it, reads 0 and every lookup still happens, so a stale value can
/// only be slower, never wrong.
#[btf_map]
static FW_EMPTY_FEATURES: Array<u32, 1> = Array::new();

/// Security zones: ingress `ifindex` → `zone_id`. Written by userspace from
/// `ZoneConfig`; absent or 0 means the interface belongs to no zone.
#[btf_map]
static ZONE_MAP: HashMap<u32, u8, { MAX_ZONE_ENTRIES as usize }> = HashMap::new();

/// Per-zone default policy: `zone_id` → 0 = allow, 1 = deny. Consulted only
/// when no explicit rule matched, so an explicit rule always wins over the
/// zone's posture.
#[btf_map]
static ZONE_DEFAULT_POLICY: HashMap<u8, u8, { MAX_ZONE_ENTRIES as usize }> = HashMap::new();

/// Per-CPU scratch for the FIB lookup parameters. A 64-byte struct zeroed on
/// the stack costs the verifier an unrolled memset on every path; a scratch
/// map costs one lookup.
#[btf_map]
static FIB_PARAMS: PerCpuArray<BpfFibLookupParams, 1> = PerCpuArray::new();

/// Inter-zone policy: `zone_pair_key(from, to)` → 0 = allow, 1 = deny.
/// Consulted before the zone's own default when the egress zone could be
/// resolved.
#[btf_map]
static ZONE_POLICY_MAP: HashMap<u16, u8, { MAX_ZONE_POLICIES as usize }> = HashMap::new();

/// Per-zone packet counters, indexed by `zone_id`. Slot 0 counts traffic on
/// unzoned interfaces. Two counters per zone are folded into one slot each:
/// see `ZONE_METRIC_*`.
#[btf_map]
static ZONE_METRICS_PASSED: PerCpuArray<u64, { ZONE_METRIC_SLOTS as usize }> = PerCpuArray::new();

#[btf_map]
static ZONE_METRICS_DROPPED: PerCpuArray<u64, { ZONE_METRIC_SLOTS as usize }> = PerCpuArray::new();

/// Fast-path: 5-tuple exact-match HashMap (proto, src_ip, dst_ip, src_port, dst_port) → action.
/// Rules with exact values in all 5 fields (no wildcards, ranges, or extended flags) are
/// placed here by userspace for O(1) lookup before the Array+bpf_loop scan. IPv4 only:
/// an IPv6 rule is answered by the prefix trie or the scan.
#[btf_map]
static FW_HASH_5TUPLE: HashMap<FwHashKey5Tuple, FwHashValue, { MAX_FW_HASH_5TUPLE as usize }> =
    HashMap::new();

/// Fast-path: one slot per bank, protocol (TCP, UDP) and destination port.
/// Rules that match only on protocol and destination port (all other fields
/// wildcard), consulted on the IPv4 path only, as `FW_HASH_5TUPLE`. An array
/// rather than a hash: the slot is computed from the packet, with nothing to
/// hash and no bucket to walk. Userspace writes it through a memory mapping,
/// which is why it is mmapable.
#[btf_map]
static FW_PORT_TABLE: Array<
    FwHashValue,
    { PORT_TABLE_ENTRIES as usize },
    { BPF_F_MMAPABLE as usize },
> = Array::new();

// NOTE: User RingBuf (BPF_MAP_TYPE_USER_RINGBUF, type 31) is available since
// kernel 6.1, but aya 0.16.0 still classifies this map type as unsupported
// ("Unsupported map type found 31"), so a loaded object carrying it is
// unusable from userspace. Config push uses bpf_map_update_elem via map
// managers.

/// Per-CPU packet counters. Index: 0=passed, 1=dropped, 2=errors,
/// 3=events_dropped, 4=total_seen, 5=rejected, 6=mtu_exceeded,
/// 7=reject_throttled, 8=frags_pulled, 9=reject_global_throttled,
/// 10=reject_unanswerable. Sized from
/// the shared constant: xdp-firewall-reject declares the same map and reuses
/// this one through its pin, which needs both declarations to agree.
#[btf_map]
static FIREWALL_METRICS: PerCpuArray<u64, { FIREWALL_METRIC_COUNT as usize }> = PerCpuArray::new();

/// Per-CPU scratch slot the conntrack state is laundered through.
#[btf_map]
static CT_STATE_SCRATCH: PerCpuArray<u32, 1> = PerCpuArray::new();

/// Per-CPU scratch slot the transport fields are laundered through.
#[btf_map]
static L4_SCRATCH: PerCpuArray<u64, 1> = PerCpuArray::new();

/// The ports and protocol of the first fragment of each datagram in flight,
/// so its later fragments, which carry no transport header, are decided on
/// the same five-tuple.
#[btf_map]
static FW_FRAG_PORTS: FragPorts = FragPorts::new();

/// Per-CPU scratch buffer for packet context shared across action/event helpers.
/// Avoids passing 8+ arguments through inlined functions that would blow
/// the 512-byte BPF stack.
#[btf_map]
// Pinned by name so the tail-called xdp-firewall-reject program shares this
// exact scratch buffer (same BPF-fs pin path) instead of binding its own
// zero-filled copy - otherwise reject reads protocol/offsets as 0 and forges
// a malformed ICMP from offset 0 for every packet.
static PKT_CTX: PerCpuArray<PacketCtx, 1> = PerCpuArray::new();

/// IPv4 shadow rules: read after the verdict, never part of it.
#[btf_map]
static FW_SHADOW_RULES: Array<FirewallRuleEntry, { MAX_SHADOW_RULES as usize }> = Array::new();

/// IPv6 shadow rules.
#[btf_map]
static FW_SHADOW_RULES_V6: Array<FirewallRuleEntryV6, { MAX_SHADOW_RULES as usize }> = Array::new();

/// Number of shadow rules per family (`SHADOW_FAMILY_V4`, `SHADOW_FAMILY_V6`).
#[btf_map]
static FW_SHADOW_COUNT: Array<u32, 2> = Array::new();

/// Per shadow rule, what it matched and how often it disagreed with the
/// verdict. Slot `i` is v4 rule `i`, slot `MAX_SHADOW_RULES + i` v6 rule `i`.
#[btf_map]
static FW_SHADOW_STATS: PerCpuArray<ShadowRuleStats, { SHADOW_STAT_SLOTS as usize }> =
    PerCpuArray::new();

/// When each flow and verdict was last reported, so a flood of one flow is
/// one event a second rather than one per packet (`ebpf_helpers::gate`).
#[btf_map]
static FW_EVENT_GATE: EventGate = EventGate::new();

/// The key the gate is asked about, off the stack.
#[btf_map]
static FW_EVENT_GATE_SLOT: EventGateScratch = EventGateScratch::new();

/// Flows each shadow rule has seen, so a flow is counted once.
#[btf_map]
static FW_SHADOW_FLOWS: LruHashMap<ShadowFlowKey, u8, { MAX_SHADOW_FLOWS as usize }> =
    LruHashMap::new();

/// The bounded sample of flows a shadow rule would have decided otherwise.
#[btf_map]
static FW_SHADOW_SAMPLE: LruHashMap<ShadowFlowKey, ShadowSample, { MAX_SHADOW_SAMPLE as usize }> =
    LruHashMap::new();

/// What the packet path leaves for the shadow scan at the entry point.
#[btf_map]
static SHADOW_META: PerCpuArray<ShadowMeta, 1> = PerCpuArray::new();

/// Kernel->userspace event ring buffer, 1 MiB: about 7,500 packet events
/// before backpressure refuses new ones (sizing in `ebpf_helpers::ringbuf`).
#[btf_map]
static EVENTS: RingBuf<PacketEvent, { 256 * 4096 }> = RingBuf::new();

/// XDP program array for tail-call chaining (firewall → ratelimit).
/// Index 0: ratelimit program fd (set by userspace if ratelimit is enabled).
#[btf_map]
static XDP_PROG_ARRAY: ProgramArray<4> = ProgramArray::new();

/// Index of the ratelimit program in `XDP_PROG_ARRAY`.
const PROG_IDX_RATELIMIT: u32 = 0;
/// Index of the reject program in `XDP_PROG_ARRAY`.
const PROG_IDX_REJECT: u32 = 1;
/// Index of the loadbalancer program in `XDP_PROG_ARRAY`.
const PROG_IDX_LOADBALANCER: u32 = 2;
/// Index of the VIP announcer (ARP responder) program in `XDP_PROG_ARRAY`.
const PROG_IDX_VIP_ARP: u32 = 3;

/// Sentinel value returned by `apply_action` to signal the entry point
/// to tail-call into `xdp-firewall-reject`. Not a real XDP action.
const XDP_ACTION_REJECT: u32 = 0xFF;

/// Sentinel value returned by `try_xdp_firewall` to signal the entry
/// point to tail-call into the VIP announcer (`xdp-vip-announcer`,
/// slot 3) for ARP frames. Not a real XDP action. Falls back to
/// XDP_PASS when the announcer is not loaded so ARP still reaches the
/// host normally.
const XDP_ACTION_ARP_VIP: u32 = 0xFE;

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
/// Key = `[u8; 4]` (network byte order), Value = `tenant_id`.
#[btf_map]
static TENANT_SUBNET_V4: TenantSubnetV4 = TenantSubnetV4::new();

/// LPM trie for subnet-based tenant resolution (IPv6).
/// Key = `[u8; 16]` (network byte order), Value = `tenant_id`.
#[btf_map]
static TENANT_SUBNET_V6: TenantSubnetV6 = TenantSubnetV6::new();

/// LPM Trie for O(log n) IPv4 source CIDR matching (CIDR-only rules).
#[btf_map]
static FW_LPM_SRC_V4: LpmTrie<[u8; 4], LpmValue, { MAX_LPM_RULES as usize }> = LpmTrie::new();

/// LPM Trie for O(log n) IPv4 destination CIDR matching.
#[btf_map]
static FW_LPM_DST_V4: LpmTrie<[u8; 4], LpmValue, { MAX_LPM_RULES as usize }> = LpmTrie::new();

/// LPM Trie for O(log n) IPv6 source CIDR matching.
#[btf_map]
static FW_LPM_SRC_V6: LpmTrie<[u8; 16], LpmValue, { MAX_LPM_RULES as usize }> = LpmTrie::new();

/// LPM Trie for O(log n) IPv6 destination CIDR matching.
#[btf_map]
static FW_LPM_DST_V6: LpmTrie<[u8; 16], LpmValue, { MAX_LPM_RULES as usize }> = LpmTrie::new();

// ── Kernel CT offsets (populated by userspace from vmlinux BTF) ──────

/// Runtime-resolved `nf_conn` field offsets for `bpf_probe_read_kernel`.
/// Single entry at index 0, populated at agent startup.
#[btf_map]
static CT_NF_CONN_OFFSETS: Array<NfConnOffsets, 1> = Array::new();

// ── IP Set maps ─────────────────────────────────────────────────────

/// Sources past `max_src_conn_rate`, either family, each with the boot time
/// it was refused from. A table of its own, least recently used out first,
/// so a flood of refused sources replaces the oldest refusal instead of
/// filling a table no new one fits in, and a refusal outlives the counter it
/// was measured on: the counter table may drop a source under a flood of
/// spoofed ones, the refusal stays until its TTL.
#[btf_map]
static FW_OVERLOAD: LruHashMap<SrcCounterKey, u64, { MAX_OVERLOAD_ENTRIES as usize }> =
    LruHashMap::new();

/// The IPv4 prefixes of every alias set a rule names, keyed by
/// [`ipset_key_v4`]: a host and a network are both a prefix.
#[btf_map]
static FW_IPSET_LPM_V4: LpmTrie<[u8; 6], u8, { MAX_IPSET_PREFIXES as usize }> = LpmTrie::new();

/// The IPv6 prefixes of the same sets, keyed by `ebpf_common::firewall::ipset_key_v6`.
#[btf_map]
static FW_IPSET_LPM_V6: LpmTrie<[u8; 18], u8, { MAX_IPSET_PREFIXES as usize }> = LpmTrie::new();

/// Whether IPv4 `addr` (host order) falls in a prefix of set `set_id`.
#[inline(always)]
fn in_set_v4(set_id: u8, addr: u32) -> bool {
    let key = Key::new(IPSET_ID_BITS + 32, ipset_key_v4(set_id, addr.to_be_bytes()));
    FW_IPSET_LPM_V4.get(&key).is_some()
}

/// Per-CPU room for the IPv6 set key: built on the stack, its 22 bytes push
/// the deepest call chain past the 512-byte stack limit.
#[btf_map]
static IPSET_KEY_V6: PerCpuArray<Key<[u8; 18]>, 1> = PerCpuArray::new();

/// Whether IPv6 `addr` (host-order words) falls in a prefix of set `set_id`,
/// keyed as `ebpf_common::firewall::ipset_key_v6` lays it out.
#[inline(always)]
fn in_set_v6(set_id: u8, addr: &[u32; 4]) -> bool {
    let Some(key) = IPSET_KEY_V6.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: `key` points at this CPU's slot of a one-entry per-CPU array,
    // valid for the whole program run and touched by nothing else meanwhile;
    // the byte array inside the packed key has alignment 1.
    let key = unsafe { &mut *key };
    key.prefix_len = IPSET_ID_BITS + 128;
    key.data[0] = 0;
    key.data[1] = set_id;
    let mut w = 0usize;
    while w < 4 {
        let b = addr[w].to_be_bytes();
        key.data[2 + w * 4] = b[0];
        key.data[3 + w * 4] = b[1];
        key.data[4 + w * 4] = b[2];
        key.data[5 + w * 4] = b[3];
        w += 1;
    }
    FW_IPSET_LPM_V6.get(key).is_some()
}

// ── Connection limit maps ───────────────────────────────────────────

/// Per-source state counter, keyed by the whole source address of either
/// family. Tracks concurrent connections and connection rate for overload
/// protection. Least recently seen source evicted when full, so a full table
/// costs the oldest idle source its count rather than letting every new
/// source through uncounted.
#[btf_map]
static CT_SRC_COUNTERS: LruHashMap<
    SrcCounterKey,
    SrcStateCounter,
    { CT_SRC_COUNTER_MAX as usize },
> = LruHashMap::new();

/// Global conntrack configuration (single element). Read by XDP for limit thresholds.
/// Pinned at /sys/fs/bpf/ebpfsentinel/ct_config.
#[btf_map]
static CT_CONFIG: Array<ConnTrackConfig, 1> = Array::new();

/// Per-rule state counter, indexed by `rule_state_slot`: family, bank and
/// array slot. Tracks how many open connections each rule admitted. A whole
/// word, so every CPU admitting at once adds with one locked instruction.
#[btf_map]
static FW_RULE_STATE_COUNT: Array<u64, { RULE_STATE_SLOTS as usize }> = Array::new();

/// Packets each rule decided, per CPU, by hit slot: the array slot of a rule
/// the scan matched, or the fast-path slot its hash entry carries.
#[btf_map]
static FW_RULE_HITS: PerCpuArray<u64, { RULE_HIT_SLOTS as usize }> = PerCpuArray::new();

/// When each hit slot last decided a packet, on the boot clock, refreshed at
/// most once a second so a busy rule does not write a shared line per packet.
#[btf_map]
static FW_RULE_LAST_HIT: Array<u64, { RULE_HIT_SLOTS as usize }> = Array::new();

/// Every flow a connection ceiling counted, by original tuple. Userspace
/// drops a hold once the kernel conntrack table no longer has the connection
/// open and recomputes `CT_SRC_COUNTERS` and `FW_RULE_STATE_COUNT` from the
/// holds left, so a ceiling counts what is open rather than what was ever
/// opened. LRU: a table under pressure forgets its oldest admission, which
/// undercounts rather than refusing a source forever.
#[btf_map]
static CT_LIMIT_HOLDS: LruHashMap<LimitHoldKey, LimitHold, { CT_LIMIT_HOLD_MAX as usize }> =
    LruHashMap::new();

/// Per-CPU scratch the hold key is built in, so the 40-byte key never sits
/// on a stack the IPv6 path has already spent most of.
#[btf_map]
static LIMIT_HOLD_SCRATCH: PerCpuArray<LimitHoldKey, 1> = PerCpuArray::new();

// ── Metric indices ──────────────────────────────────────────────────

// The indices are the agent's: one definition, so a slot this program does
// not touch (the reject program's throttles) is still named in one place.
const METRIC_PASSED: u32 = ebpf_common::firewall::FIREWALL_METRIC_PASSED;
const METRIC_DROPPED: u32 = ebpf_common::firewall::FIREWALL_METRIC_DROPPED;
const METRIC_ERRORS: u32 = ebpf_common::firewall::FIREWALL_METRIC_ERRORS;
const METRIC_EVENTS_DROPPED: u32 = ebpf_common::firewall::FIREWALL_METRIC_EVENTS_DROPPED;
const METRIC_TOTAL_SEEN: u32 = ebpf_common::firewall::FIREWALL_METRIC_TOTAL_SEEN;
const METRIC_REJECTED: u32 = ebpf_common::firewall::FIREWALL_METRIC_REJECTED;
const METRIC_MTU_EXCEEDED: u32 = ebpf_common::firewall::FIREWALL_METRIC_MTU_EXCEEDED;
const METRIC_FRAGS_PULLED: u32 = ebpf_common::firewall::FIREWALL_METRIC_FRAGS_PULLED;

/// Returns `true` if the EVENTS RingBuf has backpressure (>75% full).
#[inline(always)]
fn ringbuf_has_backpressure() -> bool {
    ringbuf_has_backpressure!(EVENTS)
}

// ── Empty-feature gates ──────────────────────────────────────────────

/// The bitmask of features userspace has loaded nothing into.
///
/// An `Array` lookup is inlined by the verifier, so reading this costs a few
/// instructions against the tens of nanoseconds a hash or LPM miss costs.
/// Absent or unwritten reads as zero, which is every gate open.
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

// ── Interface group helpers ──────────────────────────────────────────

/// Get the interface group membership for the current packet's ingress interface.
///
/// With no interface assigned to a group, every rule is floating and the
/// lookup can only miss, so the gate answers 0 without touching the map.
#[inline(always)]
fn get_iface_groups(ctx: &XdpContext, gates: u32) -> u32 {
    if feature_empty(gates, FW_EMPTY_IFACE_GROUPS) {
        return 0;
    }
    let ifindex = ctx.ingress_ifindex() as u32;
    interface_groups(&INTERFACE_GROUPS, ifindex)
}

/// Resolve the tenant ID for the current packet.
/// Priority: VLAN-based > interface-based > subnet (LPM) > default (0).
///
/// # Network namespace cookie (future)
/// `bpf_get_netns_cookie` provides a stable per-namespace u64 identifier that
/// can serve as a kernel-level container boundary for tenant isolation, without
/// relying on VLAN tags or LPM subnet matching.  Available in XDP context since
/// kernel 5.14.  Wire it into tenant matching when namespace-based tenancy is
/// enabled:
///
/// ```ignore
/// // Network namespace cookie can be used for container-level tenant identification
/// // without relying on LPM subnet matching. Available via:
/// //   let ns_cookie = unsafe { bpf_get_netns_cookie(ctx.ctx as *mut _) };
/// // NOTE(future): Wire ns_cookie into tenant matching when namespace-based tenancy is enabled
/// ```
#[inline(always)]
unsafe fn resolve_tenant_id(ifindex: u32, vlan_id: u16, src_ip: u32, gates: u32) -> u32 {
    // With no tenant mapped by VLAN, interface or subnet, all three lookups
    // can only miss and every packet belongs to tenant 0.
    if feature_empty(gates, FW_EMPTY_TENANTS) {
        return 0;
    }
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
unsafe fn resolve_tenant_id_v6(ifindex: u32, vlan_id: u16, src_addr: &[u32; 4], gates: u32) -> u32 {
    if feature_empty(gates, FW_EMPTY_TENANTS) {
        return 0;
    }
    tenant_v6(
        &TENANT_VLAN_MAP,
        &TENANT_IFINDEX_MAP,
        &TENANT_SUBNET_V6,
        ifindex,
        vlan_id,
        src_addr,
    )
}

// ── bpf_loop context structs ─────────────────────────────────────────
//
// Each context lives on the stack of process_firewall_v4 / process_firewall_v6
// (both #[inline(never)], so the two never share a 512-byte frame) and is
// handed to a global scan function as a pointer. The kernel checks every
// byte behind such a pointer as initialised stack, so the fields are ordered
// widest first and the tail is an explicit, zeroed `_pad`: no layout gap is
// left for the compiler to skip writing.
//   - RuleScanCtx:   60 bytes
//   - RuleScanCtxV6: 84 bytes
//   - ShadowScanCtx: 104 bytes (in settle_shadow's frame)

/// Opaque context passed through `bpf_loop` to the IPv4 rule-scan callback.
#[repr(C)]
struct RuleScanCtx {
    count: u32,
    /// First array slot of the bank the generation word named.
    base: u32,
    src_ip: u32,
    dst_ip: u32,
    /// -1 = no match yet, 0+ = matched rule action.
    matched_action: i32,
    /// Index of the matched rule (-1 = none).
    matched_rule_idx: i32,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    src_port: u16,
    dst_port: u16,
    vlan_id: u16,
    /// Max states for the matched rule (0 = unlimited).
    matched_max_states: u16,
    protocol: u8,
    /// Conntrack state for this packet (CT_STATE_* constant, 0xFF = unknown).
    ct_state: u8,
    /// Raw TCP flags byte from the TCP header (0 if not TCP).
    tcp_flags: u8,
    /// ICMP type (0xFF if not ICMP).
    icmp_type: u8,
    /// ICMP code (0xFF if not ICMP).
    icmp_code: u8,
    /// DSCP value extracted from IP TOS field (ip.tos >> 2).
    dscp: u8,
    /// Source MAC address from Ethernet header.
    src_mac: [u8; 6],
    /// Destination MAC address from Ethernet header.
    dst_mac: [u8; 6],
    _pad: [u8; 2],
}

/// Opaque context passed through `bpf_loop` to the IPv6 rule-scan callback.
#[repr(C)]
struct RuleScanCtxV6 {
    count: u32,
    /// First array slot of the bank the generation word named.
    base: u32,
    src_addr: [u32; 4],
    dst_addr: [u32; 4],
    /// -1 = no match yet, 0+ = matched rule action.
    matched_action: i32,
    /// Index of the matched rule (-1 = none).
    matched_rule_idx: i32,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    src_port: u16,
    dst_port: u16,
    vlan_id: u16,
    /// Max states for the matched rule (0 = unlimited).
    matched_max_states: u16,
    protocol: u8,
    /// Conntrack state for this packet (CT_STATE_* constant, 0xFF = unknown).
    ct_state: u8,
    /// Raw TCP flags byte from the TCP header (0 if not TCP).
    tcp_flags: u8,
    /// ICMP type (0xFF if not `ICMPv6`).
    icmp_type: u8,
    /// ICMP code (0xFF if not `ICMPv6`).
    icmp_code: u8,
    /// DSCP value extracted from IPv6 traffic class (tc >> 2).
    dscp: u8,
    /// Source MAC address from Ethernet header.
    src_mac: [u8; 6],
    /// Destination MAC address from Ethernet header.
    dst_mac: [u8; 6],
    _pad: [u8; 2],
}

// The sizes are the sums of the fields: a struct that grew a gap fails here
// rather than at load, where the verifier would refuse the uninitialised byte.
const _: () = assert!(core::mem::size_of::<RuleScanCtx>() == 60);
const _: () = assert!(core::mem::size_of::<RuleScanCtxV6>() == 84);

// PacketCtx imported from ebpf_common::firewall (shared with xdp-firewall-reject).

// ── Rule scans, verified once ───────────────────────────────────────
//
// A `bpf_loop` callback is verified as a loop body: the kernel walks it again
// for every state the caller reaches the loop with, and inside it keeps each
// combination of taken and untaken match branches as a state of its own until
// the loop converges. Called straight from the packet path, the rule scans
// cost the firewall several hundred thousand stored states at load time,
// charged to the agent's memory for the seconds verification lasts. A global
// function is verified once, on its own, against its signature, and a call to
// it costs the caller one instruction, so each scan below runs its `bpf_loop`
// from inside a global function: the loop is verified against that one entry
// state, and the packet pays one call for the whole scan rather than one per
// rule.
//
// `#[unsafe(no_mangle)]` gives each function global linkage in the object's
// BTF, which is what makes the kernel verify it separately, and the build
// exports the symbol so the linker keeps the C argument registers the kernel
// checks the call against. The kernel types the pointer argument as memory
// that may be null, hence the check on entry, and `bpf_loop` only takes a
// context on the stack, hence the copy each function scans through.

/// Whether IPv4 rule `rule` applies to the packet in `scan`: interface group,
/// tenant, then every match field.
#[inline(always)]
fn rule_matches_v4(rule: &FirewallRuleEntry, scan: &RuleScanCtx) -> bool {
    if !group_matches(rule.group_mask, scan.iface_groups) {
        return false;
    }
    if rule.tenant_id != 0 && rule.tenant_id != scan.tenant_id {
        return false;
    }
    match_rule_v4(
        rule,
        scan.src_ip,
        scan.dst_ip,
        scan.src_port,
        scan.dst_port,
        scan.protocol,
        scan.vlan_id,
        scan.ct_state,
        scan.tcp_flags,
        scan.icmp_type,
        scan.icmp_code,
        scan.dscp,
        &scan.src_mac,
        &scan.dst_mac,
    )
}

/// Whether IPv6 rule `rule` applies to the packet in `scan`.
#[inline(always)]
fn rule_matches_v6(rule: &FirewallRuleEntryV6, scan: &RuleScanCtxV6) -> bool {
    if !group_matches(rule.group_mask, scan.iface_groups) {
        return false;
    }
    if rule.tenant_id != 0 && rule.tenant_id != scan.tenant_id {
        return false;
    }
    match_rule_v6(
        rule,
        &scan.src_addr,
        &scan.dst_addr,
        scan.src_port,
        scan.dst_port,
        scan.protocol,
        scan.vlan_id,
        scan.ct_state,
        scan.tcp_flags,
        scan.icmp_type,
        scan.icmp_code,
        scan.dscp,
        &scan.src_mac,
        &scan.dst_mac,
    )
}

/// Whether IPv4 shadow rule `rule` applies to the packet in `scan`.
#[inline(always)]
fn shadow_matches_v4(rule: &FirewallRuleEntry, scan: &ShadowScanCtx) -> bool {
    if !group_matches(rule.group_mask, scan.iface_groups) {
        return false;
    }
    if rule.tenant_id != 0 && rule.tenant_id != scan.tenant_id {
        return false;
    }
    match_rule_v4(
        rule,
        scan.src_addr[0],
        scan.dst_addr[0],
        scan.src_port,
        scan.dst_port,
        scan.protocol,
        scan.vlan_id,
        scan.ct_state,
        scan.tcp_flags,
        scan.icmp_type,
        scan.icmp_code,
        scan.dscp,
        &scan.src_mac,
        &scan.dst_mac,
    )
}

/// Whether IPv6 shadow rule `rule` applies to the packet in `scan`.
#[inline(always)]
fn shadow_matches_v6(rule: &FirewallRuleEntryV6, scan: &ShadowScanCtx) -> bool {
    if !group_matches(rule.group_mask, scan.iface_groups) {
        return false;
    }
    if rule.tenant_id != 0 && rule.tenant_id != scan.tenant_id {
        return false;
    }
    match_rule_v6(
        rule,
        &scan.src_addr,
        &scan.dst_addr,
        scan.src_port,
        scan.dst_port,
        scan.protocol,
        scan.vlan_id,
        scan.ct_state,
        scan.tcp_flags,
        scan.icmp_type,
        scan.icmp_code,
        scan.dscp,
        &scan.src_mac,
        &scan.dst_mac,
    )
}

/// Scan the IPv4 rules for the first that applies to the packet in `scan`,
/// leaving its action, index and state limit in `scan`. Returns 1 on a match.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn fw_scan_rules_v4(scan: *mut RuleScanCtx) -> u32 {
    let Some(scan) = (unsafe { scan.as_mut() }) else {
        return 0;
    };
    let mut local = unsafe { core::ptr::read(scan) };
    unsafe {
        bpf_loop(
            MAX_FIREWALL_RULES,
            scan_rule_v4 as *mut c_void,
            &mut local as *mut RuleScanCtx as *mut c_void,
            0,
        );
    }
    scan.matched_action = local.matched_action;
    scan.matched_rule_idx = local.matched_rule_idx;
    scan.matched_max_states = local.matched_max_states;
    u32::from(local.matched_action >= 0)
}

/// Scan the IPv6 rules, as `fw_scan_rules_v4` does the IPv4 ones.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn fw_scan_rules_v6(scan: *mut RuleScanCtxV6) -> u32 {
    let Some(scan) = (unsafe { scan.as_mut() }) else {
        return 0;
    };
    let mut local = unsafe { core::ptr::read(scan) };
    unsafe {
        bpf_loop(
            MAX_FIREWALL_RULES,
            scan_rule_v6 as *mut c_void,
            &mut local as *mut RuleScanCtxV6 as *mut c_void,
            0,
        );
    }
    scan.matched_action = local.matched_action;
    scan.matched_rule_idx = local.matched_rule_idx;
    scan.matched_max_states = local.matched_max_states;
    u32::from(local.matched_action >= 0)
}

/// Read every IPv4 shadow rule against the packet in `scan`, leaving the
/// rules that matched and those that would have denied in `scan`. Returns 1
/// when any matched.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn fw_scan_shadow_v4(scan: *mut ShadowScanCtx) -> u32 {
    let Some(scan) = (unsafe { scan.as_mut() }) else {
        return 0;
    };
    let mut local = unsafe { core::ptr::read(scan) };
    unsafe {
        bpf_loop(
            MAX_SHADOW_RULES,
            scan_shadow_v4 as *mut c_void,
            &mut local as *mut ShadowScanCtx as *mut c_void,
            0,
        );
    }
    scan.matched = local.matched;
    scan.would_deny = local.would_deny;
    u32::from(local.matched != 0)
}

/// Read every IPv6 shadow rule, as `fw_scan_shadow_v4` does the IPv4 ones.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn fw_scan_shadow_v6(scan: *mut ShadowScanCtx) -> u32 {
    let Some(scan) = (unsafe { scan.as_mut() }) else {
        return 0;
    };
    let mut local = unsafe { core::ptr::read(scan) };
    unsafe {
        bpf_loop(
            MAX_SHADOW_RULES,
            scan_shadow_v6 as *mut c_void,
            &mut local as *mut ShadowScanCtx as *mut c_void,
            0,
        );
    }
    scan.matched = local.matched;
    scan.would_deny = local.would_deny;
    u32::from(local.matched != 0)
}

// ── bpf_loop callbacks ──────────────────────────────────────────────

/// Callback for `bpf_loop`: scan one IPv4 firewall rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
unsafe extern "C" fn scan_rule_v4(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut RuleScanCtx);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = FIREWALL_RULES.get(lctx.base + index)
            && rule_matches_v4(rule, lctx)
        {
            lctx.matched_action = rule.action as i32;
            lctx.matched_rule_idx = index as i32;
            lctx.matched_max_states = rule.max_states;
            return 1;
        }
        0
    }
}

/// Callback for `bpf_loop`: scan one IPv6 firewall rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
unsafe extern "C" fn scan_rule_v6(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut RuleScanCtxV6);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = FIREWALL_RULES_V6.get(lctx.base + index)
            && rule_matches_v6(rule, lctx)
        {
            lctx.matched_action = rule.action as i32;
            lctx.matched_rule_idx = index as i32;
            lctx.matched_max_states = rule.max_states;
            return 1;
        }
        0
    }
}

// ── Entry point ─────────────────────────────────────────────────────

/// XDP entry point. Delegates to try_xdp_firewall; on error the configured
/// default policy is applied (default-allow passes on internal error, default-deny
/// drops so unparseable packets cannot bypass inspection).
///
/// The program declares itself able to see frames larger than one buffer
/// (jumbo frames, hardware GRO aggregates). When the headers of such a
/// frame fall past its first buffer the parse fails; the head is then
/// pulled into the first buffer and the parse runs once more. Every parse
/// failure happens before the first counter, event or record is written,
/// so the second run starts from nothing.
#[xdp(frags)]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    // Capture the trusted XDP context pointer by value in the entry frame,
    // where `ctx` is owned (guaranteed `PTR_TO_CTX` with the trusted flag).
    // The `KF_TRUSTED_ARGS` kfuncs (conntrack, dynptr, RX-metadata)
    // require that trusted ctx as arg#0. Reloading the pointer from a
    // `&XdpContext` inside an outlined subprogram keeps `PTR_TO_CTX` (so
    // helpers and context field reads still work) but drops the trusted
    // flag, which the verifier reports as "arg#0 ... got scalar". Threading
    // the pointer by value keeps it in a register so the trusted flag
    // survives every bpf-to-bpf call down to the kfunc site.
    let ctx_raw: *mut core::ffi::c_void = ctx.ctx.cast();
    increment_metric(ctx_raw, METRIC_TOTAL_SEEN);
    forget_packet_clock();
    let mut parsed = try_xdp_firewall(&ctx, ctx_raw);
    if parsed.is_err() && unsafe { pull_past_first_buffer(ctx_raw) } {
        increment_metric(ctx_raw, METRIC_FRAGS_PULLED);
        parsed = try_xdp_firewall(&ctx, ctx_raw);
    }
    let action = match parsed {
        Ok(action) => action,
        Err(()) => {
            // The packet could not be parsed (truncated/malformed header) or an
            // internal lookup failed. Honour the configured default policy
            // instead of passing unconditionally: under a default-deny posture
            // the operator expects unparseable traffic to be dropped, which
            // closes a fail-open inspection bypass. Default-allow still passes
            // on error. No event is emitted because PKT_CTX may be
            // unpopulated on an early parse failure - only metrics are bumped.
            increment_metric(ctx_raw, METRIC_ERRORS);
            if read_default_policy() == DEFAULT_POLICY_DROP {
                increment_metric(ctx_raw, METRIC_DROPPED);
                record(ctx_raw, ACTION_DROP, reason::MALFORMED, NO_RULE);
                xdp_action::XDP_DROP
            } else {
                record(ctx_raw, ACTION_PASS, reason::MALFORMED, NO_RULE);
                xdp_action::XDP_PASS
            }
        }
    };
    // The verdict is taken; a shadow rule can now be read against it and
    // cannot change it.
    let action = settle_shadow(action);
    // Tail calls must happen in the XDP entry point (not subprogs) to
    // satisfy kernel 6.17+ verifier: "tail_call is only allowed in
    // functions that return 'int'".
    if action == XDP_ACTION_REJECT {
        // Reject via tail-call to xdp-firewall-reject (slot 1).
        // PKT_CTX is already populated by process_firewall_v4/v6.
        // Falls back to DROP if the reject program is not loaded.
        unsafe {
            XDP_PROG_ARRAY.tail_call(&ctx, PROG_IDX_REJECT);
        }
        return xdp_action::XDP_DROP;
    }
    if action == XDP_ACTION_ARP_VIP {
        // ARP frame: tail-call the VIP announcer (slot 3). If it is not
        // loaded the tail-call is a no-op and we fall through to
        // XDP_PASS so ARP still reaches the host normally.
        unsafe {
            XDP_PROG_ARRAY.tail_call(&ctx, PROG_IDX_VIP_ARP);
        }
        return xdp_action::XDP_PASS;
    }
    if action == xdp_action::XDP_PASS {
        // Chain: ratelimit (slot 0) → if empty, loadbalancer (slot 2).
        // If ratelimit is loaded, it tail-calls LB itself on PASS.
        //
        // SAFETY: if ratelimit is loaded between these two tail_calls
        // (hot-reload race), the next packet will take the correct path.
        // Each individual packet is processed atomically - no packet sees
        // a partial chain. The worst case is one packet skipping ratelimit
        // or LB during the reload window (microseconds).
        unsafe {
            XDP_PROG_ARRAY.tail_call(&ctx, PROG_IDX_RATELIMIT);
        }
        // Ratelimit not loaded - try loadbalancer directly.
        unsafe {
            XDP_PROG_ARRAY.tail_call(&ctx, PROG_IDX_LOADBALANCER);
        }
        // Neither is loaded, so this program is the tail of the XDP chain and
        // the MTU guard belongs here. A tail-call never returns, so reaching
        // this point is the only case where nothing further will check the
        // frame; running the helper before the two calls above checked the
        // same untouched frame two or three times over on a full chain.
        //
        // `bpf_check_mtu` returns a positive `BPF_MTU_CHK_RET_*` code on an
        // actual MTU violation (FRAG_NEEDED / SEGS_TOOBIG) and a *negative*
        // errno when the helper itself cannot run (e.g. on some drivers/XDP
        // modes the ingress device lookup fails for forwarded IPv6 transit
        // packets). Dropping on the error case violated default-to-pass
        // on internal error and silently blackholed forwarded IPv6 traffic
        // (e.g. NPTv6 transit). Only drop on a real violation; pass on error.
        let mut mtu: u32 = 0;
        let mtu_ret = unsafe { bpf_check_mtu(ctx.ctx as *mut _, 0, &mut mtu as *mut u32, 0, 0) };
        if mtu_ret > 0 {
            increment_metric(ctx_raw, METRIC_MTU_EXCEEDED);
            return xdp_action::XDP_DROP;
        }
    }
    action
}

// ── Zone helpers ─────────────────────────────────────────────────────

/// Resolve the security zone of the packet's ingress interface.
#[inline(always)]
fn zone_for_ingress(ctx: &XdpContext) -> u8 {
    // No interface is in a zone, so the lookup can only miss and the two
    // zone policies below it have nothing to resolve against.
    if feature_empty(empty_features(), FW_EMPTY_ZONES) {
        return ZONE_NONE;
    }
    let ifindex = ctx.ingress_ifindex() as u32;
    match unsafe { ZONE_MAP.get(&ifindex) } {
        Some(&zone) => zone,
        None => ZONE_NONE,
    }
}

/// The zone's own default policy, if it declared one.
#[inline(always)]
fn zone_default_policy(zone: u8) -> Option<u8> {
    if zone == ZONE_NONE {
        return None;
    }
    unsafe { ZONE_DEFAULT_POLICY.get(&zone) }.copied()
}

/// Address family for the FIB lookup.
const FIB_AF_INET: u8 = 2;
const FIB_AF_INET6: u8 = 10;

/// Resolve the egress interface through the kernel FIB.
///
/// At ingress the destination zone is unknown: it belongs to whichever
/// interface the packet would leave by. `bpf_fib_lookup` answers exactly
/// that. The lookup goes through the policy rules, so a packet a routing
/// policy sends out of another interface is judged against that interface's
/// zone; `BPF_FIB_LOOKUP_DIRECT` would skip the rules and read the main
/// table alone. `BPF_FIB_LOOKUP_SKIP_NEIGH` leaves the neighbour table out:
/// the interface is the answer, and a next hop not yet resolved still names
/// it rather than failing the lookup.
/// Returns `None` whenever the route cannot be resolved - the caller then
/// falls back to the zone's own posture rather than guessing.
///
/// `src`/`dst` carry the addresses in wire order: word 0 alone for IPv4, all
/// four for IPv6. The scratch buffer is per-CPU and reused across packets, so
/// every field the kernel reads is written on each call - a stale port from
/// the previous packet must not leak into this lookup.
#[inline(always)]
fn egress_ifindex(
    ctx: &XdpContext,
    family: u8,
    src: [u32; 4],
    dst: [u32; 4],
    l4_protocol: u8,
    tot_len: u16,
) -> Option<u32> {
    let params = FIB_PARAMS.get_ptr_mut(0)?;

    unsafe {
        (*params).family = family;
        (*params).l4_protocol = l4_protocol;
        (*params).sport = 0;
        (*params).dport = 0;
        (*params).__bindgen_anon_1.tot_len = tot_len;
        // The kernel writes rt_metric back into this union: clear all four
        // bytes so a stale metric is not read as this packet's tos/flowinfo.
        (*params).__bindgen_anon_2.flowinfo = 0;
        if family == FIB_AF_INET6 {
            (*params).__bindgen_anon_3.ipv6_src = src;
            (*params).__bindgen_anon_4.ipv6_dst = dst;
        } else {
            (*params).__bindgen_anon_3.ipv4_src = src[0];
            (*params).__bindgen_anon_4.ipv4_dst = dst[0];
        }
        (*params).ifindex = ctx.ingress_ifindex() as u32;
    }

    let rc = unsafe {
        bpf_fib_lookup(
            ctx.ctx.cast::<core::ffi::c_void>(),
            params,
            core::mem::size_of::<BpfFibLookupParams>() as i32,
            BPF_FIB_LOOKUP_SKIP_NEIGH,
        )
    };

    if rc == BPF_FIB_LKUP_RET_SUCCESS as i64 {
        Some(unsafe { (*params).ifindex })
    } else {
        None
    }
}

/// Reinterpret 16 header bytes as four words with their wire byte order
/// preserved - what `bpf_fib_lookup` expects for `ipv6_src`/`ipv6_dst`.
#[inline(always)]
fn wire_words(bytes: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    ]
}

/// The zone an ifindex belongs to, or [`ZONE_NONE`].
#[inline(always)]
fn zone_for_ifindex(ifindex: u32) -> u8 {
    match unsafe { ZONE_MAP.get(&ifindex) } {
        Some(&zone) => zone,
        None => ZONE_NONE,
    }
}

/// Inter-zone policy for a resolved (from, to) pair, if one is configured.
/// Traffic that stays inside one zone is not inter-zone traffic.
#[inline(always)]
fn interzone_policy(from_zone: u8, to_zone: u8) -> Option<u8> {
    if from_zone == ZONE_NONE || to_zone == ZONE_NONE || from_zone == to_zone {
        return None;
    }
    unsafe { ZONE_POLICY_MAP.get(&zone_pair_key(from_zone, to_zone)) }.copied()
}

/// Count a packet against its zone. Bounded by the map size, so an out-of
/// range zone id is dropped rather than clamped into another zone's slot.
#[inline(always)]
fn count_zone(ctx_raw: *mut core::ffi::c_void, zone: u8, dropped: bool) {
    if traced(ctx_raw) {
        return;
    }
    let idx = u32::from(zone);
    if idx >= ZONE_METRIC_SLOTS {
        return;
    }
    let map = if dropped {
        &ZONE_METRICS_DROPPED
    } else {
        &ZONE_METRICS_PASSED
    };
    if let Some(counter) = map.get_ptr_mut(idx) {
        unsafe { *counter += 1 };
    }
}

/// Read the default policy from the map (0=pass, 1=drop).
#[inline(always)]
fn read_default_policy() -> u8 {
    match FIREWALL_DEFAULT_POLICY.get(0) {
        Some(&val) => val,
        None => 0, // default to pass if map read fails
    }
}

/// Apply the default policy action. Reads packet metadata from `PKT_CTX`.
#[inline(always)]
fn apply_default_policy(ctx: &XdpContext, ctx_raw: *mut core::ffi::c_void) -> Result<u32, ()> {
    // No rule matched, so zone posture decides. Precedence, most specific
    // first: an inter-zone policy for the resolved (from, to) pair, then the
    // ingress zone's own default, then the global default. An explicit
    // firewall rule already won above all of these.
    let zone = zone_for_ingress(ctx);

    let interzone = if zone == ZONE_NONE {
        // No zone on ingress: nothing inter-zone to evaluate, and the FIB
        // lookup would be paid for nothing.
        None
    } else {
        let pkt = match PKT_CTX.get(0) {
            Some(p) => p,
            None => return Err(()),
        };
        // `src_addr`/`dst_addr` hold host-order words for both families, while
        // the FIB struct expects them exactly as they appear on the wire - so
        // the v4 path turns its word back to wire order and the v6 path feeds
        // the raw header bytes, not the converted words.
        let (family, src, dst) = if (pkt.flags & FLAG_IPV6) == 0 {
            (
                FIB_AF_INET,
                [pkt.src_addr[0].to_be(), 0, 0, 0],
                [pkt.dst_addr[0].to_be(), 0, 0, 0],
            )
        } else {
            (
                FIB_AF_INET6,
                wire_words(&pkt.src_bytes_v6),
                wire_words(&pkt.dst_bytes_v6),
            )
        };

        egress_ifindex(ctx, family, src, dst, pkt.protocol, 0)
            .map(zone_for_ifindex)
            .and_then(|to_zone| interzone_policy(zone, to_zone))
    };

    let drop = match interzone {
        Some(policy) => policy == ZONE_POLICY_DENY,
        None => match zone_default_policy(zone) {
            Some(zone_policy) => zone_policy == ZONE_POLICY_DENY,
            None => read_default_policy() == DEFAULT_POLICY_DROP,
        },
    };

    if drop {
        emit_event(ctx_raw, ACTION_DROP, NO_RULE);
        increment_metric(ctx_raw, METRIC_DROPPED);
        count_zone(ctx_raw, zone, true);
        record(ctx_raw, ACTION_DROP, reason::DEFAULT, NO_RULE);
        Ok(xdp_action::XDP_DROP)
    } else {
        increment_metric(ctx_raw, METRIC_PASSED);
        count_zone(ctx_raw, zone, false);
        record(ctx_raw, ACTION_PASS, reason::DEFAULT, NO_RULE);
        Ok(xdp_action::XDP_PASS)
    }
}

// ── Packet processing ───────────────────────────────────────────────

#[inline(always)]
fn try_xdp_firewall(ctx: &XdpContext, ctx_raw: *mut core::ffi::c_void) -> Result<u32, ()> {
    // Parse Ethernet header
    let ethhdr: *const EthHdr = unsafe { ptr_at(ctx, 0)? };
    let mut ether_type = u16::from_be(unsafe { (*ethhdr).ether_type });
    let mut l3_offset = EthHdr::LEN;
    let mut flags: u8 = 0;

    // 802.1Q / 802.1ad tags. The outer tag is the one carried onward: on a
    // QinQ frame that is the service provider's tag, which is what a policy
    // is written against, and the inner customer tag is left in the frame.
    let (mut vlan_id, vlan_tagged) = parse_vlan_tags!(ctx, ether_type, l3_offset);
    if vlan_tagged {
        flags |= FLAG_VLAN;
    }

    // Hardware VLAN offload: when the NIC strips the 802.1Q tag before
    // delivering the frame, the manual parser above sees no VLAN header.
    // The bpf_xdp_metadata_rx_vlan_tag kfunc (kernel 6.8+) recovers
    // the stripped tag from NIC metadata.
    if vlan_id == 0 {
        if let Some((_proto, tci)) = unsafe { xdp_rx_vlan_tag(ctx_raw.cast_const()) } {
            vlan_id = tci & 0x0FFF;
            if vlan_id != 0 {
                flags |= FLAG_VLAN;
            }
        }
    }

    if ether_type == ETH_P_IP {
        process_firewall_v4(ctx_raw, l3_offset, vlan_id, flags)
    } else if ether_type == ETH_P_IPV6 {
        process_firewall_v6(ctx_raw, l3_offset, vlan_id, flags | FLAG_IPV6)
    } else if ether_type == ETH_P_ARP {
        // Hand ARP frames to the bounded VIP announcer (slot 3). The
        // entry point performs the tail-call; it falls back to
        // XDP_PASS when the announcer is not loaded so ARP still
        // reaches the host normally.
        Ok(XDP_ACTION_ARP_VIP)
    } else {
        increment_metric(ctx_raw, METRIC_PASSED);
        record(ctx_raw, ACTION_PASS, reason::DEFAULT, NO_RULE);
        Ok(xdp_action::XDP_PASS)
    }
}

/// The smallest IPv4 header: a smaller IHL is not a packet the host accepts,
/// and reading the transport header inside it would read the addresses.
const IPV4_MIN_HDR_LEN: usize = 20;

/// Drop a fragment shaped to hide its transport header from the rules: a
/// first fragment too short to hold the TCP header, or a TCP fragment placed
/// to overwrite the flags the first fragment carried (RFC 1858). The host
/// would reassemble both into a packet no rule saw.
#[inline(always)]
fn drop_evasive_fragment(ctx_raw: *mut core::ffi::c_void) -> u32 {
    increment_metric(ctx_raw, METRIC_DROPPED);
    record(ctx_raw, ACTION_DROP, reason::MALFORMED, NO_RULE);
    xdp_action::XDP_DROP
}

/// Set in what `frag_recall_v4` and `frag_recall_v6` return when the first
/// fragment was seen; the transport protocol sits in bits 32 to 39, the
/// source port in bits 16 to 31 and the destination port in bits 0 to 15.
/// Without it every field is zero: a later fragment whose first was not seen
/// matches no port rule.
const FRAG_RECALLED: u64 = 1 << 40;

#[inline(always)]
fn frag_ports(src_port: u16, dst_port: u16) -> u32 {
    (u32::from(src_port) << 16) | u32::from(dst_port)
}

#[inline(always)]
fn frag_pack(first: Option<frag::FragPortsValue>) -> u64 {
    match first {
        Some(first) => {
            FRAG_RECALLED
                | (u64::from(first.protocol) << 32)
                | (u64::from(first.src_port) << 16)
                | u64::from(first.dst_port)
        }
        None => 0,
    }
}

// The fragment key is 40 bytes: it is built in these frames of its own, so
// it never sits in the frame of the packet path above the rule scan, whose
// three frames share the 512-byte stack.

#[inline(never)]
fn frag_recall_v4(src_ip: u32, dst_ip: u32, id: u32, protocol: u8) -> u64 {
    let key = frag::key([src_ip, 0, 0, 0], [dst_ip, 0, 0, 0], id, protocol);
    frag_pack(frag::recall(&FW_FRAG_PORTS, &key))
}

#[inline(never)]
fn frag_remember_v4(src_ip: u32, dst_ip: u32, id: u32, protocol: u8, ports: u32) {
    let key = frag::key([src_ip, 0, 0, 0], [dst_ip, 0, 0, 0], id, protocol);
    frag::remember(
        &FW_FRAG_PORTS,
        &key,
        (ports >> 16) as u16,
        ports as u16,
        protocol,
    );
}

/// The addresses and identification are read from the packet context, which the IPv6 path fills
/// before it reads the ports. The IPv6 key carries protocol 0: a later
/// fragment names no transport protocol.
// Inline into `parse_l4_v6`, its only caller: one frame fewer on the
// IPv6 path, whose frames share 512 bytes.
#[inline(always)]
fn frag_recall_v6() -> u64 {
    let Some(pkt_ctx) = PKT_CTX.get_ptr(0) else {
        return 0;
    };
    let key = unsafe {
        frag::key(
            (*pkt_ctx).src_addr,
            (*pkt_ctx).dst_addr,
            (*pkt_ctx).frag_id,
            0,
        )
    };
    frag_pack(frag::recall(&FW_FRAG_PORTS, &key))
}

// Inline into `parse_l4_v6`, its only caller: one frame fewer on the
// IPv6 path, whose frames share 512 bytes.
#[inline(always)]
fn frag_remember_v6(protocol: u8, ports: u32) {
    let Some(pkt_ctx) = PKT_CTX.get_ptr(0) else {
        return;
    };
    let key = unsafe {
        frag::key(
            (*pkt_ctx).src_addr,
            (*pkt_ctx).dst_addr,
            (*pkt_ctx).frag_id,
            0,
        )
    };
    frag::remember(
        &FW_FRAG_PORTS,
        &key,
        (ports >> 16) as u16,
        ports as u16,
        protocol,
    );
}

/// IPv4 firewall processing: linear scan of FIREWALL_RULES array.
///
/// `#[inline(never)]` ensures this function gets its own stack frame
/// (56 bytes for `RuleScanCtx` + locals), separate from the IPv6 path.
#[inline(never)]
fn process_firewall_v4(
    ctx_raw: *mut core::ffi::c_void,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
) -> Result<u32, ()> {
    // BPF passes at most five arguments in registers (r1-r5); a sixth spills
    // to the stack, which the BPF backend rejects. Carry only the trusted
    // `ctx_raw` (the KF_TRUSTED kfuncs need it by value) and rebuild a local
    // `XdpContext` for the helper/`ptr_at` reads, which only need PTR_TO_CTX.
    let ctx_owned = XdpContext::new(ctx_raw.cast());
    let ctx = &ctx_owned;

    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    let protocol = unsafe { (*ipv4hdr).proto() }.unwrap_or(IpProto::Reserved);

    // Extract DSCP from TOS field (top 6 bits).
    let tos = unsafe { (*ipv4hdr).tos };
    let dscp = tos >> 2;

    // ihl() returns the header length in bytes (already multiplied by 4)
    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    if ihl < IPV4_MIN_HDR_LEN {
        return Err(());
    }
    let l4_offset = l3_offset + ihl;

    // Only the first fragment of a datagram carries its transport header.
    let flags_offset = u16::from_be_bytes(unsafe { (*ipv4hdr).frags });
    let frag_kind = frag::ipv4_fragment(flags_offset);
    let flags = if frag_kind == FRAG_LATER {
        flags | FLAG_FRAGMENT
    } else {
        flags
    };
    let frag_id = u32::from(u16::from_be_bytes(unsafe { (*ipv4hdr).id }));
    if frag_kind == FRAG_LATER
        && protocol == IpProto::Tcp
        && frag::ipv4_fragment_offset(flags_offset) == 1
    {
        // A TCP fragment at offset eight bytes rewrites the flags of the
        // header the first fragment carried (RFC 1858).
        return Ok(drop_evasive_fragment(ctx_raw));
    }

    // Parse L4 ports + TCP flags + ICMP type/code
    let mut tcp_flags: u8 = 0;
    let mut icmp_type: u8 = ICMP_WILDCARD;
    let mut icmp_code: u8 = ICMP_WILDCARD;

    let (src_port, dst_port) = match protocol {
        _ if frag_kind == FRAG_LATER => {
            let first = frag_recall_v4(src_ip, dst_ip, frag_id, protocol as u8);
            ((first >> 16) as u16, first as u16)
        }
        IpProto::Tcp
            if frag_kind == FRAG_FIRST && unsafe { ptr_at::<TcpHdr>(ctx, l4_offset) }.is_err() =>
        {
            // A first fragment too short for the TCP header leaves its
            // flags to a later fragment (RFC 1858).
            return Ok(drop_evasive_fragment(ctx_raw));
        }
        IpProto::Tcp => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            // Extract TCP flags byte (offset 13 in TCP header).
            // network_types TcpHdr stores flags in individual bitfields;
            // read the raw byte at offset 13 for the flags bitmask.
            // Read raw TCP flags byte at offset 13 in the TCP header.
            tcp_flags = unsafe { *(tcphdr as *const u8).add(13) };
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
        IpProto::Icmp => {
            let icmphdr: *const IcmpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            icmp_type = unsafe { (*icmphdr).r#type };
            icmp_code = unsafe { (*icmphdr).code };
            (0u16, 0u16)
        }
        _ => (0u16, 0u16),
    };
    if frag_kind == FRAG_FIRST && !traced(ctx_raw) {
        frag_remember_v4(
            src_ip,
            dst_ip,
            frag_id,
            protocol as u8,
            frag_ports(src_port, dst_port),
        );
    }
    let l4 = launder_l4(
        u64::from(src_port)
            | (u64::from(dst_port) << 16)
            | (u64::from(tcp_flags) << 32)
            | (u64::from(icmp_type) << 40)
            | (u64::from(icmp_code) << 48)
            | (u64::from(flags) << 56),
    );
    let (src_port, dst_port) = (l4 as u16, (l4 >> 16) as u16);
    let (tcp_flags, icmp_type, icmp_code, flags) = (
        (l4 >> 32) as u8,
        (l4 >> 40) as u8,
        (l4 >> 48) as u8,
        (l4 >> 56) as u8,
    );

    let src_addr = [src_ip, 0, 0, 0];
    let dst_addr = [dst_ip, 0, 0, 0];

    // Populate per-CPU packet context for apply_action / emit_event.
    let pkt_ctx = PKT_CTX.get_ptr_mut(0).ok_or(())?;
    unsafe {
        (*pkt_ctx).src_addr = src_addr;
        (*pkt_ctx).dst_addr = dst_addr;
        (*pkt_ctx).src_port = src_port;
        (*pkt_ctx).dst_port = dst_port;
        (*pkt_ctx).protocol = protocol as u8;
        (*pkt_ctx).flags = flags;
        (*pkt_ctx).vlan_id = vlan_id;
        (*pkt_ctx).l3_offset = l3_offset as u16;
        (*pkt_ctx).l4_offset = l4_offset as u16;
    }

    // What userspace has loaded nothing into, read once for this packet.
    let gates = empty_features();

    // Phase 0: a source refused for its connection rate is dropped until
    // `overload_ttl_secs` has passed. Only check_connection_limits writes
    // that table, and only with a per-source ceiling configured, so with
    // none the probe can only miss.
    if !feature_empty(gates, FW_EMPTY_SRC_LIMITS)
        && overload_still_stands(&SrcCounterKey::from_v4(src_ip), traced(ctx_raw))
    {
        increment_metric(ctx_raw, METRIC_DROPPED);
        record(ctx_raw, ACTION_DROP, reason::LIST, NO_RULE);
        return Ok(xdp_action::XDP_DROP);
    }

    // Phase 0: Conntrack lookup.
    // Look up the connection state once; used for fast-path bypass and
    // ct_state_mask matching during the rule scan.
    // Phase 0: Kernel CT lookup via bpf_xdp_ct_lookup kfunc.
    // Reads nf_conn->status via bpf_probe_read_kernel at runtime
    // BTF-resolved offsets. Replaces the CT_TABLE_V4 shadow map.
    let ct_state: u8 = if ct_gate_open() {
        launder_ct_state(kernel_ct_lookup_v4(
            ctx_raw,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol as u8,
        ))
    } else {
        CT_STATE_UNKNOWN
    };

    arm_shadow(
        ctx_raw,
        SHADOW_FAMILY_V4,
        ct_state,
        pack_shadow_l4(tcp_flags, icmp_type, icmp_code, dscp),
    );

    // Phase 1: LPM Trie lookup - O(log n) for CIDR-only rules.
    // Keys use network byte order for correct prefix matching.
    if !feature_empty(gates, FW_EMPTY_LPM_V4) {
        if let Some(action) = live_lpm_action(&FW_LPM_SRC_V4, src_ip.to_be_bytes()) {
            return apply_fast_path_action(
                ctx_raw,
                action,
                ct_state,
                SrcCounterKey::from_v4(src_ip),
                gates,
                fast_path::LPM_SRC,
                -1,
            );
        }
        if let Some(action) = live_lpm_action(&FW_LPM_DST_V4, dst_ip.to_be_bytes()) {
            return apply_fast_path_action(
                ctx_raw,
                action,
                ct_state,
                SrcCounterKey::from_v4(src_ip),
                gates,
                fast_path::LPM_DST,
                -1,
            );
        }
    }

    // One read of the generation word decides which rule set this packet is
    // judged against, fast-path keys and array alike. A reload writes the
    // other bank and flips this word last, so a packet never meets half of
    // the old set and half of the new one.
    let generation = FIREWALL_RULE_COUNT.get(0).copied().unwrap_or(0);
    let bank = generation_bank(generation);

    // Phase 1b: 5-tuple exact-match HashMap lookup - O(1).
    if !feature_empty(gates, FW_EMPTY_HASH_5TUPLE) {
        let hash_key_5t = FwHashKey5Tuple {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol: protocol as u8,
            bank: bank as u8,
            _pad: [0; 2],
        };
        if let Some(val) = unsafe { FW_HASH_5TUPLE.get(&hash_key_5t) } {
            return apply_fast_path_action(
                ctx_raw,
                val.action,
                ct_state,
                SrcCounterKey::from_v4(src_ip),
                gates,
                fast_path::HASH_5TUPLE,
                fast_hit_slot(false, bank, val.hit).map_or(-1, |slot| slot as i32),
            );
        }
    }

    // Phase 1c: protocol+port table - O(1), an index rather than a hash.
    if !feature_empty(gates, FW_EMPTY_HASH_PORT)
        && let Some(index) = port_table_index(false, bank, protocol as u8, dst_port)
        && let Some(val) = FW_PORT_TABLE.get(index)
        && val.set != 0
    {
        return apply_fast_path_action(
            ctx_raw,
            val.action,
            ct_state,
            SrcCounterKey::from_v4(src_ip),
            gates,
            fast_path::HASH_PORT,
            fast_hit_slot(false, bank, val.hit).map_or(-1, |slot| slot as i32),
        );
    }

    // Phase 2: Linear scan for complex rules (port ranges, VLAN, MAC, CT state).
    // ESTABLISHED/RELATED flows run this scan too, so an explicit deny rule of
    // any shape (port range, VLAN, MAC, tcp-flags, ct-state mask, ICMP) is
    // enforced mid-flow against an already-established connection -
    // apply_action(DROP) then kills the kernel CT entry via kill_flow_via_xdp_ct.
    // Conntrack state only grants passage in the ABSENCE of a matching rule
    // (handled after the scan), never over one.
    let count = generation_count(generation).min(MAX_FIREWALL_RULES);
    let base = bank_base(bank);

    // Scan rules via bpf_loop: the instruction count does not grow with the
    // rule count, so up to 4096 rules load without complexity limits. The
    // match itself is a global function, verified once (see above).
    // The scan context is on the stack (not a PerCpuArray map value) because
    // kernel 6.17+ requires the bpf_loop callback_ctx (R3) to be a stack
    // frame pointer, not a map_value pointer.
    // With no rule of this family loaded there is nothing to walk, and the
    // helper call, the interface-group read and the tenant resolution under
    // it are all paid for a scan that would return on its first callback.
    let (matched_action, matched_rule_idx, matched_max_states): (i32, i32, u16) = if count == 0 {
        (-1, -1, 0)
    } else {
        let iface_groups = get_iface_groups(ctx, gates);
        let ifindex = ctx.ingress_ifindex() as u32;
        let tenant_id = unsafe { resolve_tenant_id(ifindex, vlan_id, src_ip, gates) };

        // Read MACs via inline asm (u32+u16 loads). LLVM cannot outline these
        // into memcpy, and the bounds proof from ptr_at stays in this frame.
        // Only the linear scan compares them, and only for a rule carrying
        // MATCH2_SRC_MAC / MATCH2_DST_MAC, so a fast-path hit and a ruleless
        // family pay nothing for the twelve bytes.
        let ethhdr: *const EthHdr = unsafe { ptr_at(ctx, 0)? };
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        unsafe {
            let p = ethhdr as *const u8;
            copy_mac_asm!(dst_mac.as_mut_ptr(), p);
            copy_mac_asm!(src_mac.as_mut_ptr(), p.add(6));
        }

        let mut scan_ctx = RuleScanCtx {
            count,
            base,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol: protocol as u8,
            vlan_id,
            ct_state,
            tcp_flags,
            icmp_type,
            icmp_code,
            dscp,
            src_mac: [0; 6],
            dst_mac: [0; 6],
            matched_action: -1,
            matched_rule_idx: -1,
            matched_max_states: 0,
            iface_groups,
            tenant_id,
            _pad: [0; 2],
        };
        scan_ctx.src_mac = src_mac;
        scan_ctx.dst_mac = dst_mac;
        fw_scan_rules_v4(&mut scan_ctx);
        (
            scan_ctx.matched_action,
            scan_ctx.matched_rule_idx,
            scan_ctx.matched_max_states,
        )
    };

    if matched_action >= 0 {
        let action = matched_action as u8;
        count_hit(ctx_raw, rule_slot(false, base, matched_rule_idx));
        // For PASS/LOG on NEW connections, enforce connection limits.
        if (action == ACTION_PASS || action == ACTION_LOG)
            && (ct_state == CT_STATE_NEW || ct_state == 0xFF)
        {
            if !check_connection_limits(
                SrcCounterKey::from_v4(src_ip),
                rule_slot(false, base, matched_rule_idx),
                matched_max_states,
                traced(ctx_raw),
            ) {
                // Connection limit exceeded → DROP.
                emit_event(ctx_raw, ACTION_DROP, matched_rule_idx as u32);
                increment_metric(ctx_raw, METRIC_DROPPED);
                record(ctx_raw, ACTION_DROP, reason::RATE, matched_rule_idx as u32);
                return Ok(xdp_action::XDP_DROP);
            }
        }
        if action == ACTION_PASS || action == ACTION_LOG {
            let mark = FIREWALL_RULES
                .get(base + matched_rule_idx as u32)
                .map_or(DSCP_MARK_NONE, |r| r.dscp_mark);
            if mark != DSCP_MARK_NONE {
                mark_dscp_v4(ctx, l3_offset, mark)?;
            }
        }
        return apply_action(ctx_raw, action, reason::RULE, matched_rule_idx as u32);
    }

    // No explicit rule matched. ESTABLISHED/RELATED flows were already granted
    // passage by conntrack, so they bypass the default policy: a default-deny
    // must not tear down live connections that no longer match any rule. A
    // flow is established only once the other side answered, so a stream seen
    // one way is NEW here. Only NEW/unknown flows fall through to the default
    // policy.
    if ct_state == CT_STATE_ESTABLISHED || ct_state == CT_STATE_RELATED {
        increment_metric(ctx_raw, METRIC_PASSED);
        record(ctx_raw, ACTION_PASS, reason::ESTABLISHED, NO_RULE);
        return Ok(xdp_action::XDP_PASS);
    }

    // No rule matched - apply default policy
    apply_default_policy(ctx, ctx_raw)
}

// ── Shadow rules ────────────────────────────────────────────────────

/// Pack the four one-byte L4 facts the shadow scan reads, so arming stays
/// within the five argument registers.
#[inline(always)]
fn pack_shadow_l4(tcp_flags: u8, icmp_type: u8, icmp_code: u8, dscp: u8) -> u32 {
    u32::from(tcp_flags)
        | (u32::from(icmp_type) << 8)
        | (u32::from(icmp_code) << 16)
        | (u32::from(dscp) << 24)
}

/// Leave what the shadow scan needs beside `PacketCtx`, when this family has
/// a shadow rule. Nothing here is read by the verdict.
///
/// A trace is never armed: a synthetic packet must not count as traffic a
/// rule would have changed.
#[inline(never)]
fn arm_shadow(ctx_raw: *mut core::ffi::c_void, family: u32, ct_state: u8, l4: u32) {
    let count = match FW_SHADOW_COUNT.get(family) {
        Some(&c) => c,
        None => 0,
    };
    if count == 0 || traced(ctx_raw) {
        return;
    }
    let Some(meta) = SHADOW_META.get_ptr_mut(0) else {
        return;
    };
    let Some(pkt) = PKT_CTX.get(0) else {
        return;
    };
    let ctx_owned = XdpContext::new(ctx_raw.cast());
    let ctx = &ctx_owned;
    let Ok(ethhdr) = (unsafe { ptr_at::<EthHdr>(ctx, 0) }) else {
        return;
    };
    let gates = empty_features();
    let ifindex = ctx.ingress_ifindex() as u32;
    let tenant_id = if family == SHADOW_FAMILY_V4 {
        unsafe { resolve_tenant_id(ifindex, pkt.vlan_id, pkt.src_addr[0], gates) }
    } else {
        unsafe { resolve_tenant_id_v6(ifindex, pkt.vlan_id, &pkt.src_addr, gates) }
    };
    unsafe {
        let p = ethhdr as *const u8;
        copy_mac_asm!((*meta).dst_mac.as_mut_ptr(), p);
        copy_mac_asm!((*meta).src_mac.as_mut_ptr(), p.add(6));
        (*meta).ct_state = ct_state;
        (*meta).tcp_flags = (l4 & 0xFF) as u8;
        (*meta).icmp_type = ((l4 >> 8) & 0xFF) as u8;
        (*meta).icmp_code = ((l4 >> 16) & 0xFF) as u8;
        (*meta).dscp = (l4 >> 24) as u8;
        (*meta).iface_groups = get_iface_groups(ctx, gates);
        (*meta).tenant_id = tenant_id;
        (*meta).armed = 1;
    }
}

/// Context passed through `bpf_loop` to the shadow callbacks.
#[repr(C)]
struct ShadowScanCtx {
    count: u32,
    src_addr: [u32; 4],
    dst_addr: [u32; 4],
    iface_groups: u32,
    tenant_id: u32,
    /// First counter slot of the family.
    slot_base: u32,
    now_ns: u64,
    /// Bit `i` set: rule `i` of the family matched the packet.
    matched: u64,
    /// Bit `i` set: rule `i` would have dropped or rejected it.
    would_deny: u64,
    src_port: u16,
    dst_port: u16,
    vlan_id: u16,
    protocol: u8,
    live_verdict: u8,
    ct_state: u8,
    tcp_flags: u8,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    _pad: [u8; 7],
}

// The sum of the fields, as for the rule scan contexts above.
const _: () = assert!(core::mem::size_of::<ShadowScanCtx>() == 104);

/// Read every shadow rule of the packet's family against the verdict already
/// taken. Only a pass and a drop or reject are verdicts a rule could have
/// contradicted; the ARP hand-off is neither.
///
/// Returns the verdict unchanged. It is read back from `SHADOW_META` rather
/// than kept in a register, so no path into this function is told apart by
/// the verdict it carries and the scan is verified once.
#[inline(never)]
fn settle_shadow(action: u32) -> u32 {
    let Some(meta) = SHADOW_META.get_ptr_mut(0) else {
        return action;
    };
    unsafe { core::ptr::write_volatile(&raw mut (*meta).verdict, action) };
    read_shadow(meta);
    unsafe { core::ptr::read_volatile(&raw const (*meta).verdict) }
}

#[inline(always)]
fn read_shadow(meta: *mut ShadowMeta) {
    if unsafe { (*meta).armed } == 0 {
        return;
    }
    unsafe { (*meta).armed = 0 };
    let action = unsafe { core::ptr::read_volatile(&raw const (*meta).verdict) };
    let live_verdict = if action == xdp_action::XDP_PASS {
        SHADOW_VERDICT_ALLOW
    } else if action == xdp_action::XDP_DROP || action == XDP_ACTION_REJECT {
        SHADOW_VERDICT_DENY
    } else {
        return;
    };
    let Some(pkt) = PKT_CTX.get(0) else {
        return;
    };
    let v6 = (pkt.flags & FLAG_IPV6) != 0;
    let family = if v6 {
        SHADOW_FAMILY_V6
    } else {
        SHADOW_FAMILY_V4
    };
    let count = match FW_SHADOW_COUNT.get(family) {
        Some(&c) => c,
        None => 0,
    };
    if count == 0 {
        return;
    }
    let mut scan = unsafe {
        ShadowScanCtx {
            count,
            src_addr: pkt.src_addr,
            dst_addr: pkt.dst_addr,
            src_port: pkt.src_port,
            dst_port: pkt.dst_port,
            protocol: pkt.protocol,
            live_verdict,
            vlan_id: pkt.vlan_id,
            ct_state: (*meta).ct_state,
            tcp_flags: (*meta).tcp_flags,
            icmp_type: (*meta).icmp_type,
            icmp_code: (*meta).icmp_code,
            dscp: (*meta).dscp,
            src_mac: (*meta).src_mac,
            dst_mac: (*meta).dst_mac,
            iface_groups: (*meta).iface_groups,
            tenant_id: (*meta).tenant_id,
            now_ns: bpf_ktime_get_boot_ns(),
            matched: 0,
            would_deny: 0,
            slot_base: if v6 { MAX_SHADOW_RULES } else { 0 },
            _pad: [0; 7],
        }
    };
    // Matching and counting are two passes: in one callback the verifier
    // would walk every counting branch once per matching path.
    let any = if v6 {
        fw_scan_shadow_v6(&mut scan)
    } else {
        fw_scan_shadow_v4(&mut scan)
    };
    if any == 0 {
        return;
    }
    let scan_ptr = &mut scan as *mut ShadowScanCtx as *mut c_void;
    unsafe {
        bpf_loop(
            MAX_SHADOW_RULES,
            count_shadow_slot as *mut c_void,
            scan_ptr,
            0,
        );
    }
}

/// Mark rule `index` of the family as matched, and whether it would deny.
#[inline(always)]
fn mark_shadow(lctx: &mut ShadowScanCtx, index: u32, rule_action: u8) {
    let bit = 1u64 << (index & 63);
    lctx.matched |= bit;
    if rule_action != ACTION_PASS && rule_action != ACTION_LOG {
        lctx.would_deny |= bit;
    }
}

/// Callback for `bpf_loop`: count the packet against rule `index` when the
/// matching pass marked it.
unsafe extern "C" fn count_shadow_slot(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &*(ctx as *const ShadowScanCtx);
        if index >= lctx.count || index >= MAX_SHADOW_RULES {
            return 1;
        }
        let bit = 1u64 << (index & 63);
        if lctx.matched & bit == 0 {
            return 0;
        }
        let would = if lctx.would_deny & bit == 0 {
            SHADOW_VERDICT_ALLOW
        } else {
            SHADOW_VERDICT_DENY
        };
        count_shadow(lctx, lctx.slot_base + index, would);
        0
    }
}

/// Callback for `bpf_loop`: read one IPv4 shadow rule. Every rule is read,
/// not only the first that matches, since each is counted on its own.
unsafe extern "C" fn scan_shadow_v4(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut ShadowScanCtx);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = FW_SHADOW_RULES.get(index)
            && shadow_matches_v4(rule, lctx)
        {
            mark_shadow(lctx, index, rule.action);
        }
        0
    }
}

/// Callback for `bpf_loop`: read one IPv6 shadow rule.
unsafe extern "C" fn scan_shadow_v6(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut ShadowScanCtx);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = FW_SHADOW_RULES_V6.get(index)
            && shadow_matches_v6(rule, lctx)
        {
            mark_shadow(lctx, index, rule.action);
        }
        0
    }
}

/// Count one matched packet against a shadow rule's slot: the packet, its flow
/// on first sight, and, when the rule would have decided otherwise, the flow
/// in the sample.
#[inline(always)]
fn count_shadow(lctx: &ShadowScanCtx, slot: u32, would: u8) {
    let changed = would != lctx.live_verdict;
    let Some(stats) = FW_SHADOW_STATS.get_ptr_mut(slot) else {
        return;
    };
    let key = ShadowFlowKey {
        slot: slot as u16,
        protocol: lctx.protocol,
        _pad: 0,
        src_port: lctx.src_port,
        dst_port: lctx.dst_port,
        src_addr: lctx.src_addr,
        dst_addr: lctx.dst_addr,
    };
    unsafe {
        (*stats).packets += 1;
        if FW_SHADOW_FLOWS.get_ptr(&key).is_none() && FW_SHADOW_FLOWS.insert(&key, &1u8, 0).is_ok()
        {
            (*stats).flows += 1;
        }
        if !changed {
            return;
        }
        (*stats).changed_packets += 1;
        if let Some(sample) = FW_SHADOW_SAMPLE.get_ptr_mut(&key) {
            (*sample).last_seen_ns = lctx.now_ns;
            (*sample).packets += 1;
            return;
        }
        let sample = ShadowSample {
            first_seen_ns: lctx.now_ns,
            last_seen_ns: lctx.now_ns,
            packets: 1,
            live_verdict: lctx.live_verdict,
            _pad: [0; 7],
        };
        if FW_SHADOW_SAMPLE.insert(&key, &sample, 0).is_ok() {
            (*stats).changed_flows += 1;
        }
    }
}

/// Check if an IPv4 rule matches the packet fields.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn match_rule_v4(
    rule: &FirewallRuleEntry,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    vlan_id: u16,
    ct_state: u8,
    tcp_flags: u8,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
) -> bool {
    let flags = rule.match_flags;
    let flags2 = rule.match_flags2;

    // Protocol check
    if (flags & MATCH_PROTO) != 0 && rule.protocol != protocol {
        return false;
    }

    // Source MAC check (L2, before IP parsing)
    if (flags2 & MATCH2_SRC_MAC) != 0 && !mac_eq(src_mac, &rule.src_mac) {
        return false;
    }

    // Destination MAC check (L2)
    if (flags2 & MATCH2_DST_MAC) != 0 && !mac_eq(dst_mac, &rule.dst_mac) {
        return false;
    }

    // Source IP (CIDR match: masked comparison), with optional negation
    if (flags & MATCH_SRC_IP) != 0 {
        let matched = (src_ip & rule.src_mask) == rule.src_ip;
        let negated = (flags2 & MATCH2_NEGATE_SRC) != 0;
        if matched == negated {
            return false;
        }
    }

    // Destination IP (CIDR match), with optional negation
    if (flags & MATCH_DST_IP) != 0 {
        let matched = (dst_ip & rule.dst_mask) == rule.dst_ip;
        let negated = (flags2 & MATCH2_NEGATE_DST) != 0;
        if matched == negated {
            return false;
        }
    }

    // Source port range
    if (flags & MATCH_SRC_PORT) != 0
        && (src_port < rule.src_port_start || src_port > rule.src_port_end)
    {
        return false;
    }

    // Destination port range
    if (flags & MATCH_DST_PORT) != 0
        && (dst_port < rule.dst_port_start || dst_port > rule.dst_port_end)
    {
        return false;
    }

    // VLAN check (VLAN_ANY = match any, 0 = untagged only)
    if rule.vlan_id != VLAN_ANY && rule.vlan_id != vlan_id {
        return false;
    }

    // Conntrack state check
    if (flags & MATCH_CT_STATE) != 0 {
        let ct_bit = ct_state_to_bitmask(ct_state);
        if (rule.ct_state_mask & ct_bit) == 0 {
            return false;
        }
    }

    // TCP flags check: (packet_flags & mask) == match_value
    if (flags2 & MATCH2_TCP_FLAGS) != 0 && (tcp_flags & rule.tcp_flags_mask) != rule.tcp_flags_match
    {
        return false;
    }

    // ICMP type check
    if (flags2 & MATCH2_ICMP_TYPE) != 0 && icmp_type != rule.icmp_type {
        return false;
    }

    // ICMP code check
    if (flags2 & MATCH2_ICMP_CODE) != 0 && icmp_code != rule.icmp_code {
        return false;
    }

    // DSCP check
    if (flags2 & MATCH2_DSCP) != 0 && dscp != rule.dscp_match {
        return false;
    }

    // IP set checks
    if (flags & MATCH_SRC_SET) != 0 && !in_set_v4(rule.src_set_id, src_ip) {
        return false;
    }
    if (flags & MATCH_DST_SET) != 0 && !in_set_v4(rule.dst_set_id, dst_ip) {
        return false;
    }

    true
}

/// Compare two 6-byte MAC addresses for equality.
#[inline(always)]
fn mac_eq(a: &[u8; 6], b: &[u8; 6]) -> bool {
    // Compiler optimizes to 4+2 byte loads on x86.
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3] && a[4] == b[4] && a[5] == b[5]
}

/// Whether a refusal for this source's connection rate still stands. One
/// that has run out is taken out of the table on the way, unless the packet
/// is traced, which writes nothing.
///
/// Kept out of line so the IPv6 path, whose frame sits on the deepest call
/// chain, carries none of this on its own stack.
#[inline(never)]
fn overload_still_stands(src_key: &SrcCounterKey, traced: bool) -> bool {
    let Some(at) = (unsafe { FW_OVERLOAD.get(src_key) }).copied() else {
        return false;
    };
    // No configuration yet is no TTL to judge against: keep refusing rather
    // than opening the fast path on a map userspace has not filled.
    let Some(cfg) = CT_CONFIG.get(0) else {
        return true;
    };
    // A zero TTL refuses until the agent restarts, as the counter's mark does.
    if cfg.overload_ttl_secs == 0 {
        return true;
    }
    let ttl_ns = u64::from(cfg.overload_ttl_secs) * 1_000_000_000;
    if unsafe { bpf_ktime_get_boot_ns() }.saturating_sub(at) < ttl_ns {
        return true;
    }
    if !traced {
        let _ = FW_OVERLOAD.remove(src_key);
    }
    false
}

/// One connection in the first word of a [`SrcStateCounter`]: `conn_count`
/// is its low half and `conn_rate` its high half on this little-endian
/// target, so one locked add counts both.
const SRC_ONE_CONN: u64 = 1 | (1 << 32);
/// Takes one connection back from `conn_count`, the low half: the two's
/// complement of one, which borrows nothing from `conn_rate` while the
/// count it lowers is at least one.
const SRC_ONE_CONN_BACK: u64 = u64::MAX;
/// Keeps `conn_count` and clears `conn_rate`.
const SRC_COUNT_ONLY: u64 = 0xFFFF_FFFF;

/// The first word of a source counter: `conn_count` and `conn_rate`.
#[inline(always)]
fn src_counts(c: *mut SrcStateCounter) -> *mut u64 {
    c.cast::<u64>()
}

/// The word holding a source counter's `flags` and its padding.
#[inline(always)]
fn src_flags(c: *mut SrcStateCounter) -> *mut u64 {
    // SAFETY: `flags` starts the third aligned word of the 32-byte value.
    unsafe { c.cast::<u8>().add(16).cast::<u64>() }
}

/// Check per-source connection limits and per-rule state limits.
///
/// Returns `true` if the connection should be allowed, `false` if it
/// should be dropped due to exceeding limits.
///
/// Only called for NEW connections (ct_state == CT_STATE_NEW or 0xFF)
/// that matched an ALLOW rule.
///
/// Every CPU admitting a connection from one source, or under one rule, at
/// the same instant writes the same shared value. Each count is moved with
/// one locked instruction and judged on the value it held before, so two
/// admissions never read the same count and the ceiling holds; one turned
/// away gives its count back. A count may sit one above a ceiling for the
/// instant between taking and giving back, which refuses rather than admits.
///
/// A traced packet is measured against the same counters and writes none of
/// them back: the answer is the one the next live packet would get.
#[inline(never)]
fn check_connection_limits(
    src_key: SrcCounterKey,
    rule_idx: i32,
    max_rule_states: u16,
    traced: bool,
) -> bool {
    // Read conntrack config for global limits.
    let cfg = match CT_CONFIG.get(0) {
        Some(c) => c,
        None => return true, // No config → no limits
    };
    let src_limited = cfg.max_src_states > 0 || cfg.max_src_conn_rate > 0;
    let rule_limited = max_rule_states > 0 && rule_idx >= 0;
    if !src_limited && !rule_limited {
        return true;
    }
    // One clock read for the whole admission: the source window and the
    // hold's admission time are the same instant.
    let now = unsafe { bpf_ktime_get_boot_ns() };

    // A flow already counted is not counted again: the ceiling is on open
    // connections, and a second packet of one connection is not a second
    // connection, whatever conntrack verdict it arrived with.
    let hold_key = fill_limit_hold_key();
    let held = match hold_key {
        Some(k) => unsafe { CT_LIMIT_HOLDS.get(&*k) }.is_some(),
        None => false,
    };

    // The source counter this admission added to, given back if the rule's
    // ceiling turns it away.
    let mut counted_src: Option<*mut SrcStateCounter> = None;
    if src_limited {
        match CT_SRC_COUNTERS.get_ptr_mut(&src_key) {
            Some(c) => {
                // Already overloaded and the mark still stands → DROP.
                if unsafe { (*c).is_overloaded(cfg.overload_ttl_secs, now) } {
                    return false;
                }
                if held {
                    return true;
                }
                match admit_source(cfg, c, src_key, now, traced) {
                    Some(true) => counted_src = Some(c),
                    Some(false) => {}
                    None => return false,
                }
            }
            None => {
                if held {
                    return true;
                }
                if !traced {
                    let first = SrcStateCounter {
                        conn_count: 1,
                        conn_rate: 1,
                        window_start_ns: now,
                        flags: 0,
                        _pad: [0; 7],
                        overloaded_at_ns: 0,
                    };
                    // Another CPU may have created it since the lookup: the
                    // connection is then added to the one it created.
                    if CT_SRC_COUNTERS
                        .insert(&src_key, &first, u64::from(BPF_NOEXIST))
                        .is_err()
                        && let Some(c) = CT_SRC_COUNTERS.get_ptr_mut(&src_key)
                    {
                        unsafe { ebpf_helpers::atomic::add(src_counts(c), SRC_ONE_CONN) };
                    }
                    counted_src = CT_SRC_COUNTERS.get_ptr_mut(&src_key);
                }
            }
        }
    } else if held {
        return true;
    }

    // Check per-rule state limit.
    let mut counted_rule = LIMIT_HOLD_NO_RULE;
    if rule_limited && let Some(count_ptr) = FW_RULE_STATE_COUNT.get_ptr_mut(rule_idx as u32) {
        let ceiling = u64::from(max_rule_states);
        // A rule at its ceiling refuses on a read: a flood of new
        // connections against it writes nothing to the slot every CPU shares.
        let at_ceiling = unsafe { core::ptr::read_volatile(count_ptr) } >= ceiling;
        let refused = if traced || at_ceiling {
            at_ceiling
        } else if unsafe { ebpf_helpers::atomic::fetch_add(count_ptr, 1) } >= ceiling {
            unsafe { ebpf_helpers::atomic::add(count_ptr, u64::MAX) };
            true
        } else {
            counted_rule = rule_idx;
            false
        };
        if refused {
            if let Some(c) = counted_src {
                unsafe { ebpf_helpers::atomic::add(src_counts(c), SRC_ONE_CONN_BACK) };
            }
            return false;
        }
    }

    if !traced && let Some(k) = hold_key {
        let hold = LimitHold {
            rule_idx: counted_rule,
            counted_src: src_limited as u8,
            _pad: [0; 3],
            admitted_ns: now,
        };
        let _ = CT_LIMIT_HOLDS.insert(unsafe { &*k }, &hold, 0);
    }

    true
}

/// Count a new connection against a source that already has a counter.
/// `None` refuses it; `Some(true)` counted it, `Some(false)` admits it
/// without counting (a traced packet, which writes nothing).
#[inline(always)]
fn admit_source(
    cfg: &ConnTrackConfig,
    c: *mut SrcStateCounter,
    src_key: SrcCounterKey,
    now: u64,
    traced: bool,
) -> Option<bool> {
    let window_ns = u64::from(cfg.conn_rate_window_secs) * 1_000_000_000;
    let start = unsafe { (*c).window_start_ns };
    let window_over = now.saturating_sub(start) >= window_ns;

    if traced {
        let counter = unsafe { *c };
        if cfg.max_src_states > 0 && counter.conn_count >= cfg.max_src_states {
            return None;
        }
        if cfg.max_src_conn_rate > 0 && !window_over && counter.conn_rate >= cfg.max_src_conn_rate {
            return None;
        }
        return Some(false);
    }

    // Reaching here means the mark, if there is one, has run out: clear it so
    // the source is measured from now rather than carrying a flag nothing
    // reads.
    if unsafe { (*c).flags } & SRC_COUNTER_FLAG_OVERLOADED != 0 {
        unsafe { ebpf_helpers::atomic::and(src_flags(c), !u64::from(SRC_COUNTER_FLAG_OVERLOADED)) };
    }
    // The first CPU to move the window on starts the new one's rate.
    if window_over
        && unsafe { ebpf_helpers::atomic::exchange(&raw mut (*c).window_start_ns, now) } == start
    {
        unsafe { ebpf_helpers::atomic::and(src_counts(c), SRC_COUNT_ONLY) };
    }

    // A source at its ceiling of open connections is refused on a read, so
    // its flood writes nothing to the counter every CPU shares.
    let seen = unsafe { core::ptr::read_volatile(src_counts(c)) };
    if cfg.max_src_states > 0 && seen as u32 >= cfg.max_src_states {
        return None;
    }
    let before = unsafe { ebpf_helpers::atomic::fetch_add(src_counts(c), SRC_ONE_CONN) };
    let conn_count = before as u32;
    let conn_rate = (before >> 32) as u32;
    if cfg.max_src_states > 0 && conn_count >= cfg.max_src_states {
        unsafe { ebpf_helpers::atomic::add(src_counts(c), SRC_ONE_CONN_BACK) };
        return None;
    }
    if cfg.max_src_conn_rate > 0 && conn_rate >= cfg.max_src_conn_rate {
        unsafe { ebpf_helpers::atomic::add(src_counts(c), SRC_ONE_CONN_BACK) };
        // Rate exceeded → mark as overloaded. The time is written before the
        // flag, so a reader that sees the flag dates it.
        unsafe {
            ebpf_helpers::atomic::exchange(&raw mut (*c).overloaded_at_ns, now);
            ebpf_helpers::atomic::or(src_flags(c), u64::from(SRC_COUNTER_FLAG_OVERLOADED));
        }
        // Refused at the fast path from now on, either family.
        let _ = FW_OVERLOAD.insert(&src_key, &now, 0);
        return None;
    }
    Some(true)
}

/// The per-rule counter slot of a matched array rule, or -1 for no match.
#[inline(always)]
fn rule_slot(v6: bool, base: u32, matched_rule_idx: i32) -> i32 {
    if matched_rule_idx < 0 {
        return -1;
    }
    rule_state_slot(v6, base, matched_rule_idx as u32) as i32
}

/// The time this packet is judged at, read from the clock once: the rule's
/// last-hit stamp and the event gate ask for it on the same packet. It is
/// kept in the gate's scratch slot, which the entry point clears before each
/// packet, so a stale instant never outlives the packet it was read for.
#[inline(always)]
fn packet_clock() -> u64 {
    let Some(slot) = FW_EVENT_GATE_SLOT.get_ptr_mut(0) else {
        return unsafe { bpf_ktime_get_boot_ns() };
    };
    // SAFETY: a per-CPU slot this run alone writes.
    unsafe {
        if (*slot).now_ns == 0 {
            (*slot).now_ns = bpf_ktime_get_boot_ns();
        }
        (*slot).now_ns
    }
}

/// Clear the instant [`packet_clock`] keeps, before a new packet is judged.
#[inline(always)]
fn forget_packet_clock() {
    if let Some(slot) = FW_EVENT_GATE_SLOT.get_ptr_mut(0) {
        // SAFETY: a per-CPU slot this run alone writes.
        unsafe { (*slot).now_ns = 0 };
    }
}

/// Count a packet against the rule that decided it. A trace is not traffic,
/// and a slot of -1 (a prefix-trie entry, a fast-path entry past the counted
/// ones) has no counter.
#[inline(always)]
fn count_hit(ctx_raw: *mut core::ffi::c_void, slot: i32) {
    if slot < 0 || traced(ctx_raw) {
        return;
    }
    let slot = slot as u32;
    if let Some(packets) = FW_RULE_HITS.get_ptr_mut(slot) {
        unsafe { *packets += 1 };
    }
    if let Some(last) = FW_RULE_LAST_HIT.get_ptr_mut(slot) {
        let now = packet_clock();
        unsafe {
            if now > *last + 1_000_000_000 {
                *last = now;
            }
        }
    }
}

/// Build the admitted-flow key of the packet being judged in its per-CPU
/// scratch slot, from the tuple both address families leave in `PKT_CTX`.
#[inline(always)]
fn fill_limit_hold_key() -> Option<*const LimitHoldKey> {
    let pkt = PKT_CTX.get(0)?;
    let k = LIMIT_HOLD_SCRATCH.get_ptr_mut(0)?;
    unsafe {
        (*k).src = pkt.src_addr;
        (*k).dst = pkt.dst_addr;
        (*k).src_port = pkt.src_port;
        (*k).dst_port = pkt.dst_port;
        (*k).protocol = pkt.protocol;
        (*k).family = if pkt.flags & FLAG_IPV6 != 0 { 6 } else { 4 };
        (*k)._pad = [0; 2];
    }
    Some(k as *const LimitHoldKey)
}

/// Convert a conntrack state constant to the corresponding CT_MATCH_* bitmask.
#[inline(always)]
fn ct_state_to_bitmask(state: u8) -> u8 {
    use ebpf_common::conntrack::*;
    match state {
        CT_STATE_NEW => CT_MATCH_NEW,
        CT_STATE_ESTABLISHED => CT_MATCH_ESTABLISHED,
        CT_STATE_RELATED => CT_MATCH_RELATED,
        CT_STATE_INVALID => CT_MATCH_INVALID,
        // For sub-states (SYN_SENT, SYN_RECV, FIN_WAIT, etc.) treat as NEW
        CT_STATE_SYN_SENT | CT_STATE_SYN_RECV => CT_MATCH_NEW,
        CT_STATE_FIN_WAIT | CT_STATE_CLOSE_WAIT | CT_STATE_TIME_WAIT => CT_MATCH_ESTABLISHED,
        _ => 0, // Unknown / no entry - matches nothing
    }
}

/// Perform IPv6 conntrack lookup via kernel CT. Returns the connection
/// state, or 0xFF if no entry exists.
#[inline(always)]
fn conntrack_lookup_v6(
    ctx_raw: *mut core::ffi::c_void,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    next_hdr: u8,
) -> u8 {
    let tuple = CtTuple::v6(*src_addr, *dst_addr, src_port, dst_port);
    let mut opts = if next_hdr == PROTO_TCP {
        BpfCtOpts::tcp()
    } else {
        BpfCtOpts::udp()
    };
    let status =
        unsafe { with_xdp_ct_lookup(ctx_raw, tuple, &mut opts, |ct| read_kernel_ct_status(ct)) };
    // The lookup wrote back which way the packet's tuple matched.
    match status {
        Some(Some(status)) => ct_state_from_status(status, opts.dir),
        _ => 0xFF,
    }
}

/// Pass the conntrack state through a per-CPU map slot so the verifier stops
/// tracking which of its five constants this path produced.
///
/// Conntrack state is read once and then consulted everywhere downstream: the
/// rule scan, the connection-limit gate and the established-flow bypass. While
/// the verifier knows the exact constant, it walks that whole tail again for
/// each state a lookup can return, which is what put this program within reach
/// of `BPF_COMPLEXITY_LIMIT_INSNS`. A map value is opaque to the verifier, so
/// the tail is walked once against a single unknown scalar. Runtime cost is one
/// per-CPU store and load.
#[inline(always)]
fn launder_ct_state(state: u8) -> u8 {
    let Some(slot) = CT_STATE_SCRATCH.get_ptr_mut(0) else {
        return state;
    };
    unsafe {
        *slot = u32::from(state);
    }
    match CT_STATE_SCRATCH.get(0) {
        // The value read back is the one just written; the truncation is what
        // the callers expect and cannot lose information.
        #[allow(clippy::cast_possible_truncation)]
        Some(&v) => v as u8,
        None => state,
    }
}

/// Pass the transport fields of an IPv4 packet through a per-CPU map slot, for
/// the reason `launder_ct_state` gives: a later fragment takes its ports from
/// memory and a first fragment may be cut short, so without it the verifier
/// walks the rule scan once more for each way the ports were found. The
/// IPv4 path packs source port, destination port, TCP flags, ICMP type and
/// ICMP code from the low bits up with the packet flags in the top byte, the
/// IPv6 path what `walk_v6` and `parse_l4_v6` return.
#[inline(always)]
fn launder_l4(packed: u64) -> u64 {
    let Some(slot) = L4_SCRATCH.get_ptr_mut(0) else {
        return packed;
    };
    unsafe {
        *slot = packed;
    }
    L4_SCRATCH.get(0).copied().unwrap_or(packed)
}

/// Conntrack state the datapath could not determine.
///
/// Every consumer already handles it: the rule matcher treats it as matching
/// no `ct_state_mask` bit, the connection ceiling treats it like NEW, and the
/// ESTABLISHED/RELATED bypass does not fire, so the packet falls through to
/// the default policy. That is the same verdict the probe would have produced
/// for every case the gate is closed in.
const CT_STATE_UNKNOWN: u8 = 0xFF;

/// Whether the conntrack probe can still change this packet's verdict.
///
/// Absent or unwritten reads as open, so the cost is paid rather than a
/// verdict guessed.
#[inline(always)]
fn ct_gate_open() -> bool {
    match FW_CT_GATE.get(0) {
        Some(&gate) => gate != 0,
        None => true,
    }
}

/// IPv4 kernel CT lookup via `bpf_xdp_ct_lookup` + `bpf_probe_read_kernel`.
#[inline(always)]
fn kernel_ct_lookup_v4(
    ctx_raw: *mut core::ffi::c_void,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
) -> u8 {
    let tuple = CtTuple::v4(src_ip, dst_ip, src_port, dst_port);
    let mut opts = if protocol == PROTO_TCP {
        BpfCtOpts::tcp()
    } else {
        BpfCtOpts::udp()
    };
    let status =
        unsafe { with_xdp_ct_lookup(ctx_raw, tuple, &mut opts, |ct| read_kernel_ct_status(ct)) };
    // The lookup wrote back which way the packet's tuple matched.
    match status {
        Some(Some(status)) => ct_state_from_status(status, opts.dir),
        _ => 0xFF,
    }
}

/// Read `nf_conn->status` via `bpf_probe_read_kernel` at runtime
/// BTF-resolved offset, `None` when it cannot be read. The caller maps it to
/// the `CT_STATE_*` constants the rule matcher reads, with the direction the
/// lookup matched.
#[inline(always)]
fn read_kernel_ct_status(ct: *mut ebpf_helpers::kfuncs::nf_conn) -> Option<u64> {
    let offsets = match CT_NF_CONN_OFFSETS.get(0) {
        Some(o) if o.valid != 0 => o,
        _ => return None, // offsets not populated
    };
    let base = ct as *const u8;
    let mut status: u64 = 0;
    // A failed probe read leaves `status` at 0, which reads as "no IPS_* bit
    // set" and so as a brand-new connection. That is a fabricated answer: a
    // stale BTF offset or an unmapped page would silently downgrade an
    // established flow to NEW and change which rules match. Report nothing
    // instead, which the caller turns into the unknown sentinel.
    let read = unsafe {
        bpf_probe_read_kernel(
            &raw mut status as *mut core::ffi::c_void,
            core::mem::size_of::<u64>() as u32,
            base.add(offsets.status_offset as usize) as *const core::ffi::c_void,
        )
    };
    if read < 0 {
        return None;
    }
    Some(status)
}

/// Perform IPv6 LPM trie lookup for source and destination CIDRs.
/// Set in what [`lpm_lookup_v6`] returns when the destination trie answered,
/// so a trace can say which of the two did.
const LPM_V6_DST_HIT: i32 = 0x100;

/// Returns the matched action (>=0) or -1 if no LPM match.
/// Reads raw IPv6 bytes from the `PacketCtx` pointer.
#[inline(never)]
fn lpm_lookup_v6(pkt_ctx: *const PacketCtx) -> i32 {
    let src_bytes = unsafe { (*pkt_ctx).src_bytes_v6 };
    if let Some(action) = live_lpm_action(&FW_LPM_SRC_V6, src_bytes) {
        return action as i32;
    }
    let dst_bytes = unsafe { (*pkt_ctx).dst_bytes_v6 };
    if let Some(action) = live_lpm_action(&FW_LPM_DST_V6, dst_bytes) {
        return action as i32 | LPM_V6_DST_HIT;
    }
    -1
}

/// The action the longest prefix holding `addr` carries, an entry past its
/// deadline left out.
///
/// A timed block (an IPS blacklist entry, a manual response) ends here at
/// its time, whether or not the agent is running to take it out: the
/// expired entry is deleted on the way, under the exact key it was stored
/// at, and the trie is asked once more so a shorter prefix that still holds
/// answers. A second expired entry is left for the next packet.
#[inline(always)]
fn live_lpm_action<A: Copy>(
    map: &LpmTrie<A, LpmValue, { MAX_LPM_RULES as usize }>,
    addr: A,
) -> Option<u8> {
    let full = (core::mem::size_of::<A>() * 8) as u32;
    let key = Key::new(full, addr);
    let val = map.get(&key)?;
    if val.expires_at_ns() == LPM_NO_DEADLINE {
        return Some(val.action);
    }
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if !val.expired_at(now) {
        return Some(val.action);
    }
    let stored = Key::new(u32::from(val.prefix_len), addr);
    let _ = map.remove(&stored);
    let next = map.get(&key)?;
    if next.expired_at(now) {
        return None;
    }
    Some(next.action)
}

// Walked in a global function, verified once on its own: the rest of the
// IPv6 path is walked once rather than once per chain of headers, and the
// walk's state never sits in that path's frame.
ebpf_helpers::ipv6_walk_fn!(fw_walk_v6);

/// What `parse_l4_v6` returns when the transport header cannot be read.
const L4_ERR: u32 = 1 << 31;
/// The furthest an IPv6 transport header can start: the walk refuses a chain
/// ending past `IPV6_EXT_MAX_OFFSET`, and the fixed header sits behind the
/// Ethernet header and its VLAN tags.
const L4_OFFSET_LIMIT: usize = 1024;

/// What `parse_l4_v6` returns for a first fragment too short for the TCP
/// header (RFC 1858), and for a packet carrying two Fragment headers.
const L4_EVASIVE: u32 = 1 << 30;

/// Read the transport header of an IPv6 packet whose context the caller has
/// filled: ports and protocol go to the packet context, the TCP flags and the
/// ICMPv6 type and code come back in bits 0 to 7, 8 to 15 and 16 to 23. A
/// later fragment takes what its first fragment carried. Out of line: the
/// IPv6 path, the frame below it and the one above share 512 bytes.
#[inline(never)]
fn parse_l4_v6(ctx_raw: *mut core::ffi::c_void, l4_offset: usize) -> u32 {
    // The walk stops within `IPV6_EXT_MAX_OFFSET` of the fixed header, behind
    // at most a few VLAN tags. Stated again for the verifier, which lost it
    // with the laundering and grants no packet range to an offset that may
    // reach 64 KiB.
    if l4_offset > L4_OFFSET_LIMIT {
        return L4_ERR;
    }
    let ctx_owned = XdpContext::new(ctx_raw.cast());
    let ctx = &ctx_owned;
    let Some(pkt_ctx) = PKT_CTX.get_ptr_mut(0) else {
        return L4_ERR;
    };
    let mut next_hdr = unsafe { (*pkt_ctx).protocol };
    let mut tcp_flags: u8 = 0;
    let mut icmp_type: u8 = ICMP_WILDCARD;
    let mut icmp_code: u8 = ICMP_WILDCARD;

    if unsafe { (*pkt_ctx).frag } == FRAG_NESTED {
        // Two Fragment headers hide the transport header from every
        // fragment, so no rule could be decided on it.
        return L4_EVASIVE;
    }
    let (src_port, dst_port) = if unsafe { (*pkt_ctx).frag } == FRAG_LATER {
        let first = frag_recall_v6();
        if first & FRAG_RECALLED != 0 {
            next_hdr = (first >> 32) as u8;
            unsafe { (*pkt_ctx).protocol = next_hdr };
        }
        ((first >> 16) as u16, first as u16)
    } else if next_hdr == PROTO_TCP
        && unsafe { (*pkt_ctx).frag } == FRAG_FIRST
        && unsafe { ptr_at::<TcpHdr>(ctx, l4_offset) }.is_err()
    {
        // A first fragment too short for the TCP header leaves its flags
        // to a later fragment (RFC 1858).
        return L4_EVASIVE;
    } else if next_hdr == PROTO_TCP {
        let tcphdr: *const TcpHdr = match unsafe { ptr_at(ctx, l4_offset) } {
            Ok(p) => p,
            Err(()) => return L4_ERR,
        };
        let flags_ptr = unsafe { (tcphdr as *const u8).add(13) };
        tcp_flags = unsafe { *flags_ptr };
        (
            u16_from_be_bytes(unsafe { (*tcphdr).source }),
            u16_from_be_bytes(unsafe { (*tcphdr).dest }),
        )
    } else if next_hdr == PROTO_UDP {
        let udphdr: *const UdpHdr = match unsafe { ptr_at(ctx, l4_offset) } {
            Ok(p) => p,
            Err(()) => return L4_ERR,
        };
        (
            u16_from_be_bytes(unsafe { (*udphdr).src }),
            u16_from_be_bytes(unsafe { (*udphdr).dst }),
        )
    } else if next_hdr == PROTO_ICMPV6 {
        let icmphdr: *const IcmpHdr = match unsafe { ptr_at(ctx, l4_offset) } {
            Ok(p) => p,
            Err(()) => return L4_ERR,
        };
        icmp_type = unsafe { (*icmphdr).r#type };
        icmp_code = unsafe { (*icmphdr).code };
        (0u16, 0u16)
    } else {
        (0u16, 0u16)
    };

    // Store ports now that we have them.
    unsafe {
        (*pkt_ctx).src_port = src_port;
        (*pkt_ctx).dst_port = dst_port;
    }
    if unsafe { (*pkt_ctx).frag } == FRAG_FIRST && !traced(ctx_raw) {
        frag_remember_v6(next_hdr, frag_ports(src_port, dst_port));
    }

    // Laundered: the caller walks its rules once, not once per value.
    launder_l4(u64::from(
        u32::from(tcp_flags) | (u32::from(icmp_type) << 8) | (u32::from(icmp_code) << 16),
    )) as u32
}

/// IPv6 firewall processing: linear scan of FIREWALL_RULES_V6 array.
///
/// `#[inline(never)]` is critical here: it gives this function its own
/// 512-byte stack frame, preventing `RuleScanCtxV6` (80 bytes) from
/// accumulating with `RuleScanCtx` (56 bytes) in `process_firewall_v4`.
#[inline(never)]
fn process_firewall_v6(
    ctx_raw: *mut core::ffi::c_void,
    l3_offset: usize,
    vlan_id: u16,
    flags: u8,
) -> Result<u32, ()> {
    // See `process_firewall_v4`: keep the arg count within the five-register
    // BPF limit by carrying only the trusted `ctx_raw` and rebuilding a local
    // `XdpContext` for the PTR_TO_CTX helper/`ptr_at` reads.
    let ctx_owned = XdpContext::new(ctx_raw.cast());
    let ctx = &ctx_owned;

    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let raw_next_hdr = unsafe { (*ipv6hdr).next_hdr };

    // Extract DSCP from IPv6 traffic class. The _vtcfl field is:
    // [version(4b)][traffic_class(8b)][flow_label(20b)] in network byte order.
    let vtcfl = u32::from_be(unsafe { (*ipv6hdr)._vtcfl });
    let traffic_class = ((vtcfl >> 20) & 0xFF) as u8;
    let dscp = traffic_class >> 2;

    // Skip IPv6 extension headers to find the actual L4 protocol. A later
    // fragment stops the walk on its Fragment header: its transport header
    // is in the first fragment, whose ports and protocol are recalled below.
    let chain = fw_walk_v6(
        ctx_raw.cast(),
        (l3_offset + IPV6_HDR_LEN) as u32,
        u32::from(raw_next_hdr),
    );
    let chain = ipv6_chain_unpack(chain).ok_or(())?;
    let flags = if chain.frag == FRAG_LATER {
        flags | FLAG_FRAGMENT
    } else {
        flags
    };
    let l4_offset = chain.l4_off;
    let next_hdr = chain.proto;

    // Populate per-CPU packet context early so IPv6 addresses live off-stack.
    let pkt_ctx = PKT_CTX.get_ptr_mut(0).ok_or(())?;
    unsafe {
        (*pkt_ctx).src_bytes_v6 = (*ipv6hdr).src_addr;
        (*pkt_ctx).dst_bytes_v6 = (*ipv6hdr).dst_addr;
        (*pkt_ctx).src_addr = ipv6_addr_to_u32x4(&(*pkt_ctx).src_bytes_v6);
        (*pkt_ctx).dst_addr = ipv6_addr_to_u32x4(&(*pkt_ctx).dst_bytes_v6);
        (*pkt_ctx).flags = flags;
        (*pkt_ctx).vlan_id = vlan_id;
        (*pkt_ctx).protocol = next_hdr;
        (*pkt_ctx).l3_offset = l3_offset as u16;
        (*pkt_ctx).l4_offset = l4_offset as u16;
        // Kept off the stack: this frame and the two below it share 512
        // bytes.
        (*pkt_ctx).frag = chain.frag;
        (*pkt_ctx).frag_id = chain.frag_id;
    }

    // Parse L4 ports + TCP flags + ICMPv6 type/code, in a frame of its own.
    let l4 = parse_l4_v6(ctx_raw, l4_offset);
    if l4 & L4_ERR != 0 {
        return Err(());
    }
    if l4 & L4_EVASIVE != 0 {
        return Ok(drop_evasive_fragment(ctx_raw));
    }
    let tcp_flags = l4 as u8;
    let icmp_type = (l4 >> 8) as u8;
    let icmp_code = (l4 >> 16) as u8;
    let next_hdr = unsafe { (*pkt_ctx).protocol };
    let src_port = unsafe { (*pkt_ctx).src_port };
    let dst_port = unsafe { (*pkt_ctx).dst_port };

    // Read addresses from the off-stack context for local use.
    let src_addr = unsafe { (*pkt_ctx).src_addr };
    let dst_addr = unsafe { (*pkt_ctx).dst_addr };

    let gates = empty_features();

    // Phase 0: a source refused for its connection rate is dropped until
    // `overload_ttl_secs` has passed, as an IPv4 one is.
    // The key is read in place: `SrcCounterKey` is the bare `[u32; 4]` an
    // IPv6 source is, so the context's own address serves as it.
    if !feature_empty(gates, FW_EMPTY_SRC_LIMITS)
        && overload_still_stands(
            unsafe { &*(&raw const (*pkt_ctx).src_addr).cast::<SrcCounterKey>() },
            traced(ctx_raw),
        )
    {
        increment_metric(ctx_raw, METRIC_DROPPED);
        record(ctx_raw, ACTION_DROP, reason::LIST, NO_RULE);
        return Ok(xdp_action::XDP_DROP);
    }

    // Phase 0: Conntrack lookup (IPv6).
    // Look up the connection state once; used for fast-path bypass and
    // ct_state_mask matching during the rule scan.
    let ct_state: u8 = if ct_gate_open() {
        launder_ct_state(conntrack_lookup_v6(
            ctx_raw, &src_addr, &dst_addr, src_port, dst_port, next_hdr,
        ))
    } else {
        CT_STATE_UNKNOWN
    };

    arm_shadow(
        ctx_raw,
        SHADOW_FAMILY_V6,
        ct_state,
        pack_shadow_l4(tcp_flags, icmp_type, icmp_code, dscp),
    );

    // Phase 1: LPM Trie lookup - O(log n) for CIDR-only rules.
    // Read raw bytes from off-stack PKT_CTX.
    let lpm_action = if feature_empty(gates, FW_EMPTY_LPM_V6) {
        -1
    } else {
        lpm_lookup_v6(pkt_ctx)
    };
    if lpm_action >= 0 {
        let which = if lpm_action & LPM_V6_DST_HIT != 0 {
            fast_path::LPM_DST
        } else {
            fast_path::LPM_SRC
        };
        return apply_fast_path_action(
            ctx_raw,
            (lpm_action & 0xFF) as u8,
            ct_state,
            SrcCounterKey::from_v6(src_addr),
            gates,
            which,
            -1,
        );
    }

    // One read of the generation word decides the bank of the port table and
    // of the array alike, as in `process_firewall_v4`.
    let generation = FIREWALL_RULE_COUNT_V6.get(0).copied().unwrap_or(0);
    let bank = generation_bank(generation);

    // Phase 1c: protocol+port table - O(1), an index rather than a hash.
    if !feature_empty(gates, FW_EMPTY_HASH_PORT)
        && let Some(index) = port_table_index(true, bank, next_hdr, dst_port)
        && let Some(val) = FW_PORT_TABLE.get(index)
        && val.set != 0
    {
        return apply_fast_path_action(
            ctx_raw,
            val.action,
            ct_state,
            SrcCounterKey::from_v6(src_addr),
            gates,
            fast_path::HASH_PORT,
            fast_hit_slot(true, bank, val.hit).map_or(-1, |slot| slot as i32),
        );
    }

    // Phase 2: Linear scan for complex rules (port, protocol, VLAN, MAC,
    // tcp-flags, ct-state mask, ICMP). ESTABLISHED/RELATED flows run this scan
    // too, so an explicit deny rule of any shape is enforced mid-flow against an
    // already-established connection - apply_action(DROP) then kills the kernel
    // CT entry via kill_flow_via_xdp_ct. Conntrack state only grants passage in
    // the ABSENCE of a matching rule (handled after the scan), never over one.
    let count = generation_count(generation).min(MAX_FIREWALL_RULES);
    let base = bank_base(bank);

    // Scan V6 rules via bpf_loop (kernel 5.17+).
    // Stack-allocated context (kernel 6.17+ requires bpf_loop callback_ctx
    // to be a stack frame pointer, not a map_value pointer).
    // With no rule of this family loaded there is nothing to walk, and the
    // helper call, the interface-group read and the tenant resolution under
    // it are all paid for a scan that would return on its first callback.
    let (matched_action, matched_rule_idx, matched_max_states): (i32, i32, u16) = if count == 0 {
        (-1, -1, 0)
    } else {
        let iface_groups = get_iface_groups(ctx, gates);
        let ifindex = ctx.ingress_ifindex() as u32;
        let tenant_id = unsafe { resolve_tenant_id_v6(ifindex, vlan_id, &src_addr, gates) };

        // Read MACs via inline asm (u32+u16 loads). LLVM cannot outline these
        // into memcpy, and the bounds proof from ptr_at stays in this frame.
        // Only the linear scan compares them, and only for a rule carrying
        // MATCH2_SRC_MAC / MATCH2_DST_MAC, so a fast-path hit and a ruleless
        // family pay nothing for the twelve bytes.
        let ethhdr: *const EthHdr = unsafe { ptr_at(ctx, 0)? };
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        unsafe {
            let p = ethhdr as *const u8;
            copy_mac_asm!(dst_mac.as_mut_ptr(), p);
            copy_mac_asm!(src_mac.as_mut_ptr(), p.add(6));
        }

        let mut scan_ctx = RuleScanCtxV6 {
            count,
            base,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            protocol: next_hdr,
            vlan_id,
            ct_state,
            tcp_flags,
            icmp_type,
            icmp_code,
            dscp,
            src_mac: [0; 6],
            dst_mac: [0; 6],
            matched_action: -1,
            matched_rule_idx: -1,
            matched_max_states: 0,
            iface_groups,
            tenant_id,
            _pad: [0; 2],
        };
        scan_ctx.src_mac = src_mac;
        scan_ctx.dst_mac = dst_mac;
        fw_scan_rules_v6(&mut scan_ctx);
        (
            scan_ctx.matched_action,
            scan_ctx.matched_rule_idx,
            scan_ctx.matched_max_states,
        )
    };

    if matched_action >= 0 {
        let action = matched_action as u8;
        count_hit(ctx_raw, rule_slot(true, base, matched_rule_idx));
        // For PASS/LOG on NEW connections, enforce connection limits.
        if (action == ACTION_PASS || action == ACTION_LOG)
            && (ct_state == CT_STATE_NEW || ct_state == 0xFF)
        {
            if !check_connection_limits(
                SrcCounterKey::from_v6(src_addr),
                rule_slot(true, base, matched_rule_idx),
                matched_max_states,
                traced(ctx_raw),
            ) {
                emit_event(ctx_raw, ACTION_DROP, matched_rule_idx as u32);
                increment_metric(ctx_raw, METRIC_DROPPED);
                record(ctx_raw, ACTION_DROP, reason::RATE, matched_rule_idx as u32);
                return Ok(xdp_action::XDP_DROP);
            }
        }
        if action == ACTION_PASS || action == ACTION_LOG {
            let mark = FIREWALL_RULES_V6
                .get(base + matched_rule_idx as u32)
                .map_or(DSCP_MARK_NONE, |r| r.dscp_mark);
            if mark != DSCP_MARK_NONE {
                mark_dscp_v6(ctx, l3_offset, mark)?;
            }
        }
        return apply_action(ctx_raw, action, reason::RULE, matched_rule_idx as u32);
    }

    // No explicit rule matched. ESTABLISHED/RELATED flows were already granted
    // passage by conntrack, so they bypass the default policy: a default-deny
    // must not tear down live connections that no longer match any rule. A
    // flow is established only once the other side answered, so a stream seen
    // one way is NEW here. Only NEW/unknown flows fall through to the default
    // policy.
    if ct_state == CT_STATE_ESTABLISHED || ct_state == CT_STATE_RELATED {
        increment_metric(ctx_raw, METRIC_PASSED);
        record(ctx_raw, ACTION_PASS, reason::ESTABLISHED, NO_RULE);
        return Ok(xdp_action::XDP_PASS);
    }

    // No rule matched - apply default policy
    apply_default_policy(ctx, ctx_raw)
}

/// Check if an IPv6 rule matches the packet fields.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn match_rule_v6(
    rule: &FirewallRuleEntryV6,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    vlan_id: u16,
    ct_state: u8,
    tcp_flags: u8,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
) -> bool {
    let flags = rule.match_flags;
    let flags2 = rule.match_flags2;

    // Protocol check
    if (flags & MATCH_PROTO) != 0 && rule.protocol != protocol {
        return false;
    }

    // Source MAC check (L2)
    if (flags2 & MATCH2_SRC_MAC) != 0 && !mac_eq(src_mac, &rule.src_mac) {
        return false;
    }

    // Destination MAC check (L2)
    if (flags2 & MATCH2_DST_MAC) != 0 && !mac_eq(dst_mac, &rule.dst_mac) {
        return false;
    }

    // Source IPv6 (CIDR match: compare each u32 word masked), with optional negation
    if (flags & MATCH_SRC_IP) != 0 {
        let matched = (src_addr[0] & rule.src_mask[0]) == rule.src_addr[0]
            && (src_addr[1] & rule.src_mask[1]) == rule.src_addr[1]
            && (src_addr[2] & rule.src_mask[2]) == rule.src_addr[2]
            && (src_addr[3] & rule.src_mask[3]) == rule.src_addr[3];
        let negated = (flags2 & MATCH2_NEGATE_SRC) != 0;
        if matched == negated {
            return false;
        }
    }

    // Destination IPv6 (CIDR match), with optional negation
    if (flags & MATCH_DST_IP) != 0 {
        let matched = (dst_addr[0] & rule.dst_mask[0]) == rule.dst_addr[0]
            && (dst_addr[1] & rule.dst_mask[1]) == rule.dst_addr[1]
            && (dst_addr[2] & rule.dst_mask[2]) == rule.dst_addr[2]
            && (dst_addr[3] & rule.dst_mask[3]) == rule.dst_addr[3];
        let negated = (flags2 & MATCH2_NEGATE_DST) != 0;
        if matched == negated {
            return false;
        }
    }

    // Source port range
    if (flags & MATCH_SRC_PORT) != 0
        && (src_port < rule.src_port_start || src_port > rule.src_port_end)
    {
        return false;
    }

    // Destination port range
    if (flags & MATCH_DST_PORT) != 0
        && (dst_port < rule.dst_port_start || dst_port > rule.dst_port_end)
    {
        return false;
    }

    // VLAN check (VLAN_ANY = match any, 0 = untagged only)
    if rule.vlan_id != VLAN_ANY && rule.vlan_id != vlan_id {
        return false;
    }

    // Conntrack state check
    if (flags & MATCH_CT_STATE) != 0 {
        let ct_bit = ct_state_to_bitmask(ct_state);
        if (rule.ct_state_mask & ct_bit) == 0 {
            return false;
        }
    }

    // TCP flags check: (packet_flags & mask) == match_value
    if (flags2 & MATCH2_TCP_FLAGS) != 0 && (tcp_flags & rule.tcp_flags_mask) != rule.tcp_flags_match
    {
        return false;
    }

    // ICMP type check
    if (flags2 & MATCH2_ICMP_TYPE) != 0 && icmp_type != rule.icmp_type {
        return false;
    }

    // ICMP code check
    if (flags2 & MATCH2_ICMP_CODE) != 0 && icmp_code != rule.icmp_code {
        return false;
    }

    // DSCP check
    if (flags2 & MATCH2_DSCP) != 0 && dscp != rule.dscp_match {
        return false;
    }

    // IP set checks
    if (flags & MATCH_SRC_SET) != 0 && !in_set_v6(rule.src_set_id, src_addr) {
        return false;
    }
    if (flags & MATCH_DST_SET) != 0 && !in_set_v6(rule.dst_set_id, dst_addr) {
        return false;
    }

    true
}

/// Apply a verdict a fast path answered with, the per-source connection guard
/// still standing in front of it.
///
/// The hash and trie lookups are consulted before the rule scan, so an allow
/// rule simple enough to be indexed there would otherwise buy its source an
/// exemption from a ceiling the same rule is subject to once it is complex
/// enough to be scanned - which is a guard nobody can predict the reach of.
/// What cannot be enforced from here is the per-rule state ceiling, because
/// these lookups answer with an action and no rule index; a rule carrying one
/// is kept off the fast paths for exactly that reason.
#[inline(always)]
fn apply_fast_path_action(
    ctx_raw: *mut core::ffi::c_void,
    action: u8,
    ct_state: u8,
    src_key: SrcCounterKey,
    gates: u32,
    rule_id: u32,
    hit_slot: i32,
) -> Result<u32, ()> {
    count_hit(ctx_raw, hit_slot);
    // With no per-source ceiling configured the probe below reads the config,
    // finds both ceilings at zero and answers yes, so the gate that already
    // covers the overload set covers this read too.
    if (action == ACTION_PASS || action == ACTION_LOG)
        && !feature_empty(gates, FW_EMPTY_SRC_LIMITS)
        && (ct_state == CT_STATE_NEW || ct_state == 0xFF)
        && !check_connection_limits(src_key, -1, 0, traced(ctx_raw))
    {
        emit_event(ctx_raw, ACTION_DROP, rule_id);
        increment_metric(ctx_raw, METRIC_DROPPED);
        record(ctx_raw, ACTION_DROP, reason::RATE, rule_id);
        return Ok(xdp_action::XDP_DROP);
    }
    apply_action(ctx_raw, action, reason::RULE, rule_id)
}

/// Rewrite the DSCP of a passed IPv4 packet, keeping its two ECN bits.
///
/// The TOS byte shares a 16-bit word with version/IHL, so the header checksum
/// is patched incrementally over that one word (RFC 1624) rather than
/// recomputed. The TCP/UDP checksums cover no TOS and stay valid.
#[inline(always)]
fn mark_dscp_v4(ctx: &XdpContext, l3_offset: usize, dscp: u8) -> Result<(), ()> {
    let hdr = unsafe { ptr_at_mut::<[u8; 20]>(ctx, l3_offset)? } as *mut u8;
    unsafe {
        let ver_ihl = *hdr;
        let old_tos = *hdr.add(1);
        let new_tos = ((dscp & 0x3F) << 2) | (old_tos & 0x03);
        if new_tos == old_tos {
            return Ok(());
        }
        let old_word = u16::from_be_bytes([ver_ihl, old_tos]) as u32;
        let new_word = u16::from_be_bytes([ver_ihl, new_tos]) as u32;
        let csum = u16::from_be_bytes([*hdr.add(10), *hdr.add(11)]) as u32;
        let mut sum = (!csum & 0xFFFF) + (!old_word & 0xFFFF) + new_word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        let out = (!(sum as u16)).to_be_bytes();
        *hdr.add(1) = new_tos;
        *hdr.add(10) = out[0];
        *hdr.add(11) = out[1];
    }
    Ok(())
}

/// Rewrite the DSCP of a passed IPv6 packet, keeping ECN and the flow label.
///
/// The traffic class straddles the first two bytes: its top four bits sit
/// under the version nibble, its low four bits (two of DSCP, then ECN) above
/// the flow label. IPv6 has no header checksum, and the transport pseudo-header
/// carries no traffic class.
#[inline(always)]
fn mark_dscp_v6(ctx: &XdpContext, l3_offset: usize, dscp: u8) -> Result<(), ()> {
    let hdr = unsafe { ptr_at_mut::<[u8; 40]>(ctx, l3_offset)? } as *mut u8;
    let dscp = dscp & 0x3F;
    unsafe {
        *hdr = (*hdr & 0xF0) | (dscp >> 2);
        *hdr.add(1) = ((dscp & 0x03) << 6) | (*hdr.add(1) & 0x3F);
    }
    Ok(())
}

/// Apply firewall action (shared by IPv4 and IPv6 paths).
///
/// Reads packet metadata from the `PKT_CTX` per-CPU scratch buffer
/// (must be populated before calling).
///
/// Returns the XDP action. The tail_call to the ratelimit program is
/// performed by the entry point (`xdp_firewall`) when the result is
/// `XDP_PASS` - this satisfies the kernel 6.17+ verifier requirement
/// that tail_call only happens in functions returning `int`.
#[inline(always)]
fn apply_action(
    ctx_raw: *mut core::ffi::c_void,
    action: u8,
    why: u8,
    rule_id: u32,
) -> Result<u32, ()> {
    record(ctx_raw, action, why, rule_id);
    match action {
        ACTION_DROP => {
            let first_this_second = emit_event(ctx_raw, ACTION_DROP, rule_id);
            increment_metric(ctx_raw, METRIC_DROPPED);
            // The first drop of a flow collapses its conntrack entry, and no
            // later packet of it reaches netfilter to bring it back, so the
            // lookup is paid once a second per flow rather than per packet.
            // Under a flood of new flows the gate's budget defers it to a
            // later second; the drop itself never waits on it.
            if traced(ctx_raw) || !first_this_second {
                return Ok(xdp_action::XDP_DROP);
            }

            // Tear the kernel netfilter CT entry behind this flow
            // down by collapsing its timeout, which is the only
            // tear-down a BPF program gets: `IPS_DYING` sits in the
            // kernel's unchangeable mask. An XDP drop runs before
            // netfilter, so no later packet of this flow reaches
            // conntrack and the collapsed timeout is what evicts it.
            if let Some(pkt) = PKT_CTX.get_ptr(0) {
                let (s, d, sp, dp, proto) = unsafe {
                    (
                        (*pkt).src_addr,
                        (*pkt).dst_addr,
                        (*pkt).src_port,
                        (*pkt).dst_port,
                        (*pkt).protocol,
                    )
                };
                let tuple = if (*unsafe { &*pkt }).flags & FLAG_IPV6 != 0 {
                    CtTuple::v6(s, d, sp, dp)
                } else {
                    CtTuple::v4(s[0], d[0], sp, dp)
                };
                let mut opts = if proto == PROTO_TCP {
                    BpfCtOpts::tcp()
                } else {
                    BpfCtOpts::udp()
                };
                unsafe { kill_flow_via_xdp_ct(ctx_raw, tuple, &mut opts) };
            }

            Ok(xdp_action::XDP_DROP)
        }
        ACTION_REJECT => {
            emit_event(ctx_raw, ACTION_REJECT, rule_id);
            increment_metric(ctx_raw, METRIC_REJECTED);
            // Return sentinel - the entry point will tail-call to
            // xdp-firewall-reject which has its own 512B stack.
            Ok(XDP_ACTION_REJECT)
        }
        ACTION_LOG => {
            emit_event(ctx_raw, ACTION_LOG, rule_id);
            increment_metric(ctx_raw, METRIC_PASSED);
            Ok(xdp_action::XDP_PASS)
        }
        ACTION_PASS => {
            increment_metric(ctx_raw, METRIC_PASSED);
            Ok(xdp_action::XDP_PASS)
        }
        // An action this build does not know is a rule written by another
        // agent version or a damaged entry. Passing it would turn a deny the
        // operator wrote into an allow; it is dropped and counted as an error.
        _ => {
            increment_metric(ctx_raw, METRIC_ERRORS);
            Ok(xdp_action::XDP_DROP)
        }
    }
}

// ── Reject logic moved to xdp-firewall-reject (tail-called, slot 1) ──
// Removed: send_reject, send_tcp_rst_v4/v6, send_icmp_unreachable_v4,
// send_icmpv6_unreachable, compute_*_csum (now in ebpf-helpers/checksum.rs).
// See crates/ebpf-programs/xdp-firewall-reject/src/main.rs.

// ── Reject helpers ──────────────────────────────────────────────────
// (moved to xdp-firewall-reject)

// ── Helpers ─────────────────────────────────────────────────────────
// ptr_at, ipv6_chain_unpack imported from ebpf_helpers::xdp

// increment_metric! imported from ebpf_helpers

/// Whether the packet in hand is a trace, read from the context pointer the
/// subprograms carry.
#[inline(always)]
fn traced(ctx_raw: *mut core::ffi::c_void) -> bool {
    trace::xdp(&XdpContext::new(ctx_raw.cast()))
}

/// Record what the firewall decided for a traced packet.
#[inline(always)]
fn record(ctx_raw: *mut core::ffi::c_void, action: u8, why: u8, rule_id: u32) {
    trace::xdp_record(
        &XdpContext::new(ctx_raw.cast()),
        stage::FIREWALL,
        action,
        why,
        rule_id,
    );
}

/// Increment a per-CPU metric counter, unless the packet is a trace.
#[inline(always)]
fn increment_metric(ctx_raw: *mut core::ffi::c_void, index: u32) {
    if !traced(ctx_raw) {
        increment_metric!(FIREWALL_METRICS, index);
    }
}

/// Emit a `PacketEvent` to the EVENTS RingBuf. Reads packet metadata
/// from the `PKT_CTX` per-CPU scratch buffer (must be populated before
/// calling). At most one a second per flow and verdict (the packet
/// counters stay exact). Skips emission under backpressure (>75% full). If the
/// buffer is full, increment the events_dropped metric.
///
/// Returns whether the gate found the flow's verdict due, emitted or not
/// (a full buffer still answers yes), and no for a trace.
///
/// `rule_id` names what decided exactly as a trace record does: the array
/// slot of the rule, a `fast_path` identifier, or `NO_RULE` for the default
/// policy. Userspace turns it into the rule's id.
///
/// Uses the kernel 6.3+ `bpf_xdp_metadata_rx_hash` and
/// `bpf_xdp_metadata_rx_timestamp` kfuncs to attach hardware-offloaded
/// RSS hash and RX timestamps when the underlying NIC driver supports
/// them. Drivers without metadata offload return `-EOPNOTSUPP` and the
/// fields stay 0 - userspace consumers gate on
/// `PacketEvent::has_hw_rss_hash` / `has_hw_timestamp`.
#[inline(always)]
fn emit_event(ctx_raw: *mut core::ffi::c_void, action: u8, rule_id: u32) -> bool {
    if traced(ctx_raw) {
        return false;
    }
    let pkt = match PKT_CTX.get_ptr(0) {
        Some(p) => p,
        None => return true,
    };
    let Some(slot) = FW_EVENT_GATE_SLOT.get_ptr_mut(0) else {
        return true;
    };
    let now = packet_clock();
    // Under a flood of new flows the budget is spent within the first
    // milliseconds of each second; the key is not worth building after that.
    if unsafe { over_budget(&*slot, now) } {
        return false;
    }
    let due = unsafe {
        (*slot).key = EventGateKey {
            src_addr: (*pkt).src_addr,
            dst_addr: (*pkt).dst_addr,
            src_port: (*pkt).src_port,
            dst_port: (*pkt).dst_port,
            protocol: (*pkt).protocol,
            action,
            _pad: [0; 2],
            detail: 0,
        };
        (*slot).now_ns = now;
        event_due(&FW_EVENT_GATE, &mut *slot)
    };
    if !due {
        return false;
    }
    if ringbuf_has_backpressure() {
        increment_metric(ctx_raw, METRIC_EVENTS_DROPPED);
        return true;
    }

    // Validates the dynptr kfunc path from XDP context and provides
    // the full frame size including multi-buffer fragments.
    let frame_size = unsafe { xdp_frame_size(ctx_raw) }.unwrap_or(0);
    let (rss_hash, rss_hash_type) = unsafe { xdp_rx_hash(ctx_raw.cast_const()) }.unwrap_or((0, 0));
    let rx_hw_ts = unsafe { xdp_rx_timestamp(ctx_raw.cast_const()) }.unwrap_or(0);
    if let Some(mut entry) = EVENTS.reserve_untyped::<PacketEvent>(0) {
        let ptr = entry.as_mut_ptr();
        unsafe {
            (*ptr).timestamp_ns = bpf_ktime_get_boot_ns();
            (*ptr).src_addr = (*pkt).src_addr;
            (*ptr).dst_addr = (*pkt).dst_addr;
            (*ptr).src_port = (*pkt).src_port;
            (*ptr).dst_port = (*pkt).dst_port;
            (*ptr).protocol = (*pkt).protocol;
            (*ptr).event_type = EVENT_TYPE_FIREWALL;
            (*ptr).action = action;
            (*ptr).flags = (*pkt).flags;
            (*ptr).rule_id = rule_id;
            (*ptr).vlan_id = (*pkt).vlan_id;
            (*ptr).cpu_id = bpf_get_smp_processor_id() as u16;
            (*ptr).socket_cookie = 0;
            (*ptr).cgroup_id = 0;
            (*ptr).cgroup1_id = 0;
            (*ptr).rss_hash = rss_hash;
            (*ptr).rss_hash_type = rss_hash_type;
            (*ptr).rx_hw_timestamp_ns = rx_hw_ts;
            (*ptr).pkt_len = frame_size;
            (*ptr)._pad = 0;
        }
        entry.submit(submit_flags(avail_data(&EVENTS)));
    } else {
        increment_metric(ctx_raw, METRIC_EVENTS_DROPPED);
    }
    true
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
