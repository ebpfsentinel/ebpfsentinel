#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_SHOT},
    btf_maps::{Array, LruHashMap, PerCpuArray},
    cty::c_void,
    helpers::{bpf_l3_csum_replace, bpf_l4_csum_replace, bpf_loop, bpf_skb_store_bytes},
    macros::{btf_map, classifier},
    programs::TcContext,
};

use ebpf_common::{
    conntrack::{ConnKey, normalize_key_v4},
    nat::{
        HairpinConfig, HairpinCtValue, MAX_HAIRPIN_CT, MAX_NAT_REVERSE_ENTRIES, MAX_NAT_RULES,
        MAX_NAT_RULES_V6, MAX_NPTV6_RULES, NAT_DECISION_ENTRIES, NAT_DECISION_MIN_RULES,
        NAT_DECISION_NONE, NAT_MATCH_DST_IP, NAT_MATCH_DST_PORT, NAT_MATCH_PROTO, NAT_MATCH_SRC_IP,
        NAT_MATCH_XFRM, NAT_METRIC_COUNT, NAT_METRIC_DNAT_APPLIED, NAT_METRIC_ERRORS,
        NAT_METRIC_HAIRPIN_APPLIED, NAT_METRIC_NPTV6_TRANSLATED, NAT_METRIC_PORT_ALLOC_FAIL,
        NAT_METRIC_PORT_EXHAUSTED, NAT_METRIC_REVERSE_APPLIED, NAT_METRIC_REVERSE_UNTRACKED,
        NAT_METRIC_REWRITE_DROPPED, NAT_METRIC_TOTAL_SEEN, NAT_TYPE_DNAT, NAT_TYPE_ONETOONE,
        NAT_TYPE_REDIRECT, NatDecision, NatDecisionKeyV4, NatDecisionKeyV6, NatReverseKeyV4,
        NatReverseKeyV6, NatReverseValueV4, NatReverseValueV6, NatRuleEntry, NatRuleEntryV6,
        NptV6RuleEntry,
    },
};
use ebpf_helpers::frag;
use ebpf_helpers::increment_metric;
use ebpf_helpers::kfuncs::skb_get_xfrm_info;
use ebpf_helpers::nat_icmp;
use ebpf_helpers::net::{
    IPV6_HDR_LEN, Ipv6Hdr, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, ipv6_addr_to_u32x4,
    ipv6_mask_match, ones_complement_add, prefix_to_mask, u16_from_be_bytes, u32_from_be_bytes,
    u32x4_to_bytes,
};
use ebpf_helpers::pktmeta;
use ebpf_helpers::raw_skb;
use ebpf_helpers::tc::{ptr_at, skip_ipv6_ext_headers};
use ebpf_helpers::tenant::{
    InterfaceGroups, TenantIfindexMap, TenantSubnetV4, TenantSubnetV6, TenantVlanMap,
    group_matches, interface_groups, tenant_v4, tenant_v6,
};
use ebpf_helpers::trace::{self, reason, stage};
use network_types::{ip::Ipv4Hdr, tcp::TcpHdr, udp::UdpHdr};

// ── Constants ───────────────────────────────────────────────────────
// Network constants and header structs imported from ebpf_helpers.

// NOTE: bpf_skb_change_proto (v4.8) enables IPv4↔IPv6 protocol translation
// (NAT64/NAT46). Not currently used - our NAT operates within the same
// address family. Available for future cross-AF NAT implementation.

/// Offset of src_addr within Ipv4Hdr (standard IP header).
const IPV4_SRC_OFFSET: usize = 12;
/// Offset of dst_addr within Ipv4Hdr (standard IP header).
const IPV4_DST_OFFSET: usize = 16;
/// Offset of IP header checksum within Ipv4Hdr.
const IPV4_CSUM_OFFSET: usize = 10;
/// Offset of dst_addr within IPv6 header.
const IPV6_DST_OFFSET: usize = 24;

/// `BPF_NOEXIST`: insert only when the key is absent.
const BPF_NOEXIST: u64 = 1;
/// Source ports tried for one hairpinned flow before it is dropped.
const HAIRPIN_PORT_PROBES: u32 = 8;
/// Lowest source port a hairpinned flow is moved to when its own is held.
const HAIRPIN_PORT_FLOOR: u32 = 1024;
/// Number of ports from `HAIRPIN_PORT_FLOOR` to 65535.
const HAIRPIN_PORT_SPAN: u32 = 65536 - HAIRPIN_PORT_FLOOR;
/// Returned by `hairpin_source_port` when no candidate port is free.
const NO_PORT: u32 = 0x1_0000;

/// `bpf_skb_store_bytes` flag moving skb->csum with the bytes written: only
/// for an IPv6 address, which no header checksum compensates.
const BPF_F_RECOMPUTE_CSUM: u64 = 1;
/// `bpf_l4_csum_replace` flag: the field being replaced is part of the
/// L4 pseudo-header. Without it a locally originated skb (CHECKSUM_PARTIAL,
/// the checksum completed by the NIC) keeps its stale pseudo-header sum in
/// the field and leaves the host with a bad checksum.
const BPF_F_PSEUDO_HDR: u64 = 0x10;
/// `bpf_l4_csum_replace` flag for UDP: a checksum of zero means "none" and
/// stays zero, and an update that computes zero writes 0xFFFF, the same
/// value on the wire. Without it an IPv4 datagram sent without a checksum
/// leaves with a wrong one and is dropped, and an update landing on zero
/// tells the receiver there is no checksum, which IPv6 refuses.
const BPF_F_MARK_MANGLED_0: u64 = 0x20;

/// The extra `bpf_l4_csum_replace` flags a protocol's checksum needs.
#[inline(always)]
fn l4_csum_flags(protocol: u8) -> u64 {
    if protocol == PROTO_UDP {
        BPF_F_MARK_MANGLED_0
    } else {
        0
    }
}

/// Where a packet's L4 checksum sits (zero: no L4 checksum to update) and
/// the extra flags its protocol needs.
#[derive(Clone, Copy)]
struct L4Csum {
    off: u32,
    flags: u64,
}

// ── Maps ────────────────────────────────────────────────────────────

/// DNAT rules (scanned linearly, priority order).
#[btf_map]
static NAT_DNAT_RULES: Array<NatRuleEntry, { MAX_NAT_RULES as usize }> = Array::new();

/// Number of active DNAT rules.
#[btf_map]
static NAT_DNAT_RULE_COUNT: Array<u32, 1> = Array::new();

/// IPv6 DNAT rules.
#[btf_map]
static NAT_DNAT_RULES_V6: Array<NatRuleEntryV6, { MAX_NAT_RULES_V6 as usize }> = Array::new();

/// Number of active IPv6 DNAT rules.
#[btf_map]
static NAT_DNAT_RULE_COUNT_V6: Array<u32, 1> = Array::new();

/// Number of active SNAT rules, owned by `tc-nat-egress` and shared through
/// its pin. Read here only to know whether a reply of an SNAT flow can
/// arrive, which is what the SNAT reverse lookup below costs.
#[btf_map]
static NAT_SNAT_RULE_COUNT: Array<u32, 1> = Array::new();

/// IPv6 variant of [`NAT_SNAT_RULE_COUNT`].
#[btf_map]
static NAT_SNAT_RULE_COUNT_V6: Array<u32, 1> = Array::new();

// The translation is ours end to end: this program rewrites the forward
// leg of a DNAT or redirect flow and records its reply tuple, and
// `tc-nat-egress` translates the reply back from that record. Netfilter
// conntrack only ever sees the rewritten tuples, since TC ingress runs
// before PREROUTING and TC egress after POSTROUTING, so it tracks a flow
// it never has to translate. Handing the NAT to the kernel instead meant
// inserting an entry on the pre-translation tuple, which clashed with the
// one netfilter creates for the translated packet and dropped it.

/// Reply tuple of a DNAT or redirect flow -> the address and port the
/// client sent to. Written here, read by `tc-nat-egress`, which declares
/// the same map so both objects share one pin.
#[btf_map]
static NAT_DNAT_REVERSE: LruHashMap<
    NatReverseKeyV4,
    NatReverseValueV4,
    { MAX_NAT_REVERSE_ENTRIES as usize },
> = LruHashMap::new();

/// IPv6 variant of [`NAT_DNAT_REVERSE`].
#[btf_map]
static NAT_DNAT_REVERSE_V6: LruHashMap<
    NatReverseKeyV6,
    NatReverseValueV6,
    { MAX_NAT_REVERSE_ENTRIES as usize },
> = LruHashMap::new();

/// Reply tuple of an SNAT flow -> the original source. Written by
/// `tc-nat-egress`, read here.
#[btf_map]
static NAT_SNAT_REVERSE: LruHashMap<
    NatReverseKeyV4,
    NatReverseValueV4,
    { MAX_NAT_REVERSE_ENTRIES as usize },
> = LruHashMap::new();

/// IPv6 variant of [`NAT_SNAT_REVERSE`].
#[btf_map]
static NAT_SNAT_REVERSE_V6: LruHashMap<
    NatReverseKeyV6,
    NatReverseValueV6,
    { MAX_NAT_REVERSE_ENTRIES as usize },
> = LruHashMap::new();

/// The first DNAT rule each set of match values met, so a flow walks the
/// rules once per rule set rather than once per packet. Read only when the
/// rule set is large enough for the lookup to cost less than the walk.
#[btf_map]
static NAT_DNAT_DECISIONS: LruHashMap<
    NatDecisionKeyV4,
    NatDecision,
    { NAT_DECISION_ENTRIES as usize },
> = LruHashMap::new();

/// IPv6 variant of [`NAT_DNAT_DECISIONS`].
#[btf_map]
static NAT_DNAT_DECISIONS_V6: LruHashMap<
    NatDecisionKeyV6,
    NatDecision,
    { NAT_DECISION_ENTRIES as usize },
> = LruHashMap::new();

/// The IPv6 decision key, built here rather than on the stack.
#[btf_map]
static NAT_DNAT_DECISION_KEY_V6: PerCpuArray<NatDecisionKeyV6, 1> = PerCpuArray::new();

/// Generation of the DNAT rule set, moved on by userspace before and after
/// it rewrites either table: a decision recorded under another one is taken
/// again.
#[btf_map]
static NAT_DNAT_GENERATION: Array<u32, 1> = Array::new();

/// NPTv6 prefix translation rules (RFC 6296).
#[btf_map]
static NPTV6_RULES: Array<NptV6RuleEntry, { MAX_NPTV6_RULES as usize }> = Array::new();

/// Number of active NPTv6 rules.
#[btf_map]
static NPTV6_RULE_COUNT: Array<u32, 1> = Array::new();

/// Hairpin NAT configuration (single-element array).
#[btf_map]
static NAT_HAIRPIN_CONFIG: Array<HairpinConfig, 1> = Array::new();

/// Hairpin NAT conntrack table (LRU): maps post-hairpin 5-tuple to original
/// client info so return traffic can be un-SNATed and un-DNATed.
#[btf_map]
static NAT_HAIRPIN_CT: LruHashMap<ConnKey, HairpinCtValue, { MAX_HAIRPIN_CT as usize }> =
    LruHashMap::new();

/// Per-CPU NAT metrics.
#[btf_map]
static NAT_METRICS: PerCpuArray<u64, { NAT_METRIC_COUNT as usize }> = PerCpuArray::new();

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
#[btf_map]
static TENANT_SUBNET_V4: TenantSubnetV4 = TenantSubnetV4::new();

/// LPM trie for subnet-based tenant resolution (IPv6).
#[btf_map]
static TENANT_SUBNET_V6: TenantSubnetV6 = TenantSubnetV6::new();

/// The tenant, resolved once per chain: read back if a classifier before
/// this one left it in the control block, resolved and left for the ones
/// behind it otherwise.
#[inline(always)]
fn chain_tenant(ctx: &TcContext, resolve: impl FnOnce() -> u32) -> u32 {
    if let Some(t) = pktmeta::read_cb(ctx).and_then(|m| m.tenant()) {
        return t;
    }
    let t = resolve();
    if !trace::tc(ctx) {
        pktmeta::write_tenant(ctx, t);
    }
    t
}

// ── Entry point ─────────────────────────────────────────────────────

#[classifier]
pub fn tc_nat_ingress(ctx: TcContext) -> i32 {
    increment_metric(&ctx, NAT_METRIC_TOTAL_SEEN);
    // A translation below overwrites this; a packet none applies to keeps it.
    trace::tc_record(&ctx, stage::NAT_INGRESS, reason::DEFAULT, 0, 0);
    let action = match try_nat_ingress(&ctx) {
        Ok(action) => action,
        Err(NatError::Parse) => {
            increment_metric(&ctx, NAT_METRIC_ERRORS);
            trace::tc_record(&ctx, stage::NAT_INGRESS, reason::MALFORMED, 0, 0);
            TC_ACT_OK
        }
        Err(NatError::Rewrite) => {
            increment_metric(&ctx, NAT_METRIC_REWRITE_DROPPED);
            trace::tc_record(
                &ctx,
                stage::NAT_INGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_REWRITE_DROPPED,
            );
            TC_ACT_SHOT
        }
    };
    // Under TCX (kernel >= 6.6) returning TC_ACT_OK terminates the program
    // chain on this hook; translate a "pass" verdict to TCX_NEXT (-1) so other
    // tc programs on the same interface still run. Terminal verdicts pass through.
    if action == TC_ACT_OK { -1 } else { action }
}

// ptr_at, skip_ipv6_ext_headers imported from ebpf_helpers::tc

/// Why a packet left the translation path early.
enum NatError {
    /// A header could not be read: the packet is not one this program
    /// translates, and it goes on as it came.
    Parse,
    /// A write into the packet failed once the decision to translate it was
    /// taken. The fields written before it carry the new values and the
    /// others the old ones, a packet no peer can answer that may also expose
    /// the address the rule hides, so it is dropped rather than sent on.
    Rewrite,
}

/// A write into the packet failed part way through a translation.
struct RewriteFailed;

impl From<()> for NatError {
    #[inline(always)]
    fn from((): ()) -> Self {
        NatError::Parse
    }
}

impl From<RewriteFailed> for NatError {
    #[inline(always)]
    fn from(_: RewriteFailed) -> Self {
        NatError::Rewrite
    }
}

/// Count what the program did, unless the packet is a trace: a traced
/// packet is translated in the copy the test run holds and nowhere else.
#[inline(always)]
fn increment_metric(ctx: &TcContext, index: u32) {
    if !trace::tc(ctx) {
        increment_metric!(NAT_METRICS, index);
    }
}

// ── Interface group helpers ──────────────────────────────────────────

/// Get the interface group membership for the current packet's ingress interface.
#[inline(always)]
fn get_iface_groups(ctx: &TcContext) -> u32 {
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    interface_groups(&INTERFACE_GROUPS, ifindex)
}

/// Resolve the tenant ID for the current packet.
/// Priority: VLAN-based > interface-based > subnet (LPM) > default (0).
#[inline(always)]
unsafe fn resolve_tenant_id(ifindex: u32, vlan_id: u16, src_ip: u32) -> u32 {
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
unsafe fn resolve_tenant_id_v6(ifindex: u32, vlan_id: u16, src_addr: &[u32; 4]) -> u32 {
    tenant_v6(
        &TENANT_VLAN_MAP,
        &TENANT_IFINDEX_MAP,
        &TENANT_SUBNET_V6,
        ifindex,
        vlan_id,
        src_addr,
    )
}

// ── bpf_loop context structs ────────────────────────────────────────

/// Opaque context passed through `bpf_loop` to the IPv4 DNAT rule-scan callback.
/// Kept small (~40 bytes) to stay well within the 512-byte eBPF stack limit.
#[repr(C)]
struct DnatScanCtx {
    count: u32,
    src_ip: u32,
    dst_ip: u32,
    dst_port: u16,
    protocol: u8,
    /// Result: new destination IP (0 = no match).
    new_dst_ip: u32,
    /// Result: new destination port (0 = unchanged).
    new_dst_port: u16,
    /// Result: NAT type of the matched rule.
    nat_type: u8,
    /// 1 if a rule matched, 0 otherwise.
    matched: u8,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    /// IPsec xfrm interface id from the incoming packet (0 = not IPsec).
    xfrm_if_id: u32,
    /// Result: index of the matched rule.
    index: u32,
}

/// Opaque context passed through `bpf_loop` to the IPv6 DNAT rule-scan callback.
/// ~56 bytes: src_addr(16) + dst_addr(16) + scalars.
#[repr(C)]
struct DnatScanCtxV6 {
    count: u32,
    src_addr: [u32; 4],
    dst_addr: [u32; 4],
    dst_port: u16,
    protocol: u8,
    /// Result: new destination address.
    new_dst_addr: [u32; 4],
    /// Result: new destination port (0 = unchanged).
    new_dst_port: u16,
    /// Result: NAT type of the matched rule.
    nat_type: u8,
    /// 1 if a rule matched, 0 otherwise.
    matched: u8,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    /// IPsec xfrm interface id from the incoming packet (0 = not IPsec).
    xfrm_if_id: u32,
    /// Result: index of the matched rule.
    index: u32,
}

// ── bpf_loop callbacks ─────────────────────────────────────────────

/// Callback for `bpf_loop`: scan one IPv4 DNAT rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
#[inline(never)]
unsafe extern "C" fn scan_dnat_rule_v4(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut DnatScanCtx);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = NAT_DNAT_RULES.get(index) {
            if !group_matches(rule.group_mask, lctx.iface_groups) {
                return 0; // group mismatch, continue to next rule
            }
            if rule.tenant_id != 0 && rule.tenant_id != lctx.tenant_id {
                return 0; // tenant mismatch, continue to next rule
            }
            if match_nat_rule(
                rule,
                lctx.src_ip,
                lctx.dst_ip,
                lctx.dst_port,
                lctx.protocol,
                lctx.xfrm_if_id,
            ) {
                let new_dst_ip = match rule.nat_type {
                    NAT_TYPE_DNAT | NAT_TYPE_ONETOONE => rule.nat_addr,
                    // A redirect keeps the address the packet was sent to and
                    // moves only the port, so it lands on a local socket. The
                    // source address would send the flow back to the client.
                    NAT_TYPE_REDIRECT => lctx.dst_ip,
                    _ => return 0, // Unknown NAT type, continue scanning
                };
                lctx.new_dst_ip = new_dst_ip;
                lctx.new_dst_port = if rule.nat_port_start != 0 {
                    rule.nat_port_start
                } else {
                    lctx.dst_port
                };
                lctx.nat_type = rule.nat_type;
                lctx.index = index;
                lctx.matched = 1;
                return 1;
            }
        }
        0
    }
}

/// Callback for `bpf_loop`: scan one IPv6 DNAT rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
#[inline(never)]
unsafe extern "C" fn scan_dnat_rule_v6(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut DnatScanCtxV6);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = NAT_DNAT_RULES_V6.get(index) {
            if !group_matches(rule.group_mask, lctx.iface_groups) {
                return 0;
            }
            if rule.tenant_id != 0 && rule.tenant_id != lctx.tenant_id {
                return 0; // tenant mismatch, continue to next rule
            }
            // IPsec tunnel match check (inline to avoid >5 fn params in BPF).
            if (rule.match_flags & NAT_MATCH_XFRM) != 0 && rule.xfrm_if_id != lctx.xfrm_if_id {
                return 0;
            }
            if match_nat_rule_v6(
                rule,
                &lctx.src_addr,
                &lctx.dst_addr,
                lctx.dst_port,
                lctx.protocol,
            ) {
                let new_dst_addr = match rule.nat_type {
                    NAT_TYPE_DNAT | NAT_TYPE_ONETOONE => rule.nat_addr,
                    NAT_TYPE_REDIRECT => lctx.dst_addr,
                    _ => return 0,
                };
                lctx.new_dst_addr = new_dst_addr;
                lctx.new_dst_port = if rule.nat_port_start != 0 {
                    rule.nat_port_start
                } else {
                    lctx.dst_port
                };
                lctx.nat_type = rule.nat_type;
                lctx.index = index;
                lctx.matched = 1;
                return 1;
            }
        }
        0
    }
}

// ── Rule decisions ─────────────────────────────────────────────────

/// The current DNAT rule set generation.
#[inline(always)]
fn dnat_generation() -> u32 {
    match NAT_DNAT_GENERATION.get(0) {
        Some(&g) => g,
        None => 0,
    }
}

/// Find the first IPv4 DNAT rule for `scan`: from the decision recorded for
/// the same match values under the current rule set when the set is large
/// enough for it, else by walking the rules, recording what the walk found.
///
/// A recorded rule is read and matched again, so a translation changed in
/// place is the one applied, and a rule that no longer matches sends the
/// packet back to the walk. A traced packet records nothing.
#[inline(never)]
fn dnat_decide_v4(ctx: &TcContext, scan: &mut DnatScanCtx) {
    let cached = scan.count >= NAT_DECISION_MIN_RULES;
    let generation = dnat_generation();
    let key = NatDecisionKeyV4 {
        src_ip: scan.src_ip,
        dst_ip: scan.dst_ip,
        iface_groups: scan.iface_groups,
        tenant_id: scan.tenant_id,
        xfrm_if_id: scan.xfrm_if_id,
        dst_port: scan.dst_port,
        protocol: scan.protocol,
        _pad: 0,
    };
    if cached {
        // SAFETY: the value is copied out at once; a concurrent update can at
        // worst hand back an older decision, which the generation refuses.
        if let Some(&decision) = unsafe { NAT_DNAT_DECISIONS.get(&key) } {
            if decision.generation == generation {
                if decision.rule == NAT_DECISION_NONE {
                    return;
                }
                // SAFETY: `scan` is this frame's context, the one the walk
                // hands the callback.
                unsafe {
                    scan_dnat_rule_v4(decision.rule, scan as *mut DnatScanCtx as *mut c_void)
                };
                if scan.matched != 0 {
                    return;
                }
            }
        }
    }
    // SAFETY: the callback reads and writes `scan` only.
    unsafe {
        bpf_loop(
            MAX_NAT_RULES,
            scan_dnat_rule_v4 as *mut c_void,
            scan as *mut DnatScanCtx as *mut c_void,
            0,
        );
    }
    if cached && !trace::tc(ctx) {
        let decision = NatDecision {
            generation,
            rule: if scan.matched != 0 {
                scan.index
            } else {
                NAT_DECISION_NONE
            },
        };
        // A decision that cannot be recorded is taken again next packet.
        let _ = NAT_DNAT_DECISIONS.insert(&key, &decision, 0);
    }
}

/// IPv6 variant of [`dnat_decide_v4`], its key built in a per-CPU slot.
#[inline(never)]
fn dnat_decide_v6(ctx: &TcContext, scan: &mut DnatScanCtxV6) {
    let cached = scan.count >= NAT_DECISION_MIN_RULES;
    let generation = dnat_generation();
    let key = if cached {
        NAT_DNAT_DECISION_KEY_V6.get_ptr_mut(0)
    } else {
        None
    };
    if let Some(key) = key {
        // SAFETY: the per-CPU slot is this CPU's alone for the program's run,
        // which nothing preempts on this hook.
        unsafe {
            *key = NatDecisionKeyV6 {
                src_addr: scan.src_addr,
                dst_addr: scan.dst_addr,
                iface_groups: scan.iface_groups,
                tenant_id: scan.tenant_id,
                xfrm_if_id: scan.xfrm_if_id,
                dst_port: scan.dst_port,
                protocol: scan.protocol,
                _pad: 0,
            };
        }
        // SAFETY: as for IPv4, the value is copied out at once.
        if let Some(&decision) = unsafe { NAT_DNAT_DECISIONS_V6.get(&*key) } {
            if decision.generation == generation {
                if decision.rule == NAT_DECISION_NONE {
                    return;
                }
                // SAFETY: `scan` is this frame's context.
                unsafe {
                    scan_dnat_rule_v6(decision.rule, scan as *mut DnatScanCtxV6 as *mut c_void)
                };
                if scan.matched != 0 {
                    return;
                }
            }
        }
    }
    // SAFETY: the callback reads and writes `scan` only.
    unsafe {
        bpf_loop(
            MAX_NAT_RULES_V6,
            scan_dnat_rule_v6 as *mut c_void,
            scan as *mut DnatScanCtxV6 as *mut c_void,
            0,
        );
    }
    if let Some(key) = key {
        if !trace::tc(ctx) {
            let decision = NatDecision {
                generation,
                rule: if scan.matched != 0 {
                    scan.index
                } else {
                    NAT_DECISION_NONE
                },
            };
            // SAFETY: the slot was filled above in this run.
            let _ = NAT_DNAT_DECISIONS_V6.insert(unsafe { &*key }, &decision, 0);
        }
    }
}

// ── Processing ──────────────────────────────────────────────────────

#[inline(always)]
fn try_nat_ingress(ctx: &TcContext) -> Result<i32, NatError> {
    // The parse the chain already holds, or this program's own if it is
    // first.
    let meta = pktmeta::resolve(ctx)?;

    // An ICMP error quoting a translated flow is handled from here, in a
    // frame beside the translation path's rather than beneath it. One that
    // quotes nothing translated goes on to it, where NPTv6 may still apply.
    if meta.is_ipv4() {
        if meta.proto == PROTO_ICMP && icmp_error_snat_v4(ctx, meta.l3(), meta.l4())? {
            return Ok(TC_ACT_OK);
        }
        process_dnat_v4(ctx, meta.l3(), meta.vlan_id)
    } else if meta.is_ipv6() {
        if meta.proto == PROTO_ICMPV6 && icmp_error_snat_v6(ctx, meta.l3(), meta.l4())? {
            return Ok(TC_ACT_OK);
        }
        if meta.proto == PROTO_ICMPV6 {
            nptv6_icmp_quote(ctx, meta.l4())?;
        }
        process_dnat_v6(ctx, meta.l3(), meta.vlan_id)
    } else {
        Ok(TC_ACT_OK)
    }
}

// #[inline(never)] gives IPv4 its own stack frame, preventing the combined v4+v6
// stack from exceeding 512 bytes.
#[inline(never)]
fn process_dnat_v4(ctx: &TcContext, l3_offset: usize, vlan_id: u16) -> Result<i32, NatError> {
    // Nothing is loaded, so there is nothing to look up, and the header this
    // function would parse is read for no reason. Without this gate a packet on
    // a deployment carrying no NAT rule still pays for two header reads, two
    // LRU probes, an interface-group lookup, a tenant resolution, an xfrm
    // kfunc call and a `bpf_loop` setup, and then discovers what these array
    // reads already knew. Every one is derived from the rule set by userspace,
    // so a zero count means the table behind it is empty. SNAT rules count
    // here because their replies are translated back on this hook.
    let dnat_rule_count = match NAT_DNAT_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let snat_rule_count = match NAT_SNAT_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let hairpin_enabled = match NAT_HAIRPIN_CONFIG.get(0) {
        Some(cfg) => cfg.enabled != 0,
        None => false,
    };
    if dnat_rule_count == 0 && snat_rule_count == 0 && !hairpin_enabled {
        return Ok(TC_ACT_OK);
    }

    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32_from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    // A fragment after the first carries no transport header.
    let protocol = if frag::ipv4_is_later(unsafe { (*ipv4hdr).frags }) {
        frag::LATER_FRAGMENT_PROTO
    } else {
        (unsafe { (*ipv4hdr).proto }) as u8
    };

    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    let l4_offset = l3_offset + ihl;

    let (src_port, dst_port) = match protocol {
        PROTO_TCP => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*tcphdr).source }),
                u16_from_be_bytes(unsafe { (*tcphdr).dest }),
            )
        }
        PROTO_UDP => {
            let udphdr: *const UdpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*udphdr).src }),
                u16_from_be_bytes(unsafe { (*udphdr).dst }),
            )
        }
        _ => return Ok(TC_ACT_OK),
    };

    // Reply of an SNAT flow: restore the original source as destination
    // before routing, so the reply reaches the host that opened the flow.
    // Checked before any rule, because a reply is never a new flow.
    if snat_rule_count != 0 {
        let reply = NatReverseKeyV4 {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            _pad: [0; 3],
        };
        if let Some(orig) = unsafe { NAT_SNAT_REVERSE.get(&reply) } {
            let (orig_ip, orig_port) = (orig.addr, orig.port);
            rewrite_dst_ip(ctx, l3_offset, l4_offset, protocol, dst_ip, orig_ip)?;
            rewrite_dst_port(ctx, l4_offset, protocol, dst_port, orig_port)?;
            increment_metric(ctx, NAT_METRIC_REVERSE_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_INGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_REVERSE_APPLIED,
            );
            return Ok(TC_ACT_OK);
        }
    }

    // Hairpin reverse path: check if this is return traffic from a
    // hairpinned connection. If so, un-SNAT the destination back to the
    // original client and un-DNAT the source back to the external IP.
    let hp_key = normalize_key_v4(src_ip, dst_ip, src_port, dst_port, protocol);
    let hairpin_hit = if hairpin_enabled {
        unsafe { NAT_HAIRPIN_CT.get(&hp_key) }
    } else {
        None
    };
    if let Some(hp_val) = hairpin_hit {
        // Return traffic: dst is the firewall SNAT IP -> restore to original client
        rewrite_dst_ip(
            ctx,
            l3_offset,
            l4_offset,
            protocol,
            dst_ip,
            hp_val.orig_src_ip,
        )?;
        // Return traffic: src is the internal server -> restore to external IP
        rewrite_src_ip(
            ctx,
            l3_offset,
            l4_offset,
            protocol,
            src_ip,
            hp_val.orig_dst_ip,
        )?;
        // A port-changing rule leaves the server answering from the
        // translated port; the client accepts only the one it sent to.
        if hp_val.orig_dst_port != src_port {
            rewrite_src_port(ctx, l4_offset, protocol, src_port, hp_val.orig_dst_port)?;
        }
        // The flow may have been moved off the client's port when another
        // client held it.
        if hp_val.orig_src_port != dst_port {
            rewrite_dst_port(ctx, l4_offset, protocol, dst_port, hp_val.orig_src_port)?;
        }
        increment_metric(ctx, NAT_METRIC_HAIRPIN_APPLIED);
        trace::tc_record(
            ctx,
            stage::NAT_INGRESS,
            reason::REWRITE,
            0,
            NAT_METRIC_HAIRPIN_APPLIED,
        );
        return Ok(TC_ACT_OK);
    }

    // Scan DNAT rules for new connections via bpf_loop (kernel 5.17+).
    // The verifier analyzes the callback body only once, avoiding
    // complexity limits for large rule sets.
    let count = dnat_rule_count;
    if count == 0 {
        return Ok(TC_ACT_OK);
    }

    let iface_groups = get_iface_groups(ctx);
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    let tenant_id = chain_tenant(ctx, || unsafe {
        resolve_tenant_id(ifindex, vlan_id, src_ip)
    });

    // Read IPsec xfrm interface metadata from the incoming packet.
    // Non-zero xfrm_if_id means the packet arrived through an xfrmi
    // device - NAT rules with NAT_MATCH_XFRM can match on the tunnel.
    let xfrm_if_id = unsafe { skb_get_xfrm_info(raw_skb(ctx) as *mut _) }
        .map(|info| info.if_id)
        .unwrap_or(0);

    let mut scan_ctx = DnatScanCtx {
        count: if count > MAX_NAT_RULES {
            MAX_NAT_RULES
        } else {
            count
        },
        src_ip,
        dst_ip,
        dst_port,
        protocol,
        new_dst_ip: 0,
        new_dst_port: 0,
        nat_type: 0,
        matched: 0,
        iface_groups,
        tenant_id,
        xfrm_if_id,
        index: NAT_DECISION_NONE,
    };
    dnat_decide_v4(ctx, &mut scan_ctx);

    if scan_ctx.matched != 0 {
        let new_dst_ip = scan_ctx.new_dst_ip;
        let new_dst_port = scan_ctx.new_dst_port;

        // Rewrite packet
        rewrite_dst_ip(ctx, l3_offset, l4_offset, protocol, dst_ip, new_dst_ip)?;
        if new_dst_port != dst_port {
            rewrite_dst_port(ctx, l4_offset, protocol, dst_port, new_dst_port)?;
        }

        increment_metric(ctx, NAT_METRIC_DNAT_APPLIED);
        trace::tc_record(
            ctx,
            stage::NAT_INGRESS,
            reason::REWRITE,
            0,
            NAT_METRIC_DNAT_APPLIED,
        );

        let mut hairpinned = false;

        // Hairpin forward path: if both the original source and the
        // post-DNAT destination are on the internal subnet, we must SNAT
        // the source to the firewall's internal IP. Otherwise the server
        // would reply directly to the client (asymmetric routing) and
        // the client would drop the unexpected source. A redirect terminates
        // on this host, so there is no second leg to hairpin.
        if let Some(hcfg) = NAT_HAIRPIN_CONFIG.get(0) {
            if hcfg.enabled != 0 && scan_ctx.nat_type != NAT_TYPE_REDIRECT {
                // IPs are already in host byte order (u32_from_be_bytes above).
                // Config stores host-byte-order values, so compare directly.
                if (src_ip & hcfg.internal_mask) == hcfg.internal_subnet
                    && (new_dst_ip & hcfg.internal_mask) == hcfg.internal_subnet
                {
                    let hp_val = HairpinCtValue {
                        orig_src_ip: src_ip,
                        orig_dst_ip: dst_ip, // pre-DNAT destination (external IP)
                        orig_src_port: src_port,
                        orig_dst_port: dst_port, // pre-DNAT destination port
                    };
                    let probe = HairpinProbe {
                        snat_ip: hcfg.hairpin_snat_ip,
                        server_ip: new_dst_ip,
                        server_port: new_dst_port,
                        protocol,
                        claim: u8::from(!trace::tc(ctx)),
                    };
                    // Every client leaves from the one hairpin address, so
                    // two clients on the same port would reach the server as
                    // one flow and the later would take the earlier's replies.
                    let hp_port = hairpin_source_port(&probe, &hp_val);
                    if hp_port == NO_PORT {
                        increment_metric(ctx, NAT_METRIC_PORT_EXHAUSTED);
                        trace::tc_record(
                            ctx,
                            stage::NAT_INGRESS,
                            reason::REWRITE,
                            0,
                            NAT_METRIC_PORT_EXHAUSTED,
                        );
                        return Ok(TC_ACT_SHOT);
                    }
                    let hp_port = hp_port as u16;

                    // SNAT: rewrite source to firewall internal IP, and to the
                    // port the reverse mapping was claimed under.
                    rewrite_src_ip(
                        ctx,
                        l3_offset,
                        l4_offset,
                        protocol,
                        src_ip,
                        hcfg.hairpin_snat_ip,
                    )?;
                    if hp_port != src_port {
                        rewrite_src_port(ctx, l4_offset, protocol, src_port, hp_port)?;
                    }

                    increment_metric(ctx, NAT_METRIC_HAIRPIN_APPLIED);
                    trace::tc_record(
                        ctx,
                        stage::NAT_INGRESS,
                        reason::REWRITE,
                        0,
                        NAT_METRIC_HAIRPIN_APPLIED,
                    );
                    hairpinned = true;
                }
            }
        }

        // The server's reply leaves through `tc-nat-egress`, which puts the
        // address and port the client sent to back as its source. A
        // hairpinned reply comes back through this hook instead and is
        // restored from `NAT_HAIRPIN_CT` above.
        if !hairpinned {
            let reply = NatReverseKeyV4 {
                src_ip: new_dst_ip,
                dst_ip: src_ip,
                src_port: new_dst_port,
                dst_port: src_port,
                protocol,
                _pad: [0; 3],
            };
            let orig = NatReverseValueV4 {
                addr: dst_ip,
                port: dst_port,
                _pad: 0,
            };
            if !trace::tc(ctx) {
                track_reverse_v4(&NAT_DNAT_REVERSE, &reply, &orig);
            }
        }
    }

    Ok(TC_ACT_OK)
}

/// The post-translation tuple of a hairpinned flow, less its source port.
#[repr(C)]
struct HairpinProbe {
    snat_ip: u32,
    server_ip: u32,
    server_port: u16,
    protocol: u8,
    /// Non-zero to record the port claimed; zero for a traced packet, which
    /// writes no map.
    claim: u8,
}

/// The source port a hairpinned flow leaves from, or `NO_PORT`.
///
/// The client's own port comes first, then `HAIRPIN_PORT_PROBES - 1` others
/// spread from the client's address and port, so the same flow lands on the
/// same candidates on every packet. A candidate already recorded for this
/// flow is taken back; otherwise the first free one is claimed with
/// `BPF_NOEXIST`, so a flow never overwrites another's reverse mapping. The
/// whole list is read before claiming, so a flow moved off its port does not
/// move back when the entry that pushed it ages out of the table.
#[inline(never)]
fn hairpin_source_port(probe: &HairpinProbe, owner: &HairpinCtValue) -> u32 {
    let client_port = owner.orig_src_port;
    let spread = owner.orig_src_ip.wrapping_mul(0x9E37_79B1)
        ^ u32::from(client_port).wrapping_mul(0x85EB_CA6B);
    let mut free = NO_PORT;
    for i in 0..HAIRPIN_PORT_PROBES {
        let port = if i == 0 {
            client_port
        } else {
            (HAIRPIN_PORT_FLOOR + spread.wrapping_add(i) % HAIRPIN_PORT_SPAN) as u16
        };
        let key = normalize_key_v4(
            probe.snat_ip,
            probe.server_ip,
            port,
            probe.server_port,
            probe.protocol,
        );
        // SAFETY: the value is read once here and not kept past this
        // iteration; a concurrent update can at worst make the comparison
        // miss, which costs a probe, never a wrong mapping.
        match unsafe { NAT_HAIRPIN_CT.get(&key) } {
            Some(held) => {
                if *held == *owner {
                    return u32::from(port);
                }
            }
            None => {
                if free == NO_PORT {
                    free = u32::from(port);
                }
            }
        }
    }
    if free == NO_PORT || probe.claim == 0 {
        return free;
    }
    let key = normalize_key_v4(
        probe.snat_ip,
        probe.server_ip,
        free as u16,
        probe.server_port,
        probe.protocol,
    );
    if NAT_HAIRPIN_CT.insert(&key, owner, BPF_NOEXIST).is_ok() {
        return free;
    }
    // Another CPU claimed the port between the read and the insert; it is
    // ours only if that was a packet of this same flow.
    // SAFETY: as above, the value is compared and dropped at once.
    match unsafe { NAT_HAIRPIN_CT.get(&key) } {
        Some(held) if *held == *owner => free,
        _ => NO_PORT,
    }
}

/// IPv6 DNAT processing.
#[inline(never)]
fn process_dnat_v6(ctx: &TcContext, l3_offset: usize, vlan_id: u16) -> Result<i32, NatError> {
    // Nothing is loaded on either IPv6 path, so the header this function would
    // parse is read for no reason. NPTv6 is checked here as well as DNAT
    // because both are reached from this one function, and both counts are
    // written by userspace from the rule set.
    let dnat_v6_count = match NAT_DNAT_RULE_COUNT_V6.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let nptv6_count = match NPTV6_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let snat_v6_count = match NAT_SNAT_RULE_COUNT_V6.get(0) {
        Some(&c) => c,
        None => 0,
    };
    if dnat_v6_count == 0 && nptv6_count == 0 && snat_v6_count == 0 {
        return Ok(TC_ACT_OK);
    }

    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).src_addr });
    let dst_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).dst_addr });
    let raw_protocol = unsafe { (*ipv6hdr).next_hdr };

    // RFC 4861 Neighbor Discovery (ICMPv6 types 133-137) is link-scoped control
    // traffic. Reverse-translating it would corrupt neighbor resolution, so
    // leave ND frames untouched (mirrors the egress guard).
    if is_icmpv6_nd(ctx, l3_offset, raw_protocol) {
        return Ok(TC_ACT_OK);
    }

    // Check NPTv6 rules first (stateless, no conntrack needed).
    if try_nptv6_ingress(ctx, l3_offset, &dst_addr)? {
        return Ok(TC_ACT_OK);
    }

    // Skip IPv6 extension headers to find the actual L4 protocol.
    let (protocol, l4_offset) =
        skip_ipv6_ext_headers(ctx, l3_offset + IPV6_HDR_LEN, raw_protocol).ok_or(())?;

    let (src_port, dst_port) = match protocol {
        PROTO_TCP => {
            let tcphdr: *const TcpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*tcphdr).source }),
                u16_from_be_bytes(unsafe { (*tcphdr).dest }),
            )
        }
        PROTO_UDP => {
            let udphdr: *const UdpHdr = unsafe { ptr_at(ctx, l4_offset)? };
            (
                u16_from_be_bytes(unsafe { (*udphdr).src }),
                u16_from_be_bytes(unsafe { (*udphdr).dst }),
            )
        }
        _ => return Ok(TC_ACT_OK),
    };

    // Pre-compute offsets for V6 rewriting (5-arg BPF limit).
    let ipv6_dst_off = (l3_offset + IPV6_DST_OFFSET) as u32;
    let l4_csum = L4Csum {
        off: match protocol {
            PROTO_TCP => (l4_offset + 16) as u32,
            PROTO_UDP => (l4_offset + 6) as u32,
            _ => 0u32,
        },
        flags: l4_csum_flags(protocol),
    };

    // Reply of an SNAT flow, as on IPv4.
    if snat_v6_count != 0 {
        let reply = NatReverseKeyV6 {
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            protocol,
            _pad: [0; 3],
        };
        if let Some(orig) = unsafe { NAT_SNAT_REVERSE_V6.get(&reply) } {
            let (orig_addr, orig_port) = (orig.addr, orig.port);
            rewrite_dst_ip_v6(ctx, ipv6_dst_off, l4_csum, &dst_addr, &orig_addr)?;
            rewrite_dst_port(ctx, l4_offset, protocol, dst_port, orig_port)?;
            increment_metric(ctx, NAT_METRIC_REVERSE_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_INGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_REVERSE_APPLIED,
            );
            return Ok(TC_ACT_OK);
        }
    }

    // Scan IPv6 DNAT rules via bpf_loop.
    let count = dnat_v6_count;
    if count == 0 {
        return Ok(TC_ACT_OK);
    }

    let iface_groups = get_iface_groups(ctx);
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    let tenant_id = chain_tenant(ctx, || unsafe {
        resolve_tenant_id_v6(ifindex, vlan_id, &src_addr)
    });
    let xfrm_if_id = unsafe { skb_get_xfrm_info(raw_skb(ctx) as *mut _) }
        .map(|info| info.if_id)
        .unwrap_or(0);

    let mut scan_ctx = DnatScanCtxV6 {
        count: if count > MAX_NAT_RULES_V6 {
            MAX_NAT_RULES_V6
        } else {
            count
        },
        src_addr,
        dst_addr,
        dst_port,
        protocol,
        new_dst_addr: [0; 4],
        new_dst_port: 0,
        nat_type: 0,
        matched: 0,
        iface_groups,
        tenant_id,
        xfrm_if_id,
        index: NAT_DECISION_NONE,
    };
    dnat_decide_v6(ctx, &mut scan_ctx);

    if scan_ctx.matched != 0 {
        let new_dst_addr = scan_ctx.new_dst_addr;
        let new_dst_port = scan_ctx.new_dst_port;

        rewrite_dst_ip_v6(ctx, ipv6_dst_off, l4_csum, &dst_addr, &new_dst_addr)?;
        if new_dst_port != dst_port {
            rewrite_dst_port(ctx, l4_offset, protocol, dst_port, new_dst_port)?;
        }

        increment_metric(ctx, NAT_METRIC_DNAT_APPLIED);
        trace::tc_record(
            ctx,
            stage::NAT_INGRESS,
            reason::REWRITE,
            0,
            NAT_METRIC_DNAT_APPLIED,
        );

        let reply = NatReverseKeyV6 {
            src_addr: new_dst_addr,
            dst_addr: src_addr,
            src_port: new_dst_port,
            dst_port: src_port,
            protocol,
            _pad: [0; 3],
        };
        let orig = NatReverseValueV6 {
            addr: dst_addr,
            port: dst_port,
            _pad: 0,
        };
        if !trace::tc(ctx) {
            track_reverse_v6(&NAT_DNAT_REVERSE_V6, &reply, &orig);
        }
    }

    Ok(TC_ACT_OK)
}

// ── Checksum helpers ────────────────────────────────────────────────
// The rewrite functions below use `bpf_l3_csum_replace` (IP header) and
// `bpf_l4_csum_replace` (TCP/UDP pseudo-header) for incremental checksum
// updates after address/port changes.  These are the right helpers for
// single-field rewrites.
//
// Both helpers take the old and new values as they sit in the packet, in
// network byte order loaded as a native integer, because the checksum they
// adjust is read the same way. A port or address passed in host order moves
// the checksum by the byte-swapped difference: invisible while the skb is
// CHECKSUM_PARTIAL and the stack completes the sum later, a dropped packet
// (UDP_CSUM, a bad IP header) as soon as it is not.
//

/// Rewrite the destination IP address in the IPv4 header and update checksums.
#[inline(always)]
fn rewrite_dst_ip(
    ctx: &TcContext,
    l3_offset: usize,
    l4_offset: usize,
    protocol: u8,
    old_ip: u32,
    new_ip: u32,
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    if old_ip == new_ip {
        return Ok(());
    }

    let old_be = old_ip.to_be_bytes();
    let new_be = new_ip.to_be_bytes();

    // Write new destination IP into the packet.
    let dst_off = (l3_offset + IPV4_DST_OFFSET) as u32;
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            dst_off,
            new_be.as_ptr() as *const _,
            4,
            // The checksum replace that follows keeps the header's sum whole, so
            // skb->csum must not also be moved for these bytes.
            0,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    // Update IP header checksum (incremental).
    let ip_csum_off = (l3_offset + IPV4_CSUM_OFFSET) as u32;
    let ret = unsafe {
        bpf_l3_csum_replace(
            raw_skb(ctx) as *mut _,
            ip_csum_off,
            u32::from_ne_bytes(old_be) as u64,
            u32::from_ne_bytes(new_be) as u64,
            4,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    // Update L4 checksum (TCP/UDP pseudo-header includes IP addresses).
    let l4_csum_off = match protocol {
        PROTO_TCP => l4_offset + 16, // TCP checksum at offset 16
        PROTO_UDP => l4_offset + 6,  // UDP checksum at offset 6
        _ => return Ok(()),
    } as u32;
    let l4_flags = l4_csum_flags(protocol);

    let ret = unsafe {
        bpf_l4_csum_replace(
            raw_skb(ctx) as *mut _,
            l4_csum_off,
            u32::from_ne_bytes(old_be) as u64,
            u32::from_ne_bytes(new_be) as u64,
            4 | BPF_F_PSEUDO_HDR | l4_flags,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    Ok(())
}

/// Rewrite the source IP address in the IPv4 header and update checksums.
///
/// Mirrors `rewrite_dst_ip` but operates on the source address field
/// (offset 12). Used by hairpin NAT to SNAT the client's source to the
/// firewall's internal IP.
#[inline(always)]
fn rewrite_src_ip(
    ctx: &TcContext,
    l3_offset: usize,
    l4_offset: usize,
    protocol: u8,
    old_ip: u32,
    new_ip: u32,
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    if old_ip == new_ip {
        return Ok(());
    }

    let old_be = old_ip.to_be_bytes();
    let new_be = new_ip.to_be_bytes();

    // Write new source IP into the packet.
    let src_off = (l3_offset + IPV4_SRC_OFFSET) as u32;
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            src_off,
            new_be.as_ptr() as *const _,
            4,
            // The checksum replace that follows keeps the header's sum whole, so
            // skb->csum must not also be moved for these bytes.
            0,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    // Update IP header checksum (incremental).
    let ip_csum_off = (l3_offset + IPV4_CSUM_OFFSET) as u32;
    let ret = unsafe {
        bpf_l3_csum_replace(
            raw_skb(ctx) as *mut _,
            ip_csum_off,
            u32::from_ne_bytes(old_be) as u64,
            u32::from_ne_bytes(new_be) as u64,
            4,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    // Update L4 checksum (TCP/UDP pseudo-header includes IP addresses).
    let l4_csum_off = match protocol {
        PROTO_TCP => l4_offset + 16, // TCP checksum at offset 16
        PROTO_UDP => l4_offset + 6,  // UDP checksum at offset 6
        _ => return Ok(()),
    } as u32;
    let l4_flags = l4_csum_flags(protocol);

    let ret = unsafe {
        bpf_l4_csum_replace(
            raw_skb(ctx) as *mut _,
            l4_csum_off,
            u32::from_ne_bytes(old_be) as u64,
            u32::from_ne_bytes(new_be) as u64,
            4 | BPF_F_PSEUDO_HDR | l4_flags,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    Ok(())
}

/// Rewrite the destination IPv6 address and update L4 pseudo-header checksum.
/// IPv6 has no header checksum, so only L4 checksum needs updating.
///
/// `dst_off` = absolute offset of IPv6 dst addr in packet.
/// `l4_csum` = where the L4 checksum sits (offset 0 = skip L4 update).
#[inline(always)]
fn rewrite_dst_ip_v6(
    ctx: &TcContext,
    dst_off: u32,
    l4_csum: L4Csum,
    old_addr: &[u32; 4],
    new_addr: &[u32; 4],
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    if old_addr == new_addr {
        return Ok(());
    }

    let new_bytes = u32x4_to_bytes(new_addr);
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            dst_off,
            new_bytes.as_ptr() as *const _,
            16,
            BPF_F_RECOMPUTE_CSUM,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    if l4_csum.off == 0 {
        return Ok(());
    }

    let mut w = 0usize;
    while w < 4 {
        let old_w = old_addr[w];
        let new_w = new_addr[w];
        if old_w != new_w {
            let ret = unsafe {
                bpf_l4_csum_replace(
                    raw_skb(ctx) as *mut _,
                    l4_csum.off,
                    old_w as u64,
                    new_w as u64,
                    4 | BPF_F_PSEUDO_HDR | l4_csum.flags,
                )
            };
            if ret != 0 {
                return Err(RewriteFailed);
            }
        }
        w += 1;
    }

    Ok(())
}

/// Rewrite the destination port and update L4 checksum.
#[inline(always)]
fn rewrite_dst_port(
    ctx: &TcContext,
    l4_offset: usize,
    protocol: u8,
    old_port: u16,
    new_port: u16,
) -> Result<(), RewriteFailed> {
    // Destination port offset within L4 header (TCP and UDP both at offset 2).
    rewrite_port(ctx, l4_offset, 2, protocol, old_port, new_port)
}

/// Rewrite the source port and update L4 checksum.
#[inline(always)]
fn rewrite_src_port(
    ctx: &TcContext,
    l4_offset: usize,
    protocol: u8,
    old_port: u16,
    new_port: u16,
) -> Result<(), RewriteFailed> {
    // Source port is at offset 0 within both TCP and UDP headers.
    rewrite_port(ctx, l4_offset, 0, protocol, old_port, new_port)
}

/// Rewrite the port `field_off` bytes into the L4 header and update the L4
/// checksum.
#[inline(always)]
fn rewrite_port(
    ctx: &TcContext,
    l4_offset: usize,
    field_off: usize,
    protocol: u8,
    old_port: u16,
    new_port: u16,
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    if old_port == new_port {
        return Ok(());
    }

    let port_off = (l4_offset + field_off) as u32;
    let new_be = new_port.to_be_bytes();
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            port_off,
            new_be.as_ptr() as *const _,
            2,
            // The L4 checksum replace that follows compensates the port, so
            // skb->csum must not also be moved for these bytes.
            0,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    // Update L4 checksum.
    let l4_csum_off = match protocol {
        PROTO_TCP => l4_offset + 16,
        PROTO_UDP => l4_offset + 6,
        _ => return Ok(()),
    } as u32;
    let l4_flags = l4_csum_flags(protocol);

    let ret = unsafe {
        bpf_l4_csum_replace(
            raw_skb(ctx) as *mut _,
            l4_csum_off,
            old_port.to_be() as u64,
            new_port.to_be() as u64,
            2 | l4_flags,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    Ok(())
}

// ── NPTv6 (RFC 6296) ingress helpers ────────────────────────────────

/// An ICMP error about an SNAT flow, coming back from the network: the
/// quote carries the translated source, and the outer destination is the
/// translated address. Both are restored from the reverse entry the flow's
/// replies use, keyed the way a reply to the quoted packet would be.
// Called from the entry point, so its frame sits beside the translation
// path's rather than beneath it.
#[inline(never)]
fn icmp_error_snat_v4(ctx: &TcContext, l3_offset: usize, icmp: usize) -> Result<bool, NatError> {
    if !matches!(NAT_SNAT_RULE_COUNT.get(0), Some(&c) if c != 0) {
        return Ok(false);
    }
    let Some(mut q) = nat_icmp::quote_v4(ctx, l3_offset, icmp) else {
        return Ok(false);
    };
    let reply = NatReverseKeyV4 {
        src_ip: q.dst,
        dst_ip: q.src,
        src_port: q.dport,
        dst_port: q.sport,
        protocol: q.proto,
        _pad: [0; 3],
    };
    let Some(orig) = (unsafe { NAT_SNAT_REVERSE.get(&reply) }) else {
        return Ok(false);
    };
    q.on_src = true;
    q.new_addr = orig.addr;
    q.new_port = orig.port;
    pktmeta::invalidate(ctx);
    nat_icmp::rewrite_v4(ctx, &q, l3_offset).map_err(|()| RewriteFailed)?;
    icmp_error_translated(ctx);
    Ok(true)
}

/// IPv6 variant of [`icmp_error_snat_v4`].
#[inline(never)]
fn icmp_error_snat_v6(ctx: &TcContext, l3_offset: usize, icmp: usize) -> Result<bool, NatError> {
    if !matches!(NAT_SNAT_RULE_COUNT_V6.get(0), Some(&c) if c != 0) {
        return Ok(false);
    }
    // Keyed the way a reply to the quoted packet is: its destination first.
    let mut reply = NatReverseKeyV6 {
        src_addr: [0; 4],
        dst_addr: [0; 4],
        src_port: 0,
        dst_port: 0,
        protocol: 0,
        _pad: [0; 3],
    };
    let Some(mut q) = nat_icmp::quote_v6(
        ctx,
        l3_offset,
        icmp,
        &mut reply.dst_addr,
        &mut reply.src_addr,
    ) else {
        return Ok(false);
    };
    reply.src_port = q.dport;
    reply.dst_port = q.sport;
    reply.protocol = q.proto;
    let Some(orig) = (unsafe { NAT_SNAT_REVERSE_V6.get(&reply) }) else {
        return Ok(false);
    };
    q.on_src = true;
    q.new_port = orig.port;
    // The quote's restored endpoint, as the key holds it.
    let old_addr = if q.on_src {
        &reply.dst_addr
    } else {
        &reply.src_addr
    };
    pktmeta::invalidate(ctx);
    nat_icmp::rewrite_v6(ctx, &q, old_addr, &orig.addr, l3_offset).map_err(|()| RewriteFailed)?;
    icmp_error_translated(ctx);
    Ok(true)
}

#[inline(always)]
fn icmp_error_translated(ctx: &TcContext) {
    increment_metric(ctx, NAT_METRIC_REVERSE_APPLIED);
    trace::tc_record(
        ctx,
        stage::NAT_INGRESS,
        reason::REWRITE,
        0,
        NAT_METRIC_REVERSE_APPLIED,
    );
}

/// RFC 4861 Neighbor Discovery message? (ICMPv6 types 133-137.) ND is
/// link-scoped control traffic a NAT/NPTv6 router must never prefix-translate.
#[inline(always)]
fn is_icmpv6_nd(ctx: &TcContext, l3_offset: usize, raw_protocol: u8) -> bool {
    if raw_protocol != PROTO_ICMPV6 {
        return false;
    }
    // ICMPv6 type is the first byte after the fixed IPv6 header (ND carries no
    // extension headers).
    let type_ptr: *const u8 = match unsafe { ptr_at(ctx, l3_offset + IPV6_HDR_LEN) } {
        Ok(p) => p,
        Err(()) => return false,
    };
    let t = unsafe { *type_ptr };
    (133..=137).contains(&t)
}

/// Try NPTv6 prefix translation on ingress (dst rewrite: external -> internal).
/// Returns `true` if a rule matched and translation was applied.
// A frame of its own: the prefix masks and the rewritten address would
// otherwise sit in `process_dnat_v6`'s, beneath the DNAT scan's two frames.
#[inline(never)]
fn try_nptv6_ingress(
    ctx: &TcContext,
    l3_offset: usize,
    dst_addr: &[u32; 4],
) -> Result<bool, RewriteFailed> {
    let count = match NPTV6_RULE_COUNT.get(0) {
        Some(&c) if c > 0 => {
            if c > MAX_NPTV6_RULES {
                MAX_NPTV6_RULES
            } else {
                c
            }
        }
        _ => return Ok(false),
    };

    let mut i = 0u32;
    while i < count {
        if let Some(rule) = NPTV6_RULES.get(i) {
            if rule.enabled != 0 {
                let mask = prefix_to_mask(rule.prefix_len);
                // Check if dst matches external_prefix.
                let mut matches = true;
                let mut j = 0usize;
                while j < 4 {
                    if (dst_addr[j] & mask[j]) != (rule.external_prefix[j] & mask[j]) {
                        matches = false;
                        break;
                    }
                    j += 1;
                }
                if matches {
                    apply_nptv6_dst(ctx, l3_offset, dst_addr, rule)?;
                    increment_metric(ctx, NAT_METRIC_NPTV6_TRANSLATED);
                    trace::tc_record(
                        ctx,
                        stage::NAT_INGRESS,
                        reason::REWRITE,
                        0,
                        NAT_METRIC_NPTV6_TRANSLATED,
                    );
                    return Ok(true);
                }
            }
        }
        i += 1;
    }
    Ok(false)
}

/// The address an ICMPv6 error's quote carries on the translated side,
/// mapped as the outer header is when it falls under an enabled rule's
/// external prefix. The mapping is checksum-neutral, so no checksum moves.
/// Called from the entry point with the ICMPv6 header's offset, so its frame
/// sits beside the translation path's rather than beneath it.
#[inline(never)]
fn nptv6_icmp_quote(ctx: &TcContext, icmp: usize) -> Result<(), NatError> {
    let count = match NPTV6_RULE_COUNT.get(0) {
        Some(&c) if c > 0 => c.min(MAX_NPTV6_RULES),
        _ => return Ok(()),
    };
    let Some(quoted) = nat_icmp::quoted_v6_header(ctx, icmp) else {
        return Ok(());
    };
    let Some(addr) = nat_icmp::quoted_v6_addr(ctx, quoted, false) else {
        return Ok(());
    };
    let mut i = 0u32;
    while i < count {
        if let Some(rule) = NPTV6_RULES.get(i) {
            let mask = prefix_to_mask(rule.prefix_len);
            if rule.enabled != 0
                && ipv6_mask_match(&addr, &and_mask(&rule.external_prefix, &mask), &mask)
            {
                let new_addr = nptv6_to_internal(&addr, rule);
                pktmeta::invalidate(ctx);
                nat_icmp::rewrite_quoted_v6_addr_neutral(ctx, quoted, false, &new_addr)
                    .map_err(|()| RewriteFailed)?;
                return Ok(());
            }
        }
        i += 1;
    }
    Ok(())
}

#[inline(always)]
fn and_mask(a: &[u32; 4], mask: &[u32; 4]) -> [u32; 4] {
    [
        a[0] & mask[0],
        a[1] & mask[1],
        a[2] & mask[2],
        a[3] & mask[3],
    ]
}

/// `addr` under the rule's internal prefix, its adjustment word
/// corrected so every checksum over the address keeps its value (RFC 6296).
#[inline(always)]
fn nptv6_to_internal(addr: &[u32; 4], rule: &NptV6RuleEntry) -> [u32; 4] {
    let mask = prefix_to_mask(rule.prefix_len);

    // Build new address: internal_prefix | (addr & ~mask).
    let mut new_addr = [0u32; 4];
    let mut k = 0usize;
    while k < 4 {
        new_addr[k] = (rule.internal_prefix[k] & mask[k]) | (addr[k] & !mask[k]);
        k += 1;
    }

    // Apply reverse checksum adjustment (!adjustment = ones-complement negation)
    // to the first 16-bit word after the prefix (RFC 6296 section 3.1).
    let adj_word_idx = rule.prefix_len as usize / 16;
    if adj_word_idx < 8 {
        let u32_idx = adj_word_idx / 2;
        let high = (adj_word_idx % 2) == 0;
        let current_word = if high {
            (new_addr[u32_idx] >> 16) as u16
        } else {
            new_addr[u32_idx] as u16
        };
        let adjusted = ones_complement_add(current_word, !rule.adjustment);
        if high {
            new_addr[u32_idx] = ((adjusted as u32) << 16) | (new_addr[u32_idx] & 0xFFFF);
        } else {
            new_addr[u32_idx] = (new_addr[u32_idx] & 0xFFFF_0000) | (adjusted as u32);
        }
    }
    new_addr
}

/// Apply NPTv6 destination prefix translation (checksum-neutral per RFC 6296).
/// Reverse direction: external -> internal, uses `!adjustment` (ones-complement negation).
#[inline(always)]
fn apply_nptv6_dst(
    ctx: &TcContext,
    l3_offset: usize,
    dst_addr: &[u32; 4],
    rule: &NptV6RuleEntry,
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    let new_addr = nptv6_to_internal(dst_addr, rule);

    // Write new destination address (IPv6 dst is at offset 24 from IPv6 header).
    let dst_off = (l3_offset + IPV6_DST_OFFSET) as u32;
    let new_bytes = u32x4_to_bytes(&new_addr);
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            dst_off,
            new_bytes.as_ptr() as *const _,
            16,
            BPF_F_RECOMPUTE_CSUM,
        )
    };
    if ret != 0 {
        return Err(RewriteFailed);
    }

    Ok(())
}

/// Check if a NAT rule matches the packet (IPv4).
#[inline(always)]
fn match_nat_rule(
    rule: &NatRuleEntry,
    src_ip: u32,
    dst_ip: u32,
    dst_port: u16,
    protocol: u8,
    xfrm_if_id: u32,
) -> bool {
    let flags = rule.match_flags;

    if (flags & NAT_MATCH_PROTO) != 0 && rule.match_protocol != protocol {
        return false;
    }
    if (flags & NAT_MATCH_SRC_IP) != 0 && (src_ip & rule.match_src_mask) != rule.match_src_ip {
        return false;
    }
    if (flags & NAT_MATCH_DST_IP) != 0 && (dst_ip & rule.match_dst_mask) != rule.match_dst_ip {
        return false;
    }
    if (flags & NAT_MATCH_DST_PORT) != 0
        && (dst_port < rule.match_dst_port_start || dst_port > rule.match_dst_port_end)
    {
        return false;
    }
    // IPsec tunnel match: rule.xfrm_if_id == 0 means "any tunnel or
    // no tunnel". Non-zero means "only packets from this xfrmi device".
    if (flags & NAT_MATCH_XFRM) != 0 && rule.xfrm_if_id != xfrm_if_id {
        return false;
    }

    true
}

/// Check if an IPv6 NAT rule matches the packet.
#[inline(never)]
fn match_nat_rule_v6(
    rule: &NatRuleEntryV6,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    dst_port: u16,
    protocol: u8,
) -> bool {
    let flags = rule.match_flags;

    if (flags & NAT_MATCH_PROTO) != 0 && rule.match_protocol != protocol {
        return false;
    }
    if (flags & NAT_MATCH_SRC_IP) != 0
        && !ipv6_mask_match(src_addr, &rule.match_src_addr, &rule.match_src_mask)
    {
        return false;
    }
    if (flags & NAT_MATCH_DST_IP) != 0
        && !ipv6_mask_match(dst_addr, &rule.match_dst_addr, &rule.match_dst_mask)
    {
        return false;
    }
    if (flags & NAT_MATCH_DST_PORT) != 0
        && (dst_port < rule.match_dst_port_start || dst_port > rule.match_dst_port_end)
    {
        return false;
    }

    true
}

// ipv6_mask_match, u32x4_to_bytes imported from ebpf_helpers::net

/// Record the reply tuple of a translated flow.
///
/// Written only when the entry is missing or says something else, so a
/// flow costs one lookup per packet rather than one update. An entry that
/// says something else belonged to another flow on the same reply tuple,
/// which loses its translation back and is counted as such.
#[inline(always)]
fn track_reverse_v4(
    map: &LruHashMap<NatReverseKeyV4, NatReverseValueV4, { MAX_NAT_REVERSE_ENTRIES as usize }>,
    reply: &NatReverseKeyV4,
    orig: &NatReverseValueV4,
) {
    match unsafe { map.get(reply) } {
        Some(held) if held == orig => return,
        Some(_) => increment_metric!(NAT_METRICS, NAT_METRIC_PORT_ALLOC_FAIL),
        None => {}
    }
    if map.insert(reply, orig, 0).is_err() {
        increment_metric!(NAT_METRICS, NAT_METRIC_REVERSE_UNTRACKED);
    }
}

/// IPv6 variant of [`track_reverse_v4`].
#[inline(always)]
fn track_reverse_v6(
    map: &LruHashMap<NatReverseKeyV6, NatReverseValueV6, { MAX_NAT_REVERSE_ENTRIES as usize }>,
    reply: &NatReverseKeyV6,
    orig: &NatReverseValueV6,
) {
    match unsafe { map.get(reply) } {
        Some(held) if held == orig => return,
        Some(_) => increment_metric!(NAT_METRICS, NAT_METRIC_PORT_ALLOC_FAIL),
        None => {}
    }
    if map.insert(reply, orig, 0).is_err() {
        increment_metric!(NAT_METRICS, NAT_METRIC_REVERSE_UNTRACKED);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
