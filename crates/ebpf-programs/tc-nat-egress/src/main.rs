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
use ebpf_common::nat::{
    MAX_NAT_REVERSE_ENTRIES, MAX_NAT_RULES, MAX_NAT_RULES_V6, MAX_NPTV6_RULES,
    NAT_DECISION_ENTRIES, NAT_DECISION_MIN_RULES, NAT_DECISION_NONE, NAT_MATCH_DST_IP,
    NAT_MATCH_DST_PORT, NAT_MATCH_PROTO, NAT_MATCH_SRC_IP, NAT_METRIC_COUNT, NAT_METRIC_ERRORS,
    NAT_METRIC_FOU_ENCAP, NAT_METRIC_FOU_FAILED, NAT_METRIC_MASQ_APPLIED,
    NAT_METRIC_NPTV6_TRANSLATED, NAT_METRIC_PORT_EXHAUSTED, NAT_METRIC_REVERSE_APPLIED,
    NAT_METRIC_REVERSE_UNTRACKED, NAT_METRIC_REWRITE_DROPPED, NAT_METRIC_SNAT_APPLIED,
    NAT_METRIC_TOTAL_SEEN, NAT_METRIC_XFRM_FAILED, NAT_METRIC_XFRM_STEERED, NAT_TYPE_MASQUERADE,
    NatDecision, NatDecisionKeyV4, NatDecisionKeyV6, NatReverseKeyV4, NatReverseKeyV6,
    NatReverseValueV4, NatReverseValueV6, NatRuleEntry, NatRuleEntryV6, NptV6RuleEntry,
    SNAT_PORT_PROBES, snat_candidate_port, snat_port_spread,
};
use ebpf_helpers::frag;
use ebpf_helpers::increment_metric;
use ebpf_helpers::kfuncs::{
    BpfFouEncap, BpfXfrmInfo, FouEncapType, skb_set_fou_encap, skb_set_xfrm_info,
};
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

/// Offset of src_addr within Ipv4Hdr (standard IP header).
const IPV4_SRC_OFFSET: usize = 12;
/// Offset of IP header checksum within Ipv4Hdr.
const IPV4_CSUM_OFFSET: usize = 10;
/// Offset of src_addr within IPv6 header.
const IPV6_SRC_OFFSET: usize = 8;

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

/// SNAT rules (scanned linearly, priority order).
#[btf_map]
static NAT_SNAT_RULES: Array<NatRuleEntry, { MAX_NAT_RULES as usize }> = Array::new();

/// Number of active SNAT rules.
#[btf_map]
static NAT_SNAT_RULE_COUNT: Array<u32, 1> = Array::new();

/// IPv6 SNAT rules.
#[btf_map]
static NAT_SNAT_RULES_V6: Array<NatRuleEntryV6, { MAX_NAT_RULES_V6 as usize }> = Array::new();

/// Number of active IPv6 SNAT rules.
#[btf_map]
static NAT_SNAT_RULE_COUNT_V6: Array<u32, 1> = Array::new();

/// Number of active DNAT rules, owned by `tc-nat-ingress` and shared through
/// its pin. Read here only to know whether a reply of a DNAT flow can
/// leave, which is what the DNAT reverse lookup below costs.
#[btf_map]
static NAT_DNAT_RULE_COUNT: Array<u32, 1> = Array::new();

/// IPv6 variant of [`NAT_DNAT_RULE_COUNT`].
#[btf_map]
static NAT_DNAT_RULE_COUNT_V6: Array<u32, 1> = Array::new();

// The translation is ours end to end: this program rewrites the forward
// leg of an SNAT flow and records its reply tuple, and `tc-nat-ingress`
// translates the reply back from that record; the reverse holds for DNAT.
// Netfilter conntrack only ever sees the untranslated side of an SNAT flow,
// since TC egress runs after POSTROUTING and TC ingress before PREROUTING,
// so it tracks a flow it never has to translate.

/// Reply tuple of a DNAT or redirect flow -> the address and port the
/// client sent to. Written by `tc-nat-ingress`, read here; both objects
/// declare it so they share one pin.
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

/// Reply tuple of an SNAT flow -> the original source. Written here, read
/// by `tc-nat-ingress`.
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

/// The first SNAT rule each set of match values met, so a flow walks the
/// rules once per rule set rather than once per packet. Read only when the
/// rule set is large enough for the lookup to cost less than the walk.
#[btf_map]
static NAT_SNAT_DECISIONS: LruHashMap<
    NatDecisionKeyV4,
    NatDecision,
    { NAT_DECISION_ENTRIES as usize },
> = LruHashMap::new();

/// IPv6 variant of [`NAT_SNAT_DECISIONS`].
#[btf_map]
static NAT_SNAT_DECISIONS_V6: LruHashMap<
    NatDecisionKeyV6,
    NatDecision,
    { NAT_DECISION_ENTRIES as usize },
> = LruHashMap::new();

/// The IPv6 decision key, built here rather than on a stack the port probe
/// already fills.
#[btf_map]
static NAT_SNAT_DECISION_KEY_V6: PerCpuArray<NatDecisionKeyV6, 1> = PerCpuArray::new();

/// Generation of the SNAT rule set, moved on by userspace before and after
/// it rewrites either table: a decision recorded under another one is taken
/// again.
#[btf_map]
static NAT_SNAT_GENERATION: Array<u32, 1> = Array::new();

/// NPTv6 prefix translation rules (RFC 6296).
#[btf_map]
static NPTV6_RULES: Array<NptV6RuleEntry, { MAX_NPTV6_RULES as usize }> = Array::new();

/// Number of active NPTv6 rules.
#[btf_map]
static NPTV6_RULE_COUNT: Array<u32, 1> = Array::new();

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
pub fn tc_nat_egress(ctx: TcContext) -> i32 {
    increment_metric(&ctx, NAT_METRIC_TOTAL_SEEN);
    // A translation below overwrites this; a packet none applies to keeps it.
    trace::tc_record(&ctx, stage::NAT_EGRESS, reason::DEFAULT, 0, 0);
    let action = match try_nat_egress(&ctx) {
        Ok(action) => action,
        Err(NatError::Parse) => {
            increment_metric(&ctx, NAT_METRIC_ERRORS);
            trace::tc_record(&ctx, stage::NAT_EGRESS, reason::MALFORMED, 0, 0);
            TC_ACT_OK
        }
        Err(NatError::Rewrite) => {
            increment_metric(&ctx, NAT_METRIC_REWRITE_DROPPED);
            trace::tc_record(
                &ctx,
                stage::NAT_EGRESS,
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

/// Opaque context passed through `bpf_loop` to the IPv4 SNAT rule-scan callback.
#[repr(C)]
struct SnatScanCtx {
    count: u32,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    /// Result: translated source IP (0 = no match).
    new_src_ip: u32,
    /// Result: first port of the matched rule's range (0 = no range).
    port_start: u16,
    /// Result: last port of the matched rule's range.
    port_end: u16,
    /// Result: NAT type of the matched rule.
    nat_type: u8,
    /// 1 if a rule matched, 0 otherwise.
    matched: u8,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    /// IPsec xfrm interface id from the matched rule.
    xfrm_if_id: u32,
    /// IPsec xfrm link from the matched rule.
    xfrm_link: i32,
    /// FOU/GUE sport from the matched rule.
    fou_sport: u16,
    /// FOU/GUE dport from the matched rule.
    fou_dport: u16,
    /// FOU/GUE type from the matched rule.
    fou_type: u8,
    /// Result: index of the matched rule.
    index: u32,
}

/// Opaque context passed through `bpf_loop` to the IPv6 SNAT rule-scan callback.
/// ~60 bytes: src_addr(16) + dst_addr(16) + scalars + results.
#[repr(C)]
struct SnatScanCtxV6 {
    count: u32,
    src_addr: [u32; 4],
    dst_addr: [u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    /// Result: translated source address.
    new_src_addr: [u32; 4],
    /// Result: first port of the matched rule's range (0 = no range).
    port_start: u16,
    /// Result: last port of the matched rule's range.
    port_end: u16,
    /// Result: NAT type of the matched rule.
    nat_type: u8,
    /// 1 if a rule matched, 0 otherwise.
    matched: u8,
    /// Interface group membership bitmask for the ingress interface.
    iface_groups: u32,
    /// Resolved tenant ID for the current packet.
    tenant_id: u32,
    /// Result: index of the matched rule.
    index: u32,
}

// ── bpf_loop callbacks ─────────────────────────────────────────────

/// Callback for `bpf_loop`: scan one IPv4 SNAT rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
#[inline(never)]
unsafe extern "C" fn scan_snat_rule_v4(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut SnatScanCtx);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = NAT_SNAT_RULES.get(index) {
            if !group_matches(rule.group_mask, lctx.iface_groups) {
                return 0;
            }
            if rule.tenant_id != 0 && rule.tenant_id != lctx.tenant_id {
                return 0; // tenant mismatch, continue to next rule
            }
            if match_snat_rule(rule, lctx.src_ip, lctx.dst_ip, lctx.dst_port, lctx.protocol) {
                let new_src_ip = rule.nat_addr;
                // Skip rules with no translation address (unless masquerade).
                if new_src_ip == 0 && rule.nat_type != NAT_TYPE_MASQUERADE {
                    return 0;
                }
                // For masquerade, userspace must pre-populate nat_addr with
                // the interface IP. If not set, skip this rule.
                if rule.nat_type == NAT_TYPE_MASQUERADE && new_src_ip == 0 {
                    return 0;
                }

                lctx.new_src_ip = new_src_ip;
                lctx.port_start = rule.nat_port_start;
                lctx.port_end = rule.nat_port_end;
                lctx.nat_type = rule.nat_type;
                lctx.xfrm_if_id = rule.xfrm_if_id;
                lctx.xfrm_link = rule.xfrm_link;
                lctx.fou_sport = rule.fou_sport;
                lctx.fou_dport = rule.fou_dport;
                lctx.fou_type = rule.fou_type;
                lctx.index = index;
                lctx.matched = 1;
                return 1;
            }
        }
        0
    }
}

/// Callback for `bpf_loop`: scan one IPv6 SNAT rule.
/// Returns 0 to continue, 1 to stop (match found or index >= count).
#[inline(never)]
unsafe extern "C" fn scan_snat_rule_v6(index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut SnatScanCtxV6);
        if index >= lctx.count {
            return 1;
        }
        if let Some(rule) = NAT_SNAT_RULES_V6.get(index) {
            if !group_matches(rule.group_mask, lctx.iface_groups) {
                return 0;
            }
            if rule.tenant_id != 0 && rule.tenant_id != lctx.tenant_id {
                return 0; // tenant mismatch, continue to next rule
            }
            if match_snat_rule_v6(
                rule,
                &lctx.src_addr,
                &lctx.dst_addr,
                lctx.dst_port,
                lctx.protocol,
            ) {
                let new_src_addr = rule.nat_addr;
                if new_src_addr == [0; 4] && rule.nat_type != NAT_TYPE_MASQUERADE {
                    return 0;
                }
                if rule.nat_type == NAT_TYPE_MASQUERADE && new_src_addr == [0; 4] {
                    return 0;
                }

                lctx.new_src_addr = new_src_addr;
                lctx.port_start = rule.nat_port_start;
                lctx.port_end = rule.nat_port_end;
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

/// The current SNAT rule set generation.
#[inline(always)]
fn snat_generation() -> u32 {
    match NAT_SNAT_GENERATION.get(0) {
        Some(&g) => g,
        None => 0,
    }
}

/// Find the first IPv4 SNAT rule for `scan`: from the decision recorded for
/// the same match values under the current rule set when the set is large
/// enough for it, else by walking the rules, recording what the walk found.
///
/// A recorded rule is read and matched again, so a translation userspace
/// changed in place (a masquerade address) is the one applied, and a rule
/// that no longer matches sends the packet back to the walk. A traced packet
/// records nothing.
#[inline(never)]
fn snat_decide_v4(ctx: &TcContext, scan: &mut SnatScanCtx) {
    let cached = scan.count >= NAT_DECISION_MIN_RULES;
    let generation = snat_generation();
    let key = NatDecisionKeyV4 {
        src_ip: scan.src_ip,
        dst_ip: scan.dst_ip,
        iface_groups: scan.iface_groups,
        tenant_id: scan.tenant_id,
        xfrm_if_id: 0,
        dst_port: scan.dst_port,
        protocol: scan.protocol,
        _pad: 0,
    };
    if cached {
        // SAFETY: the value is copied out at once; a concurrent update can at
        // worst hand back an older decision, which the generation refuses.
        if let Some(&decision) = unsafe { NAT_SNAT_DECISIONS.get(&key) } {
            if decision.generation == generation {
                if decision.rule == NAT_DECISION_NONE {
                    return;
                }
                // SAFETY: `scan` is this frame's context, the one the walk
                // hands the callback.
                unsafe {
                    scan_snat_rule_v4(decision.rule, scan as *mut SnatScanCtx as *mut c_void)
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
            scan_snat_rule_v4 as *mut c_void,
            scan as *mut SnatScanCtx as *mut c_void,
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
        let _ = NAT_SNAT_DECISIONS.insert(&key, &decision, 0);
    }
}

/// IPv6 variant of [`snat_decide_v4`], its key built in a per-CPU slot.
#[inline(never)]
fn snat_decide_v6(ctx: &TcContext, scan: &mut SnatScanCtxV6) {
    let cached = scan.count >= NAT_DECISION_MIN_RULES;
    let generation = snat_generation();
    let key = if cached {
        NAT_SNAT_DECISION_KEY_V6.get_ptr_mut(0)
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
                xfrm_if_id: 0,
                dst_port: scan.dst_port,
                protocol: scan.protocol,
                _pad: 0,
            };
        }
        // SAFETY: as for IPv4, the value is copied out at once.
        if let Some(&decision) = unsafe { NAT_SNAT_DECISIONS_V6.get(&*key) } {
            if decision.generation == generation {
                if decision.rule == NAT_DECISION_NONE {
                    return;
                }
                // SAFETY: `scan` is this frame's context.
                unsafe {
                    scan_snat_rule_v6(decision.rule, scan as *mut SnatScanCtxV6 as *mut c_void)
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
            scan_snat_rule_v6 as *mut c_void,
            scan as *mut SnatScanCtxV6 as *mut c_void,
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
            let _ = NAT_SNAT_DECISIONS_V6.insert(unsafe { &*key }, &decision, 0);
        }
    }
}

// ── Processing ──────────────────────────────────────────────────────

#[inline(always)]
fn try_nat_egress(ctx: &TcContext) -> Result<i32, NatError> {
    // The parse the chain already holds, or this program's own if it is
    // first.
    let meta = pktmeta::resolve(ctx)?;

    // An ICMP error quoting a translated flow is handled from here, in a
    // frame beside the translation path's rather than beneath it. One that
    // quotes nothing translated goes on to it, where NPTv6 may still apply.
    if meta.is_ipv4() {
        if meta.proto == PROTO_ICMP && icmp_error_dnat_v4(ctx, meta.l3(), meta.l4())? {
            return Ok(TC_ACT_OK);
        }
        process_snat_v4(ctx, meta.l3(), meta.vlan_id)
    } else if meta.is_ipv6() {
        if meta.proto == PROTO_ICMPV6 && icmp_error_dnat_v6(ctx, meta.l3(), meta.l4())? {
            return Ok(TC_ACT_OK);
        }
        if meta.proto == PROTO_ICMPV6 {
            nptv6_icmp_quote(ctx, meta.l4())?;
        }
        process_snat_v6(ctx, meta.l3(), meta.vlan_id)
    } else {
        Ok(TC_ACT_OK)
    }
}

// #[inline(never)] gives IPv4 its own stack frame, preventing the combined v4+v6
// stack from exceeding 512 bytes.
#[inline(never)]
fn process_snat_v4(ctx: &TcContext, l3_offset: usize, vlan_id: u16) -> Result<i32, NatError> {
    // Nothing is loaded, so there is nothing to look up, and the headers this
    // function would parse are read for no reason. Without this gate a packet
    // on a deployment carrying no NAT rule still pays for two header reads, an
    // LRU probe, an interface-group lookup, a tenant resolution and a
    // `bpf_loop` setup before discovering what these array reads already
    // knew. Both counts are written by userspace from the rule set, so a zero
    // count means the table behind it is empty. DNAT rules count here because
    // their replies are translated back on this hook.
    let snat_rule_count = match NAT_SNAT_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let dnat_rule_count = match NAT_DNAT_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    if snat_rule_count == 0 && dnat_rule_count == 0 {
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

    // Reply of a DNAT or redirect flow: put back as source the address and
    // port the client sent to, or the client drops a reply from a peer it
    // never spoke to. A reply is never a new flow, so no SNAT rule applies.
    if dnat_rule_count != 0 {
        let reply = NatReverseKeyV4 {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            _pad: [0; 3],
        };
        if let Some(orig) = unsafe { NAT_DNAT_REVERSE.get(&reply) } {
            let (orig_ip, orig_port) = (orig.addr, orig.port);
            rewrite_src_ip(ctx, l3_offset, l4_offset, protocol, src_ip, orig_ip)?;
            rewrite_src_port(ctx, l4_offset, protocol, src_port, orig_port)?;
            increment_metric(ctx, NAT_METRIC_REVERSE_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_REVERSE_APPLIED,
            );
            return Ok(TC_ACT_OK);
        }
    }

    // Scan SNAT rules for new connections via bpf_loop (kernel 5.17+).
    // The verifier analyzes the callback body only once, avoiding
    // complexity limits for large rule sets.
    let count = snat_rule_count;
    if count == 0 {
        return Ok(TC_ACT_OK);
    }

    let iface_groups = get_iface_groups(ctx);
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    let tenant_id = chain_tenant(ctx, || unsafe {
        resolve_tenant_id(ifindex, vlan_id, src_ip)
    });

    let mut scan_ctx = SnatScanCtx {
        count: if count > MAX_NAT_RULES {
            MAX_NAT_RULES
        } else {
            count
        },
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        new_src_ip: 0,
        port_start: 0,
        port_end: 0,
        nat_type: 0,
        matched: 0,
        iface_groups,
        tenant_id,
        xfrm_if_id: 0,
        xfrm_link: 0,
        fou_sport: 0,
        fou_dport: 0,
        fou_type: 0,
        index: NAT_DECISION_NONE,
    };
    snat_decide_v4(ctx, &mut scan_ctx);

    if scan_ctx.matched != 0 {
        let translated_ip = scan_ctx.new_src_ip;

        // The source port is chosen, and the reply tuple claimed under it,
        // before the packet changes: a flow with no port left is dropped
        // whole rather than sent with a reply nobody can translate back.
        let probe = SnatProbeV4 {
            peer_ip: dst_ip,
            translated_ip,
            peer_port: dst_port,
            port_start: scan_ctx.port_start,
            port_end: scan_ctx.port_end,
            protocol,
            claim: u8::from(!trace::tc(ctx)),
        };
        let owner = NatReverseValueV4 {
            addr: src_ip,
            port: src_port,
            _pad: 0,
        };
        let new_src_port = snat_source_port_v4(&probe, &owner);
        if new_src_port == NO_PORT {
            return Ok(drop_port_exhausted(ctx));
        }
        let new_src_port = new_src_port as u16;

        // Rewrite packet.
        rewrite_src_ip(ctx, l3_offset, l4_offset, protocol, src_ip, translated_ip)?;
        if new_src_port != src_port {
            rewrite_src_port(ctx, l4_offset, protocol, src_port, new_src_port)?;
        }

        if scan_ctx.nat_type == NAT_TYPE_MASQUERADE {
            increment_metric(ctx, NAT_METRIC_MASQ_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_MASQ_APPLIED,
            );
        } else {
            increment_metric(ctx, NAT_METRIC_SNAT_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_SNAT_APPLIED,
            );
        }

        // IPsec steering: push matched traffic through an xfrmi device.
        return Ok(apply_xfrm_and_fou(ctx, &scan_ctx));
    }

    Ok(TC_ACT_OK)
}

/// Apply IPsec steering and/or FOU/GUE encap from a matched SNAT rule, and
/// return the packet's verdict.
#[inline(always)]
fn apply_xfrm_and_fou(ctx: &TcContext, scan: &SnatScanCtx) -> i32 {
    if scan.xfrm_if_id != 0 {
        let info = BpfXfrmInfo {
            if_id: scan.xfrm_if_id,
            link: scan.xfrm_link,
        };
        if unsafe { skb_set_xfrm_info(raw_skb(ctx) as *mut _, &info) } {
            increment_metric(ctx, NAT_METRIC_XFRM_STEERED);
        } else {
            // The rule says this traffic travels inside the tunnel. Without
            // the steering it would leave on the plain route, readable by
            // anyone on the path, so it does not leave at all. The kfunc
            // fails when the kernel has no `xfrm_interface` module (the
            // loader then turns the call into an error return), when the
            // packet already carries a metadata destination, or when the
            // kernel cannot allocate one.
            increment_metric(ctx, NAT_METRIC_XFRM_FAILED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_XFRM_FAILED,
            );
            return TC_ACT_SHOT;
        }
    }
    if scan.fou_dport != 0 {
        let encap = BpfFouEncap {
            sport: scan.fou_sport,
            dport: scan.fou_dport,
        };
        let encap_type = if scan.fou_type == 1 {
            FouEncapType::Gue
        } else {
            FouEncapType::Fou
        };
        if unsafe { skb_set_fou_encap(raw_skb(ctx) as *mut _, &encap, encap_type) } {
            increment_metric(ctx, NAT_METRIC_FOU_ENCAP);
        } else {
            // As for the steering above: the rule says this traffic travels
            // wrapped, and bare it would reach a path that was never meant
            // to carry it.
            increment_metric(ctx, NAT_METRIC_FOU_FAILED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_FOU_FAILED,
            );
            return TC_ACT_SHOT;
        }
    }
    TC_ACT_OK
}

/// IPv6 SNAT processing.
#[inline(never)]
fn process_snat_v6(ctx: &TcContext, l3_offset: usize, vlan_id: u16) -> Result<i32, NatError> {
    // Nothing is loaded on either IPv6 path, so the header this function would
    // parse is read for no reason. NPTv6 is checked here as well as SNAT
    // because both are reached from this one function, and both counts are
    // written by userspace from the rule set.
    let snat_v6_count = match NAT_SNAT_RULE_COUNT_V6.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let nptv6_count = match NPTV6_RULE_COUNT.get(0) {
        Some(&c) => c,
        None => 0,
    };
    let dnat_v6_count = match NAT_DNAT_RULE_COUNT_V6.get(0) {
        Some(&c) => c,
        None => 0,
    };
    if snat_v6_count == 0 && nptv6_count == 0 && dnat_v6_count == 0 {
        return Ok(TC_ACT_OK);
    }

    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let src_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).src_addr });
    let dst_addr = ipv6_addr_to_u32x4(unsafe { &(*ipv6hdr).dst_addr });
    let raw_protocol = unsafe { (*ipv6hdr).next_hdr };

    // RFC 4861 Neighbor Discovery (ICMPv6 types 133-137: RS/RA/NS/NA/Redirect)
    // is link-scoped control traffic. Prefix-translating it would rewrite the
    // router's own neighbor advertisements, so a soliciting peer rejects the
    // reply (source no longer matches the solicited target) and neighbor
    // resolution never completes. Leave ND frames untranslated.
    if is_icmpv6_nd(ctx, l3_offset, raw_protocol) {
        return Ok(TC_ACT_OK);
    }

    // Check NPTv6 rules first (stateless, no conntrack needed).
    if try_nptv6_egress(ctx, l3_offset, &src_addr)? {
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
    let ipv6_src_off = (l3_offset + IPV6_SRC_OFFSET) as u32;
    let l4_csum = L4Csum {
        off: match protocol {
            PROTO_TCP => (l4_offset + 16) as u32,
            PROTO_UDP => (l4_offset + 6) as u32,
            _ => 0u32,
        },
        flags: l4_csum_flags(protocol),
    };

    // Reply of a DNAT or redirect flow, as on IPv4.
    if dnat_v6_count != 0 {
        let reply = NatReverseKeyV6 {
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            protocol,
            _pad: [0; 3],
        };
        if let Some(orig) = unsafe { NAT_DNAT_REVERSE_V6.get(&reply) } {
            let (orig_addr, orig_port) = (orig.addr, orig.port);
            rewrite_src_ip_v6(ctx, ipv6_src_off, l4_csum, &src_addr, &orig_addr)?;
            rewrite_src_port(ctx, l4_offset, protocol, src_port, orig_port)?;
            increment_metric(ctx, NAT_METRIC_REVERSE_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_REVERSE_APPLIED,
            );
            return Ok(TC_ACT_OK);
        }
    }

    // Scan IPv6 SNAT rules via bpf_loop.
    let count = snat_v6_count;
    if count == 0 {
        return Ok(TC_ACT_OK);
    }

    let iface_groups = get_iface_groups(ctx);
    let ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    let tenant_id = chain_tenant(ctx, || unsafe {
        resolve_tenant_id_v6(ifindex, vlan_id, &src_addr)
    });

    let mut scan_ctx = SnatScanCtxV6 {
        count: if count > MAX_NAT_RULES_V6 {
            MAX_NAT_RULES_V6
        } else {
            count
        },
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        protocol,
        new_src_addr: [0; 4],
        port_start: 0,
        port_end: 0,
        nat_type: 0,
        matched: 0,
        iface_groups,
        tenant_id,
        index: NAT_DECISION_NONE,
    };
    snat_decide_v6(ctx, &mut scan_ctx);

    if scan_ctx.matched != 0 {
        let translated_addr = scan_ctx.new_src_addr;

        // Chosen and claimed before the packet changes, as for IPv4.
        let Some(probe) = SNAT_PROBE_V6.get_ptr_mut(0) else {
            return Ok(drop_port_exhausted(ctx));
        };
        // SAFETY: the per-CPU slot is this CPU's alone for the program's run.
        unsafe {
            *probe = SnatProbeV6 {
                reply: NatReverseKeyV6 {
                    src_addr: dst_addr,
                    dst_addr: translated_addr,
                    src_port: dst_port,
                    dst_port: 0,
                    protocol,
                    _pad: [0; 3],
                },
                owner: NatReverseValueV6 {
                    addr: src_addr,
                    port: src_port,
                    _pad: 0,
                },
                port_start: scan_ctx.port_start,
                port_end: scan_ctx.port_end,
                claim: u8::from(!trace::tc(ctx)),
                _pad: [0; 3],
            };
        }
        let new_src_port = snat_source_port_v6();
        if new_src_port == NO_PORT {
            return Ok(drop_port_exhausted(ctx));
        }
        let new_src_port = new_src_port as u16;

        rewrite_src_ip_v6(ctx, ipv6_src_off, l4_csum, &src_addr, &translated_addr)?;
        if new_src_port != src_port {
            rewrite_src_port(ctx, l4_offset, protocol, src_port, new_src_port)?;
        }

        if scan_ctx.nat_type == NAT_TYPE_MASQUERADE {
            increment_metric(ctx, NAT_METRIC_MASQ_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_MASQ_APPLIED,
            );
        } else {
            increment_metric(ctx, NAT_METRIC_SNAT_APPLIED);
            trace::tc_record(
                ctx,
                stage::NAT_EGRESS,
                reason::REWRITE,
                0,
                NAT_METRIC_SNAT_APPLIED,
            );
        }
    }

    Ok(TC_ACT_OK)
}

// ── NPTv6 (RFC 6296) egress helpers ─────────────────────────────────

/// An ICMP error a backend sends about a DNAT flow: the quote carries the
/// backend as destination and the outer source is the backend. Both become
/// the address and port the client sent to, from the reverse entry the
/// flow's replies use, keyed the way a reply to the quoted packet would be.
// Called from the entry point, so its frame sits beside the translation
// path's rather than beneath it.
#[inline(never)]
fn icmp_error_dnat_v4(ctx: &TcContext, l3_offset: usize, icmp: usize) -> Result<bool, NatError> {
    if !matches!(NAT_DNAT_RULE_COUNT.get(0), Some(&c) if c != 0) {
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
    let Some(orig) = (unsafe { NAT_DNAT_REVERSE.get(&reply) }) else {
        return Ok(false);
    };
    q.on_src = false;
    q.new_addr = orig.addr;
    q.new_port = orig.port;
    pktmeta::invalidate(ctx);
    nat_icmp::rewrite_v4(ctx, &q, l3_offset).map_err(|()| RewriteFailed)?;
    icmp_error_translated(ctx);
    Ok(true)
}

/// IPv6 variant of [`icmp_error_dnat_v4`].
#[inline(never)]
fn icmp_error_dnat_v6(ctx: &TcContext, l3_offset: usize, icmp: usize) -> Result<bool, NatError> {
    if !matches!(NAT_DNAT_RULE_COUNT_V6.get(0), Some(&c) if c != 0) {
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
    let Some(orig) = (unsafe { NAT_DNAT_REVERSE_V6.get(&reply) }) else {
        return Ok(false);
    };
    q.on_src = false;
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
        stage::NAT_EGRESS,
        reason::REWRITE,
        0,
        NAT_METRIC_REVERSE_APPLIED,
    );
}

/// RFC 4861 Neighbor Discovery message? (ICMPv6 types 133-137.)
///
/// ND (Router Solicitation/Advertisement, Neighbor Solicitation/Advertisement,
/// Redirect) is link-scoped control traffic that a NAT/NPTv6 router must never
/// prefix-translate.
#[inline(always)]
fn is_icmpv6_nd(ctx: &TcContext, l3_offset: usize, raw_protocol: u8) -> bool {
    if raw_protocol != PROTO_ICMPV6 {
        return false;
    }
    // ICMPv6 type is the first byte of the ICMPv6 header, immediately after the
    // fixed IPv6 header (ND messages carry no extension headers).
    let type_ptr: *const u8 = match unsafe { ptr_at(ctx, l3_offset + IPV6_HDR_LEN) } {
        Ok(p) => p,
        Err(()) => return false,
    };
    let t = unsafe { *type_ptr };
    (133..=137).contains(&t)
}

/// Try NPTv6 prefix translation on egress (src rewrite: internal -> external).
/// Returns `true` if a rule matched and translation was applied.
#[inline(always)]
fn try_nptv6_egress(
    ctx: &TcContext,
    l3_offset: usize,
    src_addr: &[u32; 4],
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
                // Check if src matches internal_prefix.
                let mut matches = true;
                let mut j = 0usize;
                while j < 4 {
                    if (src_addr[j] & mask[j]) != (rule.internal_prefix[j] & mask[j]) {
                        matches = false;
                        break;
                    }
                    j += 1;
                }
                if matches {
                    apply_nptv6_src(ctx, l3_offset, src_addr, rule)?;
                    increment_metric(ctx, NAT_METRIC_NPTV6_TRANSLATED);
                    trace::tc_record(
                        ctx,
                        stage::NAT_EGRESS,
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
/// internal prefix. The mapping is checksum-neutral, so no checksum moves.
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
    let Some(addr) = nat_icmp::quoted_v6_addr(ctx, quoted, true) else {
        return Ok(());
    };
    let mut i = 0u32;
    while i < count {
        if let Some(rule) = NPTV6_RULES.get(i) {
            let mask = prefix_to_mask(rule.prefix_len);
            if rule.enabled != 0
                && ipv6_mask_match(&addr, &and_mask(&rule.internal_prefix, &mask), &mask)
            {
                let new_addr = nptv6_to_external(&addr, rule);
                pktmeta::invalidate(ctx);
                nat_icmp::rewrite_quoted_v6_addr_neutral(ctx, quoted, true, &new_addr)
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

/// `addr` under the rule's external prefix, its adjustment word
/// corrected so every checksum over the address keeps its value (RFC 6296).
#[inline(always)]
fn nptv6_to_external(addr: &[u32; 4], rule: &NptV6RuleEntry) -> [u32; 4] {
    let mask = prefix_to_mask(rule.prefix_len);

    // Build new address: external_prefix | (addr & ~mask).
    let mut new_addr = [0u32; 4];
    let mut k = 0usize;
    while k < 4 {
        new_addr[k] = (rule.external_prefix[k] & mask[k]) | (addr[k] & !mask[k]);
        k += 1;
    }

    // Apply checksum adjustment to the first 16-bit word after the prefix
    // (RFC 6296 section 3.1).
    let adj_word_idx = rule.prefix_len as usize / 16;
    if adj_word_idx < 8 {
        let u32_idx = adj_word_idx / 2;
        let high = (adj_word_idx % 2) == 0;
        let current_word = if high {
            (new_addr[u32_idx] >> 16) as u16
        } else {
            new_addr[u32_idx] as u16
        };
        let adjusted = ones_complement_add(current_word, rule.adjustment);
        if high {
            new_addr[u32_idx] = ((adjusted as u32) << 16) | (new_addr[u32_idx] & 0xFFFF);
        } else {
            new_addr[u32_idx] = (new_addr[u32_idx] & 0xFFFF_0000) | (adjusted as u32);
        }
    }
    new_addr
}

/// Apply NPTv6 source prefix translation (checksum-neutral per RFC 6296).
#[inline(always)]
fn apply_nptv6_src(
    ctx: &TcContext,
    l3_offset: usize,
    src_addr: &[u32; 4],
    rule: &NptV6RuleEntry,
) -> Result<(), RewriteFailed> {
    // The packet is about to change under the programs behind this one;
    // drop the parse left in the control block so they read the rewritten
    // headers rather than the arriving ones.
    pktmeta::invalidate(ctx);
    let new_addr = nptv6_to_external(src_addr, rule);

    // Write new source address (IPv6 src is at offset 8 from IPv6 header).
    let src_off = (l3_offset + IPV6_SRC_OFFSET) as u32;
    let new_bytes = u32x4_to_bytes(&new_addr);
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx) as *mut _,
            src_off,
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

// ── Source port choice ─────────────────────────────────────────────
//
// A translated flow is known on the way back only by its reply tuple
// (peer, translated address, peer port, translated port), so two sources
// given the same translated port towards the same peer would share one
// reverse entry and one would receive the other's replies. Each flow
// therefore claims its reply tuple with `BPF_NOEXIST` before its first
// packet leaves, trying a bounded list of candidate ports, and is dropped
// when every candidate belongs to another flow.
//
// A candidate held by a flow that has ended stays held until the LRU table
// evicts it; the table holds `MAX_NAT_REVERSE_ENTRIES` flows, and only a
// peer and port shared by that many sources exhausts a candidate list.

/// `BPF_NOEXIST`: insert only when the key is absent.
const BPF_NOEXIST: u64 = 1;
/// Returned by the port choice when no candidate is free.
const NO_PORT: u32 = 0x1_0000;

/// Count and record a flow dropped for want of a source port.
#[inline(always)]
fn drop_port_exhausted(ctx: &TcContext) -> i32 {
    increment_metric(ctx, NAT_METRIC_PORT_EXHAUSTED);
    trace::tc_record(
        ctx,
        stage::NAT_EGRESS,
        reason::REWRITE,
        0,
        NAT_METRIC_PORT_EXHAUSTED,
    );
    TC_ACT_SHOT
}

/// The reply tuple of an IPv4 flow, less the translated port.
#[repr(C)]
struct SnatProbeV4 {
    peer_ip: u32,
    translated_ip: u32,
    peer_port: u16,
    port_start: u16,
    port_end: u16,
    protocol: u8,
    /// Non-zero to record the port claimed; zero for a traced packet, which
    /// writes no map.
    claim: u8,
}

/// The translated source port of an IPv4 flow, or `NO_PORT`.
///
/// Every candidate is read first: one already recorded for this source is
/// taken back, so a flow keeps its port on every packet. Otherwise the first
/// free one is claimed with `BPF_NOEXIST`, so a flow never takes over
/// another's reverse entry.
#[inline(never)]
fn snat_source_port_v4(probe: &SnatProbeV4, owner: &NatReverseValueV4) -> u32 {
    let spread = snat_port_spread(owner.addr, owner.port);
    let mut reply = NatReverseKeyV4 {
        src_ip: probe.peer_ip,
        dst_ip: probe.translated_ip,
        src_port: probe.peer_port,
        dst_port: 0,
        protocol: probe.protocol,
        _pad: [0; 3],
    };
    let mut free = NO_PORT;
    for i in 0..SNAT_PORT_PROBES {
        let port = snat_candidate_port(i, spread, owner.port, probe.port_start, probe.port_end);
        reply.dst_port = port;
        // SAFETY: the value is compared and dropped at once; a concurrent
        // update can at worst make the comparison miss, which costs a
        // candidate, never a wrong mapping.
        match unsafe { NAT_SNAT_REVERSE.get(&reply) } {
            Some(held) => {
                if held.addr == owner.addr && held.port == owner.port {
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
    reply.dst_port = free as u16;
    if NAT_SNAT_REVERSE.insert(&reply, owner, BPF_NOEXIST).is_ok() {
        return free;
    }
    // Another CPU wrote the tuple between the read and the insert: it is
    // ours only if that was a packet of this same flow.
    // SAFETY: as above, the value is compared and dropped at once.
    match unsafe { NAT_SNAT_REVERSE.get(&reply) } {
        Some(held) if held.addr == owner.addr && held.port == owner.port => free,
        Some(_) => NO_PORT,
        None => {
            // The insert failed with the key absent: the table could not
            // take it. The flow leaves translated and its replies do not
            // come back, as before this choice existed.
            increment_metric!(NAT_METRICS, NAT_METRIC_REVERSE_UNTRACKED);
            free
        }
    }
}

/// The reply tuple of an IPv6 flow, its translated port still to choose, and
/// the source the port is chosen for.
#[repr(C)]
struct SnatProbeV6 {
    reply: NatReverseKeyV6,
    owner: NatReverseValueV6,
    port_start: u16,
    port_end: u16,
    /// Non-zero to record the port claimed; zero for a traced packet.
    claim: u8,
    _pad: [u8; 3],
}

/// Where the IPv6 port choice keeps its probe. On the stack, the key, the
/// owner and the probe take the IPv6 path past the 512 bytes the kernel
/// allows the three nested frames together.
#[btf_map]
static SNAT_PROBE_V6: PerCpuArray<SnatProbeV6, 1> = PerCpuArray::new();

/// IPv6 variant of [`snat_source_port_v4`], on the probe in
/// [`SNAT_PROBE_V6`]. [`NO_PORT`] when the probe cannot be reached.
#[inline(never)]
fn snat_source_port_v6() -> u32 {
    let Some(probe) = SNAT_PROBE_V6.get_ptr_mut(0) else {
        return NO_PORT;
    };
    // SAFETY: the per-CPU slot is this CPU's alone for the program's run.
    let probe = unsafe { &mut *probe };
    let owner = &probe.owner;
    let folded = owner.addr[0] ^ owner.addr[1] ^ owner.addr[2] ^ owner.addr[3];
    let spread = snat_port_spread(folded, owner.port);
    let reply = &mut probe.reply;
    let mut free = NO_PORT;
    for i in 0..SNAT_PORT_PROBES {
        let port = snat_candidate_port(i, spread, owner.port, probe.port_start, probe.port_end);
        reply.dst_port = port;
        // SAFETY: the value is compared and dropped at once.
        match unsafe { NAT_SNAT_REVERSE_V6.get(&*reply) } {
            Some(held) => {
                if held.addr == owner.addr && held.port == owner.port {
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
    reply.dst_port = free as u16;
    if NAT_SNAT_REVERSE_V6
        .insert(&*reply, owner, BPF_NOEXIST)
        .is_ok()
    {
        return free;
    }
    // SAFETY: the value is compared and dropped at once.
    match unsafe { NAT_SNAT_REVERSE_V6.get(&*reply) } {
        Some(held) if held.addr == owner.addr && held.port == owner.port => free,
        Some(_) => NO_PORT,
        None => {
            increment_metric!(NAT_METRICS, NAT_METRIC_REVERSE_UNTRACKED);
            free
        }
    }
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

/// Rewrite the source IP address in the IPv4 header and update checksums.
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
        PROTO_TCP => l4_offset + 16,
        PROTO_UDP => l4_offset + 6,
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

/// Rewrite the source IPv6 address and update L4 pseudo-header checksum.
///
/// `src_off` = absolute offset of IPv6 src addr in packet.
/// `l4_csum` = where the L4 checksum sits (offset 0 = skip L4 update).
#[inline(always)]
fn rewrite_src_ip_v6(
    ctx: &TcContext,
    src_off: u32,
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
            src_off,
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

/// Rewrite the source port and update L4 checksum.
#[inline(always)]
fn rewrite_src_port(
    ctx: &TcContext,
    l4_offset: usize,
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

    // Source port is at offset 0 within both TCP and UDP headers.
    let port_off = l4_offset as u32;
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

/// Check if a SNAT rule matches the packet (IPv4).
#[inline(always)]
fn match_snat_rule(
    rule: &NatRuleEntry,
    src_ip: u32,
    dst_ip: u32,
    dst_port: u16,
    protocol: u8,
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

    true
}

/// Check if an IPv6 SNAT rule matches the packet.
#[inline(never)]
fn match_snat_rule_v6(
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

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
