//! XDP firewall reject program - tail-called from `xdp-firewall` (slot 1).
//!
//! Forges TCP RST or ICMP/ICMPv6 Unreachable responses for packets matching
//! `ACTION_REJECT` rules. Runs in its own XDP entry point with a fresh
//! 512-byte stack budget, avoiding the combined-stack overflow that prevents
//! this code from running as a subprogram of `xdp-firewall`.
//!
//! Reads the `PKT_CTX` PerCpuArray (shared via BPF filesystem pinning) to
//! determine protocol, address family, and header offsets.

#![no_std]
#![no_main]
#![cfg_attr(target_arch = "bpf", feature(asm_experimental_arch))]

use aya_ebpf::{
    bindings::xdp_action,
    btf_maps::{Array, LruHashMap, PerCpuArray},
    helpers::bpf_xdp_adjust_tail,
    helpers::generated::{bpf_xdp_load_bytes, bpf_xdp_store_bytes},
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use ebpf_common::event::{FLAG_FRAGMENT, FLAG_IPV6};
use ebpf_common::firewall::{
    ACTION_DROP, FIREWALL_METRIC_COUNT, FIREWALL_METRIC_REJECT_GLOBAL_THROTTLED,
    FIREWALL_METRIC_REJECT_THROTTLED, FIREWALL_METRIC_REJECT_UNANSWERABLE,
    FIREWALL_METRIC_REJECTED, PacketCtx,
};
use ebpf_common::reject::{
    ICMPV4_QUOTE_MAX, icmpv4_is_error, icmpv6_is_error, ipv4_may_answer, ipv4_quote_len,
    ipv6_may_answer, link_may_answer, tcp_may_answer,
};
use ebpf_helpers::checksum::{
    compute_icmp_csum_quote, compute_icmpv6_csum, compute_ipv4_csum, compute_tcp_csum_v4,
    compute_tcp_csum_v6,
};
use ebpf_helpers::net::{Ipv6Hdr, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP};
use ebpf_helpers::reject::{
    REJECT_RATELIMIT_ENTRIES, RejectBucket, RejectGlobal, reject_allowed, reject_global_allowed,
    reject_key,
};
use ebpf_helpers::trace::{self, NO_RULE, reason, stage};
use ebpf_helpers::xdp::{frame_len, ptr_at, ptr_at_mut};
use ebpf_helpers::{barrier, copy_mac_asm};
use network_types::{
    eth::EthHdr,
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
};

// ── Maps (shared with xdp-firewall via BPF filesystem pinning) ──────

#[btf_map]
// Pinned by name so this tail-call target reuses the parent xdp-firewall's
// populated scratch buffer (shared BPF-fs pin path) rather than binding its
// own zero-filled copy. Without pinning, protocol/l3_offset/l4_offset read as
// 0 here, dispatching every reject to the ICMP path with offset-0 (Ethernet)
// header parsing.
static PKT_CTX: PerCpuArray<PacketCtx, 1> = PerCpuArray::new();

#[btf_map]
static FIREWALL_METRICS: PerCpuArray<u64, { FIREWALL_METRIC_COUNT as usize }> = PerCpuArray::new();

// ── Per-source reject rate limit ────────────────────────────────────
//
// This program forges TCP RST / ICMP-unreachable replies and sends them via
// XDP_TX with the addresses swapped. A spoofed-source flood hitting a REJECT
// rule would otherwise make the host reflect a reply to every forged source at
// line rate. A per-source token bucket caps that reflection: once a source
// exhausts its tokens the reject is dropped silently (XDP_DROP, no TX).

#[btf_map]
static REJECT_RATELIMIT: LruHashMap<u32, RejectBucket, REJECT_RATELIMIT_ENTRIES> =
    LruHashMap::new();

// A flood from many forged sources finds a full bucket for each of them, so
// the per-source cap alone still lets the host reflect at line rate. Every
// reply also draws on one budget for the whole host, shared by every CPU.
#[btf_map]
static REJECT_GLOBAL: Array<RejectGlobal, 1> = Array::new();

/// Per-CPU scratch buffer for the quote an ICMP/ICMPv6 error carries.
/// Stored in a map instead of the stack to stay under the 512-byte limit.
/// Sized for the longest IPv4 quote (60-byte header and 8 bytes); an IPv6
/// quote takes 48 of it.
#[repr(C)]
#[derive(Clone, Copy)]
struct ScratchBuf {
    data: [u8; ICMPV4_QUOTE_MAX],
}

/// Ethernet header alone, with one VLAN tag, with two: every offset the
/// firewall can hand over.
const L3_UNTAGGED: usize = 14;
const L3_ONE_TAG: usize = 18;
const L3_TWO_TAGS: usize = 22;

#[btf_map]
static REJECT_SCRATCH: PerCpuArray<ScratchBuf, 1> = PerCpuArray::new();

// ── Entry point ─────────────────────────────────────────────────────

#[xdp(frags)]
pub fn xdp_firewall_reject(ctx: XdpContext) -> u32 {
    match try_reject(&ctx) {
        Ok(action) => action,
        Err(()) => xdp_action::XDP_DROP, // fallback: still drop on error
    }
}

#[inline(always)]
fn try_reject(ctx: &XdpContext) -> Result<u32, ()> {
    let traced = trace::xdp(ctx);
    let pkt = match PKT_CTX.get_ptr(0) {
        Some(p) => p,
        None => return Err(()),
    };
    let protocol = unsafe { (*pkt).protocol };
    let flags = unsafe { (*pkt).flags };
    let is_ipv6 = (flags & FLAG_IPV6) != 0;

    // A fragment after the first carries no transport header to answer
    // from, and no error is sent about one (RFC 1122 3.2.2): it is dropped.
    if flags & FLAG_FRAGMENT != 0 {
        trace::xdp_record(
            ctx,
            stage::FIREWALL,
            ACTION_DROP,
            reason::MALFORMED,
            NO_RULE,
        );
        return Ok(xdp_action::XDP_DROP);
    }

    // Read original offsets for READING from the incoming packet.
    let l3_off = (unsafe { (*pkt).l3_offset } as usize) & 0x3F;
    let l4_off = (unsafe { (*pkt).l4_offset } as usize) & 0x7F;

    // A packet that is itself an answer, or that does not come from one host
    // to this one, is refused without a reply. Checked before the budgets so
    // it spends none of them.
    if !may_answer(ctx, l3_off, l4_off, protocol, is_ipv6) {
        increment_metric(traced, FIREWALL_METRIC_REJECT_UNANSWERABLE);
        trace::xdp_record(
            ctx,
            stage::FIREWALL,
            ACTION_DROP,
            reason::MALFORMED,
            NO_RULE,
        );
        return Ok(xdp_action::XDP_DROP);
    }

    // Rate-limit forged replies per source to bound reflection abuse. The
    // parent firewall already populated `src_addr` ([v4, 0, 0, 0] for IPv4,
    // the full address as u32x4 for IPv6); fold it to a single key so both
    // families share one bucket scheme.
    let src = unsafe { (*pkt).src_addr };
    if !reject_allowed(&REJECT_RATELIMIT, reject_key(&src), traced) {
        increment_metric(traced, FIREWALL_METRIC_REJECT_THROTTLED);
        trace::xdp_record(ctx, stage::FIREWALL, ACTION_DROP, reason::RATE, NO_RULE);
        return Ok(xdp_action::XDP_DROP);
    }
    // Checked after the per-source bucket, so one source past its own cap
    // spends nothing of the budget the others are answered from.
    if !reject_global_allowed(&REJECT_GLOBAL, traced) {
        increment_metric(traced, FIREWALL_METRIC_REJECT_GLOBAL_THROTTLED);
        trace::xdp_record(ctx, stage::FIREWALL, ACTION_DROP, reason::RATE, NO_RULE);
        return Ok(xdp_action::XDP_DROP);
    }

    // The parent's VLAN walk stops at two tags, so the network header sits
    // at one of three offsets; anything else is not a frame it handed over.
    let result = match l3_off {
        L3_UNTAGGED => send_reply::<L3_UNTAGGED>(ctx, protocol, is_ipv6, l4_off),
        L3_ONE_TAG => send_reply::<L3_ONE_TAG>(ctx, protocol, is_ipv6, l4_off),
        L3_TWO_TAGS => send_reply::<L3_TWO_TAGS>(ctx, protocol, is_ipv6, l4_off),
        _ => Err(()),
    };

    if result.is_ok() {
        increment_metric(traced, FIREWALL_METRIC_REJECTED);
    }
    result
}

// ── Who may be answered ─────────────────────────────────────────────

/// Whether the refused packet may draw a forged reply: sent by one station
/// to this one at the link layer, between two single hosts at the IP layer,
/// and not itself a RST or an ICMP error. Anything that cannot be read is
/// not answered.
///
/// Inlined: called as a function, LLVM passes the context as its two packet
/// bounds and the kernel refuses arithmetic on the end one.
#[inline(always)]
fn may_answer(ctx: &XdpContext, l3_off: usize, l4_off: usize, protocol: u8, is_ipv6: bool) -> bool {
    // SAFETY: `ptr_at` bounds-checks the header against `data_end` and
    // returns an error past it.
    let Ok(eth) = (unsafe { ptr_at::<EthHdr>(ctx, 0) }) else {
        return false;
    };
    // SAFETY: `ptr_at` checked the whole Ethernet header lies in the packet.
    let (dst_first, src_first) = unsafe {
        let p = eth as *const u8;
        (*p, *p.add(6))
    };
    if !link_may_answer(dst_first, src_first) {
        return false;
    }

    if is_ipv6 {
        // SAFETY: as above, bounds-checked against `data_end`.
        let Ok(ip) = (unsafe { ptr_at::<Ipv6Hdr>(ctx, l3_off) }) else {
            return false;
        };
        // SAFETY: `ptr_at` checked the whole IPv6 header lies in the packet.
        let (src, dst) = unsafe { ((*ip).src_addr, (*ip).dst_addr) };
        if !ipv6_may_answer(&src, &dst) {
            return false;
        }
    } else {
        // SAFETY: as above, bounds-checked against `data_end`.
        let Ok(ip) = (unsafe { ptr_at::<Ipv4Hdr>(ctx, l3_off) }) else {
            return false;
        };
        // SAFETY: `ptr_at` checked the whole IPv4 header lies in the packet.
        let (src, dst) = unsafe { ((*ip).src_addr, (*ip).dst_addr) };
        if !ipv4_may_answer(src, dst) {
            return false;
        }
    }

    if protocol == PROTO_TCP {
        // SAFETY: as above, bounds-checked against `data_end`.
        let Ok(tcp) = (unsafe { ptr_at::<TcpHdr>(ctx, l4_off) }) else {
            return false;
        };
        // SAFETY: `ptr_at` checked the whole TCP header lies in the packet;
        // byte 13 holds the flags.
        return tcp_may_answer(unsafe { *(tcp as *const u8).add(13) });
    }
    let icmp_v4 = !is_ipv6 && protocol == PROTO_ICMP;
    let icmp_v6 = is_ipv6 && protocol == PROTO_ICMPV6;
    if icmp_v4 || icmp_v6 {
        // Type and code read as one two-byte window: a one-byte bound check
        // compiles to `ptr >= end`, which the verifier does not take as a
        // bound on a variable packet pointer.
        // SAFETY: as above, bounds-checked against `data_end`.
        let Ok(icmp) = (unsafe { ptr_at::<[u8; 2]>(ctx, l4_off) }) else {
            return false;
        };
        // SAFETY: `ptr_at` checked both bytes lie in the packet.
        let icmp_type = unsafe { (*icmp)[0] };
        return if icmp_v6 {
            !icmpv6_is_error(icmp_type)
        } else {
            !icmpv4_is_error(icmp_type)
        };
    }
    true
}

// ── Metric helper ───────────────────────────────────────────────────

#[inline(always)]
fn increment_metric(traced: bool, index: u32) {
    if traced {
        return;
    }
    if let Some(cnt) = FIREWALL_METRICS.get_ptr_mut(index) {
        unsafe { *cnt += 1 };
    }
}

// ── Reply forging ───────────────────────────────────────────────────
//
// Each reply is rebuilt in place behind the frame's own link header, `L3`
// bytes long: the MACs are swapped, and the VLAN tags and the type fields
// stay as the refused packet carried them, so the reply leaves on the VLAN
// the packet came in on. `L3` is a constant in each instance, so every write
// lands at an offset the verifier can prove; `#[inline(never)]` gives each
// instance its own stack frame, and only one runs per packet.

/// Read the frame's MACs as `(destination, source)`.
#[inline(always)]
fn read_macs(ctx: &XdpContext) -> Result<([u8; 6], [u8; 6]), ()> {
    // SAFETY: `ptr_at` bounds-checks the Ethernet header against `data_end`.
    let eth: *const EthHdr = unsafe { ptr_at(ctx, 0)? };
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    // SAFETY: both MACs lie inside the checked header; `copy_mac_asm!`
    // copies six bytes without an outlined memcpy.
    unsafe {
        let p = eth as *const u8;
        copy_mac_asm!(dst.as_mut_ptr(), p);
        copy_mac_asm!(src.as_mut_ptr(), p.add(6));
    }
    Ok((dst, src))
}

/// Send the frame back where it came from: the destination becomes the
/// refused frame's source. The type field and the tags after it are left.
#[inline(always)]
fn write_reply_macs(ctx: &XdpContext, in_dst: &[u8; 6], in_src: &[u8; 6]) -> Result<(), ()> {
    // SAFETY: `ptr_at_mut` bounds-checks the Ethernet header against
    // `data_end`; both MACs lie inside it.
    unsafe {
        let p = ptr_at_mut::<EthHdr>(ctx, 0)? as *mut u8;
        copy_mac_asm!(p, in_src.as_ptr());
        copy_mac_asm!(p.add(6), in_dst.as_ptr());
    }
    Ok(())
}

/// Bring the frame to exactly `len` bytes.
#[inline(always)]
fn resize(ctx: &XdpContext, len: usize) -> Result<(), ()> {
    let delta = len as i32 - frame_len(ctx) as i32;
    if delta != 0 {
        // SAFETY: the helper checks the new tail against the frame's room
        // and fails without touching the frame.
        if unsafe { bpf_xdp_adjust_tail(ctx.ctx, delta) } != 0 {
            return Err(());
        }
    }
    // SAFETY: an empty compiler barrier.
    unsafe { barrier() };
    Ok(())
}

/// Dispatch to the reply for this protocol and family, behind `L3` bytes of
/// link header.
#[inline(always)]
fn send_reply<const L3: usize>(
    ctx: &XdpContext,
    protocol: u8,
    is_ipv6: bool,
    l4_off: usize,
) -> Result<u32, ()> {
    if protocol == PROTO_TCP {
        if is_ipv6 {
            send_tcp_rst_v6::<L3>(ctx, l4_off)
        } else {
            send_tcp_rst_v4::<L3>(ctx, l4_off)
        }
    } else if is_ipv6 {
        send_icmpv6_unreachable::<L3>(ctx)
    } else {
        send_icmp_unreachable_v4::<L3>(ctx)
    }
}

/// Fill the TCP header of a RST answering a segment that carried `in_flags`,
/// `in_seq` and `in_ack_seq`, ports swapped. The checksum is left zero.
///
/// # Safety
/// `tcp` must point to 20 writable bytes of the packet.
#[inline(always)]
unsafe fn fill_rst(
    tcp: *mut TcpHdr,
    in_src_port: [u8; 2],
    in_dst_port: [u8; 2],
    in_seq: [u8; 4],
    in_ack_seq: [u8; 4],
    in_flags: u8,
) {
    // SAFETY: the caller hands 20 writable bytes; byte 12 is the data
    // offset and byte 13 the flags.
    unsafe {
        (*tcp).source = in_dst_port;
        (*tcp).dest = in_src_port;
        if in_flags & 0x10 != 0 {
            // RFC 9293 3.10.7.1: answer an ACK with a RST at its ack number.
            (*tcp).seq = in_ack_seq;
            (*tcp).ack_seq = [0, 0, 0, 0];
            *(tcp as *mut u8).add(13) = 0x04; // RST
        } else {
            (*tcp).seq = [0, 0, 0, 0];
            let seq_val =
                u32::from_be_bytes(in_seq).wrapping_add(if in_flags & 0x02 != 0 { 1 } else { 0 });
            (*tcp).ack_seq = seq_val.to_be_bytes();
            *(tcp as *mut u8).add(13) = 0x14; // RST+ACK
        }
        *(tcp as *mut u8).add(12) = 0x50; // data offset = 5
        (*tcp).window = [0, 0];
        (*tcp).urg_ptr = [0, 0];
        (*tcp).check = [0, 0];
    }
}

// ── TCP RST (IPv4) ──────────────────────────────────────────────────

/// Forge a TCP RST for an IPv4 segment and send it via XDP_TX.
#[inline(never)]
fn send_tcp_rst_v4<const L3: usize>(ctx: &XdpContext, l4_off: usize) -> Result<u32, ()> {
    let (in_dst_mac, in_src_mac) = read_macs(ctx)?;
    // SAFETY: `ptr_at` bounds-checks each header against `data_end`; the
    // reads stay inside them.
    let (in_src_addr, in_dst_addr, in_src_port, in_dst_port, in_seq, in_ack_seq, in_flags) = unsafe {
        let ip: *const Ipv4Hdr = ptr_at(ctx, L3)?;
        let tcp: *const TcpHdr = ptr_at(ctx, l4_off)?;
        (
            (*ip).src_addr,
            (*ip).dst_addr,
            (*tcp).source,
            (*tcp).dest,
            (*tcp).seq,
            (*tcp).ack_seq,
            *(tcp as *const u8).add(13),
        )
    };

    // Link header, IPv4 without options, TCP without options.
    resize(ctx, L3 + 20 + 20)?;
    write_reply_macs(ctx, &in_dst_mac, &in_src_mac)?;

    // SAFETY: `ptr_at_mut` bounds-checks both headers against the resized
    // frame; every write stays inside them.
    unsafe {
        let ip: *mut Ipv4Hdr = ptr_at_mut(ctx, L3)?;
        let tcp: *mut TcpHdr = ptr_at_mut(ctx, L3 + 20)?;

        (*ip).set_vihl(4, 20);
        (*ip).tos = 0;
        (*ip).set_tot_len(40); // 20 IP + 20 TCP
        (*ip).set_id(0);
        (*ip).set_frags(0x02, 0); // DF
        (*ip).ttl = 64;
        (*ip).proto = IpProto::Tcp as u8;
        (*ip).src_addr = in_dst_addr; // swap
        (*ip).dst_addr = in_src_addr;
        (*ip).check = [0, 0];
        let csum = compute_ipv4_csum(ip as *const u8);
        (*ip).set_checksum(csum);

        fill_rst(tcp, in_src_port, in_dst_port, in_seq, in_ack_seq, in_flags);
        let csum = compute_tcp_csum_v4(&in_dst_addr, &in_src_addr, tcp as *const u8);
        (*tcp).check = csum.to_be_bytes();
    }

    Ok(xdp_action::XDP_TX)
}

// ── TCP RST (IPv6) ──────────────────────────────────────────────────

/// Forge a TCP RST for an IPv6 segment and send it via XDP_TX. Extension
/// headers the segment carried are not repeated in the reply.
#[inline(never)]
fn send_tcp_rst_v6<const L3: usize>(ctx: &XdpContext, l4_off: usize) -> Result<u32, ()> {
    let (in_dst_mac, in_src_mac) = read_macs(ctx)?;
    // SAFETY: `ptr_at` bounds-checks each header against `data_end`; the
    // reads stay inside them.
    let (in_src_addr, in_dst_addr, in_src_port, in_dst_port, in_seq, in_ack_seq, in_flags) = unsafe {
        let ip6: *const Ipv6Hdr = ptr_at(ctx, L3)?;
        let tcp: *const TcpHdr = ptr_at(ctx, l4_off)?;
        let src: [u8; 16] = (*ip6).src_addr;
        let dst: [u8; 16] = (*ip6).dst_addr;
        (
            src,
            dst,
            (*tcp).source,
            (*tcp).dest,
            (*tcp).seq,
            (*tcp).ack_seq,
            *(tcp as *const u8).add(13),
        )
    };

    // Link header, IPv6, TCP without options.
    resize(ctx, L3 + 40 + 20)?;
    write_reply_macs(ctx, &in_dst_mac, &in_src_mac)?;

    // SAFETY: `ptr_at_mut` bounds-checks both headers against the resized
    // frame; every write stays inside them.
    unsafe {
        let ip6: *mut Ipv6Hdr = ptr_at_mut(ctx, L3)?;
        let tcp: *mut TcpHdr = ptr_at_mut(ctx, L3 + 40)?;

        (*ip6)._vtcfl = (6u32 << 28).to_be();
        (*ip6)._payload_len = 20u16.to_be();
        (*ip6).next_hdr = PROTO_TCP;
        (*ip6).hop_limit = 64;
        (*ip6).src_addr = in_dst_addr; // swap
        (*ip6).dst_addr = in_src_addr;

        fill_rst(tcp, in_src_port, in_dst_port, in_seq, in_ack_seq, in_flags);
        let csum = compute_tcp_csum_v6(&in_dst_addr, &in_src_addr, tcp as *const u8);
        (*tcp).check = csum.to_be_bytes();
    }

    Ok(xdp_action::XDP_TX)
}

// ── ICMP Destination Unreachable (IPv4) ─────────────────────────────

/// Forge an ICMP port unreachable for an IPv4 packet and send it via
/// XDP_TX. The quote is the packet's IP header as long as its IHL says,
/// options included, and the eight bytes after it (RFC 792).
#[inline(never)]
fn send_icmp_unreachable_v4<const L3: usize>(ctx: &XdpContext) -> Result<u32, ()> {
    let scratch = REJECT_SCRATCH.get_ptr_mut(0).ok_or(())?;
    // SAFETY: `ptr_at` bounds-checks the IPv4 header against `data_end`.
    let (version_ihl, orig_src, orig_dst) = unsafe {
        let ip: *const Ipv4Hdr = ptr_at(ctx, L3)?;
        (*(ip as *const u8), (*ip).src_addr, (*ip).dst_addr)
    };
    let quote_len = ipv4_quote_len(version_ihl).ok_or(())?;
    // Restated where the length is used, so the verifier holds it between
    // the shortest quote and the buffer it is copied into.
    if quote_len < 28 || quote_len > ICMPV4_QUOTE_MAX {
        return Err(());
    }

    // The buffer is zeroed past the quote: the checksum sums it whole.
    // SAFETY: `scratch` is this CPU's slot of a one-entry per-CPU array,
    // live for the whole run; every index is below its length.
    unsafe {
        let mut i: usize = 0;
        while i < ICMPV4_QUOTE_MAX {
            (*scratch).data[i] = 0;
            i += 1;
        }
    }
    // SAFETY: the copy stays inside the scratch buffer (`quote_len` is at
    // most its length); the helper fails if the packet is shorter.
    if unsafe {
        bpf_xdp_load_bytes(
            ctx.ctx,
            L3 as u32,
            (*scratch).data.as_mut_ptr().cast(),
            quote_len as u32,
        )
    } != 0
    {
        return Err(());
    }

    let (in_dst_mac, in_src_mac) = read_macs(ctx)?;

    // Link header, IPv4 without options, ICMP header, the quote.
    resize(ctx, L3 + 20 + 8 + quote_len)?;
    write_reply_macs(ctx, &in_dst_mac, &in_src_mac)?;

    // SAFETY: `ptr_at_mut` bounds-checks the IPv4 header and the ICMP header
    // against the resized frame; every write stays inside them, and the
    // checksum reads the ICMP header and the whole scratch buffer.
    unsafe {
        let ip: *mut Ipv4Hdr = ptr_at_mut(ctx, L3)?;
        let icmp = ptr_at_mut::<[u8; 8]>(ctx, L3 + 20)? as *mut u8;

        (*ip).set_vihl(4, 20);
        (*ip).tos = 0;
        (*ip).set_tot_len((20 + 8 + quote_len) as u16);
        (*ip).set_id(0);
        (*ip).set_frags(0, 0);
        (*ip).ttl = 64;
        (*ip).proto = IpProto::Icmp as u8;
        (*ip).src_addr = orig_dst;
        (*ip).dst_addr = orig_src;
        (*ip).check = [0, 0];
        let csum = compute_ipv4_csum(ip as *const u8);
        (*ip).set_checksum(csum);

        // Type 3 = Destination Unreachable, Code 3 = Port Unreachable.
        *icmp = 3;
        *icmp.add(1) = 3;
        *icmp.add(2) = 0;
        *icmp.add(3) = 0;
        *icmp.add(4) = 0;
        *icmp.add(5) = 0;
        *icmp.add(6) = 0;
        *icmp.add(7) = 0;
        let csum_be = compute_icmp_csum_quote(icmp, (*scratch).data.as_ptr()).to_be_bytes();
        *icmp.add(2) = csum_be[0];
        *icmp.add(3) = csum_be[1];
    }

    // The quote goes in last, at its own length: a write the verifier
    // cannot bound by a constant is the helper's to check.
    // SAFETY: the source stays inside the scratch buffer; the helper checks
    // the destination against the frame and fails without writing past it.
    if unsafe {
        bpf_xdp_store_bytes(
            ctx.ctx,
            (L3 + 28) as u32,
            (*scratch).data.as_mut_ptr().cast(),
            quote_len as u32,
        )
    } != 0
    {
        return Err(());
    }

    Ok(xdp_action::XDP_TX)
}

// ── ICMPv6 Destination Unreachable (IPv6) ───────────────────────────

/// Forge an ICMPv6 port unreachable for an IPv6 packet and send it via
/// XDP_TX, quoting its fixed header and the eight bytes after it.
#[inline(never)]
fn send_icmpv6_unreachable<const L3: usize>(ctx: &XdpContext) -> Result<u32, ()> {
    // Save the IPv6 header (40) and the first 8 bytes after it into the
    // scratch buffer, not the stack, to stay under 512 bytes.
    let scratch = REJECT_SCRATCH.get_ptr_mut(0).ok_or(())?;
    // SAFETY: `ptr_at` bounds-checks the 48 quoted bytes against `data_end`;
    // `scratch` is this CPU's slot, longer than 48 bytes.
    let (orig_src, orig_dst) = unsafe {
        let quote = ptr_at::<[u8; 48]>(ctx, L3)? as *const u8;
        let mut i: usize = 0;
        while i < 48 {
            (*scratch).data[i] = *quote.add(i);
            i += 1;
        }
        let ip6 = quote as *const Ipv6Hdr;
        let src: [u8; 16] = (*ip6).src_addr;
        let dst: [u8; 16] = (*ip6).dst_addr;
        (src, dst)
    };

    let (in_dst_mac, in_src_mac) = read_macs(ctx)?;

    // Link header, IPv6, ICMPv6 header, the 48-byte quote.
    resize(ctx, L3 + 40 + 8 + 48)?;
    write_reply_macs(ctx, &in_dst_mac, &in_src_mac)?;

    // SAFETY: `ptr_at_mut` bounds-checks the IPv6 header and the ICMPv6
    // message against the resized frame; every write stays inside them.
    unsafe {
        let ip6: *mut Ipv6Hdr = ptr_at_mut(ctx, L3)?;
        let icmp6 = ptr_at_mut::<[u8; 56]>(ctx, L3 + 40)? as *mut u8;

        (*ip6)._vtcfl = (6u32 << 28).to_be();
        (*ip6)._payload_len = 56u16.to_be(); // 8 ICMPv6 hdr + 48 payload
        (*ip6).next_hdr = PROTO_ICMPV6;
        (*ip6).hop_limit = 64;
        (*ip6).src_addr = orig_dst;
        (*ip6).dst_addr = orig_src;

        // Type 1 = Destination Unreachable, Code 4 = Port Unreachable.
        *icmp6 = 1;
        *icmp6.add(1) = 4;
        *icmp6.add(2) = 0;
        *icmp6.add(3) = 0;
        *icmp6.add(4) = 0;
        *icmp6.add(5) = 0;
        *icmp6.add(6) = 0;
        *icmp6.add(7) = 0;
        let mut j: usize = 0;
        while j < 48 {
            *icmp6.add(8 + j) = (*scratch).data[j];
            j += 1;
        }
        let csum_be = compute_icmpv6_csum(&orig_dst, &orig_src, icmp6).to_be_bytes();
        *icmp6.add(2) = csum_be[0];
        *icmp6.add(3) = csum_be[1];
    }

    Ok(xdp_action::XDP_TX)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
