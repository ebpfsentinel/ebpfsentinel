#![no_std]
#![no_main]

use core::ptr::NonNull;

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT},
    btf_maps::{Array, PerCpuArray},
    cty::c_void,
    helpers::{
        bpf_csum_diff, bpf_get_prandom_u32, bpf_l3_csum_replace, bpf_l4_csum_replace, bpf_loop,
    },
    macros::{btf_map, classifier},
    programs::TcContext,
};
use ebpf_common::scrub::{
    SCRUB_METRIC_COUNT, SCRUB_METRIC_DF_CLEARED, SCRUB_METRIC_ECN_STRIPPED, SCRUB_METRIC_ERRORS,
    SCRUB_METRIC_FRAGMENTS_DROPPED, SCRUB_METRIC_HOP_FIXED, SCRUB_METRIC_IPID_RANDOMIZED,
    SCRUB_METRIC_MSS_CLAMPED, SCRUB_METRIC_PACKETS, SCRUB_METRIC_TCP_FLAGS_SCRUBBED,
    SCRUB_METRIC_TCP_TS_STRIPPED, SCRUB_METRIC_TOS_NORMALIZED, SCRUB_METRIC_TOTAL_SEEN,
    SCRUB_METRIC_TTL_FIXED, ScrubFlags,
};
use ebpf_helpers::frag;
use ebpf_helpers::increment_metric;
use ebpf_helpers::net::{IPV6_HDR_LEN, Ipv6Hdr, PROTO_TCP};
use ebpf_helpers::pktmeta;
use ebpf_helpers::raw_skb;
use ebpf_helpers::tc::{ptr_at, skip_ipv6_ext_headers};
use ebpf_helpers::trace::{self, reason, stage};
use network_types::ip::Ipv4Hdr;

// ── Constants ───────────────────────────────────────────────────────
// Network constants and header structs imported from ebpf_helpers.

/// IPv4 flags field offset within Ipv4Hdr (frag_off contains flags + fragment offset).
/// DF = bit 14 (0x4000 in network byte order).
const IP_DF: u16 = 0x4000; // Don't Fragment flag in host byte order
const IP_MF: u16 = 0x2000; // More Fragments flag in host byte order
const IP_OFFSET_MASK: u16 = 0x1FFF; // Fragment offset, in eight-byte units

/// TCP option kind: MSS.
const TCP_OPT_MSS: u8 = 2;
/// TCP option kind: End of options.
const TCP_OPT_EOL: u8 = 0;
/// TCP option kind: NOP.
const TCP_OPT_NOP: u8 = 1;
/// TCP option kind: Timestamp (kind=8, len=10).
const TCP_OPT_TIMESTAMP: u8 = 8;
/// TCP timestamp option length.
const TCP_OPT_TIMESTAMP_LEN: u8 = 10;

/// TCP SYN flag.
const TCP_SYN: u8 = 0x02;

/// Iteration bound for the TCP option walk, passed to `bpf_loop`. The TCP
/// options area is at most 40 bytes (a 60-byte TCP header minus the 20-byte
/// fixed header), and every step advances by at least one byte, so 40 steps
/// always covers the whole area.
const MAX_TCP_OPT_SCAN: u32 = 40;

// ── Maps ────────────────────────────────────────────────────────────

/// Scrub configuration (single entry at index 0).
#[btf_map]
static SCRUB_CONFIG: Array<ScrubFlags, 1> = Array::new();

/// Per-CPU scrub metrics.
#[btf_map]
static SCRUB_METRICS: PerCpuArray<u64, { SCRUB_METRIC_COUNT as usize }> = PerCpuArray::new();

// ── Entry point ─────────────────────────────────────────────────────

#[classifier]
pub fn tc_scrub(mut ctx: TcContext) -> i32 {
    increment_metric(&ctx, SCRUB_METRIC_TOTAL_SEEN);
    let action = match try_tc_scrub(&mut ctx) {
        Ok(action) => action,
        Err(()) => {
            increment_metric(&ctx, SCRUB_METRIC_ERRORS);
            trace::tc_record(&ctx, stage::SCRUB, reason::MALFORMED, 0, 0);
            TC_ACT_OK
        }
    };
    // Under TCX (kernel >= 6.6) returning TC_ACT_OK terminates the program
    // chain on this hook; translate a "pass" verdict to TCX_NEXT (-1) so other
    // tc programs on the same interface still run. Terminal verdicts pass through.
    if action == TC_ACT_OK { -1 } else { action }
}

// ── Helpers ─────────────────────────────────────────────────────────

// ptr_at, skip_ipv6_ext_headers imported from ebpf_helpers::tc

/// Count what the program did, unless the packet is a trace: a traced
/// packet is normalised like any other, and the copy the test run holds is
/// the only thing that changes.
#[inline(always)]
fn increment_metric(ctx: &TcContext, index: u32) {
    if !trace::tc(ctx) {
        increment_metric!(SCRUB_METRICS, index);
    }
}

#[inline(always)]
fn get_config() -> Option<ScrubFlags> {
    SCRUB_CONFIG.get(0).copied()
}

// ── Packet processing ───────────────────────────────────────────────

#[inline(always)]
fn try_tc_scrub(ctx: &mut TcContext) -> Result<i32, ()> {
    let cfg = match get_config() {
        Some(cfg) if cfg.enabled != 0 => cfg,
        _ => {
            trace::tc_record(ctx, stage::SCRUB, reason::DISABLED, 0, 0);
            return Ok(TC_ACT_OK);
        }
    };

    // The parse the chain already holds, or this program's own if it is
    // first. Scrubbing rewrites fields in place and moves no header, so
    // what it leaves in the control block stays true.
    let meta = pktmeta::resolve(ctx)?;
    let l3_offset = meta.l3();

    if meta.is_ipv4() {
        // Fragment drop: refuse any IPv4 fragment (MF set or non-zero offset)
        // before normalization. Reassembly evasion relies on fragments, so a
        // scrubbing gateway can drop them outright when configured to.
        if cfg.drop_fragments != 0 {
            let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
            let frag_off = u16::from_be_bytes(unsafe { (*ipv4hdr).frags });
            // 0x2000 = More-Fragments, 0x1FFF = fragment offset; 0x4000 (DF) ignored.
            if frag_off & 0x3FFF != 0 {
                increment_metric(ctx, SCRUB_METRIC_FRAGMENTS_DROPPED);
                trace::tc_record(ctx, stage::SCRUB, reason::RULE, 0, 0);
                return Ok(TC_ACT_SHOT);
            }
        }
        scrub_ipv4(ctx, &cfg, l3_offset)?;
        increment_metric(ctx, SCRUB_METRIC_PACKETS);
    } else if meta.is_ipv6() {
        scrub_ipv6(ctx, &cfg, l3_offset)?;
        increment_metric(ctx, SCRUB_METRIC_PACKETS);
    }

    trace::tc_record(ctx, stage::SCRUB, reason::REWRITE, 0, 0);
    Ok(TC_ACT_OK)
}

/// Apply scrub operations to an IPv4 packet.
#[inline(always)]
fn scrub_ipv4(ctx: &mut TcContext, cfg: &ScrubFlags, l3_offset: usize) -> Result<(), ()> {
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    // A fragment after the first carries no transport header to scrub.
    let protocol = if frag::ipv4_is_later(unsafe { (*ipv4hdr).frags }) {
        frag::LATER_FRAGMENT_PROTO
    } else {
        (unsafe { (*ipv4hdr).proto }) as u8
    };
    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    if ihl < 20 {
        return Ok(());
    }
    let l4_offset = l3_offset + ihl;

    // Snapshot every mutable IPv4 header field up front. The scrub helpers below
    // call bpf_skb_store_bytes / bpf_l3_csum_replace, which invalidate direct
    // packet pointers, so each field must be read before the first mutation -
    // re-dereferencing `ipv4hdr` afterwards is a verifier-rejected scalar access.
    let ttl = unsafe { (*ipv4hdr).ttl };
    let frag_off = u16::from_be_bytes(unsafe { (*ipv4hdr).frags });
    let old_id = u16::from_be_bytes(unsafe { (*ipv4hdr).id });

    // ── TTL floor + DF clear + IP-ID randomize (single coalesced rewrite) ──
    // These three IPv4-header edits touch the contiguous bytes 4..9 (id, frag,
    // ttl) and all fold into one checksum fixup. Applying them as one
    // bpf_skb_store_bytes + one bpf_l3_csum_replace (vs three of each) avoids a
    // repeated in-place mutation pattern that hard-wedges the kernel when the
    // skb is on the forward path under a generic-XDP program.
    scrub_ipv4_header_fields(ctx, cfg, l3_offset, ttl, frag_off, old_id)?;

    // ── TCP option scrubbing: MSS clamp + timestamp strip (one pass) ──
    if protocol == PROTO_TCP && (cfg.max_mss > 0 || cfg.strip_tcp_timestamps != 0) {
        scrub_tcp_options(ctx, cfg, l4_offset)?;
    }

    // ── TCP reserved flag scrubbing ────────────────────────────
    if cfg.scrub_tcp_flags != 0 && protocol == PROTO_TCP {
        scrub_tcp_reserved_flags(ctx, l4_offset)?;
    }

    // ── ECN stripping (IPv4) ───────────────────────────────────
    if cfg.strip_ecn != 0 {
        scrub_strip_ecn_v4(ctx, l3_offset)?;
    }

    // ── TOS normalization (IPv4) ───────────────────────────────
    if cfg.normalize_tos != 0 {
        scrub_normalize_tos_v4(ctx, l3_offset, cfg.tos_value)?;
    }

    Ok(())
}

/// Apply scrub operations to an IPv6 packet.
///
/// IPv6 has no header checksum, no DF bit, and no IP ID field.
/// Only hop limit normalization and MSS clamping apply.
#[inline(never)]
fn scrub_ipv6(ctx: &mut TcContext, cfg: &ScrubFlags, l3_offset: usize) -> Result<(), ()> {
    let ipv6hdr: *const Ipv6Hdr = unsafe { ptr_at(ctx, l3_offset)? };
    let raw_protocol = unsafe { (*ipv6hdr).next_hdr };

    // Skip IPv6 extension headers to find the actual L4 protocol.
    let (protocol, l4_offset) =
        skip_ipv6_ext_headers(ctx, l3_offset + IPV6_HDR_LEN, raw_protocol).ok_or(())?;

    // ── Hop Limit normalization (IPv6 equivalent of TTL) ────────
    if cfg.min_hop_limit > 0 {
        let hop_limit = unsafe { (*ipv6hdr).hop_limit };
        if hop_limit < cfg.min_hop_limit {
            // Hop Limit is at offset 7 in the IPv6 header.
            // IPv6 has no header checksum, so just write the byte.
            let hop_offset = l3_offset + 7;
            ctx.store(hop_offset, &cfg.min_hop_limit, 0)
                .map_err(|_| ())?;
            increment_metric(ctx, SCRUB_METRIC_HOP_FIXED);
        }
    }

    // ── TCP option scrubbing: MSS clamp + timestamp strip (one pass) ──
    // TCP options are L4-agnostic, reuse the same function.
    if protocol == PROTO_TCP && (cfg.max_mss > 0 || cfg.strip_tcp_timestamps != 0) {
        scrub_tcp_options(ctx, cfg, l4_offset)?;
    }

    // ── TCP reserved flag scrubbing ────────────────────────────
    if cfg.scrub_tcp_flags != 0 && protocol == PROTO_TCP {
        scrub_tcp_reserved_flags(ctx, l4_offset)?;
    }

    // ── ECN stripping (IPv6 Traffic Class) ─────────────────────
    if cfg.strip_ecn != 0 {
        scrub_strip_ecn_v6(ctx, l3_offset)?;
    }

    // ── TOS normalization (IPv6 Traffic Class) ─────────────────
    if cfg.normalize_tos != 0 {
        scrub_normalize_tos_v6(ctx, l3_offset, cfg.tos_value)?;
    }

    Ok(())
}

/// Apply TTL floor, DF clear, and IP-ID randomization to the IPv4 header in a
/// single pass.
///
/// All three edits live in the contiguous byte window at IPv4 offset 4
/// (`id` 4-5, `frag_off` 6-7, `ttl` 8) and share the one header checksum at
/// offset 10. Rather than three `bpf_skb_store_bytes` + three
/// `bpf_l3_csum_replace` calls, this writes the mutated bytes once and applies
/// a single checksum fixup computed by `bpf_csum_diff` over the changed window.
/// Collapsing the mutations to one store + one checksum op is what keeps the
/// forward path stable: repeated in-place rewrites of a forwarded skb that also
/// carries a generic-XDP program wedge the kernel.
#[inline(always)]
fn scrub_ipv4_header_fields(
    ctx: &mut TcContext,
    cfg: &ScrubFlags,
    l3_offset: usize,
    old_ttl: u8,
    old_frag_off: u16,
    old_id: u16,
) -> Result<(), ()> {
    let new_ttl = if cfg.min_ttl > 0 && old_ttl < cfg.min_ttl {
        cfg.min_ttl
    } else {
        old_ttl
    };
    let new_frag_off = if cfg.clear_df != 0 {
        old_frag_off & !IP_DF
    } else {
        old_frag_off
    };
    // A fragment keeps its identification: it is what ties the fragments
    // of one datagram together, and an identifier drawn per packet would give
    // each fragment its own, which no receiver reassembles.
    let fragment = old_frag_off & (IP_MF | IP_OFFSET_MASK) != 0;
    let new_id = if cfg.random_ip_id != 0 && !fragment {
        (unsafe { bpf_get_prandom_u32() } & 0xFFFF) as u16
    } else {
        old_id
    };

    let ttl_changed = new_ttl != old_ttl;
    let df_changed = new_frag_off != old_frag_off;
    let id_changed = new_id != old_id;
    if !ttl_changed && !df_changed && !id_changed {
        return Ok(());
    }

    // 8-byte windows over IPv4 offsets 4..12 (id, frag, ttl, proto, csum). Only
    // bytes 0..5 change; the trailing proto/csum bytes are set identically in
    // both windows so they cancel in the checksum diff. The 8-byte length keeps
    // `bpf_csum_diff` happy (it requires a multiple of 4).
    let mut old_win: [u8; 8] = [
        (old_id >> 8) as u8,
        old_id as u8,
        (old_frag_off >> 8) as u8,
        old_frag_off as u8,
        old_ttl,
        0,
        0,
        0,
    ];
    let mut new_win: [u8; 8] = [
        (new_id >> 8) as u8,
        new_id as u8,
        (new_frag_off >> 8) as u8,
        new_frag_off as u8,
        new_ttl,
        0,
        0,
        0,
    ];

    // Single in-place write of the five mutated bytes (id, frag, ttl).
    let fields: [u8; 5] = [new_win[0], new_win[1], new_win[2], new_win[3], new_win[4]];
    ctx.store(l3_offset + 4, &fields, 0).map_err(|_| ())?;

    // One checksum fixup from the aggregate diff (from == 0, size == 0 ⇒ the
    // helper adds `diff` to the header checksum).
    let diff = unsafe {
        bpf_csum_diff(
            old_win.as_mut_ptr() as *mut u32,
            old_win.len() as u32,
            new_win.as_mut_ptr() as *mut u32,
            new_win.len() as u32,
            0,
        )
    };
    unsafe {
        bpf_l3_csum_replace(
            ctx.as_ptr() as *mut _,
            (l3_offset + 10) as u32,
            0,
            diff as u64,
            0,
        );
    }

    if ttl_changed {
        increment_metric(ctx, SCRUB_METRIC_TTL_FIXED);
    }
    if df_changed {
        increment_metric(ctx, SCRUB_METRIC_DF_CLEARED);
    }
    if id_changed {
        increment_metric(ctx, SCRUB_METRIC_IPID_RANDOMIZED);
    }
    Ok(())
}

/// Overwrite the whole 10-byte TCP timestamp option with NOPs (0x01) in a
/// single store plus a single checksum fixup.
///
/// Collapsing all five 2-byte pairs into one `bpf_skb_store_bytes` (rather than
/// five store + `bpf_l4_csum_replace` pairs) avoids the repeated in-place
/// packet-pointer invalidation that hard-wedges the kernel when the skb is on
/// the forward path under a generic-XDP program - the same coalescing the IPv4
/// header rewrite relies on. The checksum is fixed from a raw-byte diff via
/// `bpf_csum_diff` instead of passing host-order field values to
/// `bpf_l4_csum_replace` (which corrupts the L4 checksum and makes the kernel
/// drop locally-delivered scrubbed TCP). The 10 changed bytes are padded to 12
/// (a multiple of 4) with trailing zeros that cancel in the diff.
#[inline(always)]
fn strip_ts_option(ctx: &mut TcContext, pos: usize, tcp_csum_offset: u32) -> Result<(), ()> {
    let old: [u8; 10] = ctx.load(pos).map_err(|_| ())?;
    let new: [u8; 10] = [TCP_OPT_NOP; 10];
    if old == new {
        return Ok(()); // already all NOPs - nothing to change
    }
    ctx.store(pos, &new, 0).map_err(|_| ())?;

    let mut old_win: [u8; 12] = [0; 12];
    let mut new_win: [u8; 12] = [0; 12];
    old_win[..10].copy_from_slice(&old);
    new_win[..10].copy_from_slice(&new);
    let diff = unsafe {
        bpf_csum_diff(
            old_win.as_mut_ptr() as *mut u32,
            old_win.len() as u32,
            new_win.as_mut_ptr() as *mut u32,
            new_win.len() as u32,
            0,
        )
    };
    unsafe {
        bpf_l4_csum_replace(ctx.as_ptr() as *mut _, tcp_csum_offset, 0, diff as u64, 0);
    }
    Ok(())
}

/// Context threaded through `bpf_loop` for the single-pass TCP option walk.
///
/// The walk advances by a packet-derived, variable stride each step. Carried
/// through an in-line `while` loop, that running offset mints a fresh,
/// ever-widening scalar every iteration, so no two loop states match, nothing
/// is pruned, and the program blows past the 1M instruction-complexity limit.
/// `bpf_loop` makes the verifier analyse the step callback exactly once,
/// sidestepping the blow-up while still covering the whole option area at
/// runtime. The option reads/writes go through `bpf_skb_load_bytes` /
/// `bpf_skb_store_bytes` (runtime-bounds-checked), so the unknown running
/// offset needs no static bound.
#[repr(C)]
struct ScrubOptCtx {
    /// Packet handle, re-wrapped as a `TcContext` inside the callback.
    skb: NonNull<__sk_buff>,
    /// Byte offset of the first TCP option.
    opts_start: u32,
    /// Length of the option area (TCP header length − 20).
    opts_len: u32,
    /// Running byte offset into the option area; advances each step.
    scanned: u32,
    /// TCP checksum field offset for incremental checksum updates.
    tcp_csum_offset: u32,
    /// MSS clamp ceiling (host byte order).
    max_mss: u16,
    /// 1 when MSS clamping applies to this packet (configured and SYN).
    mss_active: u8,
    /// 1 when timestamp stripping is configured.
    do_ts: u8,
}

/// Clamp a TCP MSS option in place and update the TCP checksum.
#[inline(always)]
fn clamp_mss(ctx: &mut TcContext, pos: usize, tcp_csum_offset: u32, max_mss: u16) {
    let mss_hi: u8 = match ctx.load(pos + 2) {
        Ok(v) => v,
        Err(_) => return,
    };
    let mss_lo: u8 = match ctx.load(pos + 3) {
        Ok(v) => v,
        Err(_) => return,
    };
    let current_mss = ((mss_hi as u16) << 8) | (mss_lo as u16);
    if current_mss <= max_mss {
        return;
    }
    let new_mss_be = max_mss.to_be_bytes();
    // Single 2-byte write of the clamped MSS option value.
    if ctx.store(pos + 2, &new_mss_be, 0).is_err() {
        return;
    }
    // Update the TCP checksum from a raw-byte diff rather than passing
    // host-order field values to csum_replace (which corrupts the L4 checksum
    // and makes the kernel drop locally-delivered scrubbed TCP). The 4-byte
    // windows pad the 2-byte MSS value with zeros that cancel in the diff and
    // satisfy bpf_csum_diff's multiple-of-4 length requirement.
    let mut old_win: [u8; 4] = [mss_hi, mss_lo, 0, 0];
    let mut new_win: [u8; 4] = [new_mss_be[0], new_mss_be[1], 0, 0];
    let diff = unsafe {
        bpf_csum_diff(
            old_win.as_mut_ptr() as *mut u32,
            old_win.len() as u32,
            new_win.as_mut_ptr() as *mut u32,
            new_win.len() as u32,
            0,
        )
    };
    unsafe {
        bpf_l4_csum_replace(ctx.as_ptr() as *mut _, tcp_csum_offset, 0, diff as u64, 0);
    }
    increment_metric(ctx, SCRUB_METRIC_MSS_CLAMPED);
}

/// One step of the TCP option walk, invoked by `bpf_loop`.
///
/// Returns 1 to stop (end of options or a parse error), 0 to continue. MSS
/// clamp applies only when `mss_active` is set; timestamp strip applies when
/// `do_ts` is set. Both options are handled in the single walk.
#[inline(never)]
unsafe extern "C" fn scrub_opt_step(_index: u32, ctx: *mut c_void) -> i64 {
    unsafe {
        let lctx = &mut *(ctx as *mut ScrubOptCtx);
        let scanned = lctx.scanned as usize;
        let opts_len = lctx.opts_len as usize;
        if scanned >= opts_len {
            return 1;
        }

        let mut tctx = TcContext::new(lctx.skb);
        let pos = lctx.opts_start as usize + scanned;

        let kind: u8 = match tctx.load(pos) {
            Ok(k) => k,
            Err(_) => return 1,
        };
        if kind == TCP_OPT_EOL {
            return 1;
        }
        if kind == TCP_OPT_NOP {
            lctx.scanned = (scanned + 1) as u32;
            return 0;
        }

        // Multi-byte option: a length byte must follow.
        if scanned + 1 >= opts_len {
            return 1;
        }
        let opt_len: u8 = match tctx.load(pos + 1) {
            Ok(l) => l,
            Err(_) => return 1,
        };
        if opt_len < 2 {
            return 1; // invalid
        }

        if lctx.mss_active != 0 && kind == TCP_OPT_MSS && opt_len == 4 && scanned + 4 <= opts_len {
            clamp_mss(&mut tctx, pos, lctx.tcp_csum_offset, lctx.max_mss);
        } else if lctx.do_ts != 0
            && kind == TCP_OPT_TIMESTAMP
            && opt_len == TCP_OPT_TIMESTAMP_LEN
            && scanned + 10 <= opts_len
        {
            // Overwrite all 10 bytes (the kind/len header + four timestamp
            // words) with NOP (kind=1) in one coalesced rewrite.
            let _ = strip_ts_option(&mut tctx, pos, lctx.tcp_csum_offset);
            increment_metric(&tctx, SCRUB_METRIC_TCP_TS_STRIPPED);
        }

        lctx.scanned = (scanned + opt_len as usize) as u32;
        0
    }
}

/// Walk the TCP option area once via `bpf_loop`, applying both MSS clamping and
/// timestamp stripping in a single pass.
///
/// Both act on the handshake alone, SYN and SYN+ACK: the MSS clamp when
/// `cfg.max_mss > 0`, the timestamp strip when `cfg.strip_tcp_timestamps != 0`.
/// A timestamp option is agreed on the handshake (RFC 7323): taken off the
/// SYN, it is never negotiated and no later segment carries one. Taken off a
/// later segment of a connection that did negotiate it, one already open when
/// the agent started, it makes the receiver drop that segment as RFC 7323
/// tells it to, and the connection stalls.
#[inline(never)]
fn scrub_tcp_options(ctx: &mut TcContext, cfg: &ScrubFlags, l4_offset: usize) -> Result<(), ()> {
    let do_mss = cfg.max_mss > 0;
    let do_ts = cfg.strip_tcp_timestamps != 0;

    // Read the flags byte (offset 13) once: past the handshake there is
    // nothing to do, and the option walk is not run at all.
    let flags: u8 = ctx.load(l4_offset + 13).map_err(|_| ())?;
    if flags & TCP_SYN == 0 {
        return Ok(());
    }

    // TCP data offset (header length in 32-bit words).
    let doff_byte: u8 = ctx.load(l4_offset + 12).map_err(|_| ())?;
    let tcp_hdr_len = ((doff_byte >> 4) as usize) * 4;
    if tcp_hdr_len <= 20 {
        return Ok(()); // No options
    }

    let opts_len = tcp_hdr_len - 20;

    let mut opt_ctx = ScrubOptCtx {
        skb: NonNull::new(raw_skb(ctx)).ok_or(())?,
        opts_start: (l4_offset + 20) as u32,
        opts_len: opts_len as u32,
        scanned: 0,
        tcp_csum_offset: (l4_offset + 16) as u32,
        max_mss: cfg.max_mss,
        mss_active: u8::from(do_mss),
        do_ts: u8::from(do_ts),
    };

    unsafe {
        bpf_loop(
            MAX_TCP_OPT_SCAN,
            scrub_opt_step as *mut c_void,
            &mut opt_ctx as *mut ScrubOptCtx as *mut c_void,
            0,
        );
    }

    Ok(())
}

// ── New scrubbing functions ─────────────────────────────────────────

/// Clear TCP reserved bits (NS) and, on non-SYN packets, CWR/ECE flags.
///
/// Byte at `l4_offset + 12`: upper 4 bits = data offset, bit 0 = NS.
/// Byte at `l4_offset + 13`: CWR (0x80), ECE (0x40), then URG/ACK/PSH/RST/SYN/FIN.
///
/// We preserve ECN negotiation by only clearing CWR/ECE on non-SYN packets.
#[inline(always)]
fn scrub_tcp_reserved_flags(ctx: &mut TcContext, l4_offset: usize) -> Result<(), ()> {
    let tcp_csum_offset = (l4_offset + 16) as u32;

    // Read the doff/reserved/NS byte (offset 12) and flags byte (offset 13)
    let byte12: u8 = ctx.load(l4_offset + 12).map_err(|_| ())?;
    let byte13: u8 = ctx.load(l4_offset + 13).map_err(|_| ())?;

    // Clear reserved bits and NS (bit 0) in byte 12.
    // Upper 4 bits are data offset (must keep), lower 4 bits are reserved+NS.
    // Bits 3-1 are reserved (should be 0), bit 0 is NS.
    let new_byte12 = byte12 & 0xF0; // keep only data offset nibble

    // For non-SYN packets, also clear CWR (0x80) and ECE (0x40) in byte 13.
    let is_syn = byte13 & TCP_SYN != 0;
    let new_byte13 = if is_syn {
        byte13 // preserve CWR/ECE on SYN for ECN negotiation
    } else {
        byte13 & !0xC0 // clear CWR (0x80) and ECE (0x40)
    };

    if new_byte12 == byte12 && new_byte13 == byte13 {
        return Ok(()); // nothing to change
    }

    // Old and new 16-bit words for the checksum update (bytes 12-13), read
    // the way the helper reads the checksum: the packet's bytes loaded as a
    // native integer, never assembled into host order.
    let old_val = u16::from_ne_bytes([byte12, byte13]);
    let new_val = u16::from_ne_bytes([new_byte12, new_byte13]);

    if new_byte12 != byte12 {
        ctx.store(l4_offset + 12, &new_byte12, 0).map_err(|_| ())?;
    }
    if new_byte13 != byte13 {
        ctx.store(l4_offset + 13, &new_byte13, 0).map_err(|_| ())?;
    }

    // Update TCP checksum
    unsafe {
        bpf_l4_csum_replace(
            ctx.as_ptr() as *mut _,
            tcp_csum_offset,
            old_val as u64,
            new_val as u64,
            2,
        );
    }

    increment_metric(ctx, SCRUB_METRIC_TCP_FLAGS_SCRUBBED);
    Ok(())
}

/// Strip ECN bits (2 LSBs) from IPv4 TOS field.
///
/// TOS is at IPv4 header offset 1. ECN occupies the 2 least significant bits.
#[inline(always)]
fn scrub_strip_ecn_v4(ctx: &mut TcContext, l3_offset: usize) -> Result<(), ()> {
    let tos: u8 = ctx.load(l3_offset + 1).map_err(|_| ())?;
    if tos & 0x03 == 0 {
        return Ok(()); // ECN bits already clear
    }
    let new_tos = tos & !0x03;
    ctx.store(l3_offset + 1, &new_tos, 0).map_err(|_| ())?;

    // Update L3 checksum. TOS is in the high byte of the first 16-bit word
    // at offset 0 (version/IHL + TOS). We update using the TOS byte position.
    let csum_offset = (l3_offset + 10) as u32;
    let old_val = (tos as u32) << 8;
    let new_val = (new_tos as u32) << 8;
    unsafe {
        bpf_l3_csum_replace(
            ctx.as_ptr() as *mut _,
            csum_offset,
            old_val as u64,
            new_val as u64,
            2,
        );
    }

    increment_metric(ctx, SCRUB_METRIC_ECN_STRIPPED);
    Ok(())
}

/// Strip ECN bits from IPv6 Traffic Class.
///
/// The IPv6 Traffic Class (8 bits) spans two bytes:
///   - byte 0: upper nibble = version (4), lower nibble = TC bits 7-4
///   - byte 1: upper nibble = TC bits 3-0, lower nibble = Flow Label bits 19-16
///
/// ECN is the 2 least significant bits of the Traffic Class (bits 1-0),
/// which reside in bits 5-4 of byte 1.
///
/// IPv6 has no header checksum, so no checksum update is needed.
#[inline(always)]
fn scrub_strip_ecn_v6(ctx: &mut TcContext, l3_offset: usize) -> Result<(), ()> {
    let byte1: u8 = ctx.load(l3_offset + 1).map_err(|_| ())?;
    // ECN bits are bits 5-4 of byte 1 (TC bits 1-0 mapped into byte 1).
    if byte1 & 0x30 == 0 {
        return Ok(()); // ECN bits already clear
    }
    let new_byte1 = byte1 & !0x30;
    ctx.store(l3_offset + 1, &new_byte1, 0).map_err(|_| ())?;

    increment_metric(ctx, SCRUB_METRIC_ECN_STRIPPED);
    Ok(())
}

/// Normalize IPv4 TOS/DSCP field to a specified value.
///
/// TOS is at IPv4 header offset 1. Writes `tos_value` and updates L3 checksum.
#[inline(always)]
fn scrub_normalize_tos_v4(ctx: &mut TcContext, l3_offset: usize, tos_value: u8) -> Result<(), ()> {
    let tos: u8 = ctx.load(l3_offset + 1).map_err(|_| ())?;
    if tos == tos_value {
        return Ok(()); // already at target value
    }
    ctx.store(l3_offset + 1, &tos_value, 0).map_err(|_| ())?;

    let csum_offset = (l3_offset + 10) as u32;
    let old_val = (tos as u32) << 8;
    let new_val = (tos_value as u32) << 8;
    unsafe {
        bpf_l3_csum_replace(
            ctx.as_ptr() as *mut _,
            csum_offset,
            old_val as u64,
            new_val as u64,
            2,
        );
    }

    increment_metric(ctx, SCRUB_METRIC_TOS_NORMALIZED);
    Ok(())
}

/// Normalize IPv6 Traffic Class to a specified value.
///
/// The Traffic Class spans bytes 0 and 1 of the IPv6 header:
///   - byte 0: bits 3-0 hold TC bits 7-4
///   - byte 1: bits 7-4 hold TC bits 3-0
///
/// IPv6 has no header checksum.
#[inline(always)]
fn scrub_normalize_tos_v6(ctx: &mut TcContext, l3_offset: usize, tos_value: u8) -> Result<(), ()> {
    let byte0: u8 = ctx.load(l3_offset).map_err(|_| ())?;
    let byte1: u8 = ctx.load(l3_offset + 1).map_err(|_| ())?;

    // Extract current Traffic Class:
    //   TC[7:4] = byte0[3:0], TC[3:0] = byte1[7:4]
    let current_tc = ((byte0 & 0x0F) << 4) | ((byte1 & 0xF0) >> 4);
    if current_tc == tos_value {
        return Ok(());
    }

    // Write new Traffic Class:
    //   byte0[3:0] = tos_value[7:4] (keep byte0[7:4] = version)
    //   byte1[7:4] = tos_value[3:0] (keep byte1[3:0] = flow label MSBs)
    let new_byte0 = (byte0 & 0xF0) | ((tos_value >> 4) & 0x0F);
    let new_byte1 = ((tos_value & 0x0F) << 4) | (byte1 & 0x0F);

    ctx.store(l3_offset, &new_byte0, 0).map_err(|_| ())?;
    ctx.store(l3_offset + 1, &new_byte1, 0).map_err(|_| ())?;

    increment_metric(ctx, SCRUB_METRIC_TOS_NORMALIZED);
    Ok(())
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
