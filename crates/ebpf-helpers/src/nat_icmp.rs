//! ICMP errors about a translated flow.
//!
//! A router that cannot forward a translated packet, or the host it was
//! sent to, answers with an ICMP error that quotes the packet as it saw it:
//! with the translated address and port. The host that opened the flow only
//! recognises an error quoting the packet it sent, so the quote is
//! translated back with the same reverse entry the flow's replies use, and
//! the error's outer address with it when that address is the translated
//! one. Without it, path MTU discovery and "port unreachable" never reach
//! the socket behind a translation.
//!
//! Every checksum the rewrite touches is recomputed here from the old and
//! new values (RFC 1624) and stored with no helper flag: the quoted header
//! checksum, the quoted transport checksum when the quote carries it, the
//! ICMP checksum, and the outer header checksum on IPv4. Each change is
//! compensated inside the packet, so a receive checksum the device
//! computed over the whole packet stays valid.
//!
//! Only TCP and UDP quotes are translated, and only a quote of a whole
//! packet or a first fragment: a later fragment carries no ports to look
//! up. On IPv6 the quoted header must be followed directly by its transport
//! header.

use aya_ebpf::{helpers::bpf_skb_store_bytes, programs::TcContext};

use crate::checksum::{fold32, replace16, replace32};
use crate::net::{PROTO_TCP, PROTO_UDP};
use crate::raw_skb;

/// Destination unreachable, time exceeded and parameter problem: the ICMP
/// errors that quote the packet they answer.
const ICMP_ERRORS: [u8; 3] = [3, 11, 12];
/// Destination unreachable, packet too big, time exceeded and parameter
/// problem.
const ICMPV6_ERROR_MAX: u8 = 4;
/// The quoted packet starts after the ICMP type, code, checksum and the
/// four bytes each error type uses for its own field.
const QUOTE_AT: usize = 8;
const IPV4_MIN: usize = 20;
const IPV6_LEN: usize = 40;

/// A quoted TCP or UDP packet inside an ICMP error, and what one of its two
/// endpoints becomes. `addr` words are big-endian, as the reverse tables
/// hold them.
pub struct QuoteV4 {
    pub icmp: usize,
    pub l3: usize,
    pub l4: usize,
    /// End of the outer packet as its header states it: a field past it is
    /// padding, not quote.
    pub end: usize,
    pub src: u32,
    pub dst: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    /// Whether the quote's source is the endpoint restored, else its
    /// destination.
    pub on_src: bool,
    pub new_addr: u32,
    pub new_port: u16,
}

/// IPv6 variant of [`QuoteV4`]. The addresses are not held here but
/// written where the caller wants them, its reverse key, and the new one is
/// read where it lies, the reverse entry: four copies of sixteen bytes do
/// not fit the verifier's stack beside the programs' own frames.
pub struct QuoteV6 {
    pub icmp: usize,
    pub l3: usize,
    pub l4: usize,
    pub end: usize,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub on_src: bool,
    pub new_port: u16,
}

#[inline(always)]
fn be16(ctx: &TcContext, off: usize) -> Result<u16, ()> {
    ctx.load::<[u8; 2]>(off)
        .map(u16::from_be_bytes)
        .map_err(|_| ())
}

#[inline(always)]
fn be32(ctx: &TcContext, off: usize) -> Result<u32, ()> {
    ctx.load::<[u8; 4]>(off)
        .map(u32::from_be_bytes)
        .map_err(|_| ())
}

#[inline(always)]
fn be128(ctx: &TcContext, off: usize) -> Result<[u32; 4], ()> {
    let mut w: [u32; 4] = ctx.load(off).map_err(|_| ())?;
    let mut i = 0usize;
    while i < 4 {
        w[i] = u32::from_be(w[i]);
        i += 1;
    }
    Ok(w)
}

#[inline(always)]
fn put<T>(ctx: &TcContext, off: usize, v: &T) -> Result<(), ()> {
    // SAFETY: the helper bounds-checks the write against the packet.
    let ret = unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx).cast(),
            off as u32,
            (v as *const T).cast(),
            core::mem::size_of::<T>() as u32,
            0,
        )
    };
    if ret == 0 { Ok(()) } else { Err(()) }
}

#[inline(always)]
fn put128(ctx: &TcContext, off: usize, w: &[u32; 4]) -> Result<(), ()> {
    put(ctx, off, &crate::net::u32x4_to_bytes(w))
}

#[inline(always)]
fn replace128(mut sum: u32, old: &[u32; 4], new: &[u32; 4]) -> u32 {
    let mut i = 0usize;
    while i < 4 {
        sum = replace32(sum, old[i], new[i]);
        i += 1;
    }
    sum
}

/// Where the quoted transport checksum sits, if the quote carries it and
/// it is in use: a UDP checksum of zero means none was computed.
#[inline(always)]
fn quoted_l4_csum(ctx: &TcContext, proto: u8, l4: usize, end: usize) -> Option<(usize, u16)> {
    let off = if proto == PROTO_TCP { l4 + 16 } else { l4 + 6 };
    if off + 2 > end {
        return None;
    }
    let old = be16(ctx, off).ok()?;
    if proto == PROTO_UDP && old == 0 {
        return None;
    }
    Some((off, old))
}

/// A transport checksum after a sum change, UDP's zero written as all ones.
#[inline(always)]
fn l4_fold(proto: u8, sum: u32) -> u16 {
    let c = fold32(sum);
    if proto == PROTO_UDP && c == 0 {
        0xFFFF
    } else {
        c
    }
}

/// The TCP or UDP packet an ICMP error at `icmp` quotes, or `None` when it
/// is not an error, quotes something else, or is cut before the ports.
#[inline(always)]
pub fn quote_v4(ctx: &TcContext, outer_l3: usize, icmp: usize) -> Option<QuoteV4> {
    let kind: u8 = ctx.load(icmp).ok()?;
    if !ICMP_ERRORS.contains(&kind) {
        return None;
    }
    let end = outer_l3 + be16(ctx, outer_l3 + 2).ok()? as usize;
    let l3 = icmp + QUOTE_AT;
    let vihl: u8 = ctx.load(l3).ok()?;
    let ihl = usize::from(vihl & 0x0F) * 4;
    if vihl >> 4 != 4 || ihl < IPV4_MIN {
        return None;
    }
    if be16(ctx, l3 + 6).ok()? & 0x1FFF != 0 {
        return None;
    }
    let proto: u8 = ctx.load(l3 + 9).ok()?;
    if proto != PROTO_TCP && proto != PROTO_UDP {
        return None;
    }
    let l4 = l3 + ihl;
    if l4 + 4 > end {
        return None;
    }
    Some(QuoteV4 {
        icmp,
        l3,
        l4,
        end,
        src: be32(ctx, l3 + 12).ok()?,
        dst: be32(ctx, l3 + 16).ok()?,
        sport: be16(ctx, l4).ok()?,
        dport: be16(ctx, l4 + 2).ok()?,
        proto,
        on_src: false,
        new_addr: 0,
        new_port: 0,
    })
}

/// Write `q.new_addr` and `q.new_port` over the quote's restored endpoint,
/// and over the outer address facing it when that is the same address: the
/// outer destination for a restored source, the outer source for a
/// restored destination.
#[inline(never)]
pub fn rewrite_v4(ctx: &TcContext, q: &QuoteV4, outer_l3: usize) -> Result<(), ()> {
    let (addr_off, port_off, old_addr, old_port, outer_off) = if q.on_src {
        (q.l3 + 12, q.l4, q.src, q.sport, outer_l3 + 16)
    } else {
        (q.l3 + 16, q.l4 + 2, q.dst, q.dport, outer_l3 + 12)
    };
    let (new_addr, new_port) = (q.new_addr, q.new_port);

    let old_ip_csum = be16(ctx, q.l3 + 10)?;
    let new_ip_csum = fold32(replace32(u32::from(!old_ip_csum), old_addr, new_addr));
    let old_icmp = be16(ctx, q.icmp + 2)?;
    let mut icmp_sum = u32::from(!old_icmp);
    icmp_sum = replace32(icmp_sum, old_addr, new_addr);
    icmp_sum = replace16(icmp_sum, old_ip_csum, new_ip_csum);
    icmp_sum = replace16(icmp_sum, old_port, new_port);

    if let Some((off, old)) = quoted_l4_csum(ctx, q.proto, q.l4, q.end) {
        let sum = replace16(
            replace32(u32::from(!old), old_addr, new_addr),
            old_port,
            new_port,
        );
        let new = l4_fold(q.proto, sum);
        put(ctx, off, &new.to_be_bytes())?;
        icmp_sum = replace16(icmp_sum, old, new);
    }
    put(ctx, addr_off, &new_addr.to_be_bytes())?;
    put(ctx, q.l3 + 10, &new_ip_csum.to_be_bytes())?;
    put(ctx, port_off, &new_port.to_be_bytes())?;
    put(ctx, q.icmp + 2, &fold32(icmp_sum).to_be_bytes())?;

    if be32(ctx, outer_off)? == old_addr {
        let old_csum = be16(ctx, outer_l3 + 10)?;
        let new_csum = fold32(replace32(u32::from(!old_csum), old_addr, new_addr));
        put(ctx, outer_off, &new_addr.to_be_bytes())?;
        put(ctx, outer_l3 + 10, &new_csum.to_be_bytes())?;
    }
    Ok(())
}

/// IPv6 variant of [`quote_v4`]; `icmp` is the ICMPv6 header past any
/// extension header of the outer packet. The quoted source address is
/// written to `src` and the destination to `dst`.
#[inline(always)]
pub fn quote_v6(
    ctx: &TcContext,
    outer_l3: usize,
    icmp: usize,
    src: &mut [u32; 4],
    dst: &mut [u32; 4],
) -> Option<QuoteV6> {
    let l3 = quoted_v6_header(ctx, icmp)?;
    let end = outer_l3 + IPV6_LEN + be16(ctx, outer_l3 + 4).ok()? as usize;
    let proto: u8 = ctx.load(l3 + 6).ok()?;
    if proto != PROTO_TCP && proto != PROTO_UDP {
        return None;
    }
    let l4 = l3 + IPV6_LEN;
    if l4 + 4 > end {
        return None;
    }
    *src = be128(ctx, l3 + 8).ok()?;
    *dst = be128(ctx, l3 + 24).ok()?;
    Some(QuoteV6 {
        icmp,
        l3,
        l4,
        end,
        sport: be16(ctx, l4).ok()?,
        dport: be16(ctx, l4 + 2).ok()?,
        proto,
        on_src: false,
        new_port: 0,
    })
}

/// IPv6 variant of [`rewrite_v4`]: `old_addr` is the quote's restored
/// endpoint as [`quote_v6`] read it, `new_addr` what it becomes. The ICMPv6
/// checksum covers the outer addresses, so a rewritten outer address enters
/// it too.
#[inline(never)]
pub fn rewrite_v6(
    ctx: &TcContext,
    q: &QuoteV6,
    old_addr: &[u32; 4],
    new_addr: &[u32; 4],
    outer_l3: usize,
) -> Result<(), ()> {
    let (addr_off, port_off, old_port, outer_off) = if q.on_src {
        (q.l3 + 8, q.l4, q.sport, outer_l3 + 24)
    } else {
        (q.l3 + 24, q.l4 + 2, q.dport, outer_l3 + 8)
    };
    let new_port = q.new_port;

    let old_icmp = be16(ctx, q.icmp + 2)?;
    let mut icmp_sum = u32::from(!old_icmp);
    icmp_sum = replace128(icmp_sum, old_addr, new_addr);
    icmp_sum = replace16(icmp_sum, old_port, new_port);

    if let Some((off, old)) = quoted_l4_csum(ctx, q.proto, q.l4, q.end) {
        let sum = replace16(
            replace128(u32::from(!old), old_addr, new_addr),
            old_port,
            new_port,
        );
        let new = l4_fold(q.proto, sum);
        put(ctx, off, &new.to_be_bytes())?;
        icmp_sum = replace16(icmp_sum, old, new);
    }
    let outer_too = be128(ctx, outer_off)? == *old_addr;
    if outer_too {
        icmp_sum = replace128(icmp_sum, old_addr, new_addr);
    }
    put128(ctx, addr_off, new_addr)?;
    put(ctx, port_off, &new_port.to_be_bytes())?;
    put(ctx, q.icmp + 2, &fold32(icmp_sum).to_be_bytes())?;
    if outer_too {
        put128(ctx, outer_off, new_addr)?;
    }
    Ok(())
}

/// Where the IPv6 header an ICMPv6 error at `icmp` quotes starts, whatever
/// it carries, or `None` when the message is not an error.
#[inline(always)]
pub fn quoted_v6_header(ctx: &TcContext, icmp: usize) -> Option<usize> {
    let kind: u8 = ctx.load(icmp).ok()?;
    if kind == 0 || kind > ICMPV6_ERROR_MAX {
        return None;
    }
    let l3 = icmp + QUOTE_AT;
    let ver: u8 = ctx.load(l3).ok()?;
    if ver >> 4 != 6 {
        return None;
    }
    Some(l3)
}

/// The source address (`dst` false) or destination address (`dst` true)
/// of the IPv6 header quoted at `l3`.
#[inline(always)]
pub fn quoted_v6_addr(ctx: &TcContext, l3: usize, dst: bool) -> Option<[u32; 4]> {
    be128(ctx, l3 + if dst { 24 } else { 8 }).ok()
}

/// Write `new` over that address without touching any checksum: for a
/// prefix translation that is checksum-neutral by construction (RFC 6296),
/// which leaves the quoted transport checksum and the ICMPv6 checksum as
/// they were.
#[inline(always)]
pub fn rewrite_quoted_v6_addr_neutral(
    ctx: &TcContext,
    l3: usize,
    dst: bool,
    new: &[u32; 4],
) -> Result<(), ()> {
    put128(ctx, l3 + if dst { 24 } else { 8 }, new)
}
