//! Internet checksum helpers for eBPF programs.
//!
//! All loops use fixed iteration counts (no `while condition` without a
//! counter) and checksum folds use 3 fixed iterations instead of a `while`
//! loop. This prevents BPF verifier state explosion on kernel 6.17+.

use ebpf_common::reject::ICMPV4_QUOTE_MAX;

use crate::net::{PROTO_ICMPV6, PROTO_TCP};

/// Fold a 32-bit checksum accumulator into 16 bits (3 fixed iterations).
///
/// Mathematically sufficient: after summing N u16 words, the carry can be
/// at most `N` which fits in 16 bits for any practical header size. Three
/// fold iterations handle any overflow chain.
#[inline(always)]
#[must_use]
pub const fn fold32(mut sum: u32) -> u16 {
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

/// One 16-bit word of a one's-complement sum replaced (RFC 1624, eqn. 3):
/// the old word is added in complement, never subtracted. Subtracting in
/// two's complement is off by one whenever it borrows, which is how one
/// rewritten packet in a few hundred reached its peer with a checksum it
/// dropped. Fold the result with [`fold32`].
#[inline(always)]
#[must_use]
pub const fn replace16(sum: u32, old: u16, new: u16) -> u32 {
    sum + (!old) as u32 + new as u32
}

/// Both halves of a 32-bit value replaced, as [`replace16`].
#[inline(always)]
#[must_use]
pub const fn replace32(sum: u32, old: u32, new: u32) -> u32 {
    let sum = replace16(sum, (old & 0xFFFF) as u16, (new & 0xFFFF) as u16);
    replace16(sum, (old >> 16) as u16, (new >> 16) as u16)
}

/// Sum `count` bytes (must be even) from `ptr` as big-endian u16 words.
///
/// # Safety
/// `ptr` must be valid for `count` bytes. `count` must be even.
#[inline(always)]
unsafe fn sum_bytes(ptr: *const u8, count: usize) -> u32 {
    let mut sum: u32 = 0;
    let mut i: usize = 0;
    while i < count {
        sum += unsafe { ((*ptr.add(i) as u32) << 8) | (*ptr.add(i + 1) as u32) };
        i += 2;
    }
    sum
}

/// Compute IPv4 header checksum (20 bytes, IHL=5, no options).
///
/// The checksum field in the header must be zeroed before calling.
///
/// # Safety
/// `hdr` must point to at least 20 valid bytes.
#[inline(always)]
pub unsafe fn compute_ipv4_csum(hdr: *const u8) -> u16 {
    fold32(unsafe { sum_bytes(hdr, 20) })
}

/// Compute TCP checksum with IPv4 pseudo-header (20-byte TCP, no options).
///
/// The checksum field in the TCP header must be zeroed before calling.
///
/// # Safety
/// `tcp_hdr` must point to at least 20 valid bytes.
#[inline(always)]
pub unsafe fn compute_tcp_csum_v4(src_ip: &[u8; 4], dst_ip: &[u8; 4], tcp_hdr: *const u8) -> u16 {
    let mut sum: u32 = 0;
    sum += ((src_ip[0] as u32) << 8) | (src_ip[1] as u32);
    sum += ((src_ip[2] as u32) << 8) | (src_ip[3] as u32);
    sum += ((dst_ip[0] as u32) << 8) | (dst_ip[1] as u32);
    sum += ((dst_ip[2] as u32) << 8) | (dst_ip[3] as u32);
    sum += PROTO_TCP as u32;
    sum += 20u32;
    sum += unsafe { sum_bytes(tcp_hdr, 20) };
    fold32(sum)
}

/// Compute TCP checksum with IPv4 pseudo-header for 24-byte TCP (with MSS option).
///
/// # Safety
/// `tcp_hdr` must point to at least 24 valid bytes.
#[inline(always)]
pub unsafe fn compute_tcp_csum_v4_24(
    src_ip: &[u8; 4],
    dst_ip: &[u8; 4],
    tcp_hdr: *const u8,
) -> u16 {
    let mut sum: u32 = 0;
    sum += ((src_ip[0] as u32) << 8) | (src_ip[1] as u32);
    sum += ((src_ip[2] as u32) << 8) | (src_ip[3] as u32);
    sum += ((dst_ip[0] as u32) << 8) | (dst_ip[1] as u32);
    sum += ((dst_ip[2] as u32) << 8) | (dst_ip[3] as u32);
    sum += PROTO_TCP as u32;
    sum += 24u32;
    sum += unsafe { sum_bytes(tcp_hdr, 24) };
    fold32(sum)
}

/// Compute TCP checksum with IPv6 pseudo-header (20-byte TCP, no options).
///
/// # Safety
/// `tcp_hdr` must point to at least 20 valid bytes.
#[inline(always)]
pub unsafe fn compute_tcp_csum_v6(src_ip: &[u8; 16], dst_ip: &[u8; 16], tcp_hdr: *const u8) -> u16 {
    let mut sum: u32 = 0;
    unsafe {
        sum += sum_bytes(src_ip.as_ptr(), 16);
        sum += sum_bytes(dst_ip.as_ptr(), 16);
        sum += 20u32;
        sum += PROTO_TCP as u32;
        sum += sum_bytes(tcp_hdr, 20);
    }
    fold32(sum)
}

/// Compute TCP checksum with IPv6 pseudo-header for 24-byte TCP (with MSS option).
///
/// # Safety
/// `tcp_hdr` must point to at least 24 valid bytes.
#[inline(always)]
pub unsafe fn compute_tcp_csum_v6_24(
    src_ip: &[u8; 16],
    dst_ip: &[u8; 16],
    tcp_hdr: *const u8,
) -> u16 {
    let mut sum: u32 = 0;
    unsafe {
        sum += sum_bytes(src_ip.as_ptr(), 16);
        sum += sum_bytes(dst_ip.as_ptr(), 16);
        sum += 24u32;
        sum += PROTO_TCP as u32;
        sum += sum_bytes(tcp_hdr, 24);
    }
    fold32(sum)
}

/// Compute an ICMP error's checksum from its 8-byte header and the quote of
/// the packet it answers, held apart in a buffer of the longest quote.
///
/// The quote is as long as the refused packet's IPv4 header plus eight bytes,
/// always a multiple of four; the buffer is zeroed past it, and zero words
/// add nothing to the sum, so summing the whole buffer gives the checksum of
/// the message as sent.
///
/// The checksum field must be zeroed before calling.
///
/// # Safety
/// `hdr` must point to at least 8 valid bytes and `quote` to at least
/// `ICMPV4_QUOTE_MAX` valid bytes.
#[inline(always)]
pub unsafe fn compute_icmp_csum_quote(hdr: *const u8, quote: *const u8) -> u16 {
    let sum = unsafe { sum_bytes(hdr, 8) + sum_bytes(quote, ICMPV4_QUOTE_MAX) };
    fold32(sum)
}

/// Compute ICMPv6 checksum with IPv6 pseudo-header (56 bytes: 8 header + 48 payload).
///
/// # Safety
/// `icmpv6_data` must point to at least 56 valid bytes.
#[inline(always)]
pub unsafe fn compute_icmpv6_csum(
    src_ip: &[u8; 16],
    dst_ip: &[u8; 16],
    icmpv6_data: *const u8,
) -> u16 {
    let mut sum: u32 = 0;
    unsafe {
        sum += sum_bytes(src_ip.as_ptr(), 16);
        sum += sum_bytes(dst_ip.as_ptr(), 16);
        sum += 56u32;
        sum += PROTO_ICMPV6 as u32;
        sum += sum_bytes(icmpv6_data, 56);
    }
    fold32(sum)
}

#[cfg(test)]
mod tests {
    use super::{fold32, replace16, replace32};

    /// The checksum of `words`, computed from scratch.
    fn full(words: &[u16]) -> u16 {
        fold32(words.iter().map(|&w| u32::from(w)).sum())
    }

    #[test]
    fn replacing_a_word_gives_the_checksum_computed_from_scratch() {
        let before = [0x4500, 0x0054, 0x1c46, 0x4000, 0x4001, 0x0a00, 0x0001];
        let mut after = before;
        after[5] = 0xc0a8;
        let sum = u32::from(!full(&before));
        assert_eq!(fold32(replace16(sum, before[5], after[5])), full(&after));
    }

    #[test]
    fn a_replacement_that_borrows_is_not_off_by_one() {
        let before = [0x0001, 0xffff, 0x0000];
        let after = [0x0001, 0xffff, 0x0002];
        let sum = u32::from(!full(&before));
        assert_eq!(fold32(replace16(sum, before[2], after[2])), full(&after));
    }

    #[test]
    fn replacing_an_address_replaces_both_halves() {
        let before = [0x0a00, 0x0001, 0x1234];
        let after = [0xc0a8, 0x0102, 0x1234];
        let sum = u32::from(!full(&before));
        assert_eq!(
            fold32(replace32(sum, 0x0a00_0001, 0xc0a8_0102)),
            full(&after)
        );
    }
}
