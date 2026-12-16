//! IP fragments, as every packet program has to tell them apart.
//!
//! Only the first fragment of a datagram carries its transport header. A
//! later fragment carries the middle of the payload, so a program reading
//! ports and TCP flags at the transport offset of a later fragment reads
//! whatever the sender put there: a port that matches the rule the attacker
//! wants, a SYN or a RST that never was. Each program classifies a packet
//! with these functions before it reads a transport header, and a later
//! fragment is handled as a packet without one.
//!
//! The programs whose verdict or rewrite depends on the ports - the firewall
//! and the load balancer - remember the ports of a first fragment under
//! [`FragKey`] and give its later fragments the same ports, so a datagram is
//! decided once and every fragment of it follows that decision. A later
//! fragment whose first fragment was not seen has no ports, which a port rule
//! does not match.

/// A packet that is not a fragment.
pub const FRAG_NONE: u8 = 0;
/// The first fragment of a datagram: offset zero, more to come. Its transport
/// header is where a whole packet's is.
pub const FRAG_FIRST: u8 = 1;
/// A fragment past the first: no transport header.
pub const FRAG_LATER: u8 = 2;
/// An IPv6 packet carrying a second Fragment header. The host reassembles
/// the outer datagram and then the inner one, so the transport header sits
/// where no single fragment shows it and a first fragment's ports describe
/// nothing; the walk stops on the second header, which no reader takes for a
/// transport header.
pub const FRAG_NESTED: u8 = 3;

/// IPv4 "more fragments" flag, in the host-order flags and offset word.
pub const IPV4_MF: u16 = 0x2000;
/// IPv4 fragment offset, in eight-byte units.
pub const IPV4_OFFSET_MASK: u16 = 0x1FFF;

/// IPv6 Fragment header "more fragments" flag, in the host-order offset word.
pub const IPV6_MF: u16 = 0x0001;
/// IPv6 Fragment header offset, shifted left by three in its word.
pub const IPV6_OFFSET_MASK: u16 = 0xFFF8;

/// Classify an IPv4 packet from its flags and fragment offset word, read in
/// host order from bytes 6 and 7 of the header.
#[inline(always)]
#[must_use]
pub const fn ipv4_fragment(flags_offset: u16) -> u8 {
    if flags_offset & IPV4_OFFSET_MASK != 0 {
        FRAG_LATER
    } else if flags_offset & IPV4_MF != 0 {
        FRAG_FIRST
    } else {
        FRAG_NONE
    }
}

/// Classify an IPv6 packet from the offset word of its Fragment header, read
/// in host order from bytes 2 and 3 of that header. A Fragment header with
/// offset zero and no more fragments (an atomic fragment, RFC 6946) is a whole
/// packet.
#[inline(always)]
#[must_use]
pub const fn ipv6_fragment(offset_word: u16) -> u8 {
    if offset_word & IPV6_OFFSET_MASK != 0 {
        FRAG_LATER
    } else if offset_word & IPV6_MF != 0 {
        FRAG_FIRST
    } else {
        FRAG_NONE
    }
}

/// The offset of an IPv4 fragment in eight-byte units, from the same word.
#[inline(always)]
#[must_use]
pub const fn ipv4_fragment_offset(flags_offset: u16) -> u16 {
    flags_offset & IPV4_OFFSET_MASK
}

/// What names one datagram among its fragments: both addresses, the
/// identification and, on IPv4, the protocol (RFC 791). An IPv6 datagram is
/// named by its addresses and 32-bit identification alone (RFC 8200), so its
/// key carries protocol 0. An IPv4 address sits in the first word, the others
/// zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragKey {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub id: u32,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

/// The ports and transport protocol a first fragment carried, for the
/// fragments after it. On IPv6 the protocol a later fragment names is the
/// first header of the fragmentable part, which is the transport only when no
/// extension header follows the Fragment header; the first fragment's walk is
/// the one that reached the transport.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragPorts {
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

/// How many datagrams in flight a program remembers. A datagram is
/// reassembled within the host's `ipfrag_time` (30 s by default); an entry
/// is pushed out by newer ones, never kept past its use.
pub const FRAG_MAX_ENTRIES: usize = 8192;

/// The smallest transport header the firewall accepts in a first fragment:
/// a TCP header without options. A first fragment shorter than that leaves
/// the flags or the ports to a later fragment, the tiny fragment evasion of
/// RFC 1858.
pub const MIN_FIRST_FRAGMENT_TCP: usize = 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_ipv4_packet_is_not_a_fragment() {
        assert_eq!(ipv4_fragment(0), FRAG_NONE);
        // Don't Fragment alone says nothing about fragmentation.
        assert_eq!(ipv4_fragment(0x4000), FRAG_NONE);
    }

    #[test]
    fn more_fragments_at_offset_zero_is_the_first() {
        assert_eq!(ipv4_fragment(IPV4_MF), FRAG_FIRST);
    }

    #[test]
    fn any_offset_is_a_later_fragment_whatever_the_flag() {
        assert_eq!(ipv4_fragment(1), FRAG_LATER);
        assert_eq!(ipv4_fragment(IPV4_MF | 1), FRAG_LATER);
        assert_eq!(ipv4_fragment(IPV4_OFFSET_MASK), FRAG_LATER);
        // The last fragment: no MF, offset set.
        assert_eq!(ipv4_fragment(185), FRAG_LATER);
        assert_eq!(ipv4_fragment_offset(IPV4_MF | 185), 185);
    }

    #[test]
    fn ipv6_offset_word_reads_offset_and_flag() {
        assert_eq!(ipv6_fragment(0), FRAG_NONE);
        assert_eq!(ipv6_fragment(IPV6_MF), FRAG_FIRST);
        // Offset 1 (eight bytes) sits at bit 3.
        assert_eq!(ipv6_fragment(1 << 3), FRAG_LATER);
        assert_eq!(ipv6_fragment((1 << 3) | IPV6_MF), FRAG_LATER);
        // The two reserved bits are not an offset.
        assert_eq!(ipv6_fragment(0x0006), FRAG_NONE);
    }

    #[test]
    fn key_layout_is_fixed() {
        assert_eq!(core::mem::size_of::<FragKey>(), 40);
        assert_eq!(core::mem::size_of::<FragPorts>(), 8);
    }
}
