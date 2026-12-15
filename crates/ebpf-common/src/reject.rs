//! Which refused packets the XDP reject path may answer, and how much of one
//! an ICMP error quotes.
//!
//! A forged reply goes to whatever the refused packet names as its source, so
//! a packet that does not name one host, or that is itself an answer, must
//! not draw one: RFC 1122 3.2.2 and RFC 4443 2.4 forbid an ICMP error about
//! an ICMP error, a link-layer or IP broadcast or multicast, or a source that
//! is not a single host, and RFC 9293 3.10.7 never answers a RST. Answering
//! them turns one forged packet into a reply to a whole segment, or two hosts
//! refusing each other's refusals.
//!
//! The predicates live here rather than in the program because `ebpf-helpers`
//! and the programs are outside the workspace, so nothing there is reachable
//! from `cargo test`.

/// The TCP RST flag, in the flags byte (offset 13 of the TCP header).
pub const TCP_FLAG_RST: u8 = 0x04;

/// Bytes of the refused packet's transport header an ICMP error quotes after
/// its IP header (RFC 792).
pub const ICMP_QUOTE_L4_LEN: usize = 8;
/// The longest IPv4 header: an IHL of 15 words.
pub const IPV4_MAX_HDR_LEN: usize = 60;
/// The longest IPv4 quote: the longest header and the transport bytes.
pub const ICMPV4_QUOTE_MAX: usize = IPV4_MAX_HDR_LEN + ICMP_QUOTE_L4_LEN;

/// Whether an Ethernet address is a group (multicast or broadcast) address,
/// from its first octet.
#[must_use]
pub const fn mac_is_group(first_octet: u8) -> bool {
    first_octet & 0x01 != 0
}

/// Whether the frame was sent to one station by one station: a frame to a
/// group address reached every host on the segment, and a group source is
/// not a station.
#[must_use]
pub const fn link_may_answer(dst_first_octet: u8, src_first_octet: u8) -> bool {
    !mac_is_group(dst_first_octet) && !mac_is_group(src_first_octet)
}

/// Whether an IPv4 packet names one host on both ends: the source is not
/// this network (0/8), loopback (127/8), multicast (224/4) or reserved
/// (240/4, the limited broadcast included), and the destination is neither
/// multicast nor reserved.
///
/// A broadcast to a subnet is not recognisable from the address alone; the
/// link-layer check catches it on the segment it was sent to.
#[must_use]
pub const fn ipv4_may_answer(src: [u8; 4], dst: [u8; 4]) -> bool {
    let src_single = src[0] != 0 && src[0] != 127 && src[0] < 224;
    src_single && dst[0] < 224
}

/// Whether an IPv6 packet names one host on both ends: the source is not the
/// unspecified address, loopback or multicast, and the destination is not
/// multicast.
#[must_use]
pub const fn ipv6_may_answer(src: &[u8; 16], dst: &[u8; 16]) -> bool {
    if src[0] == 0xff || dst[0] == 0xff {
        return false;
    }
    let mut i = 0;
    while i < 15 {
        if src[i] != 0 {
            return true;
        }
        i += 1;
    }
    // `::` and `::1` are the two sources left whose first fifteen bytes are
    // zero and that no host owns on the wire.
    src[15] > 1
}

/// Whether an ICMP message is an error (destination unreachable, source
/// quench, redirect, time exceeded, parameter problem), which no error
/// answers.
#[must_use]
pub const fn icmpv4_is_error(icmp_type: u8) -> bool {
    matches!(icmp_type, 3 | 4 | 5 | 11 | 12)
}

/// Whether an ICMPv6 message is an error: types below 128 (RFC 4443 2.1).
#[must_use]
pub const fn icmpv6_is_error(icmp_type: u8) -> bool {
    icmp_type < 128
}

/// Whether a TCP segment may be answered with a RST: never a RST itself.
#[must_use]
pub const fn tcp_may_answer(flags: u8) -> bool {
    flags & TCP_FLAG_RST == 0
}

/// How many bytes of an IPv4 packet its ICMP error quotes: the header as long
/// as its IHL says, options included, and the first eight bytes after it.
/// `None` for an IHL below the five-word minimum.
#[must_use]
pub const fn ipv4_quote_len(version_ihl: u8) -> Option<usize> {
    let ihl = (version_ihl & 0x0f) as usize * 4;
    if ihl < 20 {
        None
    } else {
        Some(ihl + ICMP_QUOTE_L4_LEN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_to_or_from_a_group_address_is_not_answered() {
        assert!(link_may_answer(0x02, 0x52));
        assert!(!link_may_answer(0xff, 0x52), "broadcast");
        assert!(!link_may_answer(0x01, 0x52), "IPv4 multicast");
        assert!(!link_may_answer(0x33, 0x52), "IPv6 multicast");
        assert!(!link_may_answer(0x02, 0x01), "group source");
    }

    #[test]
    fn an_ipv4_packet_is_answered_only_between_two_hosts() {
        assert!(ipv4_may_answer([192, 168, 56, 20], [192, 168, 56, 10]));
        assert!(ipv4_may_answer([223, 255, 255, 1], [10, 0, 0, 1]));
        assert!(
            !ipv4_may_answer([0, 0, 0, 0], [10, 0, 0, 1]),
            "this network"
        );
        assert!(!ipv4_may_answer([127, 0, 0, 1], [10, 0, 0, 1]), "loopback");
        assert!(
            !ipv4_may_answer([224, 0, 0, 1], [10, 0, 0, 1]),
            "multicast source"
        );
        assert!(
            !ipv4_may_answer([255, 255, 255, 255], [10, 0, 0, 1]),
            "broadcast source"
        );
        assert!(
            !ipv4_may_answer([10, 0, 0, 2], [239, 1, 2, 3]),
            "multicast destination"
        );
        assert!(
            !ipv4_may_answer([10, 0, 0, 2], [255, 255, 255, 255]),
            "limited broadcast"
        );
        assert!(
            !ipv4_may_answer([10, 0, 0, 2], [240, 0, 0, 1]),
            "reserved destination"
        );
    }

    #[test]
    fn an_ipv6_packet_is_answered_only_between_two_hosts() {
        let host = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let other = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        let mut multicast = [0u8; 16];
        multicast[0] = 0xff;
        multicast[1] = 0x02;
        multicast[15] = 1;
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        let mut low = [0u8; 16];
        low[15] = 2;
        assert!(ipv6_may_answer(&host, &other));
        assert!(ipv6_may_answer(&low, &other), "::2 is an address like any");
        assert!(!ipv6_may_answer(&[0u8; 16], &other), "unspecified source");
        assert!(!ipv6_may_answer(&loopback, &other), "loopback source");
        assert!(!ipv6_may_answer(&multicast, &other), "multicast source");
        assert!(!ipv6_may_answer(&host, &multicast), "multicast destination");
    }

    #[test]
    fn an_icmp_error_is_never_answered() {
        for t in [3, 4, 5, 11, 12] {
            assert!(icmpv4_is_error(t), "type {t}");
        }
        for t in [0, 8, 13, 14] {
            assert!(!icmpv4_is_error(t), "type {t}");
        }
        for t in [1, 2, 3, 4, 127] {
            assert!(icmpv6_is_error(t), "type {t}");
        }
        for t in [128, 129, 135, 136] {
            assert!(!icmpv6_is_error(t), "type {t}");
        }
    }

    #[test]
    fn a_reset_is_never_answered() {
        assert!(tcp_may_answer(0x02), "SYN");
        assert!(tcp_may_answer(0x10), "ACK");
        assert!(!tcp_may_answer(0x04), "RST");
        assert!(!tcp_may_answer(0x14), "RST+ACK");
    }

    #[test]
    fn the_quote_follows_the_header_length() {
        assert_eq!(ipv4_quote_len(0x45), Some(28));
        assert_eq!(ipv4_quote_len(0x46), Some(32));
        assert_eq!(ipv4_quote_len(0x4f), Some(ICMPV4_QUOTE_MAX));
        assert_eq!(ipv4_quote_len(0x44), None);
        assert_eq!(ipv4_quote_len(0x40), None);
    }
}
