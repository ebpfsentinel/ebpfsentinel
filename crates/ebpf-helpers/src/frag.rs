//! IP fragments in the datapath: which fragment a packet is, and the ports a
//! first fragment carried for the fragments after it.
//!
//! The classification itself is [`ebpf_common::frag`], under test in the
//! workspace; this is the half that reads it off the packet and keeps the
//! table. A program declares its own [`FragPorts`] map, so no two programs
//! share an entry they did not write.

use aya_ebpf::btf_maps::LruHashMap;
pub use ebpf_common::frag::{
    FRAG_FIRST, FRAG_LATER, FRAG_MAX_ENTRIES, FRAG_NESTED, FRAG_NONE, FragKey,
    FragPorts as FragPortsValue, MIN_FIRST_FRAGMENT_TCP, ipv4_fragment, ipv4_fragment_offset,
};

/// The ports of the first fragment of each datagram in flight, keyed by what
/// names the datagram.
pub type FragPorts = LruHashMap<FragKey, FragPortsValue, FRAG_MAX_ENTRIES>;

/// The key of one datagram.
#[inline(always)]
#[must_use]
pub fn key(src_addr: [u32; 4], dst_addr: [u32; 4], id: u32, protocol: u8) -> FragKey {
    FragKey {
        src_addr,
        dst_addr,
        id,
        protocol,
        _pad: [0; 3],
    }
}

/// Remember the ports and transport protocol a first fragment carried.
#[inline(always)]
pub fn remember(map: &FragPorts, key: &FragKey, src_port: u16, dst_port: u16, protocol: u8) {
    let value = FragPortsValue {
        src_port,
        dst_port,
        protocol,
        _pad: [0; 3],
    };
    let _ = map.insert(key, &value, 0);
}

/// What the first fragment of the datagram a later fragment belongs to
/// carried, `None` when it was not seen: a later fragment has no ports of its
/// own, and one that cannot be tied to its datagram matches no port rule.
#[inline(always)]
#[must_use]
pub fn recall(map: &FragPorts, key: &FragKey) -> Option<FragPortsValue> {
    // SAFETY: a pointer the map handed back for this invocation, copied out
    // before anything else touches the map.
    map.get_ptr(key).map(|p| unsafe { *p })
}

/// Whether the IPv4 header whose flags-and-offset field is `frags` is a
/// fragment after the first of its datagram, which carries no transport
/// header: what sits where the transport header would is payload.
#[inline(always)]
#[must_use]
pub fn ipv4_is_later(frags: [u8; 2]) -> bool {
    ipv4_fragment(u16::from_be_bytes(frags)) == FRAG_LATER
}

/// The transport protocol a fragment after the first is read as by a
/// program that cannot recall its first fragment: none, so no transport rule
/// reads its payload as a header. The IPv6 walk names such a packet by its
/// Fragment header, and an IPv4 one is given the same number.
pub const LATER_FRAGMENT_PROTO: u8 = ebpf_common::ipv6::IPV6_EXT_FRAGMENT;
