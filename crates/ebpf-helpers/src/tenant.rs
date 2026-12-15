//! The tenant a packet belongs to and the interface groups a rule names,
//! read the same way by every program that segments its rules.
//!
//! The maps stay each program's own: a pinned map belongs to the object that
//! declares it, and userspace fills each copy. What is shared is the order
//! the three tenant tables are asked in, and the reading of a group mask.

use aya_ebpf::btf_maps::{HashMap, LpmTrie, lpm_trie::Key};
use ebpf_common::tenant::{MAX_TENANT_SUBNET_LPM_ENTRIES, MAX_TENANT_SUBNET_V6_LPM_ENTRIES};

use crate::net::u32x4_to_bytes;

/// Tenants by VLAN id.
pub type TenantVlanMap = HashMap<u32, u32, 1024>;
/// Tenants by interface index.
pub type TenantIfindexMap = HashMap<u32, u32, 1024>;
/// Tenants by IPv4 source prefix.
pub type TenantSubnetV4 = LpmTrie<[u8; 4], u32, { MAX_TENANT_SUBNET_LPM_ENTRIES as usize }>;
/// Tenants by IPv6 source prefix.
pub type TenantSubnetV6 = LpmTrie<[u8; 16], u32, { MAX_TENANT_SUBNET_V6_LPM_ENTRIES as usize }>;
/// The groups each interface belongs to, one bit a group.
pub type InterfaceGroups = HashMap<u32, u32, 64>;

/// The tenant mapped by VLAN, else by interface, else by the source address
/// in `subnets`; 0, the default tenant, when none of the three holds the
/// packet.
#[inline(always)]
pub fn tenant_v4(
    vlans: &TenantVlanMap,
    interfaces: &TenantIfindexMap,
    subnets: &TenantSubnetV4,
    ifindex: u32,
    vlan_id: u16,
    src_ip: u32,
) -> u32 {
    // SAFETY: the values are plain integers copied out before the map can
    // change under them.
    unsafe {
        if vlan_id != 0
            && let Some(&tid) = vlans.get(&u32::from(vlan_id))
        {
            return tid;
        }
        if let Some(&tid) = interfaces.get(&ifindex) {
            return tid;
        }
    }
    if src_ip != 0
        && let Some(&tid) = subnets.get(&Key::new(32, src_ip.to_be_bytes()))
    {
        return tid;
    }
    0
}

/// [`tenant_v4`] for an IPv6 source.
#[inline(always)]
pub fn tenant_v6(
    vlans: &TenantVlanMap,
    interfaces: &TenantIfindexMap,
    subnets: &TenantSubnetV6,
    ifindex: u32,
    vlan_id: u16,
    src_addr: &[u32; 4],
) -> u32 {
    // SAFETY: as in `tenant_v4`.
    unsafe {
        if vlan_id != 0
            && let Some(&tid) = vlans.get(&u32::from(vlan_id))
        {
            return tid;
        }
        if let Some(&tid) = interfaces.get(&ifindex) {
            return tid;
        }
    }
    if let Some(&tid) = subnets.get(&Key::new(128, u32x4_to_bytes(src_addr))) {
        return tid;
    }
    0
}

/// The groups `ifindex` belongs to, none when the interface is in none.
#[inline(always)]
pub fn interface_groups(groups: &InterfaceGroups, ifindex: u32) -> u32 {
    // SAFETY: as in `tenant_v4`, a plain integer copied out.
    unsafe { groups.get(&ifindex).copied().unwrap_or(0) }
}

/// Whether a rule whose group mask is `rule_group_mask` applies on an
/// interface in `iface_groups`. No group bit is a floating rule, applying
/// everywhere; the top bit inverts the test.
#[inline(always)]
#[must_use]
pub const fn group_matches(rule_group_mask: u32, iface_groups: u32) -> bool {
    let mask = rule_group_mask & 0x7FFF_FFFF;
    if mask == 0 {
        return true;
    }
    let hit = (mask & iface_groups) != 0;
    let invert = (rule_group_mask & 0x8000_0000) != 0;
    hit != invert
}

#[cfg(test)]
mod tests {
    use super::group_matches;

    #[test]
    fn a_rule_naming_no_group_applies_on_every_interface() {
        assert!(group_matches(0, 0));
        assert!(group_matches(0, 0b101));
        assert!(group_matches(0x8000_0000, 0b1));
    }

    #[test]
    fn a_rule_applies_where_the_interface_shares_one_of_its_groups() {
        assert!(group_matches(0b0110, 0b0100));
        assert!(!group_matches(0b0110, 0b1001));
        assert!(!group_matches(0b0110, 0));
    }

    #[test]
    fn the_top_bit_applies_a_rule_everywhere_but_its_groups() {
        assert!(!group_matches(0x8000_0000 | 0b0110, 0b0100));
        assert!(group_matches(0x8000_0000 | 0b0110, 0b1001));
        assert!(group_matches(0x8000_0000 | 0b0110, 0));
    }
}
