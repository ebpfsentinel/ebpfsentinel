use domain::common::error::DomainError;
use domain::firewall::entity::IpNetwork;
use ebpf_common::nat::{HairpinConfig, NatRuleEntry, NatRuleEntryV6, NptV6RuleEntry};

/// Secondary port for NAT eBPF map operations.
///
/// Provides bulk-load access to the kernel `NAT_DNAT_RULES`,
/// `NAT_SNAT_RULES`, and NAT configuration maps.
///
/// Implemented by a NAT map adapter in the adapter layer.
pub trait NatMapPort: Send + Sync {
    /// Bulk-load DNAT rules into the `NAT_DNAT_RULES` array map.
    fn load_dnat_rules(&mut self, rules: &[NatRuleEntry]) -> Result<(), DomainError>;

    /// Bulk-load SNAT rules into the `NAT_SNAT_RULES` array map.
    fn load_snat_rules(&mut self, rules: &[NatRuleEntry]) -> Result<(), DomainError>;

    /// Bulk-load IPv6 DNAT rules into the `NAT_DNAT_RULES_V6` array map.
    fn load_dnat_rules_v6(&mut self, rules: &[NatRuleEntryV6]) -> Result<(), DomainError>;

    /// Bulk-load IPv6 SNAT rules into the `NAT_SNAT_RULES_V6` array map.
    fn load_snat_rules_v6(&mut self, rules: &[NatRuleEntryV6]) -> Result<(), DomainError>;

    /// Bulk-load `NPTv6` (RFC 6296) rules into both ingress and egress maps.
    fn load_nptv6_rules(&mut self, rules: &[NptV6RuleEntry]) -> Result<(), DomainError>;

    /// Load hairpin NAT (NAT reflection) configuration into the eBPF map.
    fn load_hairpin_config(&mut self, config: &HairpinConfig) -> Result<(), DomainError>;

    /// Enable or disable NAT processing globally.
    fn set_enabled(&mut self, enabled: bool) -> Result<(), DomainError>;

    /// Return the total number of active NAT rules (DNAT + SNAT).
    fn rule_count(&self) -> Result<usize, DomainError>;
}

/// Secondary port for firewall IP set map operations.
///
/// Manages the `FW_IPSET_LPM_V4` and `FW_IPSET_LPM_V6` eBPF tries a rule
/// naming a set alias (an external list, a resolved name) is matched against.
pub trait IpSetMapPort: Send + Sync {
    /// Load the prefixes of set `set_id`, both families, hosts and networks
    /// alike, replacing what the set held.
    fn load_ipset(&mut self, set_id: u8, nets: &[IpNetwork]) -> Result<(), DomainError>;

    /// Empty set `set_id`.
    fn clear_ipset(&mut self, set_id: u8) -> Result<(), DomainError>;

    /// Return the total number of prefixes across all IP sets.
    fn ipset_entry_count(&self) -> Result<usize, DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_map_port_is_object_safe() {
        fn _check(port: &dyn NatMapPort) {
            let _ = port.rule_count();
        }
    }

    #[test]
    fn ipset_map_port_is_object_safe() {
        fn _check(port: &dyn IpSetMapPort) {
            let _ = port.ipset_entry_count();
        }
    }
}
