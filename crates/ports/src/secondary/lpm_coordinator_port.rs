use std::time::Duration;

use domain::common::error::DomainError;
use ebpf_common::firewall::{FirewallLpmEntryV4, FirewallLpmEntryV6};

/// Secondary port for coordinated access to the firewall LPM Trie maps.
///
/// Multiple subsystems (alias/`GeoIP`, `DDoS` auto-block, IPS subnet block)
/// share the same 4 LPM Trie maps. The coordinator tracks the provenance
/// of each entry so that reloading one source does not erase entries owned
/// by another.
///
/// Sources are identified by string tags:
/// - `"alias"` - `GeoIP` country-block aliases
/// - `"ddos:<CC>"` - `DDoS` auto-block for a specific country
/// - `"ips"` - IPS blacklist host routes and /24 subnet blocks
/// - `"dns"` - addresses a blocklisted domain resolved to, with
///   `inject_target: firewall`
///
/// A prefix two sources both hold stays in the trie until the last one
/// lets it go.
pub trait LpmCoordinatorPort: Send + Sync {
    /// Replace all entries for `source` with new ones.
    ///
    /// Removes only entries previously inserted under `source`, then
    /// inserts the new entries. Other sources are untouched.
    fn replace_source_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        dst_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
        dst_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError>;

    /// Add entries for `source` (additive, no removal).
    fn insert_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError>;

    /// Add entries for `source` that the datapath stops honouring `ttl` from
    /// now, whether or not the agent is still running to remove them.
    ///
    /// The caller still removes them when its own timer fires; the deadline
    /// is what ends the block when nothing is left to fire it. Where another
    /// source holds the same prefix for longer or for good, the longer hold
    /// is what the datapath keeps. The default keeps them until removed, for
    /// a coordinator whose datapath reads no clock.
    fn insert_entries_until(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
        _ttl: Duration,
    ) -> Result<(), DomainError> {
        self.insert_entries(source, src_v4, src_v6)
    }

    /// Remove specific entries previously inserted under `source`.
    fn remove_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError>;

    /// Remove ALL entries belonging to `source`.
    fn remove_all_for_source(&self, source: &str) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time check: `LpmCoordinatorPort` must be object-safe.
    #[test]
    fn lpm_coordinator_port_is_object_safe() {
        fn _check(_port: &dyn LpmCoordinatorPort) {}
    }
}
