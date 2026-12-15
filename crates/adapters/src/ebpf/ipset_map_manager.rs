use crate::ebpf::map_store::MapStore;
use aya::maps::MapData;
use aya::maps::lpm_trie::{Key, LpmTrie};
use domain::common::error::DomainError;
use domain::firewall::entity::IpNetwork;
use ebpf_common::firewall::{IPSET_ID_BITS, ipset_key_v4, ipset_key_v6};
use ports::secondary::nat_map_port::IpSetMapPort;
use tracing::info;

/// Manages the tries a rule naming a set alias is matched against.
///
/// - `FW_IPSET_LPM_V4`: `LpmTrie<[u8; 6], u8>`, set id then IPv4 prefix
/// - `FW_IPSET_LPM_V6`: `LpmTrie<[u8; 18], u8>`, set id then IPv6 prefix
///
/// A key's prefix length counts the set id, so every entry and every lookup
/// match the set id in full and a prefix of one set never answers for another.
pub struct IpSetMapManager {
    v4: LpmTrie<MapData, [u8; 6], u8>,
    v6: LpmTrie<MapData, [u8; 18], u8>,
    cached_count: usize,
}

impl IpSetMapManager {
    /// Create a new `IpSetMapManager` by taking ownership of the set tries.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let mut take = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))
        };
        let v4 = LpmTrie::try_from(take("FW_IPSET_LPM_V4")?)?;
        let v6 = LpmTrie::try_from(take("FW_IPSET_LPM_V6")?)?;
        info!("IP set tries acquired (FW_IPSET_LPM_V4, FW_IPSET_LPM_V6)");
        Ok(Self {
            v4,
            v6,
            cached_count: 0,
        })
    }

    fn count(&self) -> usize {
        self.v4.keys().filter_map(Result::ok).count()
            + self.v6.keys().filter_map(Result::ok).count()
    }
}

/// The trie key of `net` in set `set_id`, either family.
enum SetKey {
    V4(Key<[u8; 6]>),
    V6(Key<[u8; 18]>),
}

fn set_key(set_id: u8, net: &IpNetwork) -> SetKey {
    match *net {
        IpNetwork::V4 { addr, prefix_len } => SetKey::V4(Key::new(
            IPSET_ID_BITS + u32::from(prefix_len),
            ipset_key_v4(set_id, addr.to_be_bytes()),
        )),
        IpNetwork::V6 { addr, prefix_len } => SetKey::V6(Key::new(
            IPSET_ID_BITS + u32::from(prefix_len),
            ipset_key_v6(set_id, addr),
        )),
    }
}

impl IpSetMapPort for IpSetMapManager {
    fn load_ipset(&mut self, set_id: u8, nets: &[IpNetwork]) -> Result<(), DomainError> {
        self.clear_ipset(set_id)?;
        for net in nets {
            let inserted = match set_key(set_id, net) {
                SetKey::V4(key) => self.v4.insert(&key, &1, 0),
                SetKey::V6(key) => self.v6.insert(&key, &1, 0),
            };
            inserted.map_err(|e| {
                DomainError::EngineError(format!("ip set {set_id} insert of {net:?} failed: {e}"))
            })?;
        }
        self.cached_count = self.count();
        info!(set_id, count = nets.len(), "IP set loaded");
        Ok(())
    }

    fn clear_ipset(&mut self, set_id: u8) -> Result<(), DomainError> {
        let v4: Vec<Key<[u8; 6]>> = self
            .v4
            .keys()
            .filter_map(Result::ok)
            .filter(|k| k.data()[1] == set_id)
            .collect();
        for key in &v4 {
            let _ = self.v4.remove(key);
        }
        let v6: Vec<Key<[u8; 18]>> = self
            .v6
            .keys()
            .filter_map(Result::ok)
            .filter(|k| k.data()[1] == set_id)
            .collect();
        for key in &v6 {
            let _ = self.v6.remove(key);
        }
        self.cached_count = self.count();
        Ok(())
    }

    fn ipset_entry_count(&self) -> Result<usize, DomainError> {
        Ok(self.cached_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_counts_the_set_id_in_its_prefix() {
        let net = IpNetwork::V4 {
            addr: 0x0A00_0000,
            prefix_len: 8,
        };
        let SetKey::V4(key) = set_key(5, &net) else {
            panic!("an IPv4 network gives an IPv4 key");
        };
        assert_eq!(key.prefix_len(), 24);
        assert_eq!(key.data(), [0, 5, 10, 0, 0, 0]);
    }

    #[test]
    fn an_ipv6_network_keys_the_ipv6_trie() {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        let net = IpNetwork::V6 {
            addr,
            prefix_len: 32,
        };
        let SetKey::V6(key) = set_key(9, &net) else {
            panic!("an IPv6 network gives an IPv6 key");
        };
        assert_eq!(key.prefix_len(), 48);
        assert_eq!(key.data()[..4], [0, 9, 0x20, 0x01]);
    }
}
