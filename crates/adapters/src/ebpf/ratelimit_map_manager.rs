use crate::ebpf::map_store::MapStore;
use aya::maps::{HashMap, MapData};
use domain::common::error::DomainError;
use domain::ratelimit::entity::{RateLimitMapKey, RateLimitPolicy, ratelimit_rule};
use ebpf_common::ratelimit::{
    ALGO_TOKEN_BUCKET, RATELIMIT_RULE_DEFAULT, RateLimitConfig, RateLimitKey, RateLimitKeyV6,
};
use ports::secondary::ratelimit_map_port::RateLimitMapPort;
use tracing::info;

/// Manages the `RATELIMIT_CONFIG` and `RATELIMIT_CONFIG_V6` eBPF `HashMap`s.
///
/// Provides typed wrappers around the raw eBPF maps for loading and
/// clearing rate limit configurations: an IPv4 source is keyed in the first,
/// an IPv6 source by its full address in the second. The section defaults
/// live in the IPv4 map under source 0 and serve both families. The bucket
/// map (`RL_BUCKETS`, both families) is written by the datapath alone;
/// userspace only pushes config.
pub struct RateLimitMapManager {
    config_map: HashMap<MapData, RateLimitKey, RateLimitConfig>,
    config_map_v6: HashMap<MapData, RateLimitKeyV6, RateLimitConfig>,
}

impl RateLimitMapManager {
    /// Create a new `RateLimitMapManager` by taking ownership of the
    /// `RATELIMIT_CONFIG` map from the loaded eBPF program.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let map = ebpf
            .take_map("RATELIMIT_CONFIG")
            .ok_or_else(|| anyhow::anyhow!("map 'RATELIMIT_CONFIG' not found in eBPF object"))?;
        let config_map = HashMap::try_from(map)?;
        let map_v6 = ebpf
            .take_map("RATELIMIT_CONFIG_V6")
            .ok_or_else(|| anyhow::anyhow!("map 'RATELIMIT_CONFIG_V6' not found in eBPF object"))?;
        let config_map_v6 = HashMap::try_from(map_v6)?;
        info!("RATELIMIT_CONFIG and RATELIMIT_CONFIG_V6 maps acquired");
        Ok(Self {
            config_map,
            config_map_v6,
        })
    }

    /// Load rate limit policies into the eBPF config map.
    ///
    /// Clears any existing entries, then inserts per-IP configs and
    /// a default config at key `{src_ip: 0}` using the provided defaults.
    pub fn load_policies(
        &mut self,
        policies: &[RateLimitPolicy],
        default_rate: u64,
        default_burst: u64,
        default_algorithm: u8,
    ) -> Result<(), anyhow::Error> {
        self.clear_config()?;

        // Insert per-policy entries
        for (position, policy) in policies.iter().enumerate() {
            if !policy.enabled {
                continue;
            }
            let mut config = policy.to_ebpf_config();
            config.rule = ratelimit_rule(position);
            match policy.to_ebpf_key() {
                RateLimitMapKey::V4(key) => self
                    .config_map
                    .insert(&key, &config, 0)
                    .map_err(|e| anyhow::anyhow!("RATELIMIT_CONFIG insert failed: {e}"))?,
                RateLimitMapKey::V6(key) => self
                    .config_map_v6
                    .insert(&key, &config, 0)
                    .map_err(|e| anyhow::anyhow!("RATELIMIT_CONFIG_V6 insert failed: {e}"))?,
            }
        }

        // Insert default config at key 0 (applies to unmatched source IPs)
        if default_rate > 0 {
            let default_key = RateLimitKey {
                tenant_id: 0,
                src_ip: 0,
            };
            let default_config =
                build_default_config(default_rate, default_burst, default_algorithm);
            self.config_map
                .insert(&default_key, &default_config, 0)
                .map_err(|e| anyhow::anyhow!("RATELIMIT_CONFIG default insert failed: {e}"))?;
        }

        info!(
            policy_count = policies.len(),
            default_rate = default_rate,
            default_burst = default_burst,
            default_algorithm = default_algorithm,
            "ratelimit policies loaded into eBPF map"
        );
        Ok(())
    }

    /// Remove all entries from both config maps.
    pub fn clear_config(&mut self) -> Result<(), anyhow::Error> {
        let keys: Vec<RateLimitKey> = self.config_map.keys().filter_map(Result::ok).collect();
        for key in &keys {
            self.config_map
                .remove(key)
                .map_err(|e| anyhow::anyhow!("RATELIMIT_CONFIG clear failed: {e}"))?;
        }
        let keys_v6: Vec<RateLimitKeyV6> =
            self.config_map_v6.keys().filter_map(Result::ok).collect();
        for key in &keys_v6 {
            self.config_map_v6
                .remove(key)
                .map_err(|e| anyhow::anyhow!("RATELIMIT_CONFIG_V6 clear failed: {e}"))?;
        }
        Ok(())
    }

    /// Return the number of config entries across both maps.
    pub fn config_count(&self) -> usize {
        self.config_map.keys().filter_map(Result::ok).count()
            + self.config_map_v6.keys().filter_map(Result::ok).count()
    }
}

impl RateLimitMapPort for RateLimitMapManager {
    fn load_policies(
        &mut self,
        policies: &[RateLimitPolicy],
        default_rate: u64,
        default_burst: u64,
        default_algorithm: u8,
    ) -> Result<(), DomainError> {
        self.load_policies(policies, default_rate, default_burst, default_algorithm)
            .map_err(|e| DomainError::EngineError(format!("ratelimit map load failed: {e}")))
    }

    fn upsert_tenant_config(
        &mut self,
        key: RateLimitKey,
        config: RateLimitConfig,
    ) -> Result<(), DomainError> {
        self.config_map.insert(&key, &config, 0).map_err(|e| {
            DomainError::EngineError(format!("RATELIMIT_CONFIG tenant upsert failed: {e}"))
        })?;
        Ok(())
    }

    fn remove_tenant_config(&mut self, key: RateLimitKey) -> Result<(), DomainError> {
        match self.config_map.remove(&key) {
            // Success, or an absent key, are both no-ops. The kernel returns
            // ENOENT (surfaced as a SyscallError) for a missing key.
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(aya::maps::MapError::SyscallError(ref e))
                if e.io_error.raw_os_error() == Some(libc::ENOENT) =>
            {
                Ok(())
            }
            Err(e) => Err(DomainError::EngineError(format!(
                "RATELIMIT_CONFIG tenant remove failed: {e}"
            ))),
        }
    }

    fn clear_config(&mut self) -> Result<(), DomainError> {
        self.clear_config()
            .map_err(|e| DomainError::EngineError(format!("ratelimit map clear failed: {e}")))
    }

    fn config_count(&self) -> Result<usize, DomainError> {
        Ok(self.config_count())
    }
}

/// Build a default `RateLimitConfig` based on algorithm type.
fn build_default_config(rate: u64, burst: u64, algorithm: u8) -> RateLimitConfig {
    match algorithm {
        ebpf_common::ratelimit::ALGO_FIXED_WINDOW | ebpf_common::ratelimit::ALGO_SLIDING_WINDOW => {
            RateLimitConfig {
                ns_per_token: rate,
                burst: 0,
                action: ebpf_common::ratelimit::RATELIMIT_ACTION_DROP,
                algorithm,
                _padding: [0; 2],
                group_mask: 0,
                tenant_id: 0,
                rule: RATELIMIT_RULE_DEFAULT,
            }
        }
        ebpf_common::ratelimit::ALGO_LEAKY_BUCKET => RateLimitConfig {
            ns_per_token: rate,
            burst,
            action: ebpf_common::ratelimit::RATELIMIT_ACTION_DROP,
            algorithm,
            _padding: [0; 2],
            group_mask: 0,
            tenant_id: 0,
            rule: RATELIMIT_RULE_DEFAULT,
        },
        _ => {
            // ALGO_TOKEN_BUCKET or unknown → token bucket
            RateLimitConfig {
                ns_per_token: 1_000_000_000 / rate,
                burst,
                action: ebpf_common::ratelimit::RATELIMIT_ACTION_DROP,
                algorithm: ALGO_TOKEN_BUCKET,
                _padding: [0; 2],
                group_mask: 0,
                tenant_id: 0,
                rule: RATELIMIT_RULE_DEFAULT,
            }
        }
    }
}
