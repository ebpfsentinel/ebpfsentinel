/// Maximum entries in the rate limit LPM Trie maps for country tiers.
pub const MAX_RL_LPM_ENTRIES: u32 = 131_072;
/// Maximum number of rate limit tier configurations.
pub const MAX_RL_TIERS: u32 = 16;

/// Value stored in rate limit LPM Trie maps.
/// Maps a CIDR prefix to a tier ID that indexes into the tier config array.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitTierValue {
    /// Tier ID (1-15, 0 reserved for default).
    pub tier_id: u8,
    pub _padding: [u8; 3],
}

/// Action: pass the packet (rate limit not exceeded).
pub const RATELIMIT_ACTION_PASS: u8 = 0;
/// Action: drop the packet (rate limit exceeded).
pub const RATELIMIT_ACTION_DROP: u8 = 1;

/// A configuration no rule names.
pub const RATELIMIT_RULE_UNNAMED: u32 = 0;
/// The default configuration, applied to a source no policy names.
pub const RATELIMIT_RULE_DEFAULT: u32 = u32::MAX;
/// Set on a country tier's configuration, the tier in the low byte.
pub const RATELIMIT_RULE_TIER: u32 = 0x8000_0000;

/// Algorithm: token bucket (default).
pub const ALGO_TOKEN_BUCKET: u8 = 0;
/// Algorithm: fixed window.
pub const ALGO_FIXED_WINDOW: u8 = 1;
/// Algorithm: sliding window (8 slots).
pub const ALGO_SLIDING_WINDOW: u8 = 2;
/// Algorithm: leaky bucket.
pub const ALGO_LEAKY_BUCKET: u8 = 3;
/// Algorithm: SYN cookie (XDP-based SYN flood mitigation).
pub const ALGO_SYNCOOKIE: u8 = 4;

// ── Rate limit metric indices ───────────────────────────────────────

/// Metric index: packets allowed through the rate limiter.
pub const RATELIMIT_METRIC_PASSED: u32 = 0;
/// Metric index: packets throttled by the rate limiter.
pub const RATELIMIT_METRIC_THROTTLED: u32 = 1;
/// Metric index: errors.
pub const RATELIMIT_METRIC_ERRORS: u32 = 2;
/// Metric index: events dropped (`RingBuf` backpressure).
pub const RATELIMIT_METRIC_EVENTS_DROPPED: u32 = 3;
/// Metric index: total packets seen (unconditional, first instruction).
pub const RATELIMIT_METRIC_TOTAL_SEEN: u32 = 4;
/// Metric index: packets whose reject reply would exceed the interface MTU.
pub const RATELIMIT_METRIC_MTU_EXCEEDED: u32 = 5;
/// Metric index: packets over the limit that a `pass` rule forwarded anyway.
///
/// Counted apart from `RATELIMIT_METRIC_THROTTLED`, which is the drops: a
/// rule configured to observe rather than enforce has to be readable as the
/// dry run it is, and folding the two together would report drops that never
/// happened.
pub const RATELIMIT_METRIC_THROTTLED_PASSED: u32 = 6;
/// Total number of rate limit metric slots (one past the last index).
pub const RATELIMIT_METRIC_COUNT: u32 = 7;

/// Number of slots in the sliding window algorithm.
pub const SLIDING_WINDOW_NUM_SLOTS: usize = 8;

/// Key for the `RATELIMIT_CONFIG` and `RATELIMIT_BUCKETS` `HashMap`s (IPv4).
///
/// Tenant-scoped: the key is `(tenant_id, src_ip)`. `tenant_id == 0` is the
/// global/floating tenant and preserves the standalone OSS behaviour (a
/// standalone agent only ever resolves tenant 0). Lookup falls back to the
/// global tenant when no tenant-specific entry exists - see the kernel
/// `lookup_config` for the `(tenant, src_ip) → (tenant, 0) → (0, src_ip) →
/// (0, 0)` fallback chain. Key `{ tenant_id: 0, src_ip: 0 }` is the global
/// default config.
/// Size: 8 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitKey {
    /// Tenant identifier (0 = global/floating, applies when no tenant entry).
    pub tenant_id: u32,
    pub src_ip: u32,
}

/// Key for the `RATELIMIT_CONFIG_V6` `HashMap` (one IPv6 source host) and for
/// the `RL_BUCKETS` bucket map, which holds both families.
///
/// Tenant-scoped: see [`RateLimitKey`] for the `tenant_id == 0` global-fallback
/// contract. The section defaults are not here: they live in the IPv4 map
/// under `{ tenant_id, src_ip: 0 }` and serve both families. In the bucket map
/// an IPv4 source is written in its IPv4-mapped form (`::ffff:a.b.c.d`, see
/// [`RateLimitKeyV6::v4_mapped`]), so each source of either family has a
/// bucket of its own under its full address.
/// Size: 20 bytes (aligned to 4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitKeyV6 {
    /// Tenant identifier (0 = global/floating, applies when no tenant entry).
    pub tenant_id: u32,
    /// The source address as four words, each read from four header bytes in
    /// network order.
    pub src_addr: [u32; 4],
}

impl RateLimitKeyV6 {
    /// The bucket key of an IPv4 source: its IPv4-mapped IPv6 address.
    #[inline]
    pub const fn v4_mapped(tenant_id: u32, src_ip: u32) -> Self {
        Self {
            tenant_id,
            src_addr: [0, 0, 0x0000_ffff, src_ip],
        }
    }
}

/// Token bucket state for a source IP.
/// Managed exclusively by the eBPF program (in-place updates).
/// Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RateLimitValue {
    /// Current token count.
    pub tokens: u64,
    /// Last refill timestamp from `bpf_ktime_get_ns()`.
    pub last_refill_ns: u64,
}

/// Per-source-IP rate limit configuration.
/// Written by userspace, read by eBPF.
/// Size: 32 bytes (aligned to 8 bytes due to u64 fields).
///
/// Field reinterpretation per algorithm:
/// - Token Bucket: `ns_per_token = 1e9/rate`, `burst = max_tokens`
/// - Fixed Window: `ns_per_token = rate (pps limit)`, `burst = 0`
/// - Sliding Window: `ns_per_token = max_packets/window`, `burst = 0`
/// - Leaky Bucket: `ns_per_token = drain_rate/s`, `burst = capacity`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Token Bucket: nanoseconds per token = 1_000_000_000 / rate. 0 = disabled.
    /// Fixed/Sliding Window: max packets per window.
    /// Leaky Bucket: drain rate (packets/second).
    pub ns_per_token: u64,
    /// Token Bucket: maximum tokens (bucket size).
    /// Leaky Bucket: capacity.
    /// Fixed/Sliding Window: unused (0).
    pub burst: u64,
    /// Action when rate exceeded: `RATELIMIT_ACTION_DROP` or `RATELIMIT_ACTION_PASS`.
    pub action: u8,
    /// Algorithm selector: `ALGO_TOKEN_BUCKET`, `ALGO_FIXED_WINDOW`, etc.
    pub algorithm: u8,
    pub _padding: [u8; 2],
    /// Interface group bitmask (0 = floating/all interfaces).
    /// Bits 0-30: group membership, bit 31: invert flag.
    pub group_mask: u32,
    /// Tenant ID (0 = floating rule, applies to all tenants).
    pub tenant_id: u32,
    /// The rule an event of this configuration names, copied into
    /// `PacketEvent::rule_id`: a policy's position in the loaded list plus
    /// one, `RATELIMIT_RULE_TIER` with the tier for a country tier,
    /// `RATELIMIT_RULE_DEFAULT` for the default, `RATELIMIT_RULE_UNNAMED`
    /// where nothing names it.
    pub rule: u32,
}

/// Fixed window bucket state. Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FixedWindowValue {
    /// Number of packets in the current window.
    pub pkt_count: u64,
    /// Timestamp (ns) when the current window started.
    pub window_start: u64,
}

/// Sliding window bucket state (8 slots). Size: 56 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SlidingWindowValue {
    /// Per-slot packet counts.
    pub slots: [u32; SLIDING_WINDOW_NUM_SLOTS],
    /// Index of the current active slot (0..7).
    pub current_slot: u32,
    pub _pad: u32,
    /// Timestamp (ns) when the current slot started.
    pub slot_start_ns: u64,
    /// Cached total across all slots.
    pub window_total: u64,
}

/// Leaky bucket state. Size: 16 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LeakyBucketValue {
    /// Current water level (number of queued packets).
    pub level: u64,
    /// Timestamp (ns) of last drain update.
    pub last_update_ns: u64,
}

/// Bucket map capacity the object is declared with (single consolidated map
/// replacing 4 per-algorithm maps). The loader re-sizes it from
/// `ratelimit.max_buckets` at every agent start; the map is per CPU, so each
/// slot is paid once per online CPU.
pub const MAX_RL_BUCKET_ENTRIES: u32 = 65_536;

/// Consolidated bucket union for all rate-limit algorithms.
///
/// Stores the discriminant (`algorithm`) and a data region large enough
/// for the biggest variant (`SlidingWindowValue`, 56 bytes). The eBPF
/// program casts `data` to the correct typed pointer based on `algorithm`.
///
/// Size: 64 bytes (aligned to 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RateLimitBucketUnion {
    /// Algorithm discriminant: `ALGO_TOKEN_BUCKET`, `ALGO_FIXED_WINDOW`, etc.
    pub algorithm: u8,
    pub _pad: [u8; 7],
    /// Raw data region - reinterpreted as the correct value type.
    /// Use [`Self::as_token_bucket`], [`Self::as_fixed_window`], etc.
    pub data: [u64; 7],
}

impl RateLimitBucketUnion {
    /// Create a new union bucket for token bucket algorithm.
    pub const fn new_token_bucket(val: &RateLimitValue) -> Self {
        let mut data = [0u64; 7];
        data[0] = val.tokens;
        data[1] = val.last_refill_ns;
        Self {
            algorithm: ALGO_TOKEN_BUCKET,
            _pad: [0; 7],
            data,
        }
    }

    /// Create a new union bucket for fixed window algorithm.
    pub const fn new_fixed_window(val: &FixedWindowValue) -> Self {
        let mut data = [0u64; 7];
        data[0] = val.pkt_count;
        data[1] = val.window_start;
        Self {
            algorithm: ALGO_FIXED_WINDOW,
            _pad: [0; 7],
            data,
        }
    }

    /// Create a new union bucket for leaky bucket algorithm.
    pub const fn new_leaky_bucket(val: &LeakyBucketValue) -> Self {
        let mut data = [0u64; 7];
        data[0] = val.level;
        data[1] = val.last_update_ns;
        Self {
            algorithm: ALGO_LEAKY_BUCKET,
            _pad: [0; 7],
            data,
        }
    }
}

/// Per-tenant aggregate rate limit bucket (future use).
///
/// When populated via a `TENANT_RATE_LIMIT` eBPF `HashMap<u32, TenantRateLimitBucket>`,
/// this provides aggregate bandwidth limiting per tenant (e.g., tenant A <= X Gbps).
/// The key is the `tenant_id` (u32).
///
/// **Note**: This struct is defined for forward compatibility. Aggregate per-tenant
/// rate limiting in eBPF requires a separate `TENANT_RATE_LIMIT` map and verifier-friendly
/// logic, which is planned as a future enhancement. Currently, per-tenant rate limiting
/// is achieved through rule-level `tenant_id` matching (each `RateLimitConfig` has a
/// `tenant_id` field, so rules for tenant A only apply to tenant A's traffic).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TenantRateLimitBucket {
    /// Current token count (bytes).
    pub tokens: u64,
    /// Last refill timestamp from `bpf_ktime_get_ns()`.
    pub last_refill_ns: u64,
    /// Maximum sustained rate in bytes per second.
    pub rate_bytes_per_sec: u64,
    /// Maximum burst size in bytes.
    pub burst_bytes: u64,
}

// SAFETY: All types are #[repr(C)], Copy, 'static, and contain only primitive types
// with explicit padding. Safe for zero-copy eBPF map operations via aya.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for TenantRateLimitBucket {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitTierValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitKey {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitKeyV6 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitConfig {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FixedWindowValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SlidingWindowValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LeakyBucketValue {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for RateLimitBucketUnion {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn tenant_rate_limit_bucket_size() {
        assert_eq!(mem::size_of::<TenantRateLimitBucket>(), 32);
    }

    #[test]
    fn tenant_rate_limit_bucket_alignment() {
        assert_eq!(mem::align_of::<TenantRateLimitBucket>(), 8);
    }

    #[test]
    fn tenant_rate_limit_bucket_field_offsets() {
        assert_eq!(mem::offset_of!(TenantRateLimitBucket, tokens), 0);
        assert_eq!(mem::offset_of!(TenantRateLimitBucket, last_refill_ns), 8);
        assert_eq!(
            mem::offset_of!(TenantRateLimitBucket, rate_bytes_per_sec),
            16
        );
        assert_eq!(mem::offset_of!(TenantRateLimitBucket, burst_bytes), 24);
    }

    #[test]
    fn ratelimit_tier_value_size() {
        assert_eq!(mem::size_of::<RateLimitTierValue>(), 4);
    }

    #[test]
    fn ratelimit_key_size() {
        assert_eq!(mem::size_of::<RateLimitKey>(), 8);
    }

    #[test]
    fn ratelimit_value_size() {
        assert_eq!(mem::size_of::<RateLimitValue>(), 16);
    }

    #[test]
    fn ratelimit_config_size() {
        assert_eq!(mem::size_of::<RateLimitConfig>(), 32);
    }

    #[test]
    fn ratelimit_config_alignment() {
        assert_eq!(mem::align_of::<RateLimitConfig>(), 8);
    }

    #[test]
    fn action_constants() {
        assert_eq!(RATELIMIT_ACTION_PASS, 0);
        assert_eq!(RATELIMIT_ACTION_DROP, 1);
    }

    #[test]
    fn algorithm_constants() {
        assert_eq!(ALGO_TOKEN_BUCKET, 0);
        assert_eq!(ALGO_FIXED_WINDOW, 1);
        assert_eq!(ALGO_SLIDING_WINDOW, 2);
        assert_eq!(ALGO_LEAKY_BUCKET, 3);
    }

    #[test]
    fn ratelimit_key_v6_size() {
        assert_eq!(mem::size_of::<RateLimitKeyV6>(), 20);
    }

    #[test]
    fn an_ipv4_bucket_key_is_the_mapped_address() {
        let key = RateLimitKeyV6::v4_mapped(4, 0x0A00_0003);
        assert_eq!(key.tenant_id, 4);
        assert_eq!(key.src_addr, [0, 0, 0x0000_ffff, 0x0A00_0003]);
        assert_ne!(
            key,
            RateLimitKeyV6 {
                tenant_id: 4,
                src_addr: [0, 0, 0, 0x0A00_0003],
            }
        );
    }

    #[test]
    fn ratelimit_key_v6_alignment() {
        assert_eq!(mem::align_of::<RateLimitKeyV6>(), 4);
    }

    #[test]
    fn ratelimit_key_field_offsets() {
        assert_eq!(mem::offset_of!(RateLimitKey, tenant_id), 0);
        assert_eq!(mem::offset_of!(RateLimitKey, src_ip), 4);
        assert_eq!(mem::offset_of!(RateLimitKeyV6, tenant_id), 0);
        assert_eq!(mem::offset_of!(RateLimitKeyV6, src_addr), 4);
    }

    #[test]
    fn ratelimit_value_field_offsets() {
        assert_eq!(mem::offset_of!(RateLimitValue, tokens), 0);
        assert_eq!(mem::offset_of!(RateLimitValue, last_refill_ns), 8);
    }

    #[test]
    fn ratelimit_config_field_offsets() {
        assert_eq!(mem::offset_of!(RateLimitConfig, ns_per_token), 0);
        assert_eq!(mem::offset_of!(RateLimitConfig, burst), 8);
        assert_eq!(mem::offset_of!(RateLimitConfig, action), 16);
        assert_eq!(mem::offset_of!(RateLimitConfig, algorithm), 17);
        assert_eq!(mem::offset_of!(RateLimitConfig, group_mask), 20);
        assert_eq!(mem::offset_of!(RateLimitConfig, tenant_id), 24);
        assert_eq!(mem::offset_of!(RateLimitConfig, rule), 28);
    }

    #[test]
    fn fixed_window_value_size() {
        assert_eq!(mem::size_of::<FixedWindowValue>(), 16);
    }

    #[test]
    fn fixed_window_value_alignment() {
        assert_eq!(mem::align_of::<FixedWindowValue>(), 8);
    }

    #[test]
    fn fixed_window_value_field_offsets() {
        assert_eq!(mem::offset_of!(FixedWindowValue, pkt_count), 0);
        assert_eq!(mem::offset_of!(FixedWindowValue, window_start), 8);
    }

    #[test]
    fn sliding_window_value_size() {
        assert_eq!(mem::size_of::<SlidingWindowValue>(), 56);
    }

    #[test]
    fn sliding_window_value_alignment() {
        assert_eq!(mem::align_of::<SlidingWindowValue>(), 8);
    }

    #[test]
    fn sliding_window_value_field_offsets() {
        assert_eq!(mem::offset_of!(SlidingWindowValue, slots), 0);
        assert_eq!(mem::offset_of!(SlidingWindowValue, current_slot), 32);
        assert_eq!(mem::offset_of!(SlidingWindowValue, _pad), 36);
        assert_eq!(mem::offset_of!(SlidingWindowValue, slot_start_ns), 40);
        assert_eq!(mem::offset_of!(SlidingWindowValue, window_total), 48);
    }

    #[test]
    fn leaky_bucket_value_size() {
        assert_eq!(mem::size_of::<LeakyBucketValue>(), 16);
    }

    #[test]
    fn leaky_bucket_value_alignment() {
        assert_eq!(mem::align_of::<LeakyBucketValue>(), 8);
    }

    #[test]
    fn leaky_bucket_value_field_offsets() {
        assert_eq!(mem::offset_of!(LeakyBucketValue, level), 0);
        assert_eq!(mem::offset_of!(LeakyBucketValue, last_update_ns), 8);
    }

    #[test]
    fn bucket_union_size() {
        assert_eq!(mem::size_of::<RateLimitBucketUnion>(), 64);
    }

    #[test]
    fn bucket_union_alignment() {
        assert_eq!(mem::align_of::<RateLimitBucketUnion>(), 8);
    }

    #[test]
    fn bucket_union_field_offsets() {
        assert_eq!(mem::offset_of!(RateLimitBucketUnion, algorithm), 0);
        assert_eq!(mem::offset_of!(RateLimitBucketUnion, _pad), 1);
        assert_eq!(mem::offset_of!(RateLimitBucketUnion, data), 8);
    }

    #[test]
    fn bucket_union_data_fits_all_variants() {
        // data region (56 bytes) must fit the largest variant
        let data_size = mem::size_of::<[u64; 7]>();
        assert!(data_size >= mem::size_of::<RateLimitValue>());
        assert!(data_size >= mem::size_of::<FixedWindowValue>());
        assert!(data_size >= mem::size_of::<SlidingWindowValue>());
        assert!(data_size >= mem::size_of::<LeakyBucketValue>());
    }

    #[test]
    fn bucket_union_data_alignment_compatible() {
        // data starts at offset 8, which must be compatible with all variant alignments
        let data_offset = mem::offset_of!(RateLimitBucketUnion, data);
        assert_eq!(data_offset % mem::align_of::<RateLimitValue>(), 0);
        assert_eq!(data_offset % mem::align_of::<FixedWindowValue>(), 0);
        assert_eq!(data_offset % mem::align_of::<SlidingWindowValue>(), 0);
        assert_eq!(data_offset % mem::align_of::<LeakyBucketValue>(), 0);
    }

    #[test]
    fn bucket_union_constructors() {
        let tb = RateLimitBucketUnion::new_token_bucket(&RateLimitValue {
            tokens: 42,
            last_refill_ns: 100,
        });
        assert_eq!(tb.algorithm, ALGO_TOKEN_BUCKET);
        assert_eq!(tb.data[0], 42);
        assert_eq!(tb.data[1], 100);

        let fw = RateLimitBucketUnion::new_fixed_window(&FixedWindowValue {
            pkt_count: 10,
            window_start: 200,
        });
        assert_eq!(fw.algorithm, ALGO_FIXED_WINDOW);
        assert_eq!(fw.data[0], 10);
        assert_eq!(fw.data[1], 200);

        let lb = RateLimitBucketUnion::new_leaky_bucket(&LeakyBucketValue {
            level: 5,
            last_update_ns: 300,
        });
        assert_eq!(lb.algorithm, ALGO_LEAKY_BUCKET);
        assert_eq!(lb.data[0], 5);
        assert_eq!(lb.data[1], 300);
    }

    #[test]
    fn backward_compatible_default_config() {
        // A config with algorithm=0 and _padding=[0;6] should behave identically
        // to the old layout with _padding=[0;7], since ALGO_TOKEN_BUCKET == 0.
        let config = RateLimitConfig {
            ns_per_token: 1_000_000,
            burst: 2000,
            action: RATELIMIT_ACTION_DROP,
            algorithm: ALGO_TOKEN_BUCKET,
            _padding: [0; 2],
            group_mask: 0,
            tenant_id: 0,
            rule: 0,
        };
        assert_eq!(config.algorithm, 0);
    }
}
