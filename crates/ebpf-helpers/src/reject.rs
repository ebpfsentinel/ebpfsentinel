//! The per-source throttle on forged refusals.
//!
//! Every program that answers a refusal with a packet of its own (the XDP
//! reject path's TCP RST and ICMP unreachable, the classifier's RST pair on a
//! request refused before the server) spends a token from one bucket per
//! source address. A spoofed-source flood hitting a refusal would otherwise
//! make the host reflect a reply to every forged source at line rate; past
//! the bucket the refusal still holds and only the answer is withheld.
//!
//! The table is `REJECT_RATELIMIT`, declared by each program with the type
//! below and shared through the pin path, so the programs draw on the same
//! buckets: one definition here keeps their layouts from drifting apart.

use aya_ebpf::{btf_maps::LruHashMap, helpers::bpf_ktime_get_boot_ns};

/// Token bucket state, keyed by the (folded) source address.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RejectBucket {
    /// Tokens remaining; one is spent per forged reply.
    pub tokens: u32,
    pub _pad: u32,
    /// Boot-time (ns) of the last refill.
    pub last_refill_ns: u64,
}

/// Max reply burst held per source.
pub const REJECT_RL_BURST: u32 = 20;
/// Refill cadence: one token per 50 ms, a 20 reply/s sustained ceiling.
pub const REJECT_RL_REFILL_NS: u64 = 50_000_000;
/// Entries of `REJECT_RATELIMIT` as declared; the agent sizes the table at
/// load time.
pub const REJECT_RATELIMIT_ENTRIES: usize = 65_536;

/// The bucket key of a source address in the event layout: an IPv4 address
/// in the first word, the three others zero, or an IPv6 address as four
/// words, folded so both families share one key space.
#[inline(always)]
#[must_use]
pub fn reject_key(src_addr: &[u32; 4]) -> u32 {
    src_addr[0] ^ src_addr[1] ^ src_addr[2] ^ src_addr[3]
}

/// Returns `true` if a reply may be forged for `src_key`, consuming a token.
/// Returns `false` once the source's bucket is empty.
///
/// A trace reads the bucket as the next live packet would find it and takes
/// nothing from it.
#[inline(always)]
pub fn reject_allowed<const N: usize>(
    map: &LruHashMap<u32, RejectBucket, N>,
    src_key: u32,
    traced: bool,
) -> bool {
    // SAFETY: a helper with no argument and no side effect.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if let Some(bucket) = map.get_ptr_mut(&src_key) {
        // SAFETY: the pointer is the map's value for this key; a racing
        // update on another CPU costs at most a token, as in any LRU bucket.
        unsafe {
            let elapsed = now.saturating_sub((*bucket).last_refill_ns);
            if traced {
                return (*bucket).tokens > 0 || elapsed >= REJECT_RL_REFILL_NS;
            }
            let refill = (elapsed / REJECT_RL_REFILL_NS) as u32;
            if refill > 0 {
                (*bucket).tokens = (*bucket).tokens.saturating_add(refill).min(REJECT_RL_BURST);
                (*bucket).last_refill_ns = now;
            }
            if (*bucket).tokens > 0 {
                (*bucket).tokens -= 1;
                return true;
            }
        }
        return false;
    }
    if traced {
        return true;
    }
    // First reply seen for this source: seed a full bucket minus this token.
    let bucket = RejectBucket {
        tokens: REJECT_RL_BURST - 1,
        _pad: 0,
        last_refill_ns: now,
    };
    let _ = map.insert(&src_key, &bucket, 0);
    true
}
