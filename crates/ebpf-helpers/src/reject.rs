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
//!
//! A flood from many forged sources spends one token from each of their
//! buckets and is answered in full, so the XDP reject path also draws on one
//! budget for the whole host, `REJECT_GLOBAL`: past it no source is answered
//! until the next window opens.

use aya_ebpf::{
    btf_maps::{Array, LruHashMap},
    helpers::bpf_ktime_get_boot_ns,
};

use core::ptr::read_volatile;

use crate::atomic::{exchange, fetch_add};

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
            let refill = elapsed / REJECT_RL_REFILL_NS;
            if refill > 0 {
                let filled = u64::from((*bucket).tokens).saturating_add(refill);
                if filled >= u64::from(REJECT_RL_BURST) {
                    // A full bucket holds no credit towards the next token.
                    (*bucket).tokens = REJECT_RL_BURST;
                    (*bucket).last_refill_ns = now;
                } else {
                    // Below the burst, `filled` fits the token count. The part
                    // of an interval already elapsed is kept, not dropped.
                    (*bucket).tokens = filled as u32;
                    (*bucket).last_refill_ns = (*bucket)
                        .last_refill_ns
                        .wrapping_add(refill.wrapping_mul(REJECT_RL_REFILL_NS));
                }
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

/// The host-wide reply budget: the window it counts in and the replies
/// forged since it opened. One entry, shared by every CPU, written only
/// through the atomics.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RejectGlobal {
    /// Boot-time (ns) the current window opened.
    pub window_start_ns: u64,
    /// Replies asked for in the current window, granted or not.
    pub sent: u64,
}

/// Length of one window of the host-wide budget.
pub const REJECT_GLOBAL_WINDOW_NS: u64 = 100_000_000;
/// Replies forged per window across every source: 2000 a second. A host
/// refusing more than that is being used to reflect, not answering clients.
pub const REJECT_GLOBAL_PER_WINDOW: u64 = 200;

/// Returns `true` if the host-wide budget allows one more forged reply,
/// counting it. Returns `false` once the window's replies are spent.
///
/// The first CPU to see a window past its end opens the next one; a CPU
/// racing it counts its reply against whichever window it reads, which can
/// misplace a reply or two around the boundary and never lets a window run
/// unbounded. Once the window is spent a packet only reads the entry. A
/// trace reads the budget as the next live packet would find
/// it and spends nothing.
#[inline(always)]
pub fn reject_global_allowed(map: &Array<RejectGlobal, 1>, traced: bool) -> bool {
    let Some(budget) = map.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: a helper with no argument and no side effect.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    // SAFETY: `budget` is the only entry of a one-entry array, live for the
    // whole run; both words are aligned `u64`s of the map value, and every
    // write to them goes through the atomics.
    unsafe {
        let start = (*budget).window_start_ns;
        let window_over = now.saturating_sub(start) >= REJECT_GLOBAL_WINDOW_NS;
        let open =
            window_over || read_volatile(&raw const (*budget).sent) < REJECT_GLOBAL_PER_WINDOW;
        // A spent window refuses on a read: a flood past the budget writes
        // nothing to the entry every CPU shares.
        if traced || !open {
            return open;
        }
        // The first CPU to move the window on starts the new one's count.
        if window_over && exchange(&raw mut (*budget).window_start_ns, now) == start {
            let _ = exchange(&raw mut (*budget).sent, 0);
        }
        fetch_add(&raw mut (*budget).sent, 1) < REJECT_GLOBAL_PER_WINDOW
    }
}
