//! Read-modify-write on a shared map value, with the instruction's own lock.
//!
//! A shared (not per-CPU) map value is written by every CPU that sees the
//! traffic, so a load, an add and a store from two CPUs at once lose one of
//! the adds. `core`'s atomics offer no read-modify-write on this target; the
//! BPF atomic instructions do, on a 64-bit word. Off the BPF target (a host
//! build of this crate) each function is the plain operation.
//!
//! Every function takes a pointer to a live, aligned `u64` of a map value: a
//! value the verifier knows is at least eight bytes from that offset.

/// Add `value` to the word at `at`. A negative delta is its two's
/// complement.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn add(at: *mut u64, value: u64) {
    #[cfg(target_arch = "bpf")]
    // SAFETY: the caller hands a live aligned word; the instruction reads
    // and writes only that word.
    unsafe {
        core::arch::asm!(
            "lock *(u64 *)({at} + 0) += {value}",
            at = in(reg) at,
            value = in(reg) value,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        *at = (*at).wrapping_add(value);
    }
}

/// Add `value` to the word at `at` and return what it held before.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn fetch_add(at: *mut u64, value: u64) -> u64 {
    #[cfg(target_arch = "bpf")]
    {
        let mut v = value;
        // SAFETY: the caller hands a live aligned word; the instruction
        // reads and writes only that word.
        unsafe {
            core::arch::asm!(
                "{v} = atomic_fetch_add((u64 *)({at} + 0), {v})",
                at = in(reg) at,
                v = inout(reg) v,
                options(nostack),
            );
        }
        v
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        let was = *at;
        *at = was.wrapping_add(value);
        was
    }
}

/// Write `value` to the word at `at` and return what it held.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn exchange(at: *mut u64, value: u64) -> u64 {
    #[cfg(target_arch = "bpf")]
    {
        let mut v = value;
        // SAFETY: the caller hands a live aligned word; the instruction
        // reads and writes only that word.
        unsafe {
            core::arch::asm!(
                "{v} = xchg_64({at} + 0, {v})",
                at = in(reg) at,
                v = inout(reg) v,
                options(nostack),
            );
        }
        v
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        core::ptr::replace(at, value)
    }
}

/// Write `new` to the word at `at` only if it holds `expected`, and return
/// what it held: `expected` back means this call made the change, so of
/// several CPUs moving the same word out of one value exactly one wins.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn compare_exchange(at: *mut u64, expected: u64, new: u64) -> u64 {
    #[cfg(target_arch = "bpf")]
    {
        let mut was = expected;
        // SAFETY: the caller hands a live aligned word; the instruction
        // reads and writes only that word, comparing against r0.
        unsafe {
            core::arch::asm!(
                "r0 = cmpxchg_64({at} + 0, r0, {new})",
                at = in(reg) at,
                new = in(reg) new,
                inout("r0") was,
                options(nostack),
            );
        }
        was
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        let was = *at;
        if was == expected {
            *at = new;
        }
        was
    }
}

/// Set the bits of `mask` in the word at `at`.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn or(at: *mut u64, mask: u64) {
    #[cfg(target_arch = "bpf")]
    // SAFETY: the caller hands a live aligned word; the instruction reads
    // and writes only that word.
    unsafe {
        core::arch::asm!(
            "lock *(u64 *)({at} + 0) |= {mask}",
            at = in(reg) at,
            mask = in(reg) mask,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        *at |= mask;
    }
}

/// Set the bits of `mask` in the word at `at` and return what it held
/// before.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn fetch_or(at: *mut u64, mask: u64) -> u64 {
    #[cfg(target_arch = "bpf")]
    {
        let mut v = mask;
        // SAFETY: the caller hands a live aligned word; the instruction
        // reads and writes only that word.
        unsafe {
            core::arch::asm!(
                "{v} = atomic_fetch_or((u64 *)({at} + 0), {v})",
                at = in(reg) at,
                v = inout(reg) v,
                options(nostack),
            );
        }
        v
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        let was = *at;
        *at = was | mask;
        was
    }
}

/// Keep only the bits of `mask` in the word at `at`.
///
/// # Safety
/// `at` points at a live, aligned `u64` of a map value.
#[inline(always)]
pub unsafe fn and(at: *mut u64, mask: u64) {
    #[cfg(target_arch = "bpf")]
    // SAFETY: the caller hands a live aligned word; the instruction reads
    // and writes only that word.
    unsafe {
        core::arch::asm!(
            "lock *(u64 *)({at} + 0) &= {mask}",
            at = in(reg) at,
            mask = in(reg) mask,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "bpf"))]
    // SAFETY: the caller hands a live aligned word.
    unsafe {
        *at &= mask;
    }
}

/// How many runs of one program a CPU holds at once, each with its own
/// scratch slot: a run preempted by another task entering the same hook,
/// and that one preempted in turn.
pub const NEST_SLOTS: u32 = 4;

/// Take a free scratch slot from the per-CPU word at `slots`, one bit per
/// slot held, or `None` when all [`NEST_SLOTS`] are held.
///
/// A program that is not an XDP or tc one runs with migration disabled but
/// preemption allowed, so a per-CPU scratch value it fills and reads back
/// can be overwritten in between by another task entering the same hook on
/// the same CPU. Runs on one CPU need not end in the reverse order they
/// started: a run preempted by a second may finish first, and a counter of
/// live runs would then hand a third the slot the second still holds. Each
/// slot is a bit set by one atomic instruction, so a run owns exactly the
/// bit it found clear, whatever the others do.
///
/// # Safety
/// `slots` points at a live, aligned `u64` of a per-CPU map value that
/// nothing but [`claim_slot`] and [`release_slot`] writes.
#[inline(always)]
pub unsafe fn claim_slot(slots: *mut u64) -> Option<u32> {
    let mut slot = 0;
    while slot < NEST_SLOTS {
        let bit = 1_u64 << slot;
        // SAFETY: the caller hands the live aligned slot word. Setting a
        // bit another run holds leaves it as it was.
        if unsafe { fetch_or(slots, bit) } & bit == 0 {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

/// Give back a slot [`claim_slot`] handed out.
///
/// # Safety
/// As [`claim_slot`], and `slot` is one this run claimed from `slots`.
#[inline(always)]
pub unsafe fn release_slot(slots: *mut u64, slot: u32) {
    // SAFETY: as the caller states; only this run's bit is cleared.
    unsafe { and(slots, !(1_u64 << slot)) };
}

/// Run `body` with a scratch slot no other live run of the same program on
/// this CPU holds, or answer `overflow` when all [`NEST_SLOTS`] are held.
///
/// # Safety
/// As [`claim_slot`].
#[inline(always)]
pub unsafe fn nested<R>(slots: *mut u64, overflow: R, body: impl FnOnce(u32) -> R) -> R {
    // SAFETY: as the caller states.
    let Some(slot) = (unsafe { claim_slot(slots) }) else {
        return overflow;
    };
    let out = body(slot);
    // SAFETY: as above, and `slot` was claimed just now.
    unsafe { release_slot(slots, slot) };
    out
}

#[cfg(test)]
mod tests {
    use super::{NEST_SLOTS, claim_slot, compare_exchange, nested, release_slot};

    #[test]
    fn compare_exchange_moves_only_from_the_expected_value() {
        let mut word = 0_u64;
        // SAFETY: a live local word.
        assert_eq!(unsafe { compare_exchange(&raw mut word, 0, 1) }, 0);
        assert_eq!(word, 1);
        // SAFETY: as above.
        assert_eq!(unsafe { compare_exchange(&raw mut word, 0, 2) }, 1);
        assert_eq!(word, 1);
    }

    #[test]
    fn a_nested_run_takes_the_next_slot_and_gives_it_back() {
        let mut depth = 0_u64;
        let d = &raw mut depth;
        // SAFETY: a live local word, written by `nested` alone.
        let levels = unsafe {
            nested(d, None, |outer| {
                nested(d, None, |inner| Some((outer, inner)))
            })
        };
        assert_eq!(levels, Some((0, 1)));
        assert_eq!(depth, 0);
    }

    #[test]
    fn a_run_past_the_last_slot_answers_the_overflow() {
        let mut depth = (1_u64 << NEST_SLOTS) - 1;
        // SAFETY: a live local word.
        let level = unsafe { nested(&raw mut depth, u32::MAX, |level| level) };
        assert_eq!(level, u32::MAX);
        assert_eq!(depth, (1_u64 << NEST_SLOTS) - 1);
    }

    #[test]
    fn a_run_ending_out_of_order_never_hands_a_held_slot_to_the_next() {
        let mut slots = 0_u64;
        let w = &raw mut slots;
        // SAFETY: a live local word, written by these two alone.
        unsafe {
            let a = claim_slot(w);
            let b = claim_slot(w);
            assert_eq!((a, b), (Some(0), Some(1)));
            // A finishes while B, which preempted it, still runs.
            release_slot(w, 0);
            let c = claim_slot(w);
            assert_eq!(c, Some(0), "the third takes A's slot, not B's");
            release_slot(w, 1);
            release_slot(w, 0);
        }
        assert_eq!(slots, 0);
    }
}
