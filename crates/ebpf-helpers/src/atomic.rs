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

/// Run `body` with the level of this run among the runs of the same program
/// on this CPU, or answer `overflow` past [`NEST_SLOTS`].
///
/// A program that is not an XDP or tc one runs with migration disabled but
/// preemption allowed, so a per-CPU scratch value it fills and reads back
/// can be overwritten in between by another task entering the same hook on
/// the same CPU. The level, taken from the per-CPU word at `depth` by one
/// atomic instruction and given back the same way, picks a slot no other
/// live run holds.
///
/// # Safety
/// `depth` points at a live, aligned `u64` of a per-CPU map value that
/// nothing but this function writes.
#[inline(always)]
pub unsafe fn nested<R>(depth: *mut u64, overflow: R, body: impl FnOnce(u32) -> R) -> R {
    // SAFETY: the caller hands the live aligned depth word.
    let level = unsafe { fetch_add(depth, 1) };
    let out = if level < u64::from(NEST_SLOTS) {
        body(level as u32)
    } else {
        overflow
    };
    // SAFETY: as above; adding the two's complement of one gives it back.
    unsafe { add(depth, u64::MAX) };
    out
}

#[cfg(test)]
mod tests {
    use super::{NEST_SLOTS, compare_exchange, nested};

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
        let mut depth = u64::from(NEST_SLOTS);
        // SAFETY: a live local word.
        let level = unsafe { nested(&raw mut depth, u32::MAX, |level| level) };
        assert_eq!(level, u32::MAX);
        assert_eq!(depth, u64::from(NEST_SLOTS));
    }
}
