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
