//! The executable a task is judged by, and the one call that changes it
//! without an exec.
//!
//! Every decision that names a program reads `task->mm->exe_file`: the
//! network list, the host refusals, the write refusals and the workload
//! lineage. Exec is not the only writer of that field. `prctl(PR_SET_MM,
//! PR_SET_MM_EXE_FILE, fd)` and `prctl(PR_SET_MM, PR_SET_MM_MAP, ..)` with an
//! `exe_fd` point it at any executable file the caller can open, once the old
//! one is no longer mapped, which takes one `munmap` from code copied into
//! anonymous memory. The first needs `CAP_SYS_RESOURCE`; the second needs
//! `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` in the caller's own user
//! namespace, which an unprivileged user gets by creating one. A task that
//! did so would be judged as the program it named, digest included, since
//! the digest is the named file's.
//!
//! The kernel offers no way to tell, from the field alone, an executable
//! installed by exec from one installed by `prctl`. So a program enforcing a
//! decision on the executable refuses the replacement itself, at the
//! `task_prctl` hook, before the kernel acts on it. `PR_SET_MM_MAP` is
//! refused whole rather than read for its `exe_fd`: the structure sits in
//! the caller's memory, and another of its threads could rewrite it between
//! the hook's read and the kernel's.

/// `prctl` option: change a field of the caller's memory descriptor.
pub const PR_SET_MM: i32 = 35;
/// `PR_SET_MM` sub-option: replace the executable file.
pub const PR_SET_MM_EXE_FILE: u64 = 13;
/// `PR_SET_MM` sub-option: set every field at once, the executable included
/// when its `exe_fd` is not `-1`.
pub const PR_SET_MM_MAP: u64 = 14;

/// Whether a `prctl(option, arg2, ..)` call may replace the caller's
/// executable.
#[inline(always)]
#[must_use]
pub fn replaces_executable(option: i32, arg2: u64) -> bool {
    option == PR_SET_MM && (arg2 == PR_SET_MM_EXE_FILE || arg2 == PR_SET_MM_MAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ways_of_replacing_the_executable_are_named() {
        assert!(replaces_executable(PR_SET_MM, PR_SET_MM_EXE_FILE));
        assert!(replaces_executable(PR_SET_MM, PR_SET_MM_MAP));
    }

    #[test]
    fn the_other_memory_fields_and_options_are_not() {
        // PR_SET_MM_START_CODE, PR_SET_MM_MAP_SIZE, PR_SET_NAME.
        assert!(!replaces_executable(PR_SET_MM, 1));
        assert!(!replaces_executable(PR_SET_MM, 15));
        assert!(!replaces_executable(15, PR_SET_MM_EXE_FILE));
    }
}
