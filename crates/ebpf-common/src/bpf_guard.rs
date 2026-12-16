//! Nobody but the agent takes its programs off the network path or writes
//! its maps, decided at the BPF LSM hooks.
//!
//! Two hooks. `bpf_map` runs whenever a descriptor to a map is handed out,
//! whether by id or from a pinned path, and refuses a writable one on a map
//! the agent holds. `bpf` runs on every `bpf(2)` call and refuses
//! `BPF_LINK_GET_FD_BY_ID` on a link the agent holds: detaching a link and
//! updating the program behind it both take a descriptor to the link, and
//! the kernel already refuses to detach or replace a program a link owns
//! through the older attach commands.
//!
//! A link pinned on the host bpffs hands out a descriptor by path too, so
//! `BPF_LINK_DETACH` and `BPF_LINK_UPDATE` are decided on their own: the
//! descriptor named in the call is followed through the caller's file table
//! to the link behind it, and the call is refused when that link is one the
//! agent holds. A descriptor to anything else reads as some other id and
//! the kernel refuses the call itself.
//!
//! That read happens before the kernel resolves the descriptor, so another
//! thread of the caller could swap it in between. The descriptor itself is
//! therefore refused at its source: `inode_permission` runs when a pinned
//! path is opened, and refuses the pin of a link the agent holds, named by
//! the link the bpffs inode carries rather than by any path.
//!
//! The `bpf` hook gained a parameter in a later kernel, and the verdict of
//! the program before sits after the last one. The verifier refuses a read
//! past the hook's arguments even on a branch never taken, so the hook is
//! written twice, once per arity: both are loaded, the kernel refuses the one
//! that reads too far, and userspace attaches the one matching the running
//! kernel's BTF.
//!
//! What is allowed is a thread group, named as the kernel sees it from a pid
//! namespace userspace stat-ed: the agent itself and, when it runs rootless,
//! the warden that reads the network path on its behalf. A task in another
//! namespace is never mistaken for one of them, because the kernel answers a
//! namespaced pid only for a task that lives in that namespace.

/// The program deciding `bpf(2)` on a kernel whose hook takes three
/// parameters, the verdict of the previous program being the fourth argument.
pub const BPF_GUARD_CMD_PROGRAM_3: &str = "bpf_guard_cmd3";
/// The program deciding `bpf(2)` on a kernel whose hook gained a fourth
/// parameter, saying the call comes from the kernel itself.
pub const BPF_GUARD_CMD_PROGRAM_4: &str = "bpf_guard_cmd4";

/// The program deciding the opening of a pinned link.
pub const BPF_GUARD_PIN_PROGRAM: &str = "bpf_guard_pin";

/// `BPF_FS_MAGIC`, the superblock magic of a bpffs.
pub const BPF_GUARD_BPFFS_MAGIC: u64 = 0xcafe_4a11;

/// `MAY_WRITE | MAY_READ`: the access an open of a pin asks for. A path walk
/// through a directory asks `MAY_EXEC` alone and is never decided here.
pub const BPF_GUARD_MAY_OPEN: i32 = 0x2 | 0x4;

/// Index of the single slot in `BPF_GUARD_CONFIG`.
pub const BPF_GUARD_CONFIG_SLOT: u32 = 0;

/// How many maps the guard protects. The agent holds a few hundred.
pub const BPF_GUARD_MAX_MAPS: u32 = 4_096;

/// How many links the guard protects.
pub const BPF_GUARD_MAX_LINKS: u32 = 1_024;

/// How many thread groups may act on the protected objects: the agent and the
/// warden, with room for both to have restarted once.
pub const BPF_GUARD_MAX_TASKS: u32 = 4;

/// What the hook returns to refuse: `-EPERM`.
pub const BPF_GUARD_REFUSAL: i32 = -1;

/// `BPF_LINK_GET_FD_BY_ID` in `enum bpf_cmd`, part of the stable UAPI.
pub const BPF_GUARD_CMD_LINK_GET_FD_BY_ID: i32 = 30;

/// `BPF_LINK_UPDATE` in `enum bpf_cmd`: swaps the program behind a link.
pub const BPF_GUARD_CMD_LINK_UPDATE: i32 = 29;

/// `BPF_LINK_DETACH` in `enum bpf_cmd`: takes a link off its hook.
pub const BPF_GUARD_CMD_LINK_DETACH: i32 = 34;

/// `BPF_PROG_ATTACH` in `enum bpf_cmd`.
pub const BPF_GUARD_CMD_PROG_ATTACH: i32 = 8;
/// `BPF_LINK_CREATE` in `enum bpf_cmd`.
pub const BPF_GUARD_CMD_LINK_CREATE: i32 = 28;
/// `BPF_TCX_INGRESS` in `enum bpf_attach_type`; `BPF_TCX_EGRESS` follows.
pub const BPF_GUARD_TCX_INGRESS: u32 = 46;
/// `BPF_TCX_EGRESS` in `enum bpf_attach_type`.
pub const BPF_GUARD_TCX_EGRESS: u32 = 47;
/// `BPF_F_REPLACE`, `BPF_F_BEFORE`, `BPF_F_AFTER`, `BPF_F_ID` and
/// `BPF_F_LINK`: the placement flags of the multi-program attach. A program
/// attached with none of them, or with `BPF_F_AFTER` and no relative, joins
/// the tail of the chain.
pub const BPF_GUARD_F_REPLACE: u32 = 1 << 2;
pub const BPF_GUARD_F_BEFORE: u32 = 1 << 3;
pub const BPF_GUARD_F_AFTER: u32 = 1 << 4;
pub const BPF_GUARD_F_ID: u32 = 1 << 5;
pub const BPF_GUARD_F_LINK: u32 = 1 << 13;

/// Where `union bpf_attr` holds the relative of a TCX attach: the
/// `tcx.relative_fd` of `link_create` follows its flags, while
/// `BPF_PROG_ATTACH` puts `replace_bpf_fd` between its flags and
/// `relative_fd`.
#[must_use]
pub const fn tcx_relative_offset(cmd: i32) -> u32 {
    if cmd == BPF_GUARD_CMD_LINK_CREATE {
        16
    } else {
        20
    }
}

/// Whether a TCX attach carrying `flags` and `relative` joins the tail of
/// the chain. A relative names a program or a link to sit after whenever
/// `BPF_F_ID` or `BPF_F_LINK` is set, descriptor 0 included, or when it is
/// not zero; a replacement takes the place of a program already there.
#[must_use]
pub const fn tcx_attach_at_tail(flags: u32, relative: u32) -> bool {
    if flags & (BPF_GUARD_F_BEFORE | BPF_GUARD_F_REPLACE) != 0 {
        return false;
    }
    let anchored = flags & (BPF_GUARD_F_ID | BPF_GUARD_F_LINK) != 0 || relative != 0;
    !(flags & BPF_GUARD_F_AFTER != 0 && anchored)
}
/// How many TCX hooks the guard keeps the head of.
pub const BPF_GUARD_MAX_TCX_HOOKS: u32 = 1_024;

/// The key of a TCX hook: its interface index, shifted left once, with the
/// low bit set for egress.
#[must_use]
pub const fn tcx_hook_key(ifindex: u32, egress: bool) -> u32 {
    (ifindex << 1) | egress as u32
}

/// `FMODE_WRITE`, the bit a writable map descriptor carries.
pub const BPF_GUARD_FMODE_WRITE: u32 = 0x2;

/// Metric index: descriptors to a protected object the hooks decided.
pub const BPF_GUARD_METRIC_CHECKED: u32 = 0;
/// Metric index: writable map descriptors refused.
pub const BPF_GUARD_METRIC_REFUSED_MAP: u32 = 1;
/// Metric index: link descriptors refused.
pub const BPF_GUARD_METRIC_REFUSED_LINK: u32 = 2;
/// Metric index: attaches ahead of the agent's classifiers refused.
pub const BPF_GUARD_METRIC_REFUSED_ATTACH: u32 = 3;
/// How many counters the metrics array holds.
pub const BPF_GUARD_METRIC_COUNT: u32 = 4;

/// The configuration slot.
///
/// `valid` stays zero until userspace has written the slot and the tasks. A
/// hook reading an invalid slot refuses nothing: the hooks attach before the
/// agent knows its own objects, and refusing in between would lock the agent
/// out of its own maps.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpfGuardConfig {
    /// `bpf_map.id`, read off the running kernel's BTF.
    pub map_id: u32,
    /// Non-zero once the slot and the tasks are written.
    pub valid: u32,
    /// Non-zero once the six offsets below were read, which following a
    /// descriptor to its link needs. Without them a detach through a
    /// descriptor obtained from a pinned path is not decided here.
    pub fd_walk: u32,
    /// Byte offset of `task_struct.files`.
    pub task_files: u32,
    /// Byte offset of `files_struct.fdt`.
    pub files_fdt: u32,
    /// Byte offset of `fdtable.max_fds`.
    pub fdt_max_fds: u32,
    /// Byte offset of `fdtable.fd`.
    pub fdt_fd: u32,
    /// Byte offset of `file.private_data`.
    pub file_private_data: u32,
    /// Byte offset of `bpf_link.id`.
    pub link_id: u32,
    /// Non-zero once the three offsets below were read, which recognising
    /// the pin of a link needs. Without them a pin is opened under the
    /// kernel's own permission checks, and the descriptor walk above is all
    /// that decides a detach through it.
    pub pin_walk: u32,
    /// Byte offset of `inode.i_sb`.
    pub inode_sb: u32,
    /// Byte offset of `super_block.s_magic`.
    pub sb_magic: u32,
    /// Byte offset of `inode.i_private`, the object a bpffs inode pins.
    pub inode_private: u32,
    /// Byte offset of `bpf_link.type`.
    pub link_type: u32,
    /// Byte offset of `task_struct.group_leader`.
    pub task_group_leader: u32,
    /// Byte offset of `task_struct.start_boottime`; zero when the kernel's
    /// BTF did not name it, which leaves a task's start time unchecked.
    pub task_start_boottime: u32,
}

/// One thread group allowed to act on the protected objects.
///
/// `tgid` is the thread group as the namespace `(ns_dev, ns_ino)` numbers it.
/// `ns_dev` is the kernel's encoding of the namespace filesystem's device. A
/// slot whose `tgid` is zero is empty.
///
/// A number alone outlives its process: once the thread group exits, the next
/// process the kernel numbers the same would pass for it. `start_ticks` is
/// when the thread group started, in the clock ticks of `/proc/<pid>/stat`
/// (`starttime`), and `tick_ns` the length of one tick; the kernel holds a
/// task to the entry only when its leader's `start_boottime` falls in the
/// same tick or the one beside it. A zero `tick_ns` leaves the start unchecked.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BpfGuardTask {
    pub ns_dev: u64,
    pub ns_ino: u64,
    pub tgid: u32,
    pub tick_ns: u32,
    pub start_ticks: u64,
}

/// Whether a thread group whose leader started `start_boottime_ns` after boot
/// is the one `task` names. One tick either side is allowed: `/proc` rounds
/// the start down to a tick, and a time namespace shifts what a reader sees by
/// an offset that need not be a whole number of ticks.
#[inline(always)]
#[must_use]
pub const fn started_as(task: &BpfGuardTask, start_boottime_ns: u64) -> bool {
    started_in_tick(task.tick_ns, task.start_ticks, start_boottime_ns)
}

/// Whether a thread group whose leader started `start_boottime_ns` after boot
/// started in the tick `start_ticks` of `tick_ns` nanoseconds, or the one
/// beside it. A zero `tick_ns` leaves the start unchecked.
#[inline(always)]
#[must_use]
pub const fn started_in_tick(tick_ns: u32, start_ticks: u64, start_boottime_ns: u64) -> bool {
    if tick_ns == 0 {
        return true;
    }
    let ticks = start_boottime_ns / tick_ns as u64;
    ticks.saturating_add(1) >= start_ticks && ticks <= start_ticks.saturating_add(1)
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for BpfGuardConfig {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for BpfGuardTask {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn the_config_is_sixteen_words() {
        assert_eq!(mem::size_of::<BpfGuardConfig>(), 64);
        assert_eq!(mem::offset_of!(BpfGuardConfig, valid), 4);
        assert_eq!(mem::offset_of!(BpfGuardConfig, fd_walk), 8);
        assert_eq!(mem::offset_of!(BpfGuardConfig, link_id), 32);
        assert_eq!(mem::offset_of!(BpfGuardConfig, inode_private), 48);
    }

    #[test]
    fn the_task_is_thirty_two_bytes_with_no_implicit_padding() {
        assert_eq!(mem::size_of::<BpfGuardTask>(), 32);
        assert_eq!(mem::offset_of!(BpfGuardTask, ns_ino), 8);
        assert_eq!(mem::offset_of!(BpfGuardTask, tgid), 16);
        assert_eq!(mem::offset_of!(BpfGuardTask, tick_ns), 20);
        assert_eq!(mem::offset_of!(BpfGuardTask, start_ticks), 24);
    }

    #[test]
    fn a_process_numbered_like_the_task_but_started_later_is_not_it() {
        let task = BpfGuardTask {
            tgid: 42,
            tick_ns: 10_000_000,
            start_ticks: 500,
            ..BpfGuardTask::default()
        };
        assert!(started_as(&task, 5_000_000_000));
        assert!(started_as(&task, 5_009_999_999));
        assert!(started_as(&task, 4_990_000_000));
        assert!(started_as(&task, 5_010_000_000));
        assert!(!started_as(&task, 5_020_000_000));
        assert!(!started_as(&task, 4_980_000_000));
        assert!(!started_as(&task, 90_000_000_000));
        let unchecked = BpfGuardTask { tick_ns: 0, ..task };
        assert!(started_as(&unchecked, 90_000_000_000));
    }

    #[test]
    fn the_relative_of_a_prog_attach_follows_its_replace_descriptor() {
        assert_eq!(tcx_relative_offset(BPF_GUARD_CMD_LINK_CREATE), 16);
        assert_eq!(tcx_relative_offset(BPF_GUARD_CMD_PROG_ATTACH), 20);
    }

    #[test]
    fn only_an_unanchored_attach_joins_the_tail() {
        assert!(tcx_attach_at_tail(0, 0));
        assert!(tcx_attach_at_tail(BPF_GUARD_F_AFTER, 0));
        assert!(!tcx_attach_at_tail(BPF_GUARD_F_BEFORE, 0));
        assert!(!tcx_attach_at_tail(BPF_GUARD_F_AFTER, 7));
        assert!(!tcx_attach_at_tail(BPF_GUARD_F_AFTER | BPF_GUARD_F_ID, 0));
        assert!(!tcx_attach_at_tail(BPF_GUARD_F_AFTER | BPF_GUARD_F_LINK, 0));
        assert!(!tcx_attach_at_tail(BPF_GUARD_F_REPLACE, 0));
    }

    #[test]
    fn the_refusal_is_eperm_and_the_command_is_the_uapi_one() {
        assert_eq!(BPF_GUARD_REFUSAL, -1);
        assert_eq!(BPF_GUARD_CMD_LINK_GET_FD_BY_ID, 30);
        assert_eq!(BPF_GUARD_CMD_LINK_UPDATE, 29);
        assert_eq!(BPF_GUARD_CMD_LINK_DETACH, 34);
        assert_eq!(BPF_GUARD_CMD_PROG_ATTACH, 8);
        assert_eq!(BPF_GUARD_CMD_LINK_CREATE, 28);
        assert_eq!(BPF_GUARD_TCX_INGRESS, 46);
        assert_eq!(BPF_GUARD_TCX_EGRESS, 47);
    }

    #[test]
    fn a_tcx_hook_key_keeps_direction_apart() {
        assert_eq!(tcx_hook_key(3, false), 6);
        assert_eq!(tcx_hook_key(3, true), 7);
    }
}
