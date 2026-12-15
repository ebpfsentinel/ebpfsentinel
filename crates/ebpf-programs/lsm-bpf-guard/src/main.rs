//! Nobody but the agent detaches its links or writes its maps.
//!
//! `bpf_map` decides every map descriptor the kernel hands out, by id or
//! from a pinned path, and refuses a writable one on a protected map. `bpf`
//! decides every `bpf(2)` call and refuses a descriptor to a protected link,
//! which is what detaching it or swapping the program behind it needs, and
//! refuses the detach or the swap itself when the descriptor came from a
//! pinned path instead. `inode_permission` refuses the opening of a pin
//! of a protected link, so no descriptor to one reaches anybody else by path
//! either, whatever a thread does to its file table between two checks.
//!
//! All three answer the same question first: is the calling thread group one of
//! the tasks userspace wrote, as the kernel numbers it in that task's own pid
//! namespace. The answer is the kernel's, so a process elsewhere carrying the
//! same number in its own namespace is not mistaken for the agent.
//!
//! An LSM program loads only where the kernel runs the BPF LSM, which is a
//! boot parameter rather than a kernel version. The agent asks the host
//! before loading and reports a node without it as unprotected.

#![no_std]
#![no_main]

use aya_ebpf::bindings::bpf_pidns_info;
use aya_ebpf::helpers::bpf_get_current_task;
use aya_ebpf::helpers::generated::{bpf_get_ns_current_pid_tgid, bpf_probe_read_kernel};
use aya_ebpf::{
    btf_maps::{Array, HashMap, PerCpuArray},
    macros::{btf_map, lsm},
    programs::LsmContext,
};
use ebpf_common::bpf_guard::{
    BPF_GUARD_BPFFS_MAGIC, BPF_GUARD_CMD_LINK_CREATE, BPF_GUARD_CMD_LINK_DETACH,
    BPF_GUARD_CMD_LINK_GET_FD_BY_ID, BPF_GUARD_CMD_LINK_UPDATE, BPF_GUARD_CMD_PROG_ATTACH,
    BPF_GUARD_CONFIG_SLOT, BPF_GUARD_F_AFTER, BPF_GUARD_F_BEFORE, BPF_GUARD_F_ID,
    BPF_GUARD_FMODE_WRITE, BPF_GUARD_MAX_LINKS, BPF_GUARD_MAX_MAPS, BPF_GUARD_MAX_TASKS,
    BPF_GUARD_MAX_TCX_HOOKS, BPF_GUARD_MAY_OPEN, BPF_GUARD_METRIC_CHECKED, BPF_GUARD_METRIC_COUNT,
    BPF_GUARD_METRIC_REFUSED_ATTACH, BPF_GUARD_METRIC_REFUSED_LINK, BPF_GUARD_METRIC_REFUSED_MAP,
    BPF_GUARD_REFUSAL, BPF_GUARD_TCX_EGRESS, BPF_GUARD_TCX_INGRESS, BpfGuardConfig, BpfGuardTask,
    started_as, tcx_hook_key,
};
use ebpf_helpers::increment_metric;

/// The argument layout and whether the guard is armed.
#[btf_map]
static BPF_GUARD_CONFIG: Array<BpfGuardConfig, 1> = Array::new();

/// The thread groups allowed to act on the protected objects.
#[btf_map]
static BPF_GUARD_TASKS: Array<BpfGuardTask, { BPF_GUARD_MAX_TASKS as usize }> = Array::new();

/// The maps the agent holds, by id. The value is unread.
#[btf_map]
static BPF_GUARD_MAPS: HashMap<u32, u8, { BPF_GUARD_MAX_MAPS as usize }> = HashMap::new();

/// The links the agent holds, by id, each with its `enum bpf_link_type`
/// (zero when userspace could not name it).
#[btf_map]
static BPF_GUARD_LINKS: HashMap<u32, u32, { BPF_GUARD_MAX_LINKS as usize }> = HashMap::new();

/// The TCX hooks the agent classifies on, keyed by [`tcx_hook_key`]. The
/// value is unread.
#[btf_map]
static BPF_GUARD_TCX_HOOKS: HashMap<u32, u8, { BPF_GUARD_MAX_TCX_HOOKS as usize }> = HashMap::new();

/// Per-CPU counters. Index: 0=checked, 1=refused_map, 2=refused_link,
/// 3=refused_attach.
#[btf_map]
static BPF_GUARD_METRICS: PerCpuArray<u64, { BPF_GUARD_METRIC_COUNT as usize }> =
    PerCpuArray::new();

/// `LSM_HOOK(int, 0, bpf_map, struct bpf_map *map, fmode_t fmode)`
#[lsm(hook = "bpf_map")]
pub fn bpf_guard_map(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let fmode: u32 = ctx.arg(1);
    if fmode & BPF_GUARD_FMODE_WRITE == 0 {
        return 0;
    }
    let Some(config) = armed() else {
        return 0;
    };
    let map: *const u8 = ctx.arg(0);
    let Some(id) = read_u32(map, config.map_id) else {
        return 0;
    };
    if unsafe { BPF_GUARD_MAPS.get(&id) }.is_none() {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_CHECKED);
    if allowed(&config) {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_REFUSED_MAP);
    BPF_GUARD_REFUSAL
}

/// `LSM_HOOK(int, 0, bpf, int cmd, union bpf_attr *attr, unsigned int size)`
#[lsm(hook = "bpf")]
pub fn bpf_guard_cmd3(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(3);
    if previous != 0 {
        return previous;
    }
    decide_cmd(&ctx)
}

/// `LSM_HOOK(int, 0, bpf, int cmd, union bpf_attr *attr, unsigned int size,
/// bool kernel)`
#[lsm(hook = "bpf")]
pub fn bpf_guard_cmd4(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(4);
    if previous != 0 {
        return previous;
    }
    // A call the kernel makes on its own behalf is no task's to refuse.
    let kernel: u8 = ctx.arg(3);
    if kernel != 0 {
        return 0;
    }
    decide_cmd(&ctx)
}

/// `LSM_HOOK(int, 0, inode_permission, struct inode *inode, int mask)`
///
/// Opening a pin asks for read or write on its inode; a bpffs inode carries
/// the object it pins, so a pin of a protected link is recognised by the
/// link itself, under whatever name or mount it was reached.
#[lsm(hook = "inode_permission")]
pub fn bpf_guard_pin(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let mask: i32 = ctx.arg(1);
    if mask & BPF_GUARD_MAY_OPEN == 0 {
        return 0;
    }
    let Some(config) = armed() else {
        return 0;
    };
    if config.pin_walk == 0 {
        return 0;
    }
    let inode: *const u8 = ctx.arg(0);
    let Some(sb) = read_ptr(inode, config.inode_sb) else {
        return 0;
    };
    if read_u64(sb, config.sb_magic) != Some(BPF_GUARD_BPFFS_MAGIC) {
        return 0;
    }
    let Some(object) = read_ptr(inode, config.inode_private) else {
        return 0;
    };
    // A map or a program pin can carry a small number where a link keeps
    // its id (a program's attach type sits there), so the link's type has
    // to agree too.
    let Some(id) = read_u32(object, config.link_id) else {
        return 0;
    };
    let Some(&link_type) = (unsafe { BPF_GUARD_LINKS.get(&id) }) else {
        return 0;
    };
    if link_type != 0 && read_u32(object, config.link_type) != Some(link_type) {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_CHECKED);
    if allowed(&config) {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_REFUSED_LINK);
    BPF_GUARD_REFUSAL
}

/// Refuse a descriptor to a protected link, or a detach or a swap through
/// one, to anybody not allowed.
#[inline(always)]
fn decide_cmd(ctx: &LsmContext) -> i32 {
    let cmd: i32 = ctx.arg(0);
    if cmd == BPF_GUARD_CMD_LINK_CREATE || cmd == BPF_GUARD_CMD_PROG_ATTACH {
        return decide_attach(ctx, cmd);
    }
    if cmd != BPF_GUARD_CMD_LINK_GET_FD_BY_ID
        && cmd != BPF_GUARD_CMD_LINK_UPDATE
        && cmd != BPF_GUARD_CMD_LINK_DETACH
    {
        return 0;
    }
    let Some(config) = armed() else {
        return 0;
    };
    // The attribute block is the kernel's copy of what userspace passed, and
    // its first word is `link_id` for the lookup and `link_fd` for the other
    // two.
    let attr: *const u8 = ctx.arg(1);
    let Some(first) = read_u32(attr, 0) else {
        return 0;
    };
    let id = if cmd == BPF_GUARD_CMD_LINK_GET_FD_BY_ID {
        first
    } else {
        match link_id_of_fd(&config, first) {
            Some(id) => id,
            None => return 0,
        }
    };
    if unsafe { BPF_GUARD_LINKS.get(&id) }.is_none() {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_CHECKED);
    if allowed(&config) {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_REFUSED_LINK);
    BPF_GUARD_REFUSAL
}

/// Refuse anybody not allowed a TCX program placed ahead of, or among, the
/// agent's classifiers on a hook they sit on. The agent's programs hand
/// every packet on; a program ahead of them that ends the chain would decide
/// what they never see. Joining the tail stays open to anybody, which is
/// where a CNI attaches its own datapath.
#[inline(always)]
fn decide_attach(ctx: &LsmContext, cmd: i32) -> i32 {
    let Some(config) = armed() else {
        return 0;
    };
    // `link_create` is `prog_fd, target_ifindex, attach_type, flags,
    // relative`; `BPF_PROG_ATTACH` is `target_ifindex, attach_bpf_fd,
    // attach_type, attach_flags, relative`.
    let attr: *const u8 = ctx.arg(1);
    let Some(attach_type) = read_u32(attr, 8) else {
        return 0;
    };
    let egress = attach_type == BPF_GUARD_TCX_EGRESS;
    if !egress && attach_type != BPF_GUARD_TCX_INGRESS {
        return 0;
    }
    let ifindex_at = if cmd == BPF_GUARD_CMD_LINK_CREATE {
        4
    } else {
        0
    };
    let Some(ifindex) = read_u32(attr, ifindex_at) else {
        return 0;
    };
    if unsafe { BPF_GUARD_TCX_HOOKS.get(&tcx_hook_key(ifindex, egress)) }.is_none() {
        return 0;
    }
    let flags = read_u32(attr, 12).unwrap_or(0);
    let relative = read_u32(attr, 16).unwrap_or(0);
    let anchored = flags & BPF_GUARD_F_ID != 0 || relative != 0;
    let at_tail = flags & BPF_GUARD_F_BEFORE == 0 && !(flags & BPF_GUARD_F_AFTER != 0 && anchored);
    if at_tail {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_CHECKED);
    if allowed(&config) {
        return 0;
    }
    increment_metric!(BPF_GUARD_METRICS, BPF_GUARD_METRIC_REFUSED_ATTACH);
    BPF_GUARD_REFUSAL
}

/// The configuration, when userspace has finished writing it.
#[inline(always)]
fn armed() -> Option<BpfGuardConfig> {
    match BPF_GUARD_CONFIG.get(BPF_GUARD_CONFIG_SLOT) {
        Some(c) if c.valid != 0 => Some(*c),
        _ => None,
    }
}

/// Whether the calling thread group is one of the allowed tasks, as the
/// kernel numbers it in that task's pid namespace, and started when that
/// task did: a number is handed to the next process once its owner exits.
#[inline(always)]
fn allowed(config: &BpfGuardConfig) -> bool {
    let start = caller_start(config);
    let mut slot = 0u32;
    while slot < BPF_GUARD_MAX_TASKS {
        if let Some(task) = BPF_GUARD_TASKS.get(slot)
            && task.tgid != 0
        {
            let mut info = bpf_pidns_info { pid: 0, tgid: 0 };
            let rc = unsafe {
                bpf_get_ns_current_pid_tgid(
                    task.ns_dev,
                    task.ns_ino,
                    &raw mut info,
                    core::mem::size_of::<bpf_pidns_info>() as u32,
                )
            };
            if rc == 0 && info.tgid == task.tgid && start.is_none_or(|ns| started_as(task, ns)) {
                return true;
            }
        }
        slot += 1;
    }
    false
}

/// When the calling thread group started, in nanoseconds since boot. `None`
/// when the layout was not read, which leaves the comparison to the number.
#[inline(always)]
fn caller_start(config: &BpfGuardConfig) -> Option<u64> {
    if config.task_group_leader == 0 || config.task_start_boottime == 0 {
        return None;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let leader = read_ptr(task, config.task_group_leader)?;
    read_u64(leader, config.task_start_boottime)
}

/// The id of the link behind descriptor `fd` of the calling task, followed
/// through its file table. `None` when the layout was not read, the number is
/// past the table or a read fails, which leaves the call to the kernel.
#[inline(always)]
fn link_id_of_fd(config: &BpfGuardConfig, fd: u32) -> Option<u32> {
    if config.fd_walk == 0 {
        return None;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let files = read_ptr(task, config.task_files)?;
    let fdt = read_ptr(files, config.files_fdt)?;
    let max = read_u32(fdt, config.fdt_max_fds)?;
    if fd >= max {
        return None;
    }
    let table = read_ptr(fdt, config.fdt_fd)?;
    let file = read_ptr(table, fd.wrapping_mul(8))?;
    let link = read_ptr(file, config.file_private_data)?;
    read_u32(link, config.link_id)
}

/// Read the pointer at `offset` into `base`, refusing a null.
#[inline(always)]
fn read_ptr(base: *const u8, offset: u32) -> Option<*const u8> {
    let mut out = 0u64;
    let rc = unsafe {
        bpf_probe_read_kernel(
            &raw mut out as *mut core::ffi::c_void,
            core::mem::size_of::<u64>() as u32,
            base.wrapping_add(offset as usize) as *const core::ffi::c_void,
        )
    };
    if rc < 0 || out == 0 {
        None
    } else {
        Some(out as *const u8)
    }
}

#[inline(always)]
fn read_u64(base: *const u8, offset: u32) -> Option<u64> {
    let mut out = 0u64;
    let rc = unsafe {
        bpf_probe_read_kernel(
            &raw mut out as *mut core::ffi::c_void,
            core::mem::size_of::<u64>() as u32,
            base.wrapping_add(offset as usize) as *const core::ffi::c_void,
        )
    };
    if rc < 0 { None } else { Some(out) }
}

#[inline(always)]
fn read_u32(base: *const u8, offset: u32) -> Option<u32> {
    let mut out = 0u32;
    let rc = unsafe {
        bpf_probe_read_kernel(
            &raw mut out as *mut core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
            base.wrapping_add(offset as usize) as *const core::ffi::c_void,
        )
    };
    if rc < 0 { None } else { Some(out) }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
