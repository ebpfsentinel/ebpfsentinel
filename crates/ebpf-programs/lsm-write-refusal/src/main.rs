#![no_std]
#![no_main]

use aya_ebpf::helpers::generated::{
    bpf_get_current_cgroup_id, bpf_probe_read_kernel, bpf_probe_read_kernel_str,
};
use aya_ebpf::{
    btf_maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_task, bpf_ktime_get_boot_ns},
    macros::{btf_map, lsm, raw_tracepoint},
    programs::{LsmContext, RawTracePointContext},
};
use ebpf_common::bpf_guard::started_in_tick;
use ebpf_common::executable::replaces_executable;
use ebpf_common::write_refusal::{
    WRITE_REFUSAL_BY_CGROUP, WRITE_REFUSAL_CONFIG_SLOT, WRITE_REFUSAL_EVENTS_RINGBUF_BYTES,
    WRITE_REFUSAL_FMODE_WRITE, WRITE_REFUSAL_HOOK_OPEN, WRITE_REFUSAL_HOOK_TRUNCATE,
    WRITE_REFUSAL_MAX_DEPTH, WRITE_REFUSAL_MAX_DIRECTORIES, WRITE_REFUSAL_MAX_EXPECTED_WRITERS,
    WRITE_REFUSAL_MAX_LINEAGE, WRITE_REFUSAL_MAX_WRITERS, WRITE_REFUSAL_METRIC_CHECKED,
    WRITE_REFUSAL_METRIC_COUNT, WRITE_REFUSAL_METRIC_EVENT_LOST,
    WRITE_REFUSAL_METRIC_EXECUTABLE_REPLACED, WRITE_REFUSAL_METRIC_EXPECTED,
    WRITE_REFUSAL_METRIC_INHERITED, WRITE_REFUSAL_METRIC_REFUSED, WRITE_REFUSAL_METRIC_TABLE_FULL,
    WRITE_REFUSAL_METRIC_UNRESOLVED, WRITE_REFUSAL_METRIC_WATCHED,
    WRITE_REFUSAL_METRIC_WOULD_REFUSE, WRITE_REFUSAL_MODE_ENFORCE, WRITE_REFUSAL_NAME_BYTES,
    WRITE_REFUSAL_REFUSAL, WRITE_REFUSAL_REGIME_SYSTEM, WriteRefusalConfig, WriteRefusalCount,
    WriteRefusalDir, WriteRefusalEvent, WriteRefusalLineage, write_refusal_child_lineage,
    write_refusal_count_key, write_refusal_step, write_refusal_threshold, write_refusal_writer,
};
use ebpf_helpers::increment_metric;

ebpf_helpers::pidns_view!();

/// The decision's parameters and the field offsets, written by userspace once
/// it has read them off the running kernel's BTF.
#[btf_map]
static WRITE_REFUSAL_CONFIG: Array<WriteRefusalConfig, 1> = Array::new();

/// The watched directories, each with its regime: a data path counted to the
/// threshold, a system path refused at the first unexpected write.
#[btf_map]
static WRITE_REFUSAL_DIRS: HashMap<
    WriteRefusalDir,
    u8,
    { WRITE_REFUSAL_MAX_DIRECTORIES as usize },
> = HashMap::new();

/// The executables expected to write under a system path, by the device and
/// inode of their file: a package manager, the configuration tool of the
/// estate. Their writes there are let through and counted as expected.
#[btf_map]
static WRITE_REFUSAL_WRITERS: HashMap<
    WriteRefusalDir,
    u8,
    { WRITE_REFUSAL_MAX_EXPECTED_WRITERS as usize },
> = HashMap::new();

/// Each writer's count inside its window, keyed by thread group or by cgroup
/// as configured. An LRU rather than a plain hash: a full plain hash refused
/// every new writer until the userspace sweep, so a run starting once
/// enough idle writers sat in the table was never counted at all. A writer
/// being counted touches its entry on every write, so the entries the LRU
/// gives up are the writers that stopped writing, not the one in progress.
#[btf_map]
static WRITE_REFUSAL_COUNTS: LruHashMap<
    u64,
    WriteRefusalCount,
    { WRITE_REFUSAL_MAX_WRITERS as usize },
> = LruHashMap::new();

/// The process whose count each process forked since the program attached
/// shares, keyed by the kernel's number of the process. Written at every
/// fork, so a number the kernel hands out again is overwritten before the
/// new process can write; an LRU, so a process gone stops taking room.
#[btf_map]
static WRITE_REFUSAL_LINEAGE: LruHashMap<
    u32,
    WriteRefusalLineage,
    { WRITE_REFUSAL_MAX_LINEAGE as usize },
> = LruHashMap::new();

/// Writers that reached the threshold, once per writer and window.
#[btf_map]
static WRITE_REFUSAL_EVENTS: RingBuf<
    WriteRefusalEvent,
    { WRITE_REFUSAL_EVENTS_RINGBUF_BYTES as usize },
> = RingBuf::new();

/// Per-CPU counters. Index: 0=checked, 1=watched, 2=refused,
/// 3=would_refuse, 4=unresolved, 5=table_full, 6=event_lost, 7=expected,
/// 8=inherited.
#[btf_map]
static WRITE_REFUSAL_METRICS: PerCpuArray<u64, { WRITE_REFUSAL_METRIC_COUNT as usize }> =
    PerCpuArray::new();

/// A task created another. `TP_PROTO(parent, child)`, run in the parent
/// before the child can run, so the child's first write already finds its
/// lineage.
///
/// Without it a per-process count is bypassed by forking one child per
/// batch of files, each starting at zero. A thread shares its group's
/// number and is left alone. So is a child of a kernel thread: `kthreadd`
/// starts every kernel thread, and the `nfsd` threads writing for many
/// clients must not share one count. A child whose number cannot be read
/// counts on its own, as it would with no table.
#[raw_tracepoint(tracepoint = "sched_process_fork")]
pub fn write_refusal_fork(ctx: RawTracePointContext) -> i32 {
    let Some(config) = config() else {
        return 0;
    };
    let child = ctx.arg::<u64>(1) as *const u8;
    let Some(child_tgid) = read_value::<u32>(child, config.task_tgid) else {
        return 0;
    };
    // The kernel's own numbers on both sides, as the count is keyed on.
    let parent_tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if child_tgid == parent_tgid || child_tgid == 0 {
        return 0;
    }
    // SAFETY: the helper returns the current task's pointer and takes no
    // argument; it is only ever read through `bpf_probe_read_kernel`.
    let task = unsafe { bpf_get_current_task() } as *const u8;
    match read_value::<u64>(task, config.task_mm) {
        Some(mm) if mm != 0 => {}
        _ => return 0,
    }
    // SAFETY: the helper reads the current task's cgroup and takes no
    // argument.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    // SAFETY: the value is copied out at once, before anything else can
    // update or evict the entry.
    let parent = unsafe { WRITE_REFUSAL_LINEAGE.get(&parent_tgid) }.copied();
    let lineage = write_refusal_child_lineage(parent, parent_tgid, cgroup_id);
    // A refused update leaves the child counting on its own, the state it
    // would have had with no table: nothing to undo.
    let _ = WRITE_REFUSAL_LINEAGE.insert(&child_tgid, &lineage, 0);
    0
}

/// `LSM_HOOK(int, 0, file_open, struct file *file)`
#[lsm(hook = "file_open")]
pub fn write_refusal_file_open(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let file: *const u8 = ctx.arg(0);
    let Some(mode) = read_value::<u32>(file, config.file_mode) else {
        return 0;
    };
    if mode & WRITE_REFUSAL_FMODE_WRITE == 0 {
        return 0;
    }
    let path = file.wrapping_add(config.file_path as usize);
    decide(&config, path, WRITE_REFUSAL_HOOK_OPEN)
}

/// `LSM_HOOK(int, 0, path_truncate, const struct path *path)`
#[lsm(hook = "path_truncate")]
pub fn write_refusal_path_truncate(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let path: *const u8 = ctx.arg(0);
    decide(&config, path, WRITE_REFUSAL_HOOK_TRUNCATE)
}

/// `LSM_HOOK(int, -ENOSYS, task_prctl, int option, unsigned long arg2,
/// unsigned long arg3, unsigned long arg4, unsigned long arg5)`
///
/// A task may replace the executable `mm->exe_file` names, which is what an
/// expected writer is recognised by: refused for a task that is not one,
/// since afterwards it would be. An expected writer, the kernel and the
/// agent keep the call, and a task whose executable cannot be read is let
/// through, as its write would be. The previous verdict is the sixth
/// argument.
#[lsm(hook = "task_prctl")]
pub fn write_refusal_task_prctl(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(5);
    if previous != 0 {
        return previous;
    }
    let option: i32 = ctx.arg(0);
    let arg2: u64 = ctx.arg(1);
    if !replaces_executable(option, arg2) {
        return 0;
    }
    let Some(config) = config() else {
        return 0;
    };
    let tgid = (current_pid_tgid() >> 32) as u32;
    if tgid == config.agent_tgid
        && started_at(
            config.tick_ns,
            config.task_group_leader,
            config.task_start_boottime,
            config.agent_start_ticks,
        )
    {
        return 0;
    }
    match current_executable(&config) {
        Executable::File(exe) => {
            if unsafe { WRITE_REFUSAL_WRITERS.get(&exe) }.is_some() {
                return 0;
            }
        }
        Executable::Kernel | Executable::Unresolved => return 0,
    }
    increment_metric!(
        WRITE_REFUSAL_METRICS,
        WRITE_REFUSAL_METRIC_EXECUTABLE_REPLACED
    );
    if config.mode == WRITE_REFUSAL_MODE_ENFORCE {
        WRITE_REFUSAL_REFUSAL
    } else {
        0
    }
}

/// The slot, or `None` until userspace has written a complete one: an
/// attached program with no slot lets every write through.
#[inline(always)]
fn config() -> Option<WriteRefusalConfig> {
    match WRITE_REFUSAL_CONFIG.get(WRITE_REFUSAL_CONFIG_SLOT) {
        Some(c) if c.valid != 0 => Some(*c),
        _ => None,
    }
}

/// The decision both hooks share, from the `struct path` being written: zero
/// to let the write through, the refusal otherwise.
#[inline(always)]
fn decide(config: &WriteRefusalConfig, path: *const u8, hook: u8) -> i32 {
    let pid_tgid = current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if tgid == config.agent_tgid
        && started_at(
            config.tick_ns,
            config.task_group_leader,
            config.task_start_boottime,
            config.agent_start_ticks,
        )
    {
        return 0;
    }
    increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_CHECKED);

    let Some(dentry) = read_ptr(path, config.path_dentry) else {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_UNRESOLVED);
        return 0;
    };
    let Some(file) = inode_key(config, dentry) else {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_UNRESOLVED);
        return 0;
    };
    // A watched file is its own entry: `/etc/passwd` is named, not `/etc`.
    let own = unsafe { WRITE_REFUSAL_DIRS.get(&file) }.map(|regime| *regime);
    let walk = match own {
        Some(regime) => Walk::Watched(file, regime),
        None => watched_root(config, dentry),
    };
    let (dir, regime) = match walk {
        Walk::Watched(dir, regime) => (dir, regime),
        Walk::Outside => return 0,
        Walk::Unresolved => {
            increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_UNRESOLVED);
            return 0;
        }
    };
    increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_WATCHED);
    if regime == WRITE_REFUSAL_REGIME_SYSTEM {
        match current_executable(config) {
            Executable::Kernel => {
                increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_EXPECTED);
                return 0;
            }
            Executable::File(exe) => {
                if unsafe { WRITE_REFUSAL_WRITERS.get(&exe) }.is_some() {
                    increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_EXPECTED);
                    return 0;
                }
            }
            Executable::Unresolved => {
                increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_UNRESOLVED);
                return 0;
            }
        }
    }

    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let writer = if config.count_by == WRITE_REFUSAL_BY_CGROUP {
        cgroup_id
    } else {
        // Counted under the kernel's own number: a task the agent's pid
        // namespace cannot see is reported as pid 0, and every such writer
        // would otherwise share one count.
        let own = (bpf_get_current_pid_tgid() >> 32) as u32;
        // SAFETY: the value is copied out at once, before anything else can
        // update or evict the entry.
        let lineage = unsafe { WRITE_REFUSAL_LINEAGE.get(&own) }.copied();
        let root = write_refusal_writer(lineage, own, cgroup_id);
        if root != own {
            increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_INHERITED);
        }
        u64::from(root)
    };
    let now_ns = unsafe { bpf_ktime_get_boot_ns() };
    let key = write_refusal_count_key(writer, regime);
    let previous = unsafe { WRITE_REFUSAL_COUNTS.get(&key) }.copied();
    let threshold = write_refusal_threshold(regime, config.threshold);
    let step = write_refusal_step(previous, now_ns, config.window_ns, threshold);
    // An LRU update makes room for itself, so a failure here is the kernel
    // refusing the allocation, not a full table; the write goes through
    // uncounted and the metric says so.
    if WRITE_REFUSAL_COUNTS.insert(&key, &step.next, 0).is_err() {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_TABLE_FULL);
        return 0;
    }
    if !step.over {
        return 0;
    }

    let enforce = config.mode == WRITE_REFUSAL_MODE_ENFORCE;
    if enforce {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_REFUSED);
    } else {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_WOULD_REFUSE);
    }
    if step.report {
        report(&Report {
            config,
            dentry,
            file,
            dir,
            tgid,
            cgroup_id,
            now_ns,
            count: step.next.count,
            hook,
            regime,
            refused: enforce,
        });
    }
    if enforce { WRITE_REFUSAL_REFUSAL } else { 0 }
}

/// Where the walk up from a written file ended.
enum Walk {
    /// Under this watched directory, in this regime.
    Watched(WriteRefusalDir, u8),
    /// At the root of its filesystem without meeting one.
    Outside,
    /// A step could not be read, or the chain ran deeper than the walk goes.
    Unresolved,
}

/// Walk up from `dentry`'s parent to the root of its filesystem, looking for
/// a watched directory, at most `WRITE_REFUSAL_MAX_DEPTH` steps.
#[inline(always)]
fn watched_root(config: &WriteRefusalConfig, dentry: *const u8) -> Walk {
    let Some(mut current) = read_ptr(dentry, config.dentry_parent) else {
        return Walk::Unresolved;
    };
    let mut child = dentry;
    for _ in 0..WRITE_REFUSAL_MAX_DEPTH {
        if current == child {
            return Walk::Outside;
        }
        let Some(key) = inode_key(config, current) else {
            return Walk::Unresolved;
        };
        if let Some(regime) = unsafe { WRITE_REFUSAL_DIRS.get(&key) } {
            return Walk::Watched(key, *regime);
        }
        let Some(parent) = read_ptr(current, config.dentry_parent) else {
            return Walk::Unresolved;
        };
        child = current;
        current = parent;
    }
    Walk::Unresolved
}

/// What the writing task runs.
enum Executable {
    /// A kernel thread: no memory map, no file, and a write the kernel makes
    /// on its own behalf.
    Kernel,
    /// The device and inode of the executable's file.
    File(WriteRefusalDir),
    /// A step could not be read.
    Unresolved,
}

/// The executable of the current task, read through `task->mm->exe_file`.
#[inline(always)]
fn current_executable(config: &WriteRefusalConfig) -> Executable {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let Some(mm) = read_value::<u64>(task, config.task_mm) else {
        return Executable::Unresolved;
    };
    if mm == 0 {
        return Executable::Kernel;
    }
    let Some(exe) = read_ptr(mm as *const u8, config.mm_exe_file) else {
        return Executable::Unresolved;
    };
    let Some(inode) = read_ptr(exe, config.file_inode) else {
        return Executable::Unresolved;
    };
    let Some(sb) = read_ptr(inode, config.inode_sb) else {
        return Executable::Unresolved;
    };
    let (Some(ino), Some(dev)) = (
        read_value::<u64>(inode, config.inode_ino),
        read_value::<u32>(sb, config.sb_dev),
    ) else {
        return Executable::Unresolved;
    };
    Executable::File(WriteRefusalDir { ino, dev, _pad: 0 })
}

/// The inode and device a dentry names, `None` for a negative dentry or a
/// step that cannot be read.
#[inline(always)]
fn inode_key(config: &WriteRefusalConfig, dentry: *const u8) -> Option<WriteRefusalDir> {
    let inode = read_ptr(dentry, config.dentry_inode)?;
    let sb = read_ptr(inode, config.inode_sb)?;
    let ino: u64 = read_value(inode, config.inode_ino)?;
    let dev: u32 = read_value(sb, config.sb_dev)?;
    Some(WriteRefusalDir { ino, dev, _pad: 0 })
}

/// Whether the current task's thread group started at `start_ticks`, the
/// start the agent read for the task it exempts: a process reusing the
/// number of one that died is not it. Unchecked when the start cannot be
/// read, where the number alone decides as before.
#[inline(always)]
fn started_at(tick_ns: u32, leader_off: u32, start_off: u32, start_ticks: u64) -> bool {
    if tick_ns == 0 || start_off == 0 {
        return true;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let Some(leader) = read_ptr(task, leader_off) else {
        return true;
    };
    let Some(start_ns) = read_value::<u64>(leader, start_off) else {
        return true;
    };
    started_in_tick(tick_ns, start_ticks, start_ns)
}

/// Read the pointer at `offset` into `base`, refusing a null.
#[inline(always)]
fn read_ptr(base: *const u8, offset: u32) -> Option<*const u8> {
    let value: u64 = read_value(base, offset)?;
    if value == 0 {
        return None;
    }
    Some(value as *const u8)
}

#[inline(always)]
fn read_value<T: Default>(base: *const u8, offset: u32) -> Option<T> {
    let mut out = T::default();
    let rc = unsafe {
        bpf_probe_read_kernel(
            &raw mut out as *mut core::ffi::c_void,
            core::mem::size_of::<T>() as u32,
            base.wrapping_add(offset as usize) as *const core::ffi::c_void,
        )
    };
    if rc < 0 { None } else { Some(out) }
}

/// What one record carries.
struct Report<'a> {
    config: &'a WriteRefusalConfig,
    dentry: *const u8,
    file: WriteRefusalDir,
    dir: WriteRefusalDir,
    tgid: u32,
    cgroup_id: u64,
    now_ns: u64,
    count: u32,
    hook: u8,
    regime: u8,
    refused: bool,
}

/// Write one record, counting the loss when the ring is full. The decision
/// is taken whatever happens here.
#[inline(always)]
fn report(r: &Report<'_>) {
    let Some(mut entry) = WRITE_REFUSAL_EVENTS.reserve(0) else {
        increment_metric!(WRITE_REFUSAL_METRICS, WRITE_REFUSAL_METRIC_EVENT_LOST);
        return;
    };
    let mut event = WriteRefusalEvent {
        at_ns: r.now_ns,
        cgroup_id: r.cgroup_id,
        file_ino: r.file.ino,
        dir_ino: r.dir.ino,
        tgid: r.tgid,
        file_dev: r.file.dev,
        dir_dev: r.dir.dev,
        count: r.count,
        hook: r.hook,
        refused: u8::from(r.refused),
        regime: r.regime,
        _pad: [0; 5],
        name: [0; WRITE_REFUSAL_NAME_BYTES],
    };
    if let Some(name) = read_ptr(r.dentry, r.config.dentry_name) {
        unsafe {
            bpf_probe_read_kernel_str(
                event.name.as_mut_ptr() as *mut core::ffi::c_void,
                WRITE_REFUSAL_NAME_BYTES as u32,
                name as *const core::ffi::c_void,
            );
        }
    }
    entry.write(event);
    entry.submit(0);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
