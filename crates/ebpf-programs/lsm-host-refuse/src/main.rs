#![no_std]
#![no_main]

use aya_ebpf::btf_maps::lpm_trie::Key;
use aya_ebpf::helpers::generated::{
    bpf_get_current_cgroup_id, bpf_probe_read_kernel, bpf_probe_read_kernel_str,
    bpf_probe_read_user, bpf_probe_read_user_str,
};
use aya_ebpf::{
    btf_maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf},
    helpers::{bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_boot_ns},
    macros::{btf_map, lsm, raw_tracepoint},
    programs::{LsmContext, RawTracePointContext},
};
use ebpf_common::bpf_guard::started_in_tick;
use ebpf_common::executable::replaces_executable;
use ebpf_common::host_refuse::{
    HOST_REFUSE_AF_ALG, HOST_REFUSE_AF_INET, HOST_REFUSE_AF_INET6, HOST_REFUSE_ALG_KEY_BITS,
    HOST_REFUSE_ALG_NAME_BYTES, HOST_REFUSE_ALG_TYPE_BYTES, HOST_REFUSE_CONFIG_SLOT,
    HOST_REFUSE_EVENTS_RINGBUF_BYTES, HOST_REFUSE_FS_TYPE_BYTES, HOST_REFUSE_HOOK_ALG_BIND,
    HOST_REFUSE_HOOK_BIND, HOST_REFUSE_HOOK_CHROOT, HOST_REFUSE_HOOK_CONNECT,
    HOST_REFUSE_HOOK_EXEC, HOST_REFUSE_HOOK_GAINS_ROOT, HOST_REFUSE_HOOK_MODULE_LOAD,
    HOST_REFUSE_HOOK_MOUNT, HOST_REFUSE_HOOK_PTRACE, HOST_REFUSE_IPPROTO_TCP,
    HOST_REFUSE_IPPROTO_UDP, HOST_REFUSE_MAX_ALGORITHMS, HOST_REFUSE_MAX_CGROUPS,
    HOST_REFUSE_MAX_KEYS, HOST_REFUSE_MAX_UIDS, HOST_REFUSE_METRIC_CHECKED,
    HOST_REFUSE_METRIC_COUNT, HOST_REFUSE_METRIC_EVENT_LOST,
    HOST_REFUSE_METRIC_EXECUTABLE_REPLACED, HOST_REFUSE_METRIC_MATCHED, HOST_REFUSE_METRIC_REFUSED,
    HOST_REFUSE_METRIC_UNREADABLE, HOST_REFUSE_METRIC_WOULD_REFUSE, HOST_REFUSE_MODULE_FROM_FILE,
    HOST_REFUSE_MODULE_FROM_MEMORY, HOST_REFUSE_MOUNT_ATTACH, HOST_REFUSE_MOUNT_BIND,
    HOST_REFUSE_MOUNT_MOVE, HOST_REFUSE_MOUNT_NEW, HOST_REFUSE_MOUNT_PROPAGATION,
    HOST_REFUSE_MOUNT_REMOUNT, HOST_REFUSE_MS_BIND, HOST_REFUSE_MS_MOVE,
    HOST_REFUSE_MS_PROPAGATION, HOST_REFUSE_MS_REMOUNT, HOST_REFUSE_NAME_BYTES,
    HOST_REFUSE_PROTOCOL_TCP, HOST_REFUSE_PROTOCOL_UDP, HOST_REFUSE_PTRACE_MODE_ATTACH,
    HOST_REFUSE_REFUSAL, HOST_REFUSE_ROOT_BY_CALL, HOST_REFUSE_ROOT_BY_EXEC, HOST_REFUSE_S_IFMT,
    HOST_REFUSE_S_IFSOCK, HOST_REFUSE_SOURCE_LSM, HOST_REFUSE_SOURCE_TRACEPOINT,
    HOST_REFUSE_UID_IN, HOST_REFUSE_UID_NOT_IN, HostRefuseAlgKey, HostRefuseCgroupKey,
    HostRefuseConfig, HostRefuseEvent, HostRefuseKey, HostRefuseValue, fs_type_key,
};
use ebpf_helpers::atomic::{NEST_SLOTS, claim_slot, release_slot};
use ebpf_helpers::gate::{
    EventGate, EventGateDepth, NestedEventGateScratch, nested_flow_event_due,
};
use ebpf_helpers::increment_metric;

ebpf_helpers::pidns_view!();

/// The offsets the hooks walk and the thread groups never refused, written
/// by userspace once it has read the running kernel's BTF.
#[btf_map]
static HOST_REFUSE_CONFIG: Array<HostRefuseConfig, 1> = Array::new();

/// The rules, one key per caller executable and object each names.
#[btf_map]
static HOST_REFUSE_RULES: HashMap<
    HostRefuseKey,
    HostRefuseValue,
    { HOST_REFUSE_MAX_KEYS as usize },
> = HashMap::new();

/// The cgroups of the workloads a narrowed rule names, learned by userspace
/// as their processes start.
#[btf_map]
static HOST_REFUSE_CGROUPS: HashMap<HostRefuseCgroupKey, u8, { HOST_REFUSE_MAX_CGROUPS as usize }> =
    HashMap::new();

/// The algorithm names an `AF_ALG` rule tests, exact or by prefix.
#[btf_map]
static HOST_REFUSE_ALGORITHMS: LpmTrie<
    HostRefuseAlgKey,
    u8,
    { HOST_REFUSE_MAX_ALGORITHMS as usize },
> = LpmTrie::new();

/// One record per match, refused or not.
#[btf_map]
static HOST_REFUSE_EVENTS: RingBuf<HostRefuseEvent, { HOST_REFUSE_EVENTS_RINGBUF_BYTES as usize }> =
    RingBuf::new();

/// The algorithm an `AF_ALG` bind names, read straight into map memory
/// because the key and the record would not fit the program's stack beside
/// each other.
#[repr(C)]
pub struct AlgScratch {
    key: Key<HostRefuseAlgKey>,
    kind: [u8; 16],
}

#[btf_map]
static HOST_REFUSE_SCRATCH: PerCpuArray<AlgScratch, { NEST_SLOTS as usize }> = PerCpuArray::new();

/// Which slots of [`HOST_REFUSE_SCRATCH`] runs on this CPU hold, one bit
/// each. A hook
/// here can be preempted by another task entering it on the same CPU, so
/// each run reads the algorithm into a slot of its own.
#[btf_map]
static HOST_REFUSE_DEPTH: PerCpuArray<u64, 1> = PerCpuArray::new();

/// Per-CPU counters. Index: 0=checked, 1=refused, 2=would_refuse,
/// 3=matched, 4=event_lost, 5=unreadable.
#[btf_map]
static HOST_REFUSE_METRICS: PerCpuArray<u64, { HOST_REFUSE_METRIC_COUNT as usize }> =
    PerCpuArray::new();

/// `LSM_HOOK(int, 0, bprm_check_security, struct linux_binprm *bprm)`
#[lsm(hook = "bprm_check_security")]
pub fn host_refuse_bprm_check(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let bprm: *const u8 = ctx.arg(0);
    let Some(file) = read_ptr(bprm, config.bprm_file) else {
        return 0;
    };
    let Some(inode) = read_ptr(file, config.file_inode) else {
        return 0;
    };
    let Some((ino, dev)) = inode_identity(config, inode) else {
        return 0;
    };
    let act = Act {
        hook: HOST_REFUSE_HOOK_EXEC,
        object: ino,
        object_dev: dev,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: Name::None,
        subject: None,
        detail: 0,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, 0, socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)`
#[lsm(hook = "socket_connect")]
pub fn host_refuse_socket_connect(ctx: LsmContext) -> i32 {
    socket_hook(&ctx, HOST_REFUSE_HOOK_CONNECT)
}

/// `LSM_HOOK(int, 0, socket_bind, struct socket *sock, struct sockaddr *address, int addrlen)`
#[lsm(hook = "socket_bind")]
pub fn host_refuse_socket_bind(ctx: LsmContext) -> i32 {
    socket_hook(&ctx, HOST_REFUSE_HOOK_BIND)
}

/// `LSM_HOOK(int, 0, socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)`
///
/// A datagram sent with an address, and a TCP Fast Open `sendto`, reach the
/// peer without a `connect`: the address they carry is decided as a connect
/// to it. `msg_name` is the first member of `msghdr` and holds the kernel's
/// copy of the address by the time the hook runs. A send on a connected
/// socket names no address, and a connected TCP socket ignores the one it is
/// given; while a rule decides `connect` either is decided as a connect to
/// the socket's peer, since the task sending may not be the one that
/// connected.
#[lsm(hook = "socket_sendmsg")]
pub fn host_refuse_socket_sendmsg(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(3);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let sock: *const u8 = ctx.arg(0);
    let msg: *const u8 = ctx.arg(1);
    let Some(address) = read_ptr(msg, 0) else {
        if config.decide_connected == 0 {
            return 0;
        }
        return held_socket(config, sock, HOST_REFUSE_HOOK_CONNECT);
    };
    let sk = read_ptr(sock, config.socket_sk);
    let protocol = sk
        .and_then(|sk| read_value::<u16>(sk, config.sock_protocol))
        .map_or(0, |p| p as u8);
    // A connected TCP socket sends to its peer whatever address the call
    // names, so an allowed address passed beside it would hide the real
    // peer. A TCP socket has a peer port from its connect until it is
    // disconnected; without one the address is a Fast Open connect.
    if protocol == HOST_REFUSE_IPPROTO_TCP
        && sk
            .and_then(|sk| read_value::<u16>(sk, config.sk_dport))
            .is_some_and(|port| port != 0)
    {
        if config.decide_connected == 0 {
            return 0;
        }
        return held_socket(config, sock, HOST_REFUSE_HOOK_CONNECT);
    }
    let judge = |level| match address_act(
        address,
        HOST_REFUSE_HOOK_CONNECT,
        protocol,
        HOST_REFUSE_SOURCE_LSM,
        false,
        level,
    ) {
        Some(act) => decide(config, &act),
        None => 0,
    };
    with_scratch(judge)
}

/// `LSM_HOOK(int, 0, socket_accept, struct socket *sock, struct socket *newsock)`
///
/// While a rule decides `bind`, an accept is decided as a bind of the
/// listening socket's port: the task accepting may not be the one that
/// bound it.
#[lsm(hook = "socket_accept")]
pub fn host_refuse_socket_accept(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    if config.decide_accept == 0 {
        return 0;
    }
    held_socket(config, ctx.arg(0), HOST_REFUSE_HOOK_BIND)
}

/// The act a use of an existing internet socket stands for: a connect to its
/// peer's port, or a bind of its own. A socket with no file is one the
/// kernel opened for itself and is never decided.
#[inline(always)]
fn held_socket(config: &HostRefuseConfig, sock: *const u8, hook: u8) -> i32 {
    if read_ptr(sock, config.socket_file).is_none() {
        return 0;
    }
    let Some(sk) = read_ptr(sock, config.socket_sk) else {
        return 0;
    };
    let Some(family) = read_value::<u16>(sk, config.sk_family) else {
        return 0;
    };
    if family != HOST_REFUSE_AF_INET && family != HOST_REFUSE_AF_INET6 {
        return 0;
    }
    let port = if hook == HOST_REFUSE_HOOK_CONNECT {
        read_value::<u16>(sk, config.sk_dport).map(u16::from_be)
    } else {
        read_value::<u16>(sk, config.sk_num)
    };
    let Some(port) = port else {
        return 0;
    };
    let protocol = read_value::<u16>(sk, config.sock_protocol).map_or(0, |p| p as u8);
    let act = Act {
        hook,
        object: u64::from(port),
        object_dev: 0,
        protocol,
        family,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: Name::None,
        subject: None,
        detail: 0,
    };
    decide(config, &act)
}

/// Run `body` with the scratch slot this run holds. Past the last slot of
/// this CPU the act is still decided with the level `NEST_SLOTS`, which
/// names no slot: only an algorithm bind, which needs one, goes undecided.
#[inline(always)]
fn with_scratch<R>(body: impl FnOnce(u32) -> R) -> R {
    let Some(depth) = HOST_REFUSE_DEPTH.get_ptr_mut(0) else {
        return body(NEST_SLOTS);
    };
    // SAFETY: `depth` is this CPU's slot word, a live aligned `u64` of a
    // per-CPU map value only this function writes.
    let slot = unsafe { claim_slot(depth) };
    let out = body(slot.unwrap_or(NEST_SLOTS));
    if let Some(slot) = slot {
        // SAFETY: as above, and `slot` was claimed just now.
        unsafe { release_slot(depth, slot) };
    }
    out
}

/// `LSM_HOOK(int, 0, path_chroot, const struct path *path)`
///
/// The record names the new root by its dentry, which carries the last
/// component only; userspace reports it as that, never as a path.
#[lsm(hook = "path_chroot")]
pub fn host_refuse_path_chroot(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let path: *const u8 = ctx.arg(0);
    let name = match read_ptr(path, config.path_dentry)
        .and_then(|dentry| read_ptr(dentry, config.dentry_name))
    {
        Some(name) => Name::Kernel(name),
        None => Name::None,
    };
    let act = Act {
        hook: HOST_REFUSE_HOOK_CHROOT,
        object: 0,
        object_dev: 0,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name,
        subject: None,
        detail: 0,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, -ENOSYS, task_prctl, int option, unsigned long arg2,
/// unsigned long arg3, unsigned long arg4, unsigned long arg5)`
///
/// A rule naming an executable, as its subject or as an exemption, reads it
/// through `mm->exe_file`, which `PR_SET_MM_EXE_FILE` and `PR_SET_MM_MAP`
/// replace: while such a rule is in force, every replacement is refused,
/// whichever program asks, since the one it would become is read only after
/// this hook. The agent and the warden keep the call. The previous verdict
/// is the sixth argument.
#[lsm(hook = "task_prctl")]
pub fn host_refuse_task_prctl(ctx: LsmContext) -> i32 {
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
    if config.refuse_executable_replacement == 0 {
        return 0;
    }
    let tgid = (current_pid_tgid() >> 32) as u32;
    if exempt(&config, tgid) {
        return 0;
    }
    increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_EXECUTABLE_REPLACED);
    HOST_REFUSE_REFUSAL
}

/// `LSM_HOOK(int, 0, task_fix_setuid, struct cred *new, const struct cred *old, int flags)`
///
/// A `set*uid` call taking a process that was not root to a real or
/// effective user id of 0. The ids are the kernel's, so root inside a user
/// namespace, mapped to another id on the host, is not root here.
#[lsm(hook = "task_fix_setuid")]
pub fn host_refuse_task_fix_setuid(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(3);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let new: *const u8 = ctx.arg(0);
    let old: *const u8 = ctx.arg(1);
    if !becomes_root(config, old, new) {
        return 0;
    }
    let act = Act {
        hook: HOST_REFUSE_HOOK_GAINS_ROOT,
        object: 0,
        object_dev: 0,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: Name::None,
        subject: None,
        detail: HOST_REFUSE_ROOT_BY_CALL,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, 0, bprm_creds_from_file, struct linux_binprm *bprm, const struct file *file)`
///
/// An exec whose new credentials, already computed from the file's
/// set-user-id bit, make a caller that was not root root. Refused here,
/// the exec fails before its point of no return. The executable gaining
/// root is the file, so it is the record's subject.
#[lsm(hook = "bprm_creds_from_file")]
pub fn host_refuse_bprm_creds_from_file(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let bprm: *const u8 = ctx.arg(0);
    let file: *const u8 = ctx.arg(1);
    let Some(new) = read_ptr(bprm, config.bprm_cred) else {
        return 0;
    };
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let Some(old) = read_ptr(task, config.task_cred) else {
        return 0;
    };
    if !becomes_root(config, old, new) {
        return 0;
    }
    let subject = read_ptr(file, config.file_inode)
        .and_then(|inode| inode_identity(config, inode))
        .unwrap_or((0, 0));
    let act = Act {
        hook: HOST_REFUSE_HOOK_GAINS_ROOT,
        object: 0,
        object_dev: 0,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: file_name(config, file),
        subject: Some(subject),
        detail: HOST_REFUSE_ROOT_BY_EXEC,
    };
    decide(config, &act)
}

/// Whether `new` makes root, real or effective, of a task `old` shows was
/// neither. A field that does not read decides nothing.
#[inline(always)]
fn becomes_root(config: &HostRefuseConfig, old: *const u8, new: *const u8) -> bool {
    let (Some(old_uid), Some(old_euid), Some(new_uid), Some(new_euid)) = (
        read_value::<u32>(old, config.cred_uid),
        read_value::<u32>(old, config.cred_euid),
        read_value::<u32>(new, config.cred_uid),
        read_value::<u32>(new, config.cred_euid),
    ) else {
        return false;
    };
    old_uid != 0 && old_euid != 0 && (new_uid == 0 || new_euid == 0)
}

/// `LSM_HOOK(int, 0, kernel_read_file, struct file *file, enum kernel_read_file_id id, bool contents)`
///
/// A module read from a file by `finit_module`, compressed or not. The
/// object is the file.
#[lsm(hook = "kernel_read_file")]
pub fn host_refuse_kernel_read_file(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(3);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let id: u32 = ctx.arg(1);
    if id != config.reading_module && id != config.reading_module_compressed {
        return 0;
    }
    let file: *const u8 = ctx.arg(0);
    let (object, object_dev) = read_ptr(file, config.file_inode)
        .and_then(|inode| inode_identity(config, inode))
        .unwrap_or((0, 0));
    let act = Act {
        hook: HOST_REFUSE_HOOK_MODULE_LOAD,
        object,
        object_dev,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: file_name(config, file),
        subject: None,
        detail: HOST_REFUSE_MODULE_FROM_FILE,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, 0, kernel_load_data, enum kernel_load_data_id id, bool contents)`
///
/// A module handed over in memory by `init_module`: no file names it.
#[lsm(hook = "kernel_load_data")]
pub fn host_refuse_kernel_load_data(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let id: u32 = ctx.arg(0);
    if id != config.loading_module {
        return 0;
    }
    let act = Act {
        hook: HOST_REFUSE_HOOK_MODULE_LOAD,
        object: 0,
        object_dev: 0,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: Name::None,
        subject: None,
        detail: HOST_REFUSE_MODULE_FROM_MEMORY,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, 0, ptrace_access_check, struct task_struct *child, unsigned int mode)`
///
/// Attach mode only: `ptrace` attach, and the reads and writes of another
/// process's memory the kernel checks the same way (`process_vm_readv`,
/// `process_vm_writev`, `/proc/<pid>/mem`, `pidfd_getfd`). The read mode,
/// which every listing of `/proc` passes through, is not looked at. The
/// object is the traced process's executable.
#[lsm(hook = "ptrace_access_check")]
pub fn host_refuse_ptrace_access_check(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let mode: u32 = ctx.arg(1);
    if mode & HOST_REFUSE_PTRACE_MODE_ATTACH == 0 {
        return 0;
    }
    let Some(config) = config() else {
        return 0;
    };
    let child: *const u8 = ctx.arg(0);
    let (object, object_dev) = match task_executable(config, child) {
        Executable::File(ino, dev) => (ino, dev),
        Executable::Kernel | Executable::Unreadable => (0, 0),
    };
    let tgid = read_value::<u32>(child, config.task_tgid).unwrap_or(0);
    let act = Act {
        hook: HOST_REFUSE_HOOK_PTRACE,
        object,
        object_dev,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name: Name::None,
        subject: None,
        detail: tgid,
    };
    decide(config, &act)
}

/// `LSM_HOOK(int, 0, sb_mount, const char *dev_name, const struct path *path, const char *type, unsigned long flags, void *data)`
///
/// The `mount` call. Only a new mount is typed: a bind, a move, a remount
/// and a change of propagation ignore the type they are given, so their
/// object is none and only a rule naming no `fs_type` matches them. The
/// record names the type, or the source of a bind or a move.
#[lsm(hook = "sb_mount")]
pub fn host_refuse_sb_mount(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(5);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let dev_name: *const u8 = ctx.arg(0);
    let kind: *const u8 = ctx.arg(2);
    let flags: u64 = ctx.arg(3);
    // The order `path_mount` tests them in.
    let detail = if flags & HOST_REFUSE_MS_REMOUNT != 0 {
        HOST_REFUSE_MOUNT_REMOUNT
    } else if flags & HOST_REFUSE_MS_BIND != 0 {
        HOST_REFUSE_MOUNT_BIND
    } else if flags & HOST_REFUSE_MS_PROPAGATION != 0 {
        HOST_REFUSE_MOUNT_PROPAGATION
    } else if flags & HOST_REFUSE_MS_MOVE != 0 {
        HOST_REFUSE_MOUNT_MOVE
    } else {
        HOST_REFUSE_MOUNT_NEW
    };
    let (object, name) = if detail == HOST_REFUSE_MOUNT_NEW {
        (type_key(kind), kernel_name(kind))
    } else if detail == HOST_REFUSE_MOUNT_BIND || detail == HOST_REFUSE_MOUNT_MOVE {
        (0, kernel_name(dev_name))
    } else {
        (0, Name::None)
    };
    mount_act(config, object, name, detail)
}

/// `LSM_HOOK(int, 0, move_mount, const struct path *from_path, const struct path *to_path)`
///
/// The last step of the new mount interface (`fsopen`, `fsmount`,
/// `move_mount`), and a move through it. The type is read off the mount
/// being attached, so a move of a mount already in place carries the type
/// of that mount.
#[lsm(hook = "move_mount")]
pub fn host_refuse_move_mount(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let from: *const u8 = ctx.arg(0);
    let kind = read_ptr(from, config.path_mnt)
        .and_then(|mnt| read_ptr(mnt, config.vfsmount_sb))
        .and_then(|sb| read_ptr(sb, config.sb_type))
        .and_then(|fs| read_ptr(fs, config.fs_type_name));
    let (object, name) = match kind {
        Some(kind) => (type_key(kind), Name::Kernel(kind)),
        None => (0, Name::None),
    };
    mount_act(config, object, name, HOST_REFUSE_MOUNT_ATTACH)
}

#[inline(always)]
fn mount_act(config: &HostRefuseConfig, object: u64, name: Name, detail: u32) -> i32 {
    let act = Act {
        hook: HOST_REFUSE_HOOK_MOUNT,
        object,
        object_dev: 0,
        protocol: 0,
        family: 0,
        source: HOST_REFUSE_SOURCE_LSM,
        alg: None,
        name,
        subject: None,
        detail,
    };
    decide(config, &act)
}

/// A kernel string as a record's name, none for a null pointer.
#[inline(always)]
fn kernel_name(at: *const u8) -> Name {
    if at.is_null() {
        Name::None
    } else {
        Name::Kernel(at)
    }
}

/// The key of the filesystem type at `kind`, 0 where it does not read.
#[inline(always)]
fn type_key(kind: *const u8) -> u64 {
    if kind.is_null() {
        return 0;
    }
    let mut buffer = [0u8; HOST_REFUSE_FS_TYPE_BYTES];
    let rc = unsafe {
        bpf_probe_read_kernel_str(
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            HOST_REFUSE_FS_TYPE_BYTES as u32,
            kind as *const core::ffi::c_void,
        )
    };
    if rc <= 0 {
        return 0;
    }
    fs_type_key(&buffer)
}

/// The last component of a file's path, as a record's name.
#[inline(always)]
fn file_name(config: &HostRefuseConfig, file: *const u8) -> Name {
    let at = config.file_path + config.path_dentry;
    match read_ptr(file, at).and_then(|dentry| read_ptr(dentry, config.dentry_name)) {
        Some(name) => Name::Kernel(name),
        None => Name::None,
    }
}

/// Where `bpf` is not in `lsm=`: the raw `sys_enter` tracepoint, filtered to
/// `connect`, `bind` and `chroot`, the 32-bit calls included. It reads the
/// arguments the call is about to be given, and the protocol of the socket
/// the descriptor names, and never refuses; userspace acts on the record
/// instead.
///
/// `TP_PROTO(struct pt_regs *regs, long id)`
#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn host_refuse_sys_enter(ctx: RawTracePointContext) -> i32 {
    let Some(config) = config() else {
        return 0;
    };
    let regs: u64 = ctx.arg(0);
    let id: u64 = ctx.arg(1);
    let id = id as u32;
    // The numbers first: every call on the host passes here, and only these
    // few read anything.
    let native = id == config.nr_connect || id == config.nr_bind || id == config.nr_chroot;
    let narrow = config.compat_mask != 0
        && (id == config.compat_nr_connect
            || id == config.compat_nr_bind
            || id == config.compat_nr_chroot);
    if !native && !narrow {
        return 0;
    }
    let regs = regs as *const u8;
    let Some(compat) = compat_call(config, regs) else {
        return 0;
    };
    // A 32-bit call carries its own numbers and registers, and its
    // arguments are 32-bit words.
    let (nr_connect, nr_bind, nr_chroot, at0, at1, width) = if compat {
        (
            config.compat_nr_connect,
            config.compat_nr_bind,
            config.compat_nr_chroot,
            config.compat_regs_arg0,
            config.compat_regs_arg1,
            u64::from(u32::MAX),
        )
    } else {
        (
            config.nr_connect,
            config.nr_bind,
            config.nr_chroot,
            config.regs_arg0,
            config.regs_arg1,
            u64::MAX,
        )
    };
    if id != nr_connect && id != nr_bind && id != nr_chroot {
        return 0;
    }
    let Some(arg0) = read_value::<u64>(regs, at0) else {
        return 0;
    };
    let arg0 = arg0 & width;
    if id == nr_chroot {
        let act = Act {
            hook: HOST_REFUSE_HOOK_CHROOT,
            object: 0,
            object_dev: 0,
            protocol: 0,
            family: 0,
            source: HOST_REFUSE_SOURCE_TRACEPOINT,
            alg: None,
            name: Name::User(arg0 as *const u8),
            subject: None,
            detail: 0,
        };
        decide(config, &act);
        return 0;
    }
    let Some(address) = read_value::<u64>(regs, at1) else {
        return 0;
    };
    let address = address & width;
    let hook = if id == nr_connect {
        HOST_REFUSE_HOOK_CONNECT
    } else {
        HOST_REFUSE_HOOK_BIND
    };
    // The descriptor is an `int`: the low word of the register.
    let protocol = descriptor_protocol(config, arg0 as u32);
    with_scratch(|level| {
        if let Some(act) = address_act(
            address as *const u8,
            hook,
            protocol,
            HOST_REFUSE_SOURCE_TRACEPOINT,
            true,
            level,
        ) {
            decide(config, &act);
        }
    });
    0
}

/// Whether the call entering is a 32-bit one, `None` where the word saying
/// so does not read. Always `false` where the layout names no such word.
#[inline(always)]
fn compat_call(config: &HostRefuseConfig, regs: *const u8) -> Option<bool> {
    if config.compat_mask == 0 {
        return Some(false);
    }
    let base = if config.compat_in_regs != 0 {
        regs
    } else {
        (unsafe { bpf_get_current_task() }) as *const u8
    };
    let word: u32 = read_value(base, config.compat_offset)?;
    Some(word & config.compat_mask != 0)
}

/// The `IPPROTO_*` of the socket open on `fd` in the calling task, 0 where
/// the descriptor names no socket or a step does not read: the walk
/// `task->files->fdt->fd[fd]`, a file whose inode is a socket, then its
/// `socket->sk->sk_protocol`, the field the LSM hooks read.
#[inline(always)]
fn descriptor_protocol(config: &HostRefuseConfig, fd: u32) -> u8 {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let Some(files) = read_ptr(task, config.task_files) else {
        return 0;
    };
    let Some(fdt) = read_ptr(files, config.files_fdt) else {
        return 0;
    };
    let Some(max_fds) = read_value::<u32>(fdt, config.fdtable_max_fds) else {
        return 0;
    };
    // A negative descriptor reads as a word above every table.
    if fd >= max_fds {
        return 0;
    }
    let Some(table) = read_ptr(fdt, config.fdtable_fd) else {
        return 0;
    };
    let slot = table.wrapping_add(fd as usize * core::mem::size_of::<u64>());
    let Some(file) = read_ptr(slot, 0) else {
        return 0;
    };
    let Some(inode) = read_ptr(file, config.file_inode) else {
        return 0;
    };
    let Some(mode) = read_value::<u16>(inode, config.inode_mode) else {
        return 0;
    };
    if mode & HOST_REFUSE_S_IFMT != HOST_REFUSE_S_IFSOCK {
        return 0;
    }
    read_ptr(file, config.file_private_data)
        .and_then(|socket| read_ptr(socket, config.socket_sk))
        .and_then(|sk| read_value::<u16>(sk, config.sock_protocol))
        .map_or(0, |p| p as u8)
}

/// The two socket hooks: the address names the family and the object.
#[inline(always)]
fn socket_hook(ctx: &LsmContext, hook: u8) -> i32 {
    let previous: i32 = ctx.arg(3);
    if previous != 0 {
        return previous;
    }
    let Some(config) = config() else {
        return 0;
    };
    let sock: *const u8 = ctx.arg(0);
    let address: *const u8 = ctx.arg(1);
    let protocol = read_ptr(sock, config.socket_sk)
        .and_then(|sk| read_value::<u16>(sk, config.sock_protocol))
        .map_or(0, |p| p as u8);
    with_scratch(|level| {
        match address_act(
            address,
            hook,
            protocol,
            HOST_REFUSE_SOURCE_LSM,
            false,
            level,
        ) {
            Some(act) => decide(config, &act),
            None => 0,
        }
    })
}

/// The act a socket address describes, `None` for a family no rule names.
/// `user` says whether the address is still in the caller's memory.
#[inline(always)]
fn address_act(
    address: *const u8,
    hook: u8,
    protocol: u8,
    source: u8,
    user: bool,
    level: u32,
) -> Option<Act> {
    let family: u16 = read_any(address, 0, user)?;
    if family == HOST_REFUSE_AF_INET || family == HOST_REFUSE_AF_INET6 {
        let port_be: u16 = read_any(address, 2, user)?;
        return Some(Act {
            hook,
            object: u64::from(u16::from_be(port_be)),
            object_dev: 0,
            protocol,
            family,
            source,
            alg: None,
            name: Name::None,
            subject: None,
            detail: 0,
        });
    }
    if family == HOST_REFUSE_AF_ALG && hook == HOST_REFUSE_HOOK_BIND {
        let scratch = HOST_REFUSE_SCRATCH.get_ptr_mut(level)?;
        // sockaddr_alg: salg_type at 2, salg_name at 24.
        let (kind, name) = unsafe {
            (
                (*scratch).kind.as_mut_ptr(),
                core::ptr::addr_of_mut!((*scratch).key.data.name) as *mut u8,
            )
        };
        read_into(address, 2, kind, HOST_REFUSE_ALG_TYPE_BYTES, user)?;
        read_into(address, 24, name, HOST_REFUSE_ALG_NAME_BYTES, user)?;
        let object = unsafe { packed_type(&(*scratch).kind) };
        return Some(Act {
            hook: HOST_REFUSE_HOOK_ALG_BIND,
            object,
            object_dev: 0,
            protocol: 0,
            family,
            source,
            alg: Some(level),
            name: Name::None,
            subject: None,
            detail: 0,
        });
    }
    None
}

/// The algorithm type as the rule map keys it: its first eight bytes up to
/// the NUL, and a value no key holds for a longer type.
#[inline(always)]
fn packed_type(kind: &[u8; 16]) -> u64 {
    if kind[8] != 0 {
        return u64::MAX;
    }
    let mut packed = [0u8; 8];
    let mut i = 0;
    while i < 8 {
        if kind[i] == 0 {
            break;
        }
        packed[i] = kind[i];
        i += 1;
    }
    u64::from_le_bytes(packed)
}

/// Where the name a record carries is read from.
enum Name {
    None,
    /// A NUL-terminated string in kernel memory.
    Kernel(*const u8),
    /// A NUL-terminated string in the caller's memory.
    User(*const u8),
}

/// One act a hook looks up.
struct Act {
    hook: u8,
    object: u64,
    object_dev: u32,
    protocol: u8,
    family: u16,
    source: u8,
    /// The bind names an algorithm, read into this slot of
    /// `HOST_REFUSE_SCRATCH`.
    alg: Option<u32>,
    name: Name,
    /// The executable the act is about, where it is not the caller's: the
    /// set-user-id file an exec gains root through.
    subject: Option<(u64, u32)>,
    /// `HostRefuseEvent::detail`.
    detail: u32,
}

/// The slot, or `None` until userspace has written a complete one.
#[inline(always)]
fn config() -> Option<&'static HostRefuseConfig> {
    match HOST_REFUSE_CONFIG.get(HOST_REFUSE_CONFIG_SLOT) {
        Some(c) if c.valid != 0 => Some(c),
        _ => None,
    }
}

/// The decision every hook shares: zero to let the act through, the refusal
/// otherwise. A tracepoint's answer is ignored by the kernel.
#[inline(always)]
fn decide(config: &HostRefuseConfig, act: &Act) -> i32 {
    let tgid = (current_pid_tgid() >> 32) as u32;
    if exempt(&config, tgid) {
        return 0;
    }
    let (subject_ino, subject_dev) = match act.subject {
        Some(subject) => subject,
        None => match current_executable(config) {
            Executable::Kernel => return 0,
            Executable::File(ino, dev) => (ino, dev),
            Executable::Unreadable => {
                increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_UNREADABLE);
                (0, 0)
            }
        },
    };
    increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_CHECKED);
    let uid = bpf_get_current_uid_gid() as u32;
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };

    let Some(value) = lookup(act, subject_ino, subject_dev, uid, cgroup_id) else {
        return 0;
    };
    let refused = value.refuse != 0 && value.enforce != 0 && act.source == HOST_REFUSE_SOURCE_LSM;
    if refused {
        increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_REFUSED);
    } else if value.refuse != 0 {
        increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_WOULD_REFUSE);
    } else {
        increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_MATCHED);
    }
    report(&Report {
        act,
        slot: value.slot,
        subject_ino,
        subject_dev,
        tgid,
        uid,
        cgroup_id,
        refused,
    });
    if refused { HOST_REFUSE_REFUSAL } else { 0 }
}

/// The value deciding the act: the four keys, most specific first, and the
/// first whose remaining tests hold.
#[inline(always)]
fn lookup(
    act: &Act,
    subject_ino: u64,
    subject_dev: u32,
    uid: u32,
    cgroup_id: u64,
) -> Option<HostRefuseValue> {
    let mut key = HostRefuseKey {
        object: act.object,
        subject_ino,
        subject_dev,
        object_dev: act.object_dev,
        hook: act.hook,
        _pad: [0; 7],
    };
    for step in 0..4u32 {
        let any_subject = step & 1 == 1;
        let any_object = step >= 2;
        if any_subject && subject_ino == 0 {
            continue;
        }
        if any_object && act.object == 0 {
            continue;
        }
        key.subject_ino = if any_subject { 0 } else { subject_ino };
        key.subject_dev = if any_subject { 0 } else { subject_dev };
        key.object = if any_object { 0 } else { act.object };
        key.object_dev = if any_object { 0 } else { act.object_dev };
        if let Some(value) = unsafe { HOST_REFUSE_RULES.get(&key) } {
            let value = *value;
            if holds(&value, act, uid, cgroup_id) {
                // An exempted executable ends the lookup: the broader key
                // after it is the rule it is exempted from.
                if value.pass != 0 {
                    return None;
                }
                return Some(value);
            }
        }
    }
    None
}

/// Whether the tests a value carries beyond its key hold for the act.
#[inline(always)]
fn holds(value: &HostRefuseValue, act: &Act, uid: u32, cgroup_id: u64) -> bool {
    if value.cgroup_set != 0 {
        let key = HostRefuseCgroupKey {
            cgroup_id,
            set: value.cgroup_set,
            _pad: 0,
        };
        if unsafe { HOST_REFUSE_CGROUPS.get(&key) }.is_none() {
            return false;
        }
    }
    if value.uid_op == HOST_REFUSE_UID_IN || value.uid_op == HOST_REFUSE_UID_NOT_IN {
        let mut listed = false;
        for i in 0..HOST_REFUSE_MAX_UIDS {
            if i < value.uid_count as usize && value.uids[i] == uid {
                listed = true;
            }
        }
        if listed != (value.uid_op == HOST_REFUSE_UID_IN) {
            return false;
        }
    }
    if value.protocols != 0 {
        let bit = if act.protocol == HOST_REFUSE_IPPROTO_TCP {
            HOST_REFUSE_PROTOCOL_TCP
        } else if act.protocol == HOST_REFUSE_IPPROTO_UDP {
            HOST_REFUSE_PROTOCOL_UDP
        } else {
            0
        };
        if value.protocols & bit == 0 {
            return false;
        }
    }
    if value.alg_check != 0 {
        let Some(level) = act.alg else {
            return false;
        };
        let Some(scratch) = HOST_REFUSE_SCRATCH.get_ptr_mut(level) else {
            return false;
        };
        let found = unsafe {
            (*scratch).key.prefix_len = HOST_REFUSE_ALG_KEY_BITS;
            (*scratch).key.data.entry_be = value.entry.to_be();
            HOST_REFUSE_ALGORITHMS.get(&(*scratch).key).is_some()
        };
        if !found {
            return false;
        }
    }
    true
}

/// What the calling task runs.
enum Executable {
    /// A kernel thread, never refused.
    Kernel,
    /// The inode and device of the executable's file.
    File(u64, u32),
    /// A step could not be read.
    Unreadable,
}

/// The executable of the current task, read through `task->mm->exe_file`.
#[inline(always)]
fn current_executable(config: &HostRefuseConfig) -> Executable {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    task_executable(config, task)
}

/// The executable of `task`, read through `task->mm->exe_file`.
#[inline(always)]
fn task_executable(config: &HostRefuseConfig, task: *const u8) -> Executable {
    let Some(mm) = read_value::<u64>(task, config.task_mm) else {
        return Executable::Unreadable;
    };
    if mm == 0 {
        return Executable::Kernel;
    }
    let Some(exe) = read_ptr(mm as *const u8, config.mm_exe_file) else {
        return Executable::Unreadable;
    };
    let Some(inode) = read_ptr(exe, config.file_inode) else {
        return Executable::Unreadable;
    };
    match inode_identity(config, inode) {
        Some((ino, dev)) => Executable::File(ino, dev),
        None => Executable::Unreadable,
    }
}

/// The inode number and device of an inode.
#[inline(always)]
fn inode_identity(config: &HostRefuseConfig, inode: *const u8) -> Option<(u64, u32)> {
    let sb = read_ptr(inode, config.inode_sb)?;
    let ino: u64 = read_value(inode, config.inode_ino)?;
    let dev: u32 = read_value(sb, config.sb_dev)?;
    Some((ino, dev))
}

/// The agent and the warden, each by its number and the start the agent
/// read for it.
#[inline(always)]
fn exempt(config: &HostRefuseConfig, tgid: u32) -> bool {
    let start = |ticks| {
        started_at(
            config.tick_ns,
            config.task_group_leader,
            config.task_start_boottime,
            ticks,
        )
    };
    (tgid == config.agent_tgid && start(config.agent_start_ticks))
        || (config.warden_tgid != 0
            && tgid == config.warden_tgid
            && start(config.warden_start_ticks))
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

/// Read from kernel or from the caller's memory.
#[inline(always)]
fn read_any<T: Default>(base: *const u8, offset: u32, user: bool) -> Option<T> {
    if !user {
        return read_value(base, offset);
    }
    let mut out = T::default();
    let rc = unsafe {
        bpf_probe_read_user(
            &raw mut out as *mut core::ffi::c_void,
            core::mem::size_of::<T>() as u32,
            base.wrapping_add(offset as usize) as *const core::ffi::c_void,
        )
    };
    if rc < 0 { None } else { Some(out) }
}

/// `len` bytes from kernel or from the caller's memory into `out`.
#[inline(always)]
fn read_into(base: *const u8, offset: u32, out: *mut u8, len: usize, user: bool) -> Option<()> {
    let source = base.wrapping_add(offset as usize) as *const core::ffi::c_void;
    let destination = out as *mut core::ffi::c_void;
    let rc = unsafe {
        if user {
            bpf_probe_read_user(destination, len as u32, source)
        } else {
            bpf_probe_read_kernel(destination, len as u32, source)
        }
    };
    if rc < 0 { None } else { Some(()) }
}

/// What one record carries beyond the act.
struct Report<'a> {
    act: &'a Act,
    slot: u32,
    subject_ino: u64,
    subject_dev: u32,
    tgid: u32,
    uid: u32,
    cgroup_id: u64,
    refused: bool,
}

/// When each task, object and rule was last reported
/// (`ebpf_helpers::gate`).
#[btf_map]
static HOST_REFUSE_EVENT_GATE: EventGate = EventGate::new();

/// The key the gate is asked about, off the stack.
#[btf_map]
static HOST_REFUSE_EVENT_GATE_SLOT: NestedEventGateScratch = NestedEventGateScratch::new();

/// Which slots of [`HOST_REFUSE_EVENT_GATE_SLOT`] runs on this CPU hold, one
/// bit each.
#[btf_map]
static HOST_REFUSE_EVENT_GATE_DEPTH: EventGateDepth = EventGateDepth::new();

/// Write one record, counting the loss when the ring is full. The decision
/// is taken whatever happens here.
#[inline(always)]
fn report(r: &Report<'_>) {
    // A refused act retried in a loop is one record a second per task,
    // object and rule; the counters stay exact.
    if !nested_flow_event_due(
        &HOST_REFUSE_EVENT_GATE,
        &HOST_REFUSE_EVENT_GATE_SLOT,
        &HOST_REFUSE_EVENT_GATE_DEPTH,
        &[
            r.act.object as u32,
            (r.act.object >> 32) as u32,
            r.act.object_dev,
            r.tgid,
        ],
        &[
            r.cgroup_id as u32,
            (r.cgroup_id >> 32) as u32,
            r.uid,
            r.slot,
        ],
        r.act.family,
        u16::from(r.refused),
        r.act.protocol,
        r.act.hook,
        r.act.detail,
    ) {
        return;
    }
    let Some(mut entry) = HOST_REFUSE_EVENTS.reserve(0) else {
        increment_metric!(HOST_REFUSE_METRICS, HOST_REFUSE_METRIC_EVENT_LOST);
        return;
    };
    let event = entry.as_mut_ptr();
    unsafe {
        (*event).at_ns = bpf_ktime_get_boot_ns();
        (*event).cgroup_id = r.cgroup_id;
        (*event).subject_ino = r.subject_ino;
        (*event).object = r.act.object;
        (*event).subject_dev = r.subject_dev;
        (*event).object_dev = r.act.object_dev;
        (*event).pid = current_pid_tgid() as u32;
        (*event).tgid = r.tgid;
        (*event).uid = r.uid;
        (*event).slot = r.slot;
        (*event).hook = r.act.hook;
        (*event).refused = u8::from(r.refused);
        (*event).source = r.act.source;
        (*event).protocol = r.act.protocol;
        (*event).family = r.act.family;
        (*event)._pad = 0;
        (*event).alg_type = [0; 16];
        (*event).name = [0; HOST_REFUSE_NAME_BYTES];
        (*event).detail = r.act.detail;
        (*event)._pad2 = 0;
    }
    let name = unsafe { core::ptr::addr_of_mut!((*event).name) } as *mut core::ffi::c_void;
    if let Some(level) = r.act.alg {
        if let Some(scratch) = HOST_REFUSE_SCRATCH.get_ptr(level) {
            unsafe {
                bpf_probe_read_kernel(
                    core::ptr::addr_of_mut!((*event).alg_type) as *mut core::ffi::c_void,
                    16,
                    core::ptr::addr_of!((*scratch).kind) as *const core::ffi::c_void,
                );
                bpf_probe_read_kernel(
                    name,
                    HOST_REFUSE_ALG_NAME_BYTES as u32,
                    core::ptr::addr_of!((*scratch).key.data.name) as *const core::ffi::c_void,
                );
            }
        }
    }
    match r.act.name {
        Name::None => {}
        Name::Kernel(source) => unsafe {
            bpf_probe_read_kernel_str(
                name,
                HOST_REFUSE_NAME_BYTES as u32,
                source as *const core::ffi::c_void,
            );
        },
        Name::User(source) => unsafe {
            bpf_probe_read_user_str(
                name,
                HOST_REFUSE_NAME_BYTES as u32,
                source as *const core::ffi::c_void,
            );
        },
    }
    entry.submit(0);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
