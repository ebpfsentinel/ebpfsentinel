#![allow(unsafe_code)] // Required for eBPF RingBuf record parsing (read_unaligned)

//! The host rules decided in the kernel: the `lsm-host-refuse` object.
//!
//! The domain hands a [`HostRefusalPlan`] whose paths are still names. This
//! adapter resolves each to the device and inode the kernel compares, writes
//! one key per caller executable and object a rule names, and reads back
//! what the hooks matched. Where the BPF LSM is active the LSM programs
//! attach and a rule in force refuses with `EPERM`. Where it is not, the raw
//! `sys_enter` tracepoint reports connect, bind and chroot as they are
//! called and refuses nothing; it is attached the first time the rules need
//! one of those hooks, since it runs on every system call of the host.
//! Gaining root, module loads, ptrace attaches and mounts have no such
//! fallback: they are heard at their LSM hooks or not at all.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap as AyaHashMap, MapData, RingBuf};
use domain::common::error::DomainError;
use domain::hostrule::{
    ChrootTarget, HostRefusalPlan, HostRefusalRecord, KernelRule, ObjectKey, REFUSE_PROTOCOL_TCP,
    REFUSE_PROTOCOL_UDP, RefusalAct, RefusalAlgorithm, RefusalUids, RefuseHook,
};
use ebpf_common::bpf_guard::BpfGuardTask;
use ebpf_common::exec_network::kernel_dev;
use ebpf_common::host_refuse::{
    HOST_REFUSE_ALG_NAME_BYTES, HOST_REFUSE_CONFIG_SLOT, HOST_REFUSE_HOOK_ALG_BIND,
    HOST_REFUSE_HOOK_BIND, HOST_REFUSE_HOOK_CHROOT, HOST_REFUSE_HOOK_CONNECT,
    HOST_REFUSE_HOOK_EXEC, HOST_REFUSE_HOOK_GAINS_ROOT, HOST_REFUSE_HOOK_MODULE_LOAD,
    HOST_REFUSE_HOOK_MOUNT, HOST_REFUSE_HOOK_PTRACE, HOST_REFUSE_IPPROTO_TCP,
    HOST_REFUSE_IPPROTO_UDP, HOST_REFUSE_MAX_UIDS, HOST_REFUSE_MODULE_FROM_MEMORY,
    HOST_REFUSE_MOUNT_ATTACH, HOST_REFUSE_MOUNT_BIND, HOST_REFUSE_MOUNT_MOVE,
    HOST_REFUSE_MOUNT_NEW, HOST_REFUSE_MOUNT_PROPAGATION, HOST_REFUSE_MOUNT_REMOUNT,
    HOST_REFUSE_PROTOCOL_TCP, HOST_REFUSE_PROTOCOL_UDP, HOST_REFUSE_ROOT_BY_EXEC,
    HOST_REFUSE_SOURCE_TRACEPOINT, HOST_REFUSE_UID_ANY, HOST_REFUSE_UID_IN, HOST_REFUSE_UID_NOT_IN,
    HostRefuseAlgKey, HostRefuseCgroupKey, HostRefuseConfig, HostRefuseEvent, HostRefuseKey,
    HostRefuseValue, alg_prefixlen, fs_type_key_of, pack_alg_type,
};
use ebpfsentinel_warden_client::{ReconnectingClient, TaskIdentity};
use ports::secondary::host_refusal_port::{HostRefusalPort, HostRefusalRoute};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use super::event_reader::{drain_tick, watch_ringbuf};
use super::kfunc;
use super::kfunc_attach;
use super::loader::EbpfLoader;
use super::map_store::MapStore;
use super::ringbuf_observer::{DrainTrigger, RingBufObserver};

/// The object the refusal is loaded from, and the source its records are
/// counted under.
pub const HOST_REFUSE_OBJECT: &str = "lsm-host-refuse";
/// The program deciding an exec.
pub const HOST_REFUSE_EXEC_PROGRAM: &str = "host_refuse_bprm_check";
/// The program deciding a connect.
pub const HOST_REFUSE_CONNECT_PROGRAM: &str = "host_refuse_socket_connect";
/// The program deciding a datagram or Fast Open send to an address, as the
/// connect to it, and a send on a connected socket as the connect to its
/// peer.
pub const HOST_REFUSE_SENDMSG_PROGRAM: &str = "host_refuse_socket_sendmsg";
/// The program deciding an accept as a bind of the listening port.
pub const HOST_REFUSE_ACCEPT_PROGRAM: &str = "host_refuse_socket_accept";
/// The program deciding a bind, internet or `AF_ALG`.
pub const HOST_REFUSE_BIND_PROGRAM: &str = "host_refuse_socket_bind";
/// The program deciding a chroot.
pub const HOST_REFUSE_CHROOT_PROGRAM: &str = "host_refuse_path_chroot";
/// The program deciding a `setuid` and its kin that makes the caller root.
pub const HOST_REFUSE_SETUID_PROGRAM: &str = "host_refuse_task_fix_setuid";
/// The program deciding an exec of a set-user-id file that makes root.
pub const HOST_REFUSE_SETUID_EXEC_PROGRAM: &str = "host_refuse_bprm_creds_from_file";
/// The program deciding a module loaded from a file.
pub const HOST_REFUSE_MODULE_FILE_PROGRAM: &str = "host_refuse_kernel_read_file";
/// The program deciding a module loaded from memory.
pub const HOST_REFUSE_MODULE_DATA_PROGRAM: &str = "host_refuse_kernel_load_data";
/// The program deciding a ptrace attach.
pub const HOST_REFUSE_PTRACE_PROGRAM: &str = "host_refuse_ptrace_access_check";
/// The program deciding a mount through `mount(2)`.
pub const HOST_REFUSE_MOUNT_PROGRAM: &str = "host_refuse_sb_mount";
/// The program deciding a mount attached through `move_mount(2)`.
pub const HOST_REFUSE_MOVE_MOUNT_PROGRAM: &str = "host_refuse_move_mount";
/// The program refusing a replacement of the executable through `prctl`
/// while a rule in force names an executable.
pub const HOST_REFUSE_PRCTL_PROGRAM: &str = "host_refuse_task_prctl";
/// The fallback, reporting without the BPF LSM.
pub const HOST_REFUSE_TRACEPOINT_PROGRAM: &str = "host_refuse_sys_enter";

/// The raw tracepoint the fallback is attached to, as the warden lists it.
pub const HOST_REFUSE_TRACEPOINT: &str = "sys_enter";

/// The four LSM programs the route rests on, each with a fallback.
pub const HOST_REFUSE_CORE_PROGRAMS: [&str; 4] = [
    HOST_REFUSE_EXEC_PROGRAM,
    HOST_REFUSE_CONNECT_PROGRAM,
    HOST_REFUSE_BIND_PROGRAM,
    HOST_REFUSE_CHROOT_PROGRAM,
];

/// The LSM programs with no fallback, each with the kernel function behind
/// its hook and the number of parameters the program was written for: it
/// reads the previous program's verdict from the argument after them, so a
/// kernel whose hook takes another count is not attached to.
pub const HOST_REFUSE_HOST_PROGRAMS: [(&str, &str, u32); 10] = [
    (HOST_REFUSE_SENDMSG_PROGRAM, "bpf_lsm_socket_sendmsg", 3),
    (HOST_REFUSE_ACCEPT_PROGRAM, "bpf_lsm_socket_accept", 2),
    (HOST_REFUSE_SETUID_PROGRAM, "bpf_lsm_task_fix_setuid", 3),
    (
        HOST_REFUSE_SETUID_EXEC_PROGRAM,
        "bpf_lsm_bprm_creds_from_file",
        2,
    ),
    (
        HOST_REFUSE_MODULE_FILE_PROGRAM,
        "bpf_lsm_kernel_read_file",
        3,
    ),
    (
        HOST_REFUSE_MODULE_DATA_PROGRAM,
        "bpf_lsm_kernel_load_data",
        2,
    ),
    (HOST_REFUSE_PTRACE_PROGRAM, "bpf_lsm_ptrace_access_check", 2),
    (HOST_REFUSE_MOUNT_PROGRAM, "bpf_lsm_sb_mount", 5),
    (HOST_REFUSE_MOVE_MOUNT_PROGRAM, "bpf_lsm_move_mount", 2),
    (HOST_REFUSE_PRCTL_PROGRAM, "bpf_lsm_task_prctl", 5),
];

/// Every LSM program, which loads only on a kernel built with the BPF LSM:
/// the object is still worth loading for its fallback without them.
pub const HOST_REFUSE_LSM_PROGRAMS: [&str; 14] = [
    HOST_REFUSE_EXEC_PROGRAM,
    HOST_REFUSE_CONNECT_PROGRAM,
    HOST_REFUSE_SENDMSG_PROGRAM,
    HOST_REFUSE_ACCEPT_PROGRAM,
    HOST_REFUSE_BIND_PROGRAM,
    HOST_REFUSE_CHROOT_PROGRAM,
    HOST_REFUSE_SETUID_PROGRAM,
    HOST_REFUSE_SETUID_EXEC_PROGRAM,
    HOST_REFUSE_MODULE_FILE_PROGRAM,
    HOST_REFUSE_MODULE_DATA_PROGRAM,
    HOST_REFUSE_PTRACE_PROGRAM,
    HOST_REFUSE_MOUNT_PROGRAM,
    HOST_REFUSE_MOVE_MOUNT_PROGRAM,
    HOST_REFUSE_PRCTL_PROGRAM,
];

/// What the agent can say about the refusal program, for the start-up log,
/// the capability report and the refusals endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRefuseStatus {
    /// A route is attached and reading the rules.
    pub attached: bool,
    /// Which mechanism decides.
    pub route: HostRefusalRoute,
    /// How many rules the kernel holds.
    pub rules: usize,
    /// Why the kernel refuses nothing, in one sentence. `None` when the BPF
    /// LSM decides.
    pub reason: Option<String>,
    /// Why gaining root, module loads, ptrace attaches and mounts are not
    /// heard, in one sentence. `None` when their hooks are attached.
    pub host_hooks: Option<String>,
}

impl Default for HostRefuseStatus {
    fn default() -> Self {
        Self {
            attached: false,
            route: HostRefusalRoute::None,
            rules: 0,
            reason: None,
            host_hooks: Some("the BPF LSM hooks are not attached".to_string()),
        }
    }
}

static STATUS: OnceLock<Mutex<HostRefuseStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<HostRefuseStatus> {
    STATUS.get_or_init(|| Mutex::new(HostRefuseStatus::default()))
}

/// Publish what the agent can say about the refusal program.
pub fn publish_status(status: HostRefuseStatus) {
    let mut held = status_cell().lock().unwrap_or_else(PoisonError::into_inner);
    *held = status;
}

/// What the agent can currently say about the refusal program.
#[must_use]
pub fn status() -> HostRefuseStatus {
    status_cell()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The offsets the hooks walk, read off the running kernel's BTF, with the
/// system call layout the fallback reads.
///
/// All or an error: a hook handed a partial layout would read some other
/// field as an inode and decide on whatever it found there.
///
/// # Errors
///
/// Returns the struct or member the kernel's BTF does not describe.
pub fn resolve_offsets() -> Result<HostRefuseConfig, String> {
    let members = |structure: &str, names: &[&str]| -> Result<Vec<u32>, String> {
        let found = kfunc::vmlinux_struct_member_offsets(structure, names)
            .map_err(|e| format!("the kernel BTF does not describe `{structure}`: {e}"))?;
        names
            .iter()
            .zip(found)
            .map(|(name, offset)| {
                offset.ok_or_else(|| format!("the kernel BTF has no `{structure}.{name}`"))
            })
            .collect()
    };
    let task = members("task_struct", &["mm", "files"])?;
    let mm = members("mm_struct", &["exe_file"])?;
    let file = members("file", &["f_inode", "private_data"])?;
    let inode = members("inode", &["i_ino", "i_sb", "i_mode"])?;
    let files = members("files_struct", &["fdt"])?;
    let fdtable = members("fdtable", &["max_fds", "fd"])?;
    let sb = members("super_block", &["s_dev"])?;
    let bprm = members("linux_binprm", &["file"])?;
    let socket = members("socket", &["sk", "file"])?;
    let sock_common = members("sock_common", &["skc_family", "skc_dport", "skc_num"])?;
    let sock = members("sock", &["sk_protocol"])?;
    let path = members("path", &["dentry"])?;
    let dentry = members("dentry", &["d_name"])?;
    let qstr = members("qstr", &["name"])?;
    let task_more = members("task_struct", &["cred", "tgid"])?;
    let cred = members("cred", &["uid", "euid"])?;
    let bprm_cred = members("linux_binprm", &["cred"])?;
    let file_path = members("file", &["f_path"])?;
    let path_mnt = members("path", &["mnt"])?;
    let vfsmount = members("vfsmount", &["mnt_sb"])?;
    let sb_type = members("super_block", &["s_type"])?;
    let fs_type = members("file_system_type", &["name"])?;
    let modules = module_ids();
    // Without them the agent and the warden are known by number alone.
    let start_walk = super::bpf_guard::start_walk_offsets().unwrap_or([0, 0]);
    let (regs_arg0, regs_arg1) = syscall_args().unwrap_or((0, 0));
    let compat = compat_syscalls().unwrap_or_default();
    let number = |nr: libc::c_long| u32::try_from(nr).unwrap_or(u32::MAX);
    Ok(HostRefuseConfig {
        task_mm: task[0],
        mm_exe_file: mm[0],
        file_inode: file[0],
        inode_ino: inode[0],
        inode_sb: inode[1],
        sb_dev: sb[0],
        bprm_file: bprm[0],
        socket_sk: socket[0],
        socket_file: socket[1],
        sk_family: sock_common[0],
        sk_dport: sock_common[1],
        sk_num: sock_common[2],
        sock_protocol: sock[0],
        task_files: task[1],
        files_fdt: files[0],
        fdtable_max_fds: fdtable[0],
        fdtable_fd: fdtable[1],
        file_private_data: file[1],
        inode_mode: inode[2],
        path_dentry: path[0],
        dentry_name: dentry[0] + qstr[0],
        regs_arg0,
        regs_arg1,
        nr_connect: number(libc::SYS_connect),
        nr_bind: number(libc::SYS_bind),
        nr_chroot: number(libc::SYS_chroot),
        compat_in_regs: u32::from(compat.in_regs),
        compat_offset: compat.offset,
        compat_mask: compat.mask,
        compat_regs_arg0: compat.arg0,
        compat_regs_arg1: compat.arg1,
        compat_nr_connect: compat.connect,
        compat_nr_bind: compat.bind,
        compat_nr_chroot: compat.chroot,
        task_cred: task_more[0],
        task_tgid: task_more[1],
        cred_uid: cred[0],
        cred_euid: cred[1],
        bprm_cred: bprm_cred[0],
        file_path: file_path[0],
        path_mnt: path_mnt[0],
        vfsmount_sb: vfsmount[0],
        sb_type: sb_type[0],
        fs_type_name: fs_type[0],
        reading_module: modules.reading,
        reading_module_compressed: modules.reading_compressed,
        loading_module: modules.loading,
        task_group_leader: start_walk[0],
        task_start_boottime: start_walk[1],
        ..HostRefuseConfig::default()
    })
}

/// The module ids of `enum kernel_read_file_id` and `enum
/// kernel_load_data_id`, `u32::MAX` for one the kernel does not name, which
/// no id the hook is handed equals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleIds {
    pub reading: u32,
    pub reading_compressed: u32,
    pub loading: u32,
}

/// The module ids of the running kernel, read off its BTF: the enums gain
/// members from one release to the next.
#[must_use]
pub fn module_ids() -> ModuleIds {
    let value = |name: &str, member: &str| {
        kfunc::vmlinux_enum_values(name, &[member])
            .ok()
            .and_then(|found| found.first().copied().flatten())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(u32::MAX)
    };
    ModuleIds {
        reading: value("kernel_read_file_id", "READING_MODULE"),
        reading_compressed: value("kernel_read_file_id", "READING_MODULE_COMPRESSED"),
        loading: value("kernel_load_data_id", "LOADING_MODULE"),
    }
}

/// How a 32-bit call reaches `sys_enter` on this architecture: the word
/// marking it, the registers its first two arguments sit in, and its
/// numbers, which are another table than the 64-bit one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompatSyscalls {
    /// The word is in `pt_regs`, rather than in `task_struct`.
    pub in_regs: bool,
    /// The offset of the word.
    pub offset: u32,
    /// Its bit set during a 32-bit call. Zero where the fallback cannot
    /// tell one: it then reads every call by the 64-bit table.
    pub mask: u32,
    /// `pt_regs` member of the first argument.
    pub arg0: u32,
    /// `pt_regs` member of the second argument.
    pub arg1: u32,
    /// The 32-bit `connect` number.
    pub connect: u32,
    /// The 32-bit `bind` number.
    pub bind: u32,
    /// The 32-bit `chroot` number.
    pub chroot: u32,
}

/// `TS_COMPAT` in x86's `thread_info.status`, set for the length of a
/// 32-bit call (`arch/x86/include/asm/thread_info.h`).
const X86_TS_COMPAT: u32 = 0x0002;
/// `PSR_MODE32_BIT` in arm64's `pstate`, set while the task runs `AArch32`
/// (`arch/arm64/include/uapi/asm/ptrace.h`).
const ARM64_PSR_MODE32_BIT: u32 = 0x10;
/// Where `pstate` sits in arm64's `pt_regs`: after `regs[31]`, `sp` and
/// `pc` of the `user_pt_regs` it opens with.
const ARM64_PSTATE_OFFSET: u32 = 33 * 8;

/// The 32-bit layout of this architecture, `None` where the fallback does
/// not tell a 32-bit call apart: its kernel BTF names no `thread_info`
/// status, or the architecture is one the fallback does not read.
///
/// The numbers are the ABI's: `arch/x86/entry/syscalls/syscall_32.tbl`
/// (`chroot` 61, `bind` 361, `connect` 362) and
/// `arch/arm/tools/syscall.tbl` (`chroot` 61, `bind` 282, `connect` 283).
/// An i386 program reaching the socket calls through `socketcall` (102)
/// passes none of them, and is not read.
#[must_use]
pub fn compat_syscalls() -> Option<CompatSyscalls> {
    if cfg!(target_arch = "x86_64") {
        let task = kfunc::vmlinux_struct_member_offsets("task_struct", &["thread_info"]).ok()?;
        let info = kfunc::vmlinux_struct_member_offsets("thread_info", &["status"]).ok()?;
        let regs = kfunc::vmlinux_struct_member_offsets("pt_regs", &["bx", "cx"]).ok()?;
        Some(CompatSyscalls {
            in_regs: false,
            offset: task
                .first()
                .copied()??
                .checked_add(info.first().copied()??)?,
            mask: X86_TS_COMPAT,
            arg0: regs.first().copied()??,
            arg1: regs.get(1).copied()??,
            connect: 362,
            bind: 361,
            chroot: 61,
        })
    } else if cfg!(target_arch = "aarch64") {
        Some(CompatSyscalls {
            in_regs: true,
            offset: ARM64_PSTATE_OFFSET,
            mask: ARM64_PSR_MODE32_BIT,
            arg0: 0,
            arg1: 8,
            connect: 283,
            bind: 282,
            chroot: 61,
        })
    } else {
        None
    }
}

/// Where the first two system call arguments sit in `pt_regs`, `None` on an
/// architecture the fallback does not read.
#[must_use]
pub fn syscall_args() -> Option<(u32, u32)> {
    if cfg!(target_arch = "x86_64") {
        let found = kfunc::vmlinux_struct_member_offsets("pt_regs", &["di", "si"]).ok()?;
        Some((found.first().copied()??, found.get(1).copied()??))
    } else if cfg!(target_arch = "aarch64") {
        // `regs[31]` opens arm64's `pt_regs`, inside an anonymous union the
        // BTF walk does not name: the first two arguments are its first two
        // words.
        Some((0, 8))
    } else {
        None
    }
}

/// The warden in the agent's own pid namespace, an empty entry when none
/// runs or when it runs in another namespace, where the agent cannot number
/// it. Blocks on the warden's socket.
#[must_use]
pub fn warden_task() -> BpfGuardTask {
    warden_identity().map_or_else(BpfGuardTask::default, |identity| {
        super::bpf_guard::task_entry(&identity)
    })
}

fn warden_identity() -> Option<TaskIdentity> {
    let sock = std::env::var_os(super::bpf_guard::WARDEN_SOCK_ENV).filter(|p| !p.is_empty())?;
    let me = TaskIdentity::of_self().ok()?;
    match ReconnectingClient::new(PathBuf::from(sock)).identity() {
        Ok(warden) if warden.pid_ns_dev == me.pid_ns_dev && warden.pid_ns_ino == me.pid_ns_ino => {
            Some(warden)
        }
        Ok(_) => None,
        Err(e) => {
            warn!("host refusal: the warden did not name itself, so its acts are decided too: {e}");
            None
        }
    }
}

/// The device and inode the kernel compares for the executable at `path`,
/// following symlinks.
///
/// # Errors
///
/// Returns the I/O error of the `stat`, or one saying the path is not a
/// regular file.
pub fn executable_identity(path: &str) -> std::io::Result<(u64, u32)> {
    let (meta, dev) = super::superblock::identity(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok((meta.ino(), kernel_dev(libc::major(dev), libc::minor(dev))))
}

/// The executables the rules name, by the identity the kernel reports, so
/// a record names its caller and its object the way a rule wrote them.
pub type RefusalNames = HashMap<(u64, u32), String>;

/// A plan as the kernel holds it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompiledRefusals {
    pub rules: HashMap<HostRefuseKey, HostRefuseValue>,
    /// Algorithm names, each with its `prefixlen`.
    pub algorithms: Vec<(u32, HostRefuseAlgKey)>,
    pub names: RefusalNames,
    /// What did not resolve, each in one phrase.
    pub missing: Vec<String>,
}

/// The kernel's code for `hook`.
#[must_use]
pub fn hook_code(hook: RefuseHook) -> u8 {
    match hook {
        RefuseHook::Exec => HOST_REFUSE_HOOK_EXEC,
        RefuseHook::Connect => HOST_REFUSE_HOOK_CONNECT,
        RefuseHook::Bind => HOST_REFUSE_HOOK_BIND,
        RefuseHook::Chroot => HOST_REFUSE_HOOK_CHROOT,
        RefuseHook::AlgBind => HOST_REFUSE_HOOK_ALG_BIND,
        RefuseHook::GainsRoot => HOST_REFUSE_HOOK_GAINS_ROOT,
        RefuseHook::ModuleLoad => HOST_REFUSE_HOOK_MODULE_LOAD,
        RefuseHook::Ptrace => HOST_REFUSE_HOOK_PTRACE,
        RefuseHook::Mount => HOST_REFUSE_HOOK_MOUNT,
    }
}

/// The hook a kernel code names, `None` for one this build does not know.
#[must_use]
pub fn hook_of(code: u8) -> Option<RefuseHook> {
    RefuseHook::ALL.into_iter().find(|h| hook_code(*h) == code)
}

fn value_of(rule: &KernelRule, entry: u32, enforced: bool, uids: &RefusalUids) -> HostRefuseValue {
    let mut value = HostRefuseValue {
        slot: rule.slot,
        entry,
        cgroup_set: if rule.narrowed { rule.slot } else { 0 },
        enforce: u8::from(rule.refuse && enforced),
        refuse: u8::from(rule.refuse),
        uid_op: HOST_REFUSE_UID_ANY,
        ..HostRefuseValue::default()
    };
    let listed = match uids {
        RefusalUids::Any => None,
        RefusalUids::In(list) => Some((HOST_REFUSE_UID_IN, list)),
        RefusalUids::NotIn(list) => Some((HOST_REFUSE_UID_NOT_IN, list)),
    };
    if let Some((op, list)) = listed {
        value.uid_op = op;
        for (slot, uid) in value
            .uids
            .iter_mut()
            .zip(list.iter().take(HOST_REFUSE_MAX_UIDS))
        {
            *slot = *uid;
        }
        value.uid_count = u8::try_from(list.len().min(HOST_REFUSE_MAX_UIDS)).unwrap_or(0);
    }
    value
}

fn protocol_bits(protocols: u8) -> u8 {
    let mut bits = 0;
    if protocols & REFUSE_PROTOCOL_TCP != 0 {
        bits |= HOST_REFUSE_PROTOCOL_TCP;
    }
    if protocols & REFUSE_PROTOCOL_UDP != 0 {
        bits |= HOST_REFUSE_PROTOCOL_UDP;
    }
    bits
}

fn algorithm_key(entry: u32, algorithm: &RefusalAlgorithm) -> Option<(u32, HostRefuseAlgKey)> {
    let (text, exact) = match algorithm {
        RefusalAlgorithm::Exact(name) => (name, true),
        RefusalAlgorithm::Prefix(stem) => (stem, false),
    };
    let bytes = text.as_bytes();
    // An exact name keeps room for its terminating NUL.
    if bytes.len() >= HOST_REFUSE_ALG_NAME_BYTES {
        return None;
    }
    let mut key = HostRefuseAlgKey {
        entry_be: entry.to_be(),
        ..HostRefuseAlgKey::default()
    };
    key.name[..bytes.len()].copy_from_slice(bytes);
    Some((alg_prefixlen(bytes.len(), exact), key))
}

/// Compile `plan` to the kernel's keys, `enforced` naming the rules in
/// force, `resolve` turning an executable's path into the identity the
/// kernel compares.
///
/// A path that does not resolve is left out and named rather than failing
/// the plan: a set shared across a fleet names executables one node does
/// not carry. Two paths resolving to one file under two rules, a link and
/// its target, would write one key twice: the second is left out and named.
pub fn compile(
    plan: &HostRefusalPlan,
    enforced: &[&str],
    resolve: &mut dyn FnMut(&str) -> std::io::Result<(u64, u32)>,
) -> CompiledRefusals {
    let mut out = CompiledRefusals::default();
    let mut owners: HashMap<HostRefuseKey, &str> = HashMap::new();
    let mut entry = 0u32;
    for rule in plan.rules() {
        let in_force = enforced.contains(&rule.id.as_str());
        for refusal in &rule.entries {
            entry += 1;
            let mut value = value_of(rule, entry, in_force, &refusal.uids);
            value.protocols = protocol_bits(refusal.protocols);
            value.alg_check = u8::from(!refusal.algorithms.is_empty());
            for algorithm in &refusal.algorithms {
                if let Some(key) = algorithm_key(entry, algorithm) {
                    out.algorithms.push(key);
                }
            }
            let keys = refusal.keys().into_iter().map(|k| (k, false));
            let passes = refusal.pass_keys().into_iter().map(|k| (k, true));
            for ((hook, subject, object), pass) in keys.chain(passes) {
                let mut key = HostRefuseKey {
                    hook: hook_code(hook),
                    ..HostRefuseKey::default()
                };
                if let Some(path) = &subject {
                    match resolve(path) {
                        Ok((ino, dev)) => {
                            key.subject_ino = ino;
                            key.subject_dev = dev;
                            out.names.insert((ino, dev), path.clone());
                        }
                        Err(e) => {
                            out.missing
                                .push(format!("rule `{}`: caller {path}: {e}", rule.id));
                            continue;
                        }
                    }
                }
                match &object {
                    ObjectKey::Any => {}
                    ObjectKey::Path(path) => match resolve(path) {
                        Ok((ino, dev)) => {
                            key.object = ino;
                            key.object_dev = dev;
                            out.names.insert((ino, dev), path.clone());
                        }
                        Err(e) => {
                            out.missing
                                .push(format!("rule `{}`: file {path}: {e}", rule.id));
                            continue;
                        }
                    },
                    ObjectKey::Port(port) => key.object = u64::from(*port),
                    ObjectKey::Type(kind) => match pack_alg_type(kind.as_bytes()) {
                        Some(packed) => key.object = packed,
                        None => continue,
                    },
                    ObjectKey::FsType(kind) => match fs_type_key_of(kind) {
                        Some(hashed) => key.object = hashed,
                        None => continue,
                    },
                }
                // An exempted executable that does not resolve exempts
                // nothing, and the rule still holds: named, not failed.
                let value = HostRefuseValue {
                    pass: u8::from(pass),
                    ..value
                };
                match owners.get(&key) {
                    Some(owner) if *owner == rule.id => {}
                    Some(owner) => out.missing.push(format!(
                        "rule `{}`: {} resolves to the file `{owner}` already names, and one \
                         key holds one rule",
                        rule.id,
                        subject.as_deref().unwrap_or("its executable")
                    )),
                    None => {
                        owners.insert(key, rule.id.as_str());
                        out.rules.insert(key, value);
                    }
                }
            }
        }
    }
    out
}

/// The maps a loaded refusal object decides with.
struct Maps {
    config: Array<MapData, HostRefuseConfig>,
    rules: AyaHashMap<MapData, HostRefuseKey, HostRefuseValue>,
    cgroups: AyaHashMap<MapData, HostRefuseCgroupKey, u8>,
    algorithms: LpmTrie<MapData, HostRefuseAlgKey, u8>,
    held_rules: HashMap<HostRefuseKey, HostRefuseValue>,
    held_algorithms: Vec<(u32, HostRefuseAlgKey)>,
    held_cgroups: HashSet<HostRefuseCgroupKey>,
    /// The cgroups learned per rule, kept by id so a rule renumbered by a
    /// reload keeps the workloads it already narrowed to.
    learned: HashMap<String, BTreeSet<u64>>,
    /// The rule in each slot, narrowed ones only.
    narrowed: HashMap<u32, String>,
    /// The fallback's link, attached the first time a rule needs it.
    tracepoint: Option<OwnedFd>,
    /// The slot as last written, `None` until armed.
    armed: Option<HostRefuseConfig>,
    /// Whether a rule decides connect, whether one decides bind, and whether
    /// one in force names an executable: what turns on the decision of
    /// connected sends, of accepts and of executable replacements.
    uses: (bool, bool, bool),
}

fn engine(what: &str, e: impl std::fmt::Display) -> DomainError {
    DomainError::EngineError(format!("{what}: {e}"))
}

impl Maps {
    /// Write the slot with the hooks `uses` turns on, once armed.
    fn set_uses(&mut self, uses: (bool, bool, bool)) -> Result<(), DomainError> {
        self.uses = uses;
        let Some(armed) = self.armed else {
            return Ok(());
        };
        let slot = HostRefuseConfig {
            decide_connected: u32::from(uses.0),
            decide_accept: u32::from(uses.1),
            refuse_executable_replacement: u32::from(uses.2),
            ..armed
        };
        if slot == armed {
            return Ok(());
        }
        self.config
            .set(HOST_REFUSE_CONFIG_SLOT, &slot, 0)
            .map_err(|e| engine("HOST_REFUSE_CONFIG write failed", e))?;
        self.armed = Some(slot);
        Ok(())
    }

    fn write(&mut self, compiled: &CompiledRefusals) -> Result<(), DomainError> {
        // Algorithm names first, so a value testing them never finds its
        // entry empty; keys new or changed next; what is gone last.
        for (len, key) in &compiled.algorithms {
            if !self.held_algorithms.contains(&(*len, *key)) {
                self.algorithms
                    .insert(&Key::new(*len, *key), &1, 0)
                    .map_err(|e| engine("HOST_REFUSE_ALGORITHMS write failed", e))?;
                self.held_algorithms.push((*len, *key));
            }
        }
        for (key, value) in &compiled.rules {
            if self.held_rules.get(key) != Some(value) {
                self.rules
                    .insert(key, value, 0)
                    .map_err(|e| engine("HOST_REFUSE_RULES write failed", e))?;
                self.held_rules.insert(*key, *value);
            }
        }
        let stale: Vec<HostRefuseKey> = self
            .held_rules
            .keys()
            .filter(|k| !compiled.rules.contains_key(k))
            .copied()
            .collect();
        for key in stale {
            if let Err(e) = self.rules.remove(&key) {
                debug!("HOST_REFUSE_RULES entry already gone: {e}");
            }
            self.held_rules.remove(&key);
        }
        let (kept, gone): (Vec<_>, Vec<_>) = self
            .held_algorithms
            .drain(..)
            .partition(|held| compiled.algorithms.contains(held));
        for (len, key) in gone {
            if let Err(e) = self.algorithms.remove(&Key::new(len, key)) {
                debug!("HOST_REFUSE_ALGORITHMS entry already gone: {e}");
            }
        }
        self.held_algorithms = kept;
        Ok(())
    }

    fn renumber(&mut self, plan: &HostRefusalPlan) -> Result<(), DomainError> {
        self.narrowed = plan
            .rules()
            .iter()
            .filter(|r| r.narrowed)
            .map(|r| (r.slot, r.id.clone()))
            .collect();
        let live: HashSet<&String> = self.narrowed.values().collect();
        self.learned.retain(|id, _| live.contains(id));
        let wanted: HashSet<HostRefuseCgroupKey> =
            self.narrowed
                .iter()
                .flat_map(|(slot, id)| {
                    self.learned.get(id).into_iter().flatten().map(|cgroup_id| {
                        HostRefuseCgroupKey {
                            cgroup_id: *cgroup_id,
                            set: *slot,
                            _pad: 0,
                        }
                    })
                })
                .collect();
        for key in wanted.difference(&self.held_cgroups) {
            self.cgroups
                .insert(key, &1, 0)
                .map_err(|e| engine("HOST_REFUSE_CGROUPS write failed", e))?;
        }
        for key in self.held_cgroups.difference(&wanted) {
            if let Err(e) = self.cgroups.remove(key) {
                debug!("HOST_REFUSE_CGROUPS entry already gone: {e}");
            }
        }
        self.held_cgroups = wanted;
        Ok(())
    }
}

/// The kernel side of the host rules, over a loaded refusal object.
pub struct HostRefuseMaps {
    maps: Mutex<Maps>,
    names: Arc<RwLock<RefusalNames>>,
    route: HostRefusalRoute,
    /// The fallback program, attached on first need.
    tracepoint_program: Option<OwnedFd>,
}

impl HostRefuseMaps {
    /// Take the rule, cgroup, algorithm and configuration maps out of a
    /// loaded refusal object that `route` decides through.
    ///
    /// # Errors
    ///
    /// Returns an error when a map is missing or carries another shape, or
    /// when the fallback route has no fallback program.
    pub fn new(loader: &mut EbpfLoader, route: HostRefusalRoute) -> Result<Self, anyhow::Error> {
        // Under a warden the fallback was handed over at start-up and is
        // attached through it: the agent keeps no descriptor of its own.
        let tracepoint_program = if route == HostRefusalRoute::Tracepoint {
            let own = loader.program_fd_owned(HOST_REFUSE_TRACEPOINT_PROGRAM);
            if own.is_none() && !super::preload::handed_over() {
                anyhow::bail!(
                    "program `{HOST_REFUSE_TRACEPOINT_PROGRAM}` is not in the loaded object"
                );
            }
            own
        } else {
            None
        };
        let ebpf: &mut dyn MapStore = loader.ebpf_mut();
        let mut take = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))
        };
        let config = Array::try_from(take("HOST_REFUSE_CONFIG")?)?;
        let rules = AyaHashMap::try_from(take("HOST_REFUSE_RULES")?)?;
        let cgroups = AyaHashMap::try_from(take("HOST_REFUSE_CGROUPS")?)?;
        let algorithms = LpmTrie::try_from(take("HOST_REFUSE_ALGORITHMS")?)?;
        Ok(Self {
            maps: Mutex::new(Maps {
                config,
                rules,
                cgroups,
                algorithms,
                held_rules: HashMap::new(),
                held_algorithms: Vec::new(),
                held_cgroups: HashSet::new(),
                learned: HashMap::new(),
                narrowed: HashMap::new(),
                tracepoint: None,
                armed: None,
                uses: (false, false, false),
            }),
            names: Arc::new(RwLock::new(HashMap::new())),
            route,
            tracepoint_program,
        })
    }

    /// The executables the rules name, shared with the event reader.
    #[must_use]
    pub fn names(&self) -> Arc<RwLock<RefusalNames>> {
        Arc::clone(&self.names)
    }

    // Each map is written in one statement per key, and what the kernel
    // holds is read back into the held sets only once written: a panic
    // elsewhere leaves them agreeing with the kernel.
    fn lock(&self) -> std::sync::MutexGuard<'_, Maps> {
        self.maps.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write the complete slot, which is what turns the hooks on. The agent
    /// and the warden are never decided on.
    ///
    /// # Errors
    ///
    /// Returns the kernel's refusal of the write.
    pub fn arm(
        &self,
        offsets: HostRefuseConfig,
        warden: BpfGuardTask,
    ) -> Result<(), anyhow::Error> {
        let mut maps = self.lock();
        let agent = super::bpf_guard::own_task();
        let tick_ns = if offsets.task_start_boottime == 0 {
            0
        } else {
            super::bpf_guard::common_tick(&agent, &[warden])
        };
        let slot = HostRefuseConfig {
            agent_tgid: agent.tgid,
            warden_tgid: warden.tgid,
            tick_ns,
            agent_start_ticks: agent.start_ticks,
            warden_start_ticks: warden.start_ticks,
            decide_connected: u32::from(maps.uses.0),
            decide_accept: u32::from(maps.uses.1),
            refuse_executable_replacement: u32::from(maps.uses.2),
            valid: 1,
            ..offsets
        };
        maps.config
            .set(HOST_REFUSE_CONFIG_SLOT, &slot, 0)
            .map_err(|e| anyhow::anyhow!("HOST_REFUSE_CONFIG write failed: {e}"))?;
        maps.armed = Some(slot);
        Ok(())
    }

    fn attach_tracepoint(&self, maps: &mut Maps) -> Result<(), DomainError> {
        if maps.tracepoint.is_some() {
            return Ok(());
        }
        let link = match &self.tracepoint_program {
            Some(program) => kfunc_attach::attach_raw_tracepoint(
                HOST_REFUSE_TRACEPOINT_PROGRAM,
                program.as_raw_fd(),
                HOST_REFUSE_TRACEPOINT,
            )
            .map_err(|e| e.to_string()),
            None if self.route == HostRefusalRoute::Tracepoint => {
                super::preload::attach_held(HOST_REFUSE_TRACEPOINT_PROGRAM)
            }
            None => return Ok(()),
        }
        .map_err(|e| engine("the sys_enter fallback did not attach", e))?;
        maps.tracepoint = Some(link);
        info!("host refusal: the sys_enter fallback reports connect, bind and chroot");
        Ok(())
    }
}

/// Whether a rule of `plan` in force refuses on the caller's executable, by
/// naming it or by exempting it: only then can a task gain or shed a rule by
/// replacing the executable its memory map names.
fn names_executable_in_force(plan: &HostRefusalPlan, enforced: &[&str]) -> bool {
    plan.rules().iter().any(|rule| {
        rule.refuse
            && enforced.contains(&rule.id.as_str())
            && rule
                .entries
                .iter()
                .any(|e| !e.subjects.is_empty() || !e.exempt.is_empty())
    })
}

/// Whether the fallback has anything to report for `plan`: an exec is heard
/// by the process table already.
fn needs_tracepoint(plan: &HostRefusalPlan) -> bool {
    [
        RefuseHook::Connect,
        RefuseHook::Bind,
        RefuseHook::Chroot,
        RefuseHook::AlgBind,
    ]
    .into_iter()
    .any(|hook| plan.uses(hook))
}

impl HostRefusalPort for HostRefuseMaps {
    fn route(&self) -> HostRefusalRoute {
        self.route
    }

    fn apply(&self, plan: &HostRefusalPlan, enforced: &[&str]) -> Result<Vec<String>, DomainError> {
        let compiled = compile(plan, enforced, &mut executable_identity);
        let uses = (
            plan.uses(RefuseHook::Connect),
            plan.uses(RefuseHook::Bind),
            names_executable_in_force(plan, enforced),
        );
        let mut maps = self.lock();
        // A hook is turned on before the rules it reads and off after them,
        // so no rule is ever in the kernel undecided on the held socket or
        // on a replaced executable.
        let on = (
            maps.uses.0 || uses.0,
            maps.uses.1 || uses.1,
            maps.uses.2 || uses.2,
        );
        maps.set_uses(on)?;
        maps.write(&compiled)?;
        maps.set_uses(uses)?;
        maps.renumber(plan)?;
        if self.route == HostRefusalRoute::Tracepoint && needs_tracepoint(plan) {
            self.attach_tracepoint(&mut maps)?;
        }
        drop(maps);
        *self.names.write().unwrap_or_else(PoisonError::into_inner) = compiled.names;
        let mut current = status();
        current.rules = plan.rules().len();
        publish_status(current);
        Ok(compiled.missing)
    }

    fn set_enforce(&self, rule: &KernelRule, enforce: bool) -> Result<(), DomainError> {
        let mut maps = self.lock();
        let keys: Vec<HostRefuseKey> = maps
            .held_rules
            .iter()
            .filter(|(_, v)| v.slot == rule.slot && v.refuse != 0)
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let Some(mut value) = maps.held_rules.get(&key).copied() else {
                continue;
            };
            value.enforce = u8::from(enforce);
            maps.rules
                .insert(&key, &value, 0)
                .map_err(|e| engine("HOST_REFUSE_RULES write failed", e))?;
            maps.held_rules.insert(key, value);
        }
        Ok(())
    }

    fn learn_cgroup(&self, slot: u32, cgroup_id: u64) -> Result<(), DomainError> {
        let mut maps = self.lock();
        let Some(id) = maps.narrowed.get(&slot).cloned() else {
            return Ok(());
        };
        let key = HostRefuseCgroupKey {
            cgroup_id,
            set: slot,
            _pad: 0,
        };
        if maps.held_cgroups.contains(&key) {
            return Ok(());
        }
        maps.cgroups
            .insert(&key, &1, 0)
            .map_err(|e| engine("HOST_REFUSE_CGROUPS write failed", e))?;
        maps.held_cgroups.insert(key);
        maps.learned.entry(id).or_default().insert(cgroup_id);
        Ok(())
    }
}

/// Holds the LSM links. Dropping it detaches them, which is how the refusal
/// fails open: the links are never pinned, so an agent that is gone leaves
/// nothing refusing.
#[derive(Default)]
pub struct HostRefuseAttacher {
    links: Vec<OwnedFd>,
    /// The links of the hooks with no fallback, all or none.
    host_links: Vec<OwnedFd>,
    /// Why those are not attached, `None` once they are.
    host_hooks: Option<String>,
}

impl HostRefuseAttacher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the four LSM hooks the route rests on, or none, then the
    /// hooks with no fallback, all or none: a kernel refusing one of those
    /// leaves the four in force and says which intents it cannot hear.
    ///
    /// # Errors
    ///
    /// Returns the reason the kernel gave for the hook of the four it
    /// refused.
    pub fn attach(&mut self, loader: &EbpfLoader) -> Result<(), String> {
        let mut links = Vec::with_capacity(HOST_REFUSE_CORE_PROGRAMS.len());
        for program in HOST_REFUSE_CORE_PROGRAMS {
            let prog_fd = loader
                .program_fd(program)
                .ok_or_else(|| format!("program `{program}` is not in the loaded object"))?;
            links.push(kfunc_attach::attach_lsm(program, prog_fd).map_err(|e| e.to_string())?);
        }
        self.links = links;
        info!(
            "host refusal attached on bprm_check_security, socket_connect, socket_bind and \
             path_chroot"
        );
        match attach_host_hooks(loader, &mut |function| {
            kfunc::vmlinux_func_param_count(function).ok().flatten()
        }) {
            Ok(links) => {
                self.host_links = links;
                self.host_hooks = None;
                info!(
                    "host refusal attached on socket_sendmsg, socket_accept, task_fix_setuid, \
                     bprm_creds_from_file, kernel_read_file, kernel_load_data, \
                     ptrace_access_check, sb_mount, move_mount and task_prctl"
                );
            }
            Err(reason) => {
                warn!(
                    "host refusal: gaining root, module loads, ptrace attaches, mounts, sends on a \
                     connected socket, accepts and executable replacements are not heard: {reason}"
                );
                self.host_hooks = Some(reason);
            }
        }
        Ok(())
    }

    /// Whether every link the route rests on is held.
    #[must_use]
    pub fn attached(&self) -> bool {
        self.links.len() == HOST_REFUSE_CORE_PROGRAMS.len()
    }

    /// Why the hooks with no fallback are not attached, `None` when they
    /// are.
    #[must_use]
    pub fn host_hooks(&self) -> Option<String> {
        if self.host_links.len() == HOST_REFUSE_HOST_PROGRAMS.len() {
            None
        } else {
            Some(
                self.host_hooks
                    .clone()
                    .unwrap_or_else(|| "the BPF LSM hooks are not attached".to_string()),
            )
        }
    }
}

/// The reason a hook with no fallback cannot be attached on this kernel,
/// `params` naming how many parameters a kernel function takes there.
#[must_use]
pub fn host_hook_mismatch(params: &mut dyn FnMut(&str) -> Option<u32>) -> Option<String> {
    HOST_REFUSE_HOST_PROGRAMS
        .iter()
        .find_map(|(program, function, expected)| match params(function) {
            Some(found) if found == *expected => None,
            Some(found) => Some(format!(
                "`{function}` takes {found} parameters on this kernel and `{program}` was \
                 written for {expected}"
            )),
            None => Some(format!("this kernel has no `{function}`")),
        })
}

fn attach_host_hooks(
    loader: &EbpfLoader,
    params: &mut dyn FnMut(&str) -> Option<u32>,
) -> Result<Vec<OwnedFd>, String> {
    if let Some(reason) = host_hook_mismatch(params) {
        return Err(reason);
    }
    let mut links = Vec::with_capacity(HOST_REFUSE_HOST_PROGRAMS.len());
    for (program, _, _) in HOST_REFUSE_HOST_PROGRAMS {
        let prog_fd = loader
            .program_fd(program)
            .ok_or_else(|| format!("program `{program}` did not load"))?;
        links.push(kfunc_attach::attach_lsm(program, prog_fd).map_err(|e| e.to_string())?);
    }
    Ok(links)
}

/// Reads the matches from `HOST_REFUSE_EVENTS`.
pub struct HostRefuseEventReader {
    ring_buf: AsyncFd<RingBuf<MapData>>,
    names: Arc<RwLock<RefusalNames>>,
}

impl HostRefuseEventReader {
    /// Take the `HOST_REFUSE_EVENTS` map from the loaded object.
    ///
    /// # Errors
    ///
    /// Returns an error when the map is missing or cannot be polled.
    pub fn new(
        ebpf: &mut dyn MapStore,
        names: Arc<RwLock<RefusalNames>>,
    ) -> Result<Self, anyhow::Error> {
        let map = ebpf
            .take_map("HOST_REFUSE_EVENTS")
            .ok_or_else(|| anyhow::anyhow!("map 'HOST_REFUSE_EVENTS' not found"))?;
        let ring_buf = RingBuf::try_from(map)?;
        let async_fd = watch_ringbuf(ring_buf)?;
        Ok(Self {
            ring_buf: async_fd,
            names,
        })
    }

    /// Drain the ring into `tx` until `cancel` fires or the ring errors.
    pub async fn run(
        self,
        tx: mpsc::Sender<HostRefusalRecord>,
        cancel: CancellationToken,
        observer: RingBufObserver,
    ) {
        let Self {
            ring_buf: mut async_fd,
            names,
        } = self;
        let mut tick = drain_tick();
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                result = async_fd.readable_mut() => {
                    match result {
                        Ok(mut guard) => {
                            let drained = drain(guard.get_inner_mut(), &names, &tx, &observer);
                            guard.clear_ready();
                            observer.drain_pass(DrainTrigger::Wakeup, drained);
                            tick.after(drained);
                        }
                        Err(e) => {
                            error!("host refusal RingBuf readable error: {e}");
                            break;
                        }
                    }
                }
                () = tick.tick() => {
                    let drained = drain(async_fd.get_mut(), &names, &tx, &observer);
                    observer.drain_pass(DrainTrigger::Tick, drained);
                    tick.after(drained);
                }
            }
        }
    }
}

fn drain(
    rb: &mut RingBuf<MapData>,
    names: &RwLock<RefusalNames>,
    tx: &mpsc::Sender<HostRefusalRecord>,
    observer: &RingBufObserver,
) -> usize {
    let now_ns = observer.now_ns();
    let mut drained = 0usize;
    while let Some(item) = rb.next() {
        drained += 1;
        let bytes: &[u8] = &item;
        if bytes.len() < size_of::<HostRefuseEvent>() {
            observer.dropped("truncated_record");
            continue;
        }
        // SAFETY: the length was checked against the record's size above,
        // the record is plain old data with no invalid bit pattern, and
        // `read_unaligned` makes no assumption on the ring's alignment.
        let raw = unsafe { bytes.as_ptr().cast::<HostRefuseEvent>().read_unaligned() };
        let record = {
            let held = names.read().unwrap_or_else(PoisonError::into_inner);
            parse(&raw, &held)
        };
        let Some(record) = record else {
            observer.dropped("unknown_kind");
            continue;
        };
        observer.drained(now_ns, raw.at_ns);
        if tx.try_send(record).is_err() {
            observer.dropped("channel_full");
        }
    }
    drained
}

fn text(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

/// The name of a mount kind, `None` for a code this build does not know.
fn mount_kind(detail: u32) -> Option<&'static str> {
    match detail {
        HOST_REFUSE_MOUNT_NEW => Some("new"),
        HOST_REFUSE_MOUNT_BIND => Some("bind"),
        HOST_REFUSE_MOUNT_MOVE => Some("move"),
        HOST_REFUSE_MOUNT_REMOUNT => Some("remount"),
        HOST_REFUSE_MOUNT_PROPAGATION => Some("propagation"),
        HOST_REFUSE_MOUNT_ATTACH => Some("attach"),
        _ => None,
    }
}

/// Turn a kernel record into the domain record, naming the executables the
/// way the rules wrote them.
#[must_use]
pub fn parse(raw: &HostRefuseEvent, names: &RefusalNames) -> Option<HostRefusalRecord> {
    let hook = hook_of(raw.hook)?;
    let named = |ino: u64, dev: u32| {
        (ino != 0)
            .then(|| names.get(&(ino, dev)).cloned())
            .flatten()
    };
    let act = match hook {
        RefuseHook::Exec => RefusalAct::Exec {
            exe: named(raw.object, raw.object_dev),
        },
        RefuseHook::Connect | RefuseHook::Bind => RefusalAct::Socket {
            port: u16::try_from(raw.object).ok()?,
            protocol: match raw.protocol {
                HOST_REFUSE_IPPROTO_TCP => Some("tcp"),
                HOST_REFUSE_IPPROTO_UDP => Some("udp"),
                _ => None,
            },
        },
        RefuseHook::Chroot => {
            // The fallback reads the caller's argument; the LSM hook reads
            // the dentry it is handed, which names the last component only.
            let whole = raw.source == HOST_REFUSE_SOURCE_TRACEPOINT;
            RefusalAct::Chroot {
                target: Some(text(&raw.name)).filter(|n| !n.is_empty()).map(|n| {
                    if whole {
                        ChrootTarget::Path(n)
                    } else {
                        ChrootTarget::LastComponent(n)
                    }
                }),
            }
        }
        RefuseHook::AlgBind => RefusalAct::Algorithm {
            algorithm_type: text(&raw.alg_type),
            algorithm: text(&raw.name),
        },
        RefuseHook::GainsRoot => RefusalAct::GainsRoot {
            via: if raw.detail == HOST_REFUSE_ROOT_BY_EXEC {
                "exec"
            } else {
                "call"
            },
        },
        RefuseHook::ModuleLoad => {
            let from_memory = raw.detail == HOST_REFUSE_MODULE_FROM_MEMORY;
            RefusalAct::ModuleLoad {
                file: named(raw.object, raw.object_dev),
                name: Some(text(&raw.name)).filter(|n| !from_memory && !n.is_empty()),
                from_memory,
            }
        }
        RefuseHook::Ptrace => RefusalAct::Trace {
            target_exe: named(raw.object, raw.object_dev),
            target_pid: raw.detail,
        },
        RefuseHook::Mount => {
            let kind = mount_kind(raw.detail)?;
            let name = Some(text(&raw.name)).filter(|n| !n.is_empty());
            let (fs_type, source) = match raw.detail {
                HOST_REFUSE_MOUNT_NEW | HOST_REFUSE_MOUNT_ATTACH => (name, None),
                HOST_REFUSE_MOUNT_BIND | HOST_REFUSE_MOUNT_MOVE => (None, name),
                _ => (None, None),
            };
            RefusalAct::Mount {
                kind,
                fs_type,
                source,
            }
        }
    };
    Some(HostRefusalRecord {
        at_ns: raw.at_ns,
        slot: raw.slot,
        hook,
        refused: raw.refused != 0,
        after_the_act: raw.source == HOST_REFUSE_SOURCE_TRACEPOINT,
        pid: raw.pid,
        tgid: raw.tgid,
        uid: raw.uid,
        cgroup_id: raw.cgroup_id,
        subject: named(raw.subject_ino, raw.subject_dev),
        act,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::hostrule::{HostRuleSet, HostRuleSpec};
    use ebpf_common::host_refuse::{HOST_REFUSE_NAME_BYTES, HOST_REFUSE_SOURCE_LSM};

    fn plan(json: &str) -> HostRefusalPlan {
        let specs: Vec<HostRuleSpec> = serde_json::from_str(json).unwrap();
        HostRuleSet::compile(specs).unwrap().refusals().clone()
    }

    fn files(path: &str) -> std::io::Result<(u64, u32)> {
        match path {
            "/usr/bin/unshare" => Ok((10, 7)),
            "/bin/sh" | "/bin/sh-link" => Ok((20, 7)),
            "/usr/sbin/nginx" => Ok((30, 7)),
            _ => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        }
    }

    #[test]
    fn every_hook_has_one_code_and_it_reads_back() {
        let mut codes: Vec<u8> = RefuseHook::ALL.into_iter().map(hook_code).collect();
        for hook in RefuseHook::ALL {
            assert_eq!(hook_of(hook_code(hook)), Some(hook));
        }
        codes.dedup();
        assert_eq!(codes.len(), RefuseHook::ALL.len());
        assert_eq!(hook_of(0), None);
        assert_eq!(hook_of(10), None);
    }

    #[test]
    fn an_executable_replacement_is_refused_only_while_a_rule_in_force_names_one() {
        let named = plan(
            r#"[{"id":"no-root","then":["refuse"],
                "when":{"process.gains_root":{"exe":{"not_in":["/usr/bin/unshare"]}}}},
               {"id":"no-sh","then":["refuse"],
                "when":{"process.connects":{"exe":["/bin/sh"]}}}]"#,
        );
        assert!(names_executable_in_force(&named, &["no-root"]));
        assert!(names_executable_in_force(&named, &["no-sh"]));
        assert!(!names_executable_in_force(&named, &[]));
        let anonymous = plan(
            r#"[{"id":"no-tmpfs","then":["refuse"],
                "when":{"process.mounts":{"fs_type":["tmpfs"]}}}]"#,
        );
        assert!(!names_executable_in_force(&anonymous, &["no-tmpfs"]));
    }

    #[test]
    fn an_exemption_writes_a_pass_key_and_a_mount_rule_keys_its_type() {
        let plan = plan(
            r#"[{"id":"no-root","then":["refuse"],
                "when":{"process.gains_root":{"exe":{"not_in":["/usr/bin/unshare"]}}}},
               {"id":"no-tmpfs","then":["refuse"],
                "when":{"process.mounts":{"fs_type":["tmpfs"]}}},
               {"id":"no-trace","then":["refuse"],
                "when":{"process.traces":{"target_exe":["/usr/sbin/nginx"]}}}]"#,
        );
        let compiled = compile(&plan, &["no-root", "no-tmpfs", "no-trace"], &mut files);
        assert!(compiled.missing.is_empty(), "{:?}", compiled.missing);
        let root: Vec<_> = compiled
            .rules
            .iter()
            .filter(|(k, _)| k.hook == HOST_REFUSE_HOOK_GAINS_ROOT)
            .collect();
        assert_eq!(root.len(), 2, "{root:?}");
        let pass = root
            .iter()
            .find(|(k, _)| k.subject_ino == 10)
            .expect("the exempted caller");
        assert_eq!(pass.1.pass, 1);
        let held = root
            .iter()
            .find(|(k, _)| k.subject_ino == 0)
            .expect("everyone else");
        assert_eq!((held.1.pass, held.1.enforce), (0, 1));
        let mount = compiled
            .rules
            .keys()
            .find(|k| k.hook == HOST_REFUSE_HOOK_MOUNT)
            .expect("the mount key");
        assert_eq!(Some(mount.object), fs_type_key_of("tmpfs"));
        let trace = compiled
            .rules
            .keys()
            .find(|k| k.hook == HOST_REFUSE_HOOK_PTRACE)
            .expect("the ptrace key");
        assert_eq!((trace.object, trace.object_dev), (30, 7));
    }

    #[test]
    fn a_hook_of_another_arity_leaves_the_four_and_says_which() {
        let mut all_match = |function: &str| {
            HOST_REFUSE_HOST_PROGRAMS
                .iter()
                .find(|(_, f, _)| *f == function)
                .map(|(_, _, n)| *n)
        };
        assert_eq!(host_hook_mismatch(&mut all_match), None);
        let mut one_off = |function: &str| match function {
            "bpf_lsm_sb_mount" => Some(4),
            other => all_match(other),
        };
        let reason = host_hook_mismatch(&mut one_off).expect("a mismatch");
        assert!(
            reason.contains("bpf_lsm_sb_mount") && reason.contains('4'),
            "{reason}"
        );
        let mut absent = |_: &str| None;
        assert!(
            host_hook_mismatch(&mut absent)
                .expect("absent")
                .contains("has no")
        );
        let attacher = HostRefuseAttacher::new();
        assert!(attacher.host_hooks().is_some());
    }

    #[test]
    fn a_record_of_each_host_hook_reads_back() {
        let mut names = RefusalNames::new();
        names.insert((30, 7), "/usr/sbin/nginx".to_string());
        names.insert((50, 7), "/lib/modules/x.ko".to_string());
        let mut raw = HostRefuseEvent {
            hook: HOST_REFUSE_HOOK_GAINS_ROOT,
            detail: HOST_REFUSE_ROOT_BY_EXEC,
            refused: 1,
            source: HOST_REFUSE_SOURCE_LSM,
            ..HostRefuseEvent::default()
        };
        assert_eq!(
            parse(&raw, &names).expect("root").act,
            RefusalAct::GainsRoot { via: "exec" }
        );
        raw.hook = HOST_REFUSE_HOOK_MODULE_LOAD;
        raw.detail = 0;
        raw.object = 50;
        raw.object_dev = 7;
        raw.name[..4].copy_from_slice(b"x.ko");
        assert_eq!(
            parse(&raw, &names).expect("module").act,
            RefusalAct::ModuleLoad {
                file: Some("/lib/modules/x.ko".to_string()),
                name: Some("x.ko".to_string()),
                from_memory: false
            }
        );
        raw.hook = HOST_REFUSE_HOOK_PTRACE;
        raw.object = 30;
        raw.detail = 77;
        assert_eq!(
            parse(&raw, &names).expect("ptrace").act,
            RefusalAct::Trace {
                target_exe: Some("/usr/sbin/nginx".to_string()),
                target_pid: 77
            }
        );
        raw.hook = HOST_REFUSE_HOOK_MOUNT;
        raw.object = 0;
        raw.object_dev = 0;
        raw.detail = HOST_REFUSE_MOUNT_BIND;
        raw.name = [0; HOST_REFUSE_NAME_BYTES];
        raw.name[..4].copy_from_slice(b"/etc");
        assert_eq!(
            parse(&raw, &names).expect("bind").act,
            RefusalAct::Mount {
                kind: "bind",
                fs_type: None,
                source: Some("/etc".to_string())
            }
        );
        raw.detail = 99;
        assert!(parse(&raw, &names).is_none(), "no such mount kind");
    }

    #[test]
    fn a_rule_compiles_to_one_key_per_caller_and_object_with_its_tests() {
        let plan = plan(
            r#"[{"id":"no-shell-from-nginx","then":["refuse"],"mode":"enforce",
                "when":{"process.starts":{"parent_exe":"/usr/sbin/nginx",
                        "exe":["/bin/sh","/nonexistent"],"parent_uid":[33]}}},
               {"id":"no-smtp","then":["refuse"],"mode":"shadow",
                "when":{"process.connects":{"remote_port":[25,465],"protocol":"tcp"}}}]"#,
        );
        let compiled = compile(&plan, &["no-shell-from-nginx"], &mut files);
        assert_eq!(compiled.rules.len(), 3, "{:?}", compiled.rules);
        assert_eq!(compiled.missing.len(), 1, "{:?}", compiled.missing);
        assert!(compiled.missing[0].contains("/nonexistent"));
        let exec = compiled
            .rules
            .iter()
            .find(|(k, _)| k.hook == HOST_REFUSE_HOOK_EXEC)
            .expect("the exec key");
        assert_eq!((exec.0.subject_ino, exec.0.subject_dev), (30, 7));
        assert_eq!((exec.0.object, exec.0.object_dev), (20, 7));
        assert_eq!(exec.1.enforce, 1);
        assert_eq!(exec.1.refuse, 1);
        assert_eq!(exec.1.uid_op, HOST_REFUSE_UID_IN);
        assert_eq!(exec.1.uid_count, 1);
        assert_eq!(exec.1.uids[0], 33);
        assert_eq!(exec.1.slot, 1);
        let smtp: Vec<_> = compiled
            .rules
            .iter()
            .filter(|(k, _)| k.hook == HOST_REFUSE_HOOK_CONNECT)
            .collect();
        assert_eq!(smtp.len(), 2);
        for (key, value) in smtp {
            assert!(key.object == 25 || key.object == 465);
            assert_eq!(key.subject_ino, 0);
            assert_eq!(value.enforce, 0, "a shadow rule counts");
            assert_eq!(value.protocols, HOST_REFUSE_PROTOCOL_TCP);
            assert_eq!(value.slot, 2);
        }
        assert_eq!(
            compiled.names.get(&(20, 7)).map(String::as_str),
            Some("/bin/sh")
        );
    }

    #[test]
    fn two_rules_resolving_to_one_file_keep_the_first() {
        let plan = plan(
            r#"[{"id":"a","then":["refuse"],"when":{"process.starts":{"exe":"/bin/sh"}}},
               {"id":"b","then":["refuse"],"when":{"process.starts":{"exe":"/bin/sh-link"}}}]"#,
        );
        let compiled = compile(&plan, &[], &mut files);
        assert_eq!(compiled.rules.len(), 1);
        assert_eq!(compiled.rules.values().next().map(|v| v.slot), Some(1));
        assert!(
            compiled.missing[0].contains("rule `b`"),
            "{:?}",
            compiled.missing
        );
    }

    #[test]
    fn an_algorithm_rule_keys_its_type_and_lists_its_names_by_entry() {
        let plan = plan(
            r#"[{"id":"no-authencesn","then":["refuse"],
                "when":{"crypto_socket.binds":{"algorithm_type":"aead",
                        "algorithm_matches":"authencesn*"}}},
               {"id":"no-gcm","when":{"crypto_socket.binds":{"algorithm":"gcm(aes)"}}}]"#,
        );
        let compiled = compile(&plan, &["no-authencesn"], &mut files);
        let aead = compiled
            .rules
            .iter()
            .find(|(k, _)| k.object == u64::from_le_bytes(*b"aead\0\0\0\0"))
            .expect("the aead key");
        assert_eq!(aead.0.hook, HOST_REFUSE_HOOK_ALG_BIND);
        assert_eq!(aead.1.alg_check, 1);
        assert_eq!(aead.1.entry, 1);
        let gcm = compiled
            .rules
            .values()
            .find(|v| v.slot == 2)
            .expect("the gcm value");
        assert_eq!(gcm.refuse, 0, "an alert-only rule never refuses");
        assert_eq!(gcm.entry, 2);
        assert_eq!(compiled.algorithms.len(), 2);
        let (prefix_len, prefix) = compiled.algorithms[0];
        assert_eq!(prefix_len, alg_prefixlen("authencesn".len(), false));
        assert_eq!(u32::from_be(prefix.entry_be), 1);
        assert_eq!(&prefix.name[..10], b"authencesn");
        let (exact_len, exact) = compiled.algorithms[1];
        assert_eq!(exact_len, alg_prefixlen("gcm(aes)".len(), true));
        assert_eq!(u32::from_be(exact.entry_be), 2);
    }

    #[test]
    fn a_narrowed_rule_is_tied_to_its_cgroup_set() {
        let plan = plan(
            r#"[{"id":"web","then":["refuse"],"workload":{"unit":"nginx.service"},
                "when":{"process.chroots":{}}}]"#,
        );
        let compiled = compile(&plan, &["web"], &mut files);
        let value = compiled.rules.values().next().expect("one key");
        assert_eq!(value.cgroup_set, 1);
        assert_eq!(value.uid_op, HOST_REFUSE_UID_ANY);
    }

    #[test]
    fn a_record_names_its_caller_and_object_and_an_unknown_hook_is_dropped() {
        let mut names = RefusalNames::new();
        names.insert((30, 7), "/usr/sbin/nginx".to_string());
        names.insert((20, 7), "/bin/sh".to_string());
        let mut raw = HostRefuseEvent {
            at_ns: 5,
            subject_ino: 30,
            subject_dev: 7,
            object: 20,
            object_dev: 7,
            pid: 41,
            tgid: 40,
            uid: 33,
            slot: 1,
            hook: HOST_REFUSE_HOOK_EXEC,
            refused: 1,
            source: HOST_REFUSE_SOURCE_LSM,
            ..HostRefuseEvent::default()
        };
        let record = parse(&raw, &names).expect("an exec parses");
        assert!(record.refused);
        assert!(!record.after_the_act);
        assert_eq!(record.subject.as_deref(), Some("/usr/sbin/nginx"));
        assert_eq!(
            record.act,
            RefusalAct::Exec {
                exe: Some("/bin/sh".to_string())
            }
        );
        assert_eq!(record.tgid, 40);

        raw.hook = HOST_REFUSE_HOOK_BIND;
        raw.object = 8080;
        raw.protocol = HOST_REFUSE_IPPROTO_UDP;
        raw.subject_ino = 0;
        raw.refused = 0;
        raw.source = HOST_REFUSE_SOURCE_TRACEPOINT;
        let bind = parse(&raw, &names).expect("a bind parses");
        assert!(bind.after_the_act);
        assert_eq!(bind.subject, None);
        assert_eq!(
            bind.act,
            RefusalAct::Socket {
                port: 8080,
                protocol: Some("udp")
            }
        );

        raw.hook = HOST_REFUSE_HOOK_CHROOT;
        raw.object = 0;
        raw.name = [0; HOST_REFUSE_NAME_BYTES];
        raw.name[..9].copy_from_slice(b"/tmp/root");
        let chroot = parse(&raw, &names).expect("a chroot parses");
        assert_eq!(
            chroot.act,
            RefusalAct::Chroot {
                target: Some(ChrootTarget::Path("/tmp/root".to_string()))
            },
            "the fallback reads the whole argument"
        );

        raw.source = HOST_REFUSE_SOURCE_LSM;
        raw.name = [0; HOST_REFUSE_NAME_BYTES];
        raw.name[..4].copy_from_slice(b"root");
        let hooked = parse(&raw, &names).expect("a chroot at the hook parses");
        assert_eq!(
            hooked.act,
            RefusalAct::Chroot {
                target: Some(ChrootTarget::LastComponent("root".to_string()))
            },
            "the hook reads the dentry, which names the last component only"
        );
        raw.source = HOST_REFUSE_SOURCE_TRACEPOINT;

        raw.hook = HOST_REFUSE_HOOK_ALG_BIND;
        raw.alg_type[..4].copy_from_slice(b"aead");
        raw.name = [0; HOST_REFUSE_NAME_BYTES];
        raw.name[..8].copy_from_slice(b"gcm(aes)");
        let alg = parse(&raw, &names).expect("an algorithm bind parses");
        assert_eq!(
            alg.act,
            RefusalAct::Algorithm {
                algorithm_type: "aead".to_string(),
                algorithm: "gcm(aes)".to_string()
            }
        );

        raw.hook = HOST_REFUSE_HOOK_CONNECT;
        raw.object = 70_000;
        assert!(parse(&raw, &names).is_none(), "no port is that wide");
        raw.hook = 0;
        assert!(parse(&raw, &names).is_none());
    }

    #[test]
    fn the_offsets_come_from_the_running_kernel_or_name_what_is_missing() {
        match resolve_offsets() {
            Ok(offsets) => {
                assert_eq!(offsets.valid, 0);
                assert_ne!(offsets.task_mm, 0);
                assert_ne!(offsets.inode_sb, offsets.inode_ino);
                assert!(offsets.dentry_name > 0);
                assert_ne!(offsets.nr_connect, offsets.nr_bind);
                // The fallback reads the socket behind the descriptor.
                assert_ne!(offsets.task_files, offsets.task_mm);
                assert_ne!(offsets.fdtable_fd, offsets.fdtable_max_fds);
                assert_ne!(offsets.file_private_data, offsets.file_inode);
                assert_ne!(offsets.inode_mode, offsets.inode_ino);
            }
            Err(reason) => assert!(reason.contains("BTF"), "{reason}"),
        }
    }

    #[test]
    fn a_32_bit_call_is_told_apart_by_its_own_table() {
        let Some(compat) = compat_syscalls() else {
            return;
        };
        assert_ne!(compat.mask, 0);
        assert_ne!(compat.arg0, compat.arg1);
        // The 32-bit numbers are not the 64-bit ones of the same calls.
        let native = [libc::SYS_connect, libc::SYS_bind, libc::SYS_chroot]
            .map(|nr| u32::try_from(nr).unwrap_or(u32::MAX));
        assert_ne!([compat.connect, compat.bind, compat.chroot], native);
        if cfg!(target_arch = "x86_64") {
            assert!(!compat.in_regs);
            assert_eq!((compat.connect, compat.bind, compat.chroot), (362, 361, 61));
        }
        match resolve_offsets() {
            Ok(offsets) => {
                assert_eq!(offsets.compat_mask, compat.mask);
                assert_eq!(offsets.compat_nr_connect, compat.connect);
                assert_eq!(offsets.compat_regs_arg0, compat.arg0);
            }
            Err(reason) => assert!(reason.contains("BTF"), "{reason}"),
        }
    }

    #[test]
    fn the_default_status_says_nothing_is_attached() {
        let s = HostRefuseStatus::default();
        assert!(!s.attached);
        assert_eq!(s.route, HostRefusalRoute::None);
        assert!(s.reason.is_none());
    }
}
