//! Shared layout of the host refusal program: host rules decided in the
//! kernel, at the hook their intention maps to.
//!
//! A rule is written as keys of `HOST_REFUSE_RULES`, one per caller
//! executable and object it names. The hook looks the act up under four
//! keys, most specific first: the caller and the object, any caller and the
//! object, the caller and any object, then neither. The first value whose
//! remaining tests hold decides; the mode sits in that value, so putting a
//! rule in force rewrites its values and loads nothing.

/// `hook`: a process calling exec, `bprm_check_security`.
pub const HOST_REFUSE_HOOK_EXEC: u8 = 1;
/// `hook`: an internet socket connecting, `socket_connect`.
pub const HOST_REFUSE_HOOK_CONNECT: u8 = 2;
/// `hook`: an internet socket binding, `socket_bind`.
pub const HOST_REFUSE_HOOK_BIND: u8 = 3;
/// `hook`: a process changing its root, `path_chroot`.
pub const HOST_REFUSE_HOOK_CHROOT: u8 = 4;
/// `hook`: an `AF_ALG` socket binding an algorithm, `socket_bind`.
pub const HOST_REFUSE_HOOK_ALG_BIND: u8 = 5;
/// `hook`: a process gaining root, `task_fix_setuid` for a `set*uid` call
/// and `bprm_creds_from_file` for an exec of a set-user-id file.
pub const HOST_REFUSE_HOOK_GAINS_ROOT: u8 = 6;
/// `hook`: a kernel module loading, `kernel_read_file` for a module read
/// from a file and `kernel_load_data` for one handed over in memory.
pub const HOST_REFUSE_HOOK_MODULE_LOAD: u8 = 7;
/// `hook`: a process taking hold of another one's memory,
/// `ptrace_access_check` in attach mode.
pub const HOST_REFUSE_HOOK_PTRACE: u8 = 8;
/// `hook`: a process mounting, `sb_mount` and `move_mount`.
pub const HOST_REFUSE_HOOK_MOUNT: u8 = 9;

/// `detail` of a gain of root: a `set*uid` call.
pub const HOST_REFUSE_ROOT_BY_CALL: u32 = 0;
/// `detail` of a gain of root: an exec of a set-user-id file.
pub const HOST_REFUSE_ROOT_BY_EXEC: u32 = 1;
/// `detail` of a module load: read from a file.
pub const HOST_REFUSE_MODULE_FROM_FILE: u32 = 0;
/// `detail` of a module load: handed over in memory by `init_module`.
pub const HOST_REFUSE_MODULE_FROM_MEMORY: u32 = 1;
/// `detail` of a mount: a new filesystem, typed.
pub const HOST_REFUSE_MOUNT_NEW: u32 = 0;
/// `detail` of a mount: a bind of a tree already mounted.
pub const HOST_REFUSE_MOUNT_BIND: u32 = 1;
/// `detail` of a mount: a move of a mount.
pub const HOST_REFUSE_MOUNT_MOVE: u32 = 2;
/// `detail` of a mount: a remount.
pub const HOST_REFUSE_MOUNT_REMOUNT: u32 = 3;
/// `detail` of a mount: a change of propagation.
pub const HOST_REFUSE_MOUNT_PROPAGATION: u32 = 4;
/// `detail` of a mount: a mount attached by `move_mount`, the new mount
/// interface's last step or a move.
pub const HOST_REFUSE_MOUNT_ATTACH: u32 = 5;

/// `MS_REMOUNT`.
pub const HOST_REFUSE_MS_REMOUNT: u64 = 32;
/// `MS_BIND`.
pub const HOST_REFUSE_MS_BIND: u64 = 4096;
/// `MS_MOVE`.
pub const HOST_REFUSE_MS_MOVE: u64 = 8192;
/// `MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED`.
pub const HOST_REFUSE_MS_PROPAGATION: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
/// `PTRACE_MODE_ATTACH`.
pub const HOST_REFUSE_PTRACE_MODE_ATTACH: u32 = 0x02;
/// Bytes of a filesystem type the mount key hashes, its NUL included.
pub const HOST_REFUSE_FS_TYPE_BYTES: usize = 32;

/// `source` on a record: the BPF LSM hook, which can refuse.
pub const HOST_REFUSE_SOURCE_LSM: u8 = 0;
/// `source` on a record: the raw `sys_enter` tracepoint, read before the
/// call and never refusing it.
pub const HOST_REFUSE_SOURCE_TRACEPOINT: u8 = 1;

/// How many keys the rule map holds.
pub const HOST_REFUSE_MAX_KEYS: u32 = 4_096;
/// How many algorithm names the algorithm trie holds.
pub const HOST_REFUSE_MAX_ALGORITHMS: u32 = 1_024;
/// How many `(cgroup, set)` pairs the workload narrowing holds.
pub const HOST_REFUSE_MAX_CGROUPS: u32 = 16_384;
/// How many user ids one value lists.
pub const HOST_REFUSE_MAX_UIDS: usize = 8;
/// Bytes of an algorithm name, the size of `salg_name`.
pub const HOST_REFUSE_ALG_NAME_BYTES: usize = 64;
/// Bytes of an algorithm type, the size of `salg_type`.
pub const HOST_REFUSE_ALG_TYPE_BYTES: usize = 14;
/// Bytes of the name a record carries: the algorithm, or the new root (its
/// last component at the LSM hook, the caller's argument from the fallback).
pub const HOST_REFUSE_NAME_BYTES: usize = 64;
/// Bits of `HostRefuseAlgKey` after `prefixlen`: the entry and the name.
pub const HOST_REFUSE_ALG_KEY_BITS: u32 = 32 + 8 * HOST_REFUSE_ALG_NAME_BYTES as u32;

/// Capacity of `HOST_REFUSE_EVENTS`, in bytes: a record is 152 bytes, and a
/// shadow rule on a busy hook reports every act it matches.
pub const HOST_REFUSE_EVENTS_RINGBUF_BYTES: u32 = 64 * 4096;

/// `uid_op`: any user.
pub const HOST_REFUSE_UID_ANY: u8 = 0;
/// `uid_op`: one of `uids`.
pub const HOST_REFUSE_UID_IN: u8 = 1;
/// `uid_op`: none of `uids`.
pub const HOST_REFUSE_UID_NOT_IN: u8 = 2;

/// `protocols` bit: TCP.
pub const HOST_REFUSE_PROTOCOL_TCP: u8 = 1;
/// `protocols` bit: UDP.
pub const HOST_REFUSE_PROTOCOL_UDP: u8 = 2;

/// `AF_INET`.
pub const HOST_REFUSE_AF_INET: u16 = 2;
/// `AF_INET6`.
pub const HOST_REFUSE_AF_INET6: u16 = 10;
/// `AF_ALG`.
pub const HOST_REFUSE_AF_ALG: u16 = 38;
/// `IPPROTO_TCP`.
pub const HOST_REFUSE_IPPROTO_TCP: u8 = 6;
/// `IPPROTO_UDP`.
pub const HOST_REFUSE_IPPROTO_UDP: u8 = 17;
/// `S_IFMT`, the file type bits of `inode.i_mode`.
pub const HOST_REFUSE_S_IFMT: u16 = 0o170_000;
/// `S_IFSOCK`, the file type of a socket.
pub const HOST_REFUSE_S_IFSOCK: u16 = 0o140_000;

/// What the hook returns to refuse: `-EPERM`.
pub const HOST_REFUSE_REFUSAL: i32 = -1;

/// Index of the single slot in `HOST_REFUSE_CONFIG`.
pub const HOST_REFUSE_CONFIG_SLOT: u32 = 0;

/// Metric index: acts the hooks looked up.
pub const HOST_REFUSE_METRIC_CHECKED: u32 = 0;
/// Metric index: acts refused.
pub const HOST_REFUSE_METRIC_REFUSED: u32 = 1;
/// Metric index: acts a rule in shadow, or a tracepoint, would have refused.
pub const HOST_REFUSE_METRIC_WOULD_REFUSE: u32 = 2;
/// Metric index: matches of a rule that only alerts.
pub const HOST_REFUSE_METRIC_MATCHED: u32 = 3;
/// Metric index: records the ring buffer had no room for. The decision is
/// taken whatever happens to the record.
pub const HOST_REFUSE_METRIC_EVENT_LOST: u32 = 4;
/// Metric index: acts whose caller executable could not be read, decided
/// as if by an unknown executable.
pub const HOST_REFUSE_METRIC_UNREADABLE: u32 = 5;
/// Metric index: replacements of a task's executable through `prctl`
/// refused while a rule in force names an executable.
pub const HOST_REFUSE_METRIC_EXECUTABLE_REPLACED: u32 = 6;
/// How many counters the metrics array holds.
pub const HOST_REFUSE_METRIC_COUNT: u32 = 7;

/// One key of the rule map.
///
/// `subject_*` is the caller's executable, zero for any. `object` is the new
/// executable's inode for exec (with `object_dev`), the port for connect and
/// bind, the algorithm type packed by [`pack_alg_type`] for an `AF_ALG`
/// bind, and zero for any object and for chroot.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HostRefuseKey {
    pub object: u64,
    pub subject_ino: u64,
    pub subject_dev: u32,
    pub object_dev: u32,
    pub hook: u8,
    pub _pad: [u8; 7],
}

/// What a key decides once found.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostRefuseValue {
    /// The user ids `uid_op` tests, the first `uid_count` of them.
    pub uids: [u32; HOST_REFUSE_MAX_UIDS],
    /// The rule, its number in the records.
    pub slot: u32,
    /// The block of the rule, the key of its algorithm names.
    pub entry: u32,
    /// The cgroup set narrowing it, 0 for none.
    pub cgroup_set: u32,
    /// Non-zero when the rule is in force.
    pub enforce: u8,
    /// Non-zero when a match refuses rather than only being reported.
    pub refuse: u8,
    /// `HOST_REFUSE_UID_*`.
    pub uid_op: u8,
    pub uid_count: u8,
    /// `HOST_REFUSE_PROTOCOL_*` bits, 0 for any.
    pub protocols: u8,
    /// Non-zero when the algorithm name must be in the trie under `entry`.
    pub alg_check: u8,
    /// Non-zero for a key that exempts its executable: found and holding,
    /// it ends the lookup with no match.
    pub pass: u8,
    pub _pad: [u8; 5],
}

/// One cgroup a narrowed rule's set holds.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HostRefuseCgroupKey {
    pub cgroup_id: u64,
    pub set: u32,
    pub _pad: u32,
}

/// One algorithm name of the trie, after the four-byte `prefixlen` the trie
/// key starts with: the entry in big-endian then the name. An exact name
/// covers its terminating NUL, a prefix only its own bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRefuseAlgKey {
    pub entry_be: u32,
    pub name: [u8; HOST_REFUSE_ALG_NAME_BYTES],
}

impl Default for HostRefuseAlgKey {
    fn default() -> Self {
        Self {
            entry_be: 0,
            name: [0; HOST_REFUSE_ALG_NAME_BYTES],
        }
    }
}

/// The configuration slot: the offsets the hooks walk, read from the running
/// kernel's BTF, and the thread groups never refused.
///
/// `valid` stays zero until userspace has written a complete layout, and a
/// hook reading an invalid slot decides nothing.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostRefuseConfig {
    /// `task_struct.mm`
    pub task_mm: u32,
    /// `mm_struct.exe_file`
    pub mm_exe_file: u32,
    /// `file.f_inode`
    pub file_inode: u32,
    /// `inode.i_ino`
    pub inode_ino: u32,
    /// `inode.i_sb`
    pub inode_sb: u32,
    /// `super_block.s_dev`
    pub sb_dev: u32,
    /// `linux_binprm.file`
    pub bprm_file: u32,
    /// `socket.sk`
    pub socket_sk: u32,
    /// `sock.sk_protocol`
    pub sock_protocol: u32,
    /// `task_struct.files`, for the fallback, which reads the socket of the
    /// descriptor the call names.
    pub task_files: u32,
    /// `files_struct.fdt`
    pub files_fdt: u32,
    /// `fdtable.max_fds`
    pub fdtable_max_fds: u32,
    /// `fdtable.fd`
    pub fdtable_fd: u32,
    /// `file.private_data`, the `socket` of a socket's file.
    pub file_private_data: u32,
    /// `inode.i_mode`
    pub inode_mode: u32,
    /// `path.dentry`
    pub path_dentry: u32,
    /// `dentry.d_name` plus `qstr.name`
    pub dentry_name: u32,
    /// `pt_regs` member of the first syscall argument, for the fallback.
    pub regs_arg0: u32,
    /// `pt_regs` member of the second syscall argument, for the fallback.
    pub regs_arg1: u32,
    /// The `connect` syscall number on this architecture.
    pub nr_connect: u32,
    /// The `bind` syscall number on this architecture.
    pub nr_bind: u32,
    /// The `chroot` syscall number on this architecture.
    pub nr_chroot: u32,
    /// Where the word marking a 32-bit call sits: in `pt_regs` when
    /// non-zero, in `task_struct` otherwise.
    pub compat_in_regs: u32,
    /// The offset of that word.
    pub compat_offset: u32,
    /// The bit of that word set during a 32-bit call, 0 where the fallback
    /// cannot tell one.
    pub compat_mask: u32,
    /// `pt_regs` member of a 32-bit call's first argument.
    pub compat_regs_arg0: u32,
    /// `pt_regs` member of a 32-bit call's second argument.
    pub compat_regs_arg1: u32,
    /// The 32-bit `connect` number.
    pub compat_nr_connect: u32,
    /// The 32-bit `bind` number.
    pub compat_nr_bind: u32,
    /// The 32-bit `chroot` number.
    pub compat_nr_chroot: u32,
    /// `task_struct.cred`
    pub task_cred: u32,
    /// `task_struct.tgid`
    pub task_tgid: u32,
    /// `cred.uid`
    pub cred_uid: u32,
    /// `cred.euid`
    pub cred_euid: u32,
    /// `linux_binprm.cred`
    pub bprm_cred: u32,
    /// `file.f_path`
    pub file_path: u32,
    /// `path.mnt`
    pub path_mnt: u32,
    /// `vfsmount.mnt_sb`
    pub vfsmount_sb: u32,
    /// `super_block.s_type`
    pub sb_type: u32,
    /// `file_system_type.name`
    pub fs_type_name: u32,
    /// `READING_MODULE` of `enum kernel_read_file_id`.
    pub reading_module: u32,
    /// `READING_MODULE_COMPRESSED`, `u32::MAX` where the kernel has none.
    pub reading_module_compressed: u32,
    /// `LOADING_MODULE` of `enum kernel_load_data_id`.
    pub loading_module: u32,
    /// `socket.file`
    pub socket_file: u32,
    /// `sock_common.skc_family`
    pub sk_family: u32,
    /// `sock_common.skc_dport`, the peer port in network order.
    pub sk_dport: u32,
    /// `sock_common.skc_num`, the local port in host order.
    pub sk_num: u32,
    /// Non-zero while a rule decides `connect`: a send on a connected socket
    /// is then decided as a connect to its peer, so a socket connected by
    /// another task and handed over is no way around the rule.
    pub decide_connected: u32,
    /// Non-zero while a rule decides `bind`: an accept is then decided as a
    /// bind of the listening socket's port, so a listener opened by another
    /// task, a service manager's for socket activation included, is no way
    /// around the rule.
    pub decide_accept: u32,
    /// The agent's thread group.
    pub agent_tgid: u32,
    /// The warden's thread group, 0 when none runs.
    pub warden_tgid: u32,
    /// Non-zero once the slot is complete.
    pub valid: u32,
    /// Non-zero while a rule in force names an executable, as its subject
    /// or as an exemption: a replacement of the executable through `prctl`
    /// is then refused, since it would have the task judged as another
    /// program.
    pub refuse_executable_replacement: u32,
    /// `task_struct.group_leader`; zero leaves the start of the exempted
    /// thread groups unchecked.
    pub task_group_leader: u32,
    /// `task_struct.start_boottime`; zero leaves the start unchecked.
    pub task_start_boottime: u32,
    /// The length of the tick the start below is counted in; zero leaves
    /// the start unchecked.
    pub tick_ns: u32,
    /// When the agent's thread group started, in ticks after boot: a
    /// number alone outlives its process, and the next process numbered the
    /// same would pass for the agent while the programs stay attached.
    pub agent_start_ticks: u64,
    /// When the warden's thread group started, in ticks after boot.
    pub warden_start_ticks: u64,
}

/// One match, as the kernel reports it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRefuseEvent {
    /// `bpf_ktime_get_boot_ns` at the decision.
    pub at_ns: u64,
    pub cgroup_id: u64,
    /// The caller's executable, zero when unread.
    pub subject_ino: u64,
    /// As in the key: inode, port or packed algorithm type.
    pub object: u64,
    pub subject_dev: u32,
    pub object_dev: u32,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    /// The rule.
    pub slot: u32,
    /// `HOST_REFUSE_HOOK_*`.
    pub hook: u8,
    /// Non-zero when the kernel refused the act.
    pub refused: u8,
    /// `HOST_REFUSE_SOURCE_*`.
    pub source: u8,
    /// `IPPROTO_*` of the socket, 0 when not read.
    pub protocol: u8,
    /// Address family of the socket, 0 for exec and chroot.
    pub family: u16,
    pub _pad: u16,
    /// The algorithm type, NUL-terminated.
    pub alg_type: [u8; 16],
    /// The algorithm name, or the new root: the last component at the LSM
    /// hook, which reads the dentry, and the caller's argument from the
    /// `sys_enter` fallback. For a gain of root by exec and a module read
    /// from a file, the file's last component; for a mount, the filesystem
    /// type, or the source of a bind or a move.
    pub name: [u8; HOST_REFUSE_NAME_BYTES],
    /// What the hook adds, by hook: `HOST_REFUSE_ROOT_*`,
    /// `HOST_REFUSE_MODULE_*`, `HOST_REFUSE_MOUNT_*`, the traced thread
    /// group for ptrace, 0 otherwise.
    pub detail: u32,
    pub _pad2: u32,
}

impl Default for HostRefuseEvent {
    fn default() -> Self {
        Self {
            at_ns: 0,
            cgroup_id: 0,
            subject_ino: 0,
            object: 0,
            subject_dev: 0,
            object_dev: 0,
            pid: 0,
            tgid: 0,
            uid: 0,
            slot: 0,
            hook: 0,
            refused: 0,
            source: 0,
            protocol: 0,
            family: 0,
            _pad: 0,
            alg_type: [0; 16],
            name: [0; HOST_REFUSE_NAME_BYTES],
            detail: 0,
            _pad2: 0,
        }
    }
}

/// The key of an algorithm type of at most eight bytes: its bytes in
/// little-endian order, zero past the end. `None` for a longer type, which
/// no key names.
#[must_use]
pub fn pack_alg_type(bytes: &[u8]) -> Option<u64> {
    let len = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if len == 0 || len > 8 {
        return None;
    }
    let mut packed = [0u8; 8];
    let mut i = 0;
    while i < len {
        packed[i] = bytes[i];
        i += 1;
    }
    Some(u64::from_le_bytes(packed))
}

/// The key of a filesystem type: FNV-1a over its bytes up to the first NUL
/// or the end of `bytes`, never 0 so that it never reads as any type. A type
/// filling `HOST_REFUSE_FS_TYPE_BYTES` with no NUL keys as `u64::MAX`, which
/// no rule names. Written as a bounded loop the verifier accepts, the same
/// function running in the kernel and in userspace.
#[must_use]
pub fn fs_type_key(bytes: &[u8; HOST_REFUSE_FS_TYPE_BYTES]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < HOST_REFUSE_FS_TYPE_BYTES {
        let b = bytes[i];
        if b == 0 {
            return if hash == 0 { 1 } else { hash };
        }
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    u64::MAX
}

/// The key of a filesystem type given as text, `None` for an empty one or
/// one too long for the kernel's buffer.
#[must_use]
pub fn fs_type_key_of(name: &str) -> Option<u64> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= HOST_REFUSE_FS_TYPE_BYTES || bytes.contains(&0) {
        return None;
    }
    let mut buffer = [0u8; HOST_REFUSE_FS_TYPE_BYTES];
    buffer[..bytes.len()].copy_from_slice(bytes);
    Some(fs_type_key(&buffer))
}

/// The `prefixlen` of an algorithm name of `len` bytes: the entry and the
/// name, and the terminating NUL too when `exact`.
#[must_use]
pub const fn alg_prefixlen(len: usize, exact: bool) -> u32 {
    let bytes = if exact { len + 1 } else { len };
    32 + 8 * bytes as u32
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseKey {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseValue {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseCgroupKey {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseAlgKey {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseConfig {}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for HostRefuseEvent {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn the_key_is_thirty_two_bytes_with_no_implicit_padding() {
        assert_eq!(mem::size_of::<HostRefuseKey>(), 32);
        assert_eq!(mem::offset_of!(HostRefuseKey, subject_ino), 8);
        assert_eq!(mem::offset_of!(HostRefuseKey, subject_dev), 16);
        assert_eq!(mem::offset_of!(HostRefuseKey, object_dev), 20);
        assert_eq!(mem::offset_of!(HostRefuseKey, hook), 24);
    }

    #[test]
    fn the_value_is_fifty_six_bytes_with_no_implicit_padding() {
        assert_eq!(mem::size_of::<HostRefuseValue>(), 56);
        assert_eq!(mem::offset_of!(HostRefuseValue, slot), 32);
        assert_eq!(mem::offset_of!(HostRefuseValue, cgroup_set), 40);
        assert_eq!(mem::offset_of!(HostRefuseValue, enforce), 44);
        assert_eq!(mem::offset_of!(HostRefuseValue, alg_check), 49);
    }

    #[test]
    fn the_trie_key_is_the_entry_then_the_name() {
        assert_eq!(mem::size_of::<HostRefuseAlgKey>(), 68);
        assert_eq!(mem::offset_of!(HostRefuseAlgKey, name), 4);
        assert_eq!(HOST_REFUSE_ALG_KEY_BITS, 32 + 512);
        assert_eq!(alg_prefixlen(10, true), 32 + 88);
        assert_eq!(alg_prefixlen(10, false), 32 + 80);
    }

    #[test]
    fn the_config_and_the_cgroup_key_are_plain_words() {
        assert_eq!(mem::size_of::<HostRefuseConfig>(), 240);
        assert_eq!(mem::size_of::<HostRefuseCgroupKey>(), 16);
    }

    #[test]
    fn the_event_is_one_hundred_and_fifty_two_bytes_with_no_implicit_padding() {
        assert_eq!(mem::size_of::<HostRefuseEvent>(), 152);
        assert_eq!(mem::align_of::<HostRefuseEvent>(), 8);
        assert_eq!(mem::offset_of!(HostRefuseEvent, pid), 40);
        assert_eq!(mem::offset_of!(HostRefuseEvent, slot), 52);
        assert_eq!(mem::offset_of!(HostRefuseEvent, hook), 56);
        assert_eq!(mem::offset_of!(HostRefuseEvent, family), 60);
        assert_eq!(mem::offset_of!(HostRefuseEvent, alg_type), 64);
        assert_eq!(mem::offset_of!(HostRefuseEvent, name), 80);
        assert_eq!(mem::offset_of!(HostRefuseEvent, detail), 144);
    }

    #[test]
    fn a_filesystem_type_keys_the_same_from_the_kernel_buffer_and_from_text() {
        let mut buffer = [0u8; HOST_REFUSE_FS_TYPE_BYTES];
        buffer[..4].copy_from_slice(b"ext4");
        assert_eq!(fs_type_key_of("ext4"), Some(fs_type_key(&buffer)));
        assert_ne!(fs_type_key_of("ext4"), fs_type_key_of("nfs"));
        assert_eq!(fs_type_key_of(""), None);
        assert_eq!(fs_type_key_of("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), None);
        assert_eq!(fs_type_key(&[b'x'; HOST_REFUSE_FS_TYPE_BYTES]), u64::MAX);
        assert_ne!(fs_type_key_of("tmpfs"), Some(0));
    }

    #[test]
    fn the_exemption_flag_takes_a_padding_byte() {
        assert_eq!(mem::offset_of!(HostRefuseValue, pass), 50);
    }

    #[test]
    fn an_algorithm_type_packs_up_to_eight_bytes() {
        assert_eq!(
            pack_alg_type(b"aead\0\0\0\0\0\0\0\0\0\0"),
            Some(u64::from_le_bytes(*b"aead\0\0\0\0"))
        );
        assert_eq!(
            pack_alg_type(b"skcipher"),
            Some(u64::from_le_bytes(*b"skcipher"))
        );
        assert_eq!(pack_alg_type(b"akcipher2"), None);
        assert_eq!(pack_alg_type(b"\0aead"), None);
    }

    #[test]
    fn the_refusal_is_eperm() {
        assert_eq!(HOST_REFUSE_REFUSAL, -1);
    }
}
