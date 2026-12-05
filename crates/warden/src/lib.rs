//! `ebpfsentinel-warden` - shared privileged primitives for the `warden`
//! control-plane broker and the rootless agent's self-bootstrap trampoline (see
//! [`userns_bootstrap`]).
//!
//! BPF token delegation is a *user-namespace* feature: `BPF_TOKEN_CREATE` only
//! succeeds against a bpffs whose superblock is owned by a user namespace the
//! caller is in. In the initial user namespace it returns `EOPNOTSUPP`, so a
//! token-only agent cannot load eBPF directly under systemd/Docker in the host
//! user namespace - it must run inside a child user namespace that owns the
//! delegated bpffs. The agent enters that namespace itself and asks the warden to
//! apply the `delegate_*` mount options (which need `CAP_SYS_ADMIN` in
//! `init_user_ns`) over the control socket.
//!
//! This library holds the syscall primitives both halves share:
//!
//! * [`collect_module_btf_fds`] / [`open_pcap_pool`] / [`prioritize_and_cap_btf`]:
//!   the warden opens these while privileged (BTF enumeration needs
//!   `CAP_SYS_ADMIN`, the `AF_PACKET` pool needs `CAP_NET_RAW`) and hands them to
//!   the agent on `Delegate`, so module kfuncs (`nf_conntrack`, `fou`) resolve and
//!   packet capture works without those capabilities in the agent.
//! * [`enter_userns`] / [`fsopen_bpf`] / [`mount_bpffs`] / [`delegate_over_fd`] +
//!   the `SCM_RIGHTS` helpers ([`send_fd`] / [`recv_fd`] / [`send_msg_fds`] /
//!   [`recv_msg_fds`]) - the bpffs delegation handshake: the agent `fsopen`s a
//!   bpffs in its own userns and sends the fs fd to the warden, which applies
//!   `delegate_*=any` + `FSCONFIG_CMD_CREATE`, then the agent `fsmount`s +
//!   `move_mount`s it and creates the token.
//!
//! The agent stays in the host network namespace, so the host-netns ops it cannot
//! perform from its user namespace (conntrack teardown, route programming,
//! gratuitous ARP, packet capture) are brokered by the warden over the same
//! socket - see [`server`] and [`host_ops`].

#![allow(unsafe_code)] // Raw mount/bpf/userns syscalls require libc + unsafe.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::ffi::CString;
use std::mem;
use std::os::fd::RawFd;
use std::ptr;

pub mod bpf_inventory;
pub mod cgroup_ops;
pub mod confine;
pub mod ctnetlink;
pub mod dlp_scan;
pub mod exe_read;
pub mod facts_read;
pub mod file_facts;
pub mod fim_watch;
pub mod go_executables;
pub mod handed;
pub mod held_programs;
pub mod hidden_ports;
pub mod hidden_processes;
pub mod host_ops;
pub mod icmp_probe;
pub mod link_pins;
pub mod load_guard;
pub mod loader_keyring;
pub mod namespace_ids;
pub mod net_ops;
pub mod netlink;
pub mod netns_tcx_ops;
pub mod packet_sockets;
pub mod pcap_slots;
pub mod podman_connect;
pub mod podman_store;
pub mod policy;
pub mod process_maps;
pub mod resolver_socket;
pub mod root_runtime;
pub mod rooted_read;
pub mod served_peer;
pub mod server;
pub mod tcx_ops;
pub mod tpm;
pub mod uprobe_admission;
pub mod uprobe_ops;
pub mod userns_bootstrap;
pub mod write_refusal;

// `bpf(2)` command numbers (uapi/linux/bpf.h `enum bpf_cmd`).
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_BTF_GET_FD_BY_ID: libc::c_int = 19;
const BPF_BTF_GET_NEXT_ID: libc::c_int = 23;

// fsconfig(2) commands + move_mount(2) flag (uapi/linux/mount.h).
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;

const DEFAULT_BPFFS: &str = "/sys/fs/bpf/ebpfsentinel";

/// Unprivileged uid/gid the agent drops to before creating its user namespace
/// under a container runtime. `enter_userns` writes a single-entry self-map
/// (`0 <uid> 1`); the kernel refuses to map namespace-uid 0 to the *real* root
/// (uid 0) unless the writer is privileged over the parent user namespace
/// (`verify_root_map`, anti-escalation). Under a stock container runtime the pod
/// runs in the init user namespace (e.g. containerd on Talos/Kubernetes), so a
/// global-root process cannot self-map. Dropping to a non-root id first makes the
/// map target non-root, which is permitted. On a host the agent is started as its
/// own `ebpfsentinel` user and never reaches this id. The agent needs no init-ns
/// capabilities: the warden performs the bpffs delegation and opens the
/// pcap/module-BTF fds, handing them over the control socket. The agent then runs
/// as this host id (namespace-root), so deployments make its config
/// group-readable via fsGroup.
const UNPRIV_UID: libc::uid_t = 65534;
const UNPRIV_GID: libc::gid_t = 65534;

/// `start_id` / `next_id` branch of `bpf_attr` (`*_GET_NEXT_ID`,
/// `*_GET_FD_BY_ID`). The first `u32` is the id; layout is identical for the
/// next-id and get-fd-by-id commands.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BpfAttrId {
    id: u32,
    next_id: u32,
    open_flags: u32,
}

/// `info` branch of `bpf_attr` (`BPF_OBJ_GET_INFO_BY_FD`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BpfAttrInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// Subset of `struct bpf_btf_info` - only the fields we read (`name`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BpfBtfInfo {
    btf: u64,
    btf_size: u32,
    id: u32,
    name: u64,
    name_len: u32,
    kernel_btf: u32,
}

pub(crate) unsafe fn bpf(cmd: libc::c_int, attr: *mut libc::c_void, size: usize) -> libc::c_long {
    // SAFETY: caller passes a valid `bpf_attr` region of `size` bytes.
    unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size as libc::c_uint) }
}

/// Collect `(module_name, fd)` for every loaded module BTF. Opened by the warden
/// while it holds `CAP_SYS_ADMIN`, then passed to the agent over `SCM_RIGHTS` (the
/// `serve_loop` delegation handshake) so module kfuncs resolve in the agent's
/// token-only load.
pub fn collect_module_btf_fds() -> Vec<(String, RawFd)> {
    let mut out: Vec<(String, RawFd)> = Vec::new();
    let mut id: u32 = 0;
    loop {
        let mut next = BpfAttrId {
            id,
            ..Default::default()
        };
        // SAFETY: `next` is a live, correctly sized `bpf_attr` prefix for this command, and the
        // size passed is its own.
        let rc = unsafe {
            bpf(
                BPF_BTF_GET_NEXT_ID,
                ptr::from_mut(&mut next).cast(),
                mem::size_of::<BpfAttrId>(),
            )
        };
        if rc < 0 {
            break;
        }
        id = next.next_id;

        let mut fda = BpfAttrId {
            id,
            ..Default::default()
        };
        // SAFETY: `fda` is a live, correctly sized `bpf_attr` prefix for this command, and the
        // size passed is its own.
        let fd = unsafe {
            bpf(
                BPF_BTF_GET_FD_BY_ID,
                ptr::from_mut(&mut fda).cast(),
                mem::size_of::<BpfAttrId>(),
            )
        };
        if fd < 0 {
            continue;
        }
        let fd = fd as RawFd;
        // BTF_GET_FD_BY_ID returns an O_CLOEXEC fd; clear it so the fd can be
        // passed to the agent over SCM_RIGHTS on delegation.
        // SAFETY: `fd` was just returned by the kernel and is owned by this function; `fcntl`
        // on it touches no memory.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }

        let mut name = [0u8; 64];
        let mut info = BpfBtfInfo {
            name: name.as_mut_ptr() as u64,
            name_len: name.len() as u32,
            ..Default::default()
        };
        let mut ia = BpfAttrInfo {
            bpf_fd: fd as u32,
            info_len: mem::size_of::<BpfBtfInfo>() as u32,
            info: ptr::from_mut(&mut info) as u64,
        };
        // SAFETY: `ia` and the `info` and `name` buffers it points at all outlive the call, and
        // each length passed is the size of the buffer it describes.
        let rc = unsafe {
            bpf(
                BPF_OBJ_GET_INFO_BY_FD,
                ptr::from_mut(&mut ia).cast(),
                mem::size_of::<BpfAttrInfo>(),
            )
        };
        if rc < 0 {
            // SAFETY: `fd` is owned here, was never handed out, and is not used after this
            // close.
            unsafe { libc::close(fd) };
            continue;
        }
        let nul = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let nm = String::from_utf8_lossy(&name[..nul]);
        // vmlinux base BTF has an empty name; modules carry theirs.
        if nm.is_empty() || nm == "vmlinux" {
            // SAFETY: `fd` is owned here, was never handed out, and is not used after this
            // close.
            unsafe { libc::close(fd) };
            continue;
        }
        out.push((nm.into_owned(), fd));
        // Keep fd open (passed to the agent over delegation); do NOT close.
    }
    out
}

/// Default number of `AF_PACKET` capture sockets to pre-open.
const DEFAULT_PCAP_POOL: usize = 2;

/// Open a small pool of `AF_PACKET`/`SOCK_RAW` sockets for rootless packet
/// capture and return their fds.
///
/// Opened by the warden because the agent, once inside its child user namespace,
/// fails the `CAP_NET_RAW` check on `socket(AF_PACKET)`. Protocol `0` keeps the
/// sockets silent until the agent binds one to an interface with `ETH_P_ALL`. The
/// fds are cleared of `O_CLOEXEC` so they can be passed to the agent over
/// delegation. Pool size is `EBPFSENTINEL_PCAP_POOL` (default `DEFAULT_PCAP_POOL`,
/// capped 32).
pub fn open_pcap_pool() -> Vec<RawFd> {
    let n = std::env::var("EBPFSENTINEL_PCAP_POOL")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0 && n <= 32)
        .unwrap_or(DEFAULT_PCAP_POOL);
    let mut out: Vec<RawFd> = Vec::new();
    for _ in 0..n {
        // SAFETY: `socket` takes no pointer; a negative return is handled below.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
        if fd < 0 {
            // No CAP_NET_RAW (or AF_PACKET unavailable): leave capture
            // unprovisioned - the agent degrades gracefully.
            perror("socket(AF_PACKET) for pcap pool");
            break;
        }
        // SAFETY: `fd` was just returned by `socket` and is owned here; `fcntl` on it touches
        // no memory.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }
        out.push(fd);
        // Keep fd open (passed to the agent over delegation); do NOT close.
    }
    out
}

/// Write `value` to the file at `path` (used for `setgroups` / `uid_map` /
/// `gid_map`). Returns `false` on error.
fn write_file(path: &str, value: &str) -> bool {
    match std::fs::write(path, value) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[warden] write {path}: {e}");
            false
        }
    }
}

/// Send a single fd over a `SCM_RIGHTS` control message.
pub fn send_fd(sock: RawFd, fd: RawFd) -> bool {
    let mut iov_base = *b"x";
    let mut iov = libc::iovec {
        iov_base: iov_base.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory.
    let mut buf = [0u8; unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as usize];
    // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = buf.as_mut_ptr().cast();
    msg.msg_controllen = buf.len() as _;
    // SAFETY: `msg_control` points at `buf`, sized by `CMSG_SPACE` for exactly one fd, so the
    // first header and its data both lie inside it; `msg` and the buffers it names outlive
    // `sendmsg`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
        ptr::copy_nonoverlapping(
            ptr::from_ref(&fd).cast(),
            libc::CMSG_DATA(cmsg),
            mem::size_of::<RawFd>(),
        );
        libc::sendmsg(sock, &raw const msg, 0) >= 0
    }
}

/// Receive a single fd from a `SCM_RIGHTS` control message; `-1` on error.
pub fn recv_fd(sock: RawFd) -> RawFd {
    let mut m = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: m.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory.
    let mut buf = [0u8; unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as usize];
    // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = buf.as_mut_ptr().cast();
    msg.msg_controllen = buf.len() as _;
    // SAFETY: `msg` names `iov` and `buf`, both live for the call; the header is checked
    // non-null, of type `SCM_RIGHTS` and long enough for one fd before its data is read.
    unsafe {
        if libc::recvmsg(sock, &raw mut msg, 0) < 0 {
            return -1;
        }
        // The kernel dropped the fd because the control buffer was too small;
        // never act on a partial/forged fd set.
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return -1;
        }
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() {
            return -1;
        }
        // Defensively confirm this is an SCM_RIGHTS message carrying at least one
        // fd before reading fd-sized bytes out of the control buffer.
        if (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            || ((*cmsg).cmsg_len as usize) < libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as usize
        {
            return -1;
        }
        let mut fd: RawFd = -1;
        ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            ptr::from_mut(&mut fd).cast(),
            mem::size_of::<RawFd>(),
        );
        fd
    }
}

/// Receive up to `max_fds` fds from a single `SCM_RIGHTS` control message (plus
/// one sentinel payload byte). Returns the received fds, each cleared of
/// `O_CLOEXEC` so they survive the agent trampoline's `execv` into normal
/// startup. The agent uses this to collect the module-BTF + pcap fds the warden
/// sends after a `Delegate`.
pub fn recv_msg_fds(sock: RawFd, max_fds: usize) -> Vec<RawFd> {
    let mut payload = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let cap_bytes = max_fds * mem::size_of::<RawFd>();
    // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory.
    let mut cbuf = vec![0u8; unsafe { libc::CMSG_SPACE(cap_bytes as u32) } as usize];
    // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cbuf.len() as _;
    let mut out: Vec<RawFd> = Vec::new();
    // SAFETY: `msg` names `iov` and `cbuf`, both live for the call; every header walked comes
    // from `CMSG_FIRSTHDR`/`CMSG_NXTHDR`, which stay inside `msg_controllen`, and only the
    // `cmsg_len` the kernel wrote is copied out of it.
    unsafe {
        if libc::recvmsg(sock, &raw mut msg, 0) < 0 {
            perror("recvmsg fds");
            return out;
        }
        // A too-small control buffer makes the kernel drop fds and set
        // MSG_CTRUNC; refuse the whole message rather than collect a partial set.
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            eprintln!("[warden] SCM_RIGHTS fd set truncated in transit; refusing partial set");
            return out;
        }
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let n = data_len / mem::size_of::<RawFd>();
                let mut fds = vec![-1 as RawFd; n];
                ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg), fds.as_mut_ptr().cast(), data_len);
                for fd in fds {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    out.push(fd);
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }
    out
}

/// Create every leading directory of `path` (like `mkdir -p`), ignoring errors.
fn mkdirs(path: &str) {
    let _ = std::fs::create_dir_all(path);
}

/// Set one string option on a filesystem context; `false` when the kernel
/// refuses it.
fn fsconfig_string(fs: RawFd, key: &str, value: &str) -> bool {
    let (Ok(k), Ok(v)) = (CString::new(key), CString::new(value)) else {
        return false;
    };
    // SAFETY: `k` and `v` are NUL-terminated and outlive the call; `fsconfig` reads them and
    // writes nothing back.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs,
            FSCONFIG_SET_STRING,
            k.as_ptr(),
            v.as_ptr(),
            0,
        )
    };
    if rc != 0 {
        perror(&format!("fsconfig {key}={value}"));
        return false;
    }
    true
}

/// The program types the agent loads, named as the kernel's
/// `enum bpf_prog_type` spells them without `BPF_PROG_TYPE_`.
///
/// A token carries no more than these: a compromised agent gets no `tracing`,
/// `perf_event` or `struct_ops` program out of the delegated bpffs.
pub const DELEGATED_PROGS: &[&str] = &[
    "xdp",
    "sched_cls",
    "kprobe",
    "cgroup_skb",
    "cgroup_sock",
    "cgroup_sock_addr",
    "sock_ops",
    "raw_tracepoint",
    "lsm",
    "syscall",
];

/// The commands a token is asked about, named as the kernel's `enum bpf_cmd`
/// spells them without `BPF_`. The kernel reads a token on these three only;
/// naming them rather than `any` keeps a command a later kernel makes
/// tokenable out until it is listed here.
pub const DELEGATED_CMDS: &[&str] = &["map_create", "prog_load", "btf_load"];

/// The map types the agent's objects create, named as the kernel's
/// `enum bpf_map_type` spells them without `BPF_MAP_TYPE_`.
pub const DELEGATED_MAPS: &[&str] = &[
    "hash",
    "array",
    "prog_array",
    "percpu_hash",
    "percpu_array",
    "lru_hash",
    "lru_percpu_hash",
    "lpm_trie",
    "hash_of_maps",
    "devmap",
    "ringbuf",
    "user_ringbuf",
];

/// The attach types the agent's programs load with, named as the kernel's
/// `enum bpf_attach_type` spells them without `BPF_`.
///
/// The kernel checks the pair at `BPF_PROG_LOAD`, and a program loaded with
/// no attach type carries `0`, which is `cgroup_inet_ingress`: that entry is
/// what lets XDP, TC, raw tracepoint, `sock_ops` and syscall programs load.
pub const DELEGATED_ATTACHS: &[&str] = &[
    "cgroup_inet_ingress",
    "cgroup_inet_egress",
    "cgroup_inet_sock_release",
    "cgroup_inet4_bind",
    "cgroup_inet6_bind",
    "cgroup_inet4_post_bind",
    "cgroup_inet6_post_bind",
    "cgroup_inet4_connect",
    "cgroup_inet6_connect",
    "cgroup_udp4_sendmsg",
    "cgroup_udp6_sendmsg",
    "cgroup_udp4_recvmsg",
    "cgroup_udp6_recvmsg",
    "cgroup_inet4_getpeername",
    "cgroup_inet6_getpeername",
    "cgroup_sock_ops",
    "xdp",
    "tcx_ingress",
    "tcx_egress",
    "trace_uprobe_multi",
    "trace_kprobe_multi",
    "trace_kprobe_session",
    "lsm_mac",
];

/// The longest string `fsconfig` takes: the kernel copies the value with
/// `strndup_user(value, 256)` and refuses a longer one with `EINVAL`.
const FSCONFIG_VALUE_MAX: usize = 255;

/// `names` joined with `:` into as few values as fit [`FSCONFIG_VALUE_MAX`].
/// The kernel ORs a `delegate_*` option given more than once, so splitting a
/// list delegates exactly what the whole list would.
fn name_lists(names: &[&str]) -> impl Iterator<Item = String> {
    let mut lists: Vec<String> = Vec::new();
    for name in names {
        match lists.last_mut() {
            Some(list) if list.len() + 1 + name.len() <= FSCONFIG_VALUE_MAX => {
                list.push(':');
                list.push_str(name);
            }
            _ => lists.push((*name).to_owned()),
        }
    }
    lists.into_iter()
}

/// Apply the delegation options + `FSCONFIG_CMD_CREATE` to a bpffs `fs_fd`
/// whose superblock is owned by a (descendant) user namespace. Commands, map,
/// program and attach types are delegated only as far as [`DELEGATED_CMDS`],
/// [`DELEGATED_MAPS`], [`DELEGATED_PROGS`] and [`DELEGATED_ATTACHS`] go. Requires `CAP_SYS_ADMIN` in
/// `init_user_ns` - done by the all-in-one parent or the bare-metal `warden
/// serve`. Returns `true` on success; an option the kernel refuses fails the
/// whole delegation rather than leaving a token narrower than the agent needs.
pub fn delegate_over_fd(fs: RawFd) -> bool {
    let mut options: Vec<(&str, String)> = Vec::new();
    options.extend(name_lists(DELEGATED_CMDS).map(|v| ("delegate_cmds", v)));
    options.extend(name_lists(DELEGATED_MAPS).map(|v| ("delegate_maps", v)));
    options.extend(name_lists(DELEGATED_PROGS).map(|v| ("delegate_progs", v)));
    options.extend(name_lists(DELEGATED_ATTACHS).map(|v| ("delegate_attachs", v)));
    if !options
        .iter()
        .all(|(key, value)| fsconfig_string(fs, key, value))
    {
        return false;
    }
    // SAFETY: `FSCONFIG_CMD_CREATE` takes null key and value; no memory is passed.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs,
            FSCONFIG_CMD_CREATE,
            ptr::null::<libc::c_char>(),
            ptr::null::<libc::c_char>(),
            0,
        )
    };
    if rc != 0 {
        perror("FSCONFIG_CMD_CREATE");
        return false;
    }
    true
}

/// Drop to an unprivileged uid before creating a user namespace when started as
/// root.
///
/// The agent is never host root, in any deployment. A process started as uid 0
/// would map namespace-0 onto the real root and own every root-owned file on the
/// host through it, so it drops to [`UNPRIV_UID`] first and the self-map targets
/// that id instead. Under a container runtime the kernel would refuse the root
/// self-map anyway (`verify_root_map`); on a host the systemd unit starts the
/// agent as its own `ebpfsentinel` user and this is a no-op. Exits the process on
/// failure.
pub fn drop_to_unpriv_if_needed() {
    // SAFETY: `getuid` takes no argument and cannot fail.
    if unsafe { libc::getuid() } == 0 {
        // SAFETY: a zero-length list with a null pointer is the documented way to clear
        // supplementary groups.
        unsafe { libc::setgroups(0, ptr::null()) };
        // SAFETY: `setgid` and `setuid` take no pointer; failure is checked.
        if unsafe { libc::setgid(UNPRIV_GID) } != 0 || unsafe { libc::setuid(UNPRIV_UID) } != 0 {
            perror("drop to unprivileged uid before userns");
            std::process::exit(1);
        }
        // Dropping the real uid clears the dumpable flag, which reparents
        // /proc/self/{setgroups,uid_map,gid_map} to root and makes them
        // unwritable by the now-unprivileged process (EACCES). Restore dumpable
        // so enter_userns() can write its id maps.
        // SAFETY: `PR_SET_DUMPABLE` takes integer arguments only; failure is checked.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
            perror("PR_SET_DUMPABLE");
            std::process::exit(1);
        }
    }
}

/// The uid and primary gid `name` carries in a `passwd(5)` text, if listed.
///
/// The warden is told which agent it serves by user name on a host, where the
/// uid is whatever the package's `sysusers.d` entry was given, and the binary is
/// static, so it reads `/etc/passwd` itself rather than through NSS.
#[must_use]
pub fn uid_of_user(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        let _password = fields.next()?;
        let uid = fields.next()?.parse().ok()?;
        let gid = fields.next()?.parse().ok()?;
        Some((uid, gid))
    })
}

/// The peer uid to serve: `--uid <n>`, or `--user <name>` read from
/// `/etc/passwd`, or `None` when neither is given. A name that is not listed, or
/// both flags at once, is an error the caller reports rather than a fallback to
/// the default, because serving the wrong uid is a warden nobody can reach or one
/// that serves somebody else.
pub fn peer_uid_from_args(args: &[String]) -> Result<Option<u32>, String> {
    let opt = |flag: &str| {
        let i = args.iter().position(|a| a == flag)?;
        args.get(i + 1).cloned()
    };
    match (opt("--uid"), opt("--user")) {
        (Some(_), Some(_)) => Err("--uid and --user are exclusive".to_string()),
        (Some(n), None) => n
            .parse()
            .map(Some)
            .map_err(|_| format!("--uid {n}: not a number")),
        (None, Some(name)) => {
            let passwd = std::fs::read_to_string("/etc/passwd")
                .map_err(|e| format!("--user {name}: read /etc/passwd: {e}"))?;
            uid_of_user(&passwd, &name)
                .map(|(uid, _)| Some(uid))
                .ok_or_else(|| format!("--user {name}: no such user in /etc/passwd"))
        }
        (None, None) => Ok(None),
    }
}

/// The policy `--policy <file>` names, or the policy of a warden started
/// without one: the commands in no family, nothing else. The start-up log
/// says which families are on, so a refusal later can be read against it.
///
/// # Errors
///
/// `--policy` is given without a file, or the file is not a policy this
/// warden can read whole.
pub fn policy_from_args(args: &[String]) -> Result<policy::WardenPolicy, String> {
    let Some(i) = args.iter().position(|a| a == "--policy") else {
        eprintln!("[warden] no --policy: serving the commands every agent needs and nothing else");
        return Ok(policy::WardenPolicy::default());
    };
    let path = args
        .get(i + 1)
        .ok_or_else(|| "--policy needs a file".to_string())?;
    let policy = policy::WardenPolicy::load(std::path::Path::new(path))?;
    let on: Vec<&str> = policy.families().iter().map(|f| f.name()).collect();
    eprintln!(
        "[warden] policy {path}: families on [{}], everything else refused",
        on.join(", ")
    );
    Ok(policy)
}

/// How many connections `serve` takes at once: `--max-connections <n>`, from 1
/// to [`server::MAX_CONNECTIONS_CEILING`], else
/// [`server::DEFAULT_MAX_CONNECTIONS`].
///
/// # Errors
///
/// `--max-connections` is given without a number, or with one outside the
/// range.
pub fn max_connections_from_args(args: &[String]) -> Result<usize, String> {
    let Some(i) = args.iter().position(|a| a == "--max-connections") else {
        return Ok(server::DEFAULT_MAX_CONNECTIONS);
    };
    let n = args
        .get(i + 1)
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| "--max-connections needs a number".to_string())?;
    if (1..=server::MAX_CONNECTIONS_CEILING).contains(&n) {
        Ok(n)
    } else {
        Err(format!(
            "--max-connections {n} is outside 1 to {}",
            server::MAX_CONNECTIONS_CEILING
        ))
    }
}

/// Where the TPM measurement log is written: `--tpm-log-dir <dir>`, an
/// absolute path, else [`tpm::DEFAULT_LOG_DIR`]. Read only when the policy
/// turns TPM attestation on.
///
/// # Errors
///
/// `--tpm-log-dir` is given without a directory, or with a relative one.
pub fn tpm_log_dir_from_args(args: &[String]) -> Result<std::path::PathBuf, String> {
    let Some(i) = args.iter().position(|a| a == "--tpm-log-dir") else {
        return Ok(std::path::PathBuf::from(tpm::DEFAULT_LOG_DIR));
    };
    let dir = args
        .get(i + 1)
        .filter(|v| !v.starts_with("--"))
        .ok_or_else(|| "--tpm-log-dir needs a directory".to_string())?;
    let dir = std::path::PathBuf::from(dir);
    if dir.is_absolute() {
        Ok(dir)
    } else {
        Err(format!(
            "--tpm-log-dir {} is not an absolute path",
            dir.display()
        ))
    }
}

/// Which host setting refused an unprivileged user namespace, read through
/// `read` (a sysctl path to its trimmed value), or `None` when none of the known
/// ones is set against it.
pub fn userns_refusal_hint(read: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return Some(
            "user.max_user_namespaces=0 refuses user namespaces to every user; \
             raise it (the agent needs one)",
        );
    }
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return Some(
            "kernel.unprivileged_userns_clone=0 refuses user namespaces to unprivileged users; \
             set it to 1",
        );
    }
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        return Some(
            "kernel.apparmor_restrict_unprivileged_userns=1: load the agent's AppArmor profile \
             (apparmor_parser -r /etc/apparmor.d/ebpfsentinel-agent) so it alone is allowed one",
        );
    }
    None
}

/// Enter a fresh user namespace (single-uid self-map) and a private mount
/// namespace. Used by the agent self-bootstrap trampoline; exits the process on
/// failure. Must run single-threaded (before any runtime).
pub fn enter_userns() {
    // SAFETY: `getuid` and `getgid` take no argument and cannot fail.
    let (uid, gid) = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
    // SAFETY: `unshare` takes no pointer; failure is checked. The caller runs single-threaded,
    // which `CLONE_NEWUSER` requires.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        perror("unshare USER");
        if let Some(hint) = userns_refusal_hint(|p| {
            std::fs::read_to_string(p)
                .ok()
                .map(|v| v.trim().to_string())
        }) {
            eprintln!("[warden] {hint}");
        }
        std::process::exit(1);
    }
    write_file("/proc/self/setgroups", "deny");
    if !write_file("/proc/self/uid_map", &format!("0 {uid} 1"))
        || !write_file("/proc/self/gid_map", &format!("0 {gid} 1"))
    {
        eprintln!("[warden] failed to write uid/gid map");
        std::process::exit(1);
    }
    // SAFETY: `setgid` and `setuid` take no pointer; failure is checked.
    if unsafe { libc::setgid(0) } != 0 || unsafe { libc::setuid(0) } != 0 {
        perror("setid");
        std::process::exit(1);
    }
    // SAFETY: `unshare` takes no pointer; failure is checked.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        perror("unshare NS");
        std::process::exit(1);
    }
    // SAFETY: every string is a NUL-terminated literal, and the null filesystem type and data
    // are what a propagation-only remount takes.
    unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        );
    }
}

/// `fsopen("bpf")` in the current user namespace; exits on failure.
pub fn fsopen_bpf() -> RawFd {
    // SAFETY: `c"bpf"` is a NUL-terminated literal; a negative return is handled below.
    let fs = unsafe { libc::syscall(libc::SYS_fsopen, c"bpf".as_ptr(), 0) } as RawFd;
    if fs < 0 {
        perror("fsopen");
        std::process::exit(1);
    }
    fs
}

/// `fsmount` the (delegated) bpffs `fs_fd` and `move_mount` it at `bpffs`.
/// Exits the process on failure. Used by the agent self-bootstrap trampoline.
pub fn mount_bpffs(fs: RawFd, bpffs: &str) {
    // SAFETY: `fsmount` takes the fd and two integer flags, no memory; a negative return is
    // handled below.
    let mnt = unsafe { libc::syscall(libc::SYS_fsmount, fs, 0, 0) } as RawFd;
    if mnt < 0 {
        perror("fsmount");
        std::process::exit(1);
    }
    mkdirs(bpffs);
    let target =
        CString::new(bpffs).expect("the bpffs path comes from the environment, which holds no NUL");
    // SAFETY: the empty path and `target` are NUL-terminated and outlive the call; failure is
    // checked.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mnt,
            c"".as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    if rc != 0 {
        perror("move_mount");
        std::process::exit(1);
    }
}

pub fn perror(ctx: &str) {
    let e = std::io::Error::last_os_error();
    eprintln!("[warden] {ctx}: {e}");
}

// ── fd passing over SCM_RIGHTS ──────────────────────────────────────────────
//
// The `serve_loop` delegation handshake (`Command::Delegate`) passes the
// module-BTF and pcap fds from the privileged warden to the rootless agent over
// the control socket, using the `SCM_RIGHTS` primitives below.

/// `SCM_RIGHTS` cannot carry more than `SCM_MAX_FD` (253) fds per message.
const SCM_MAX_FDS: usize = 253;
/// Modules whose BTF the eBPF programs need (conntrack/fou kfuncs) - kept at the
/// front of the fd set so a cap never drops them.
const NEEDED_MODULE_BTF: &[&str] = &["nf_conntrack", "fou"];

/// Send `payload` bytes plus `fds` over one `SCM_RIGHTS` control message.
pub fn send_msg_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> bool {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let fd_bytes = std::mem::size_of_val(fds);
    // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory.
    let mut cbuf = vec![0u8; unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize];
    // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len() as _;
        // SAFETY: `cbuf` is sized by `CMSG_SPACE` for exactly `fds.len()` fds, so the first
        // header and its `fd_bytes` of data lie inside it, and `fds` is a live slice of that
        // many bytes.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
            ptr::copy_nonoverlapping(fds.as_ptr().cast(), libc::CMSG_DATA(cmsg), fd_bytes);
        }
    }
    // SAFETY: `msg` names `iov` over `payload` and, when there are fds, `cbuf`; all of them
    // outlive the call.
    unsafe { libc::sendmsg(sock, &raw const msg, 0) >= 0 }
}

/// Keep needed-module BTF fds at the front and cap the set so a single
/// `SCM_RIGHTS` message (plus the pcap fds) stays under `SCM_MAX_FDS`.
pub fn prioritize_and_cap_btf(
    mut btf: Vec<(String, RawFd)>,
    pcap_count: usize,
) -> Vec<(String, RawFd)> {
    btf.sort_by_key(|(n, _)| !NEEDED_MODULE_BTF.contains(&n.as_str()));
    let cap = SCM_MAX_FDS.saturating_sub(pcap_count).saturating_sub(1);
    if btf.len() > cap {
        eprintln!(
            "[warden] {} module BTF fds exceed the SCM_RIGHTS cap; passing {} (needed modules kept)",
            btf.len(),
            cap
        );
        for (_, fd) in btf.drain(cap..) {
            // SAFETY: each drained fd is owned by this set and dropped from it here, so nothing
            // uses it after the close.
            unsafe { libc::close(fd) };
        }
    }
    btf
}

/// Enable kernel SYN cookies in always-on mode (`net.ipv4.tcp_syncookies=2`)
/// from the privileged warden.
///
/// The XDP syncookie offload issues kernel cookies via
/// `bpf_tcp_raw_gen_syncookie`; the kernel only completes a legitimate
/// client's handshake from the passed cookie-ACK when it always validates
/// syncookies. Mode 1 engages only on SYN-backlog overflow, which never
/// happens because XDP absorbs the flood SYNs - so mode 2 is required. The
/// agent cannot set this itself once it is inside the child user namespace,
/// which lacks host-netns `CAP_NET_ADMIN`.
pub fn enable_tcp_syncookies() {
    match std::fs::write("/proc/sys/net/ipv4/tcp_syncookies", "2\n") {
        Ok(()) => eprintln!("[launch] net.ipv4.tcp_syncookies=2 (SYN-cookie handshake completion)"),
        Err(e) => eprintln!("[launch] WARN could not set net.ipv4.tcp_syncookies=2: {e}"),
    }
}

/// Hand the agent the node directory it keeps its state in.
///
/// A `hostPath` volume is created by the kubelet as `root:root 0755` and
/// `fsGroup` is never applied to one, so the agent, which runs as an
/// unprivileged uid, could read its state directory and write nothing to it.
/// This runs once, as root, before the agent starts: it creates the directory
/// when missing, closes it to everyone but its owner, and gives it to `uid`.
/// The mode is set before the owner, since once the directory is the agent's
/// changing it would need `CAP_FOWNER`. Only the directory itself is touched:
/// what the agent wrote there on an earlier run is already its own.
pub fn prepare_state_dir(path: &std::path::Path, uid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    let metadata = std::fs::metadata(path)?;
    if metadata.permissions().mode() & 0o7777 != 0o700 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    std::os::unix::fs::chown(path, Some(uid), Some(uid))
}

/// File name the agent's seccomp profile is installed under, in the directory
/// handed to [`install_seccomp_profile`].
pub const AGENT_SECCOMP_PROFILE_FILE: &str = "ebpfsentinel-agent.json";

/// Whether [`install_seccomp_profile`] wrote the profile or found it in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileInstall {
    /// The file was missing or held other bytes, and now holds the profile.
    Written,
    /// The file already held exactly the profile and was left alone.
    Unchanged,
}

/// Put the agent's seccomp profile where the kubelet resolves a `Localhost`
/// profile from, before the agent container is created.
///
/// The kubelet reads a `Localhost` profile from a file under its own root on
/// the node, and nothing in a pod spec can carry the profile itself, so this
/// runs once, as root, in an init container whose only writable mount is the
/// directory `dir`. The profile is written to a temporary file in that same
/// directory, flushed, made world-readable and renamed over
/// [`AGENT_SECCOMP_PROFILE_FILE`], so a container created at the same moment
/// on the node reads either the old file or the new one and never half of
/// one. A file that already holds the same bytes is not rewritten, which
/// keeps a rollout across many pods on one node from churning it.
pub fn install_seccomp_profile(
    dir: &std::path::Path,
    profile: &[u8],
) -> std::io::Result<ProfileInstall> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    let target = dir.join(AGENT_SECCOMP_PROFILE_FILE);
    if std::fs::read(&target).is_ok_and(|current| current == profile) {
        return Ok(ProfileInstall::Unchanged);
    }
    let staging = dir.join(format!(
        ".{AGENT_SECCOMP_PROFILE_FILE}.{}",
        std::process::id()
    ));
    let written = (|| {
        let mut file = std::fs::File::create(&staging)?;
        file.write_all(profile)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        std::fs::rename(&staging, &target)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    std::fs::File::open(dir)?.sync_all()?;
    Ok(ProfileInstall::Written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tpm_log_dir_defaults_and_takes_only_an_absolute_path() {
        let args = |v: &[&str]| v.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            tpm_log_dir_from_args(&args(&["serve", "/run/w.sock"])),
            Ok(std::path::PathBuf::from(tpm::DEFAULT_LOG_DIR))
        );
        assert_eq!(
            tpm_log_dir_from_args(&args(&["serve", "--tpm-log-dir", "/var/lib/tpm"])),
            Ok(std::path::PathBuf::from("/var/lib/tpm"))
        );
        assert!(tpm_log_dir_from_args(&args(&["serve", "--tpm-log-dir"])).is_err());
        assert!(
            tpm_log_dir_from_args(&args(&["serve", "--tpm-log-dir", "--policy", "p.json"]))
                .is_err()
        );
        assert!(tpm_log_dir_from_args(&args(&["serve", "--tpm-log-dir", "tpm"])).is_err());
    }

    #[test]
    fn every_delegated_name_reaches_the_kernel_in_values_it_accepts() {
        for names in [
            DELEGATED_CMDS,
            DELEGATED_MAPS,
            DELEGATED_PROGS,
            DELEGATED_ATTACHS,
        ] {
            let lists: Vec<String> = name_lists(names).collect();
            assert!(lists.iter().all(|l| l.len() <= FSCONFIG_VALUE_MAX));
            let rejoined: Vec<&str> = lists.iter().flat_map(|l| l.split(':')).collect();
            assert_eq!(rejoined, names);
        }
        assert!(DELEGATED_ATTACHS.join(":").len() > FSCONFIG_VALUE_MAX);
    }

    #[test]
    fn a_user_is_found_by_its_exact_name_and_nothing_else() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\n\
                      ebpfsentinel-old:x:990:990::/:/usr/sbin/nologin\n\
                      ebpfsentinel:x:991:992:eBPFsentinel agent:/var/lib/ebpfsentinel:/usr/sbin/nologin\n\
                      broken:x:notanumber:1::/:/bin/false\n";
        assert_eq!(uid_of_user(passwd, "ebpfsentinel"), Some((991, 992)));
        assert_eq!(uid_of_user(passwd, "ebpf"), None);
        assert_eq!(uid_of_user(passwd, "broken"), None);
        assert_eq!(uid_of_user(passwd, "absent"), None);
    }

    #[test]
    fn a_refused_user_namespace_names_the_setting_that_refused_it() {
        let host = |set: &'static [(&'static str, &'static str)]| {
            move |p: &str| {
                set.iter()
                    .find(|(k, _)| *k == p)
                    .map(|(_, v)| (*v).to_string())
            }
        };
        assert!(
            userns_refusal_hint(host(&[("/proc/sys/user/max_user_namespaces", "0")]))
                .is_some_and(|h| h.starts_with("user.max_user_namespaces"))
        );
        assert!(
            userns_refusal_hint(host(&[("/proc/sys/kernel/unprivileged_userns_clone", "0")]))
                .is_some_and(|h| h.starts_with("kernel.unprivileged_userns_clone"))
        );
        assert!(
            userns_refusal_hint(host(&[(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                "1"
            )]))
            .is_some_and(|h| h.contains("ebpfsentinel-agent"))
        );
        assert_eq!(
            userns_refusal_hint(host(&[
                ("/proc/sys/user/max_user_namespaces", "63000"),
                (
                    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                    "0"
                ),
            ])),
            None
        );
    }

    #[test]
    fn the_served_uid_is_named_once_or_not_at_all() {
        let args = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(peer_uid_from_args(&args(&["serve", "/s"])), Ok(None));
        assert_eq!(
            peer_uid_from_args(&args(&["serve", "/s", "--uid", "991"])),
            Ok(Some(991))
        );
        assert!(peer_uid_from_args(&args(&["serve", "/s", "--uid", "x"])).is_err());
        assert!(
            peer_uid_from_args(&args(&["serve", "/s", "--uid", "1", "--user", "root"])).is_err()
        );
        assert!(
            peer_uid_from_args(&args(&["serve", "/s", "--user", "no-such-user-here"])).is_err()
        );
    }
}
