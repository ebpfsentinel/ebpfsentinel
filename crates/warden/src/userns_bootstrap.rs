//! Agent self-bootstrap trampoline (rootless, token-only eBPF loading).
//!
//! In the split deployment the rootless **agent** loads its own eBPF - it is not
//! a passive consumer. But `BPF_TOKEN_CREATE` only succeeds inside a user
//! namespace that owns the delegated bpffs, and applying the `delegate_*` mount
//! options needs `CAP_SYS_ADMIN` in the *init* user namespace, which the agent
//! does not have. So the agent and the privileged [`warden`] split the work over
//! the control socket:
//!
//! 1. The agent enters a fresh user + mount namespace (dropping to an
//!    unprivileged id first under a container runtime - see
//!    [`drop_to_unpriv_if_needed`]).
//! 2. It `fsopen("bpf")` (the superblock is owned by *its* userns) and sends the
//!    fs fd to the warden with a [`Command::Delegate`]. The warden applies
//!    `delegate_*` + `FSCONFIG_CMD_CREATE` (its init-ns `CAP_SYS_ADMIN`) and
//!    returns the module-BTF + pcap fds it opened while privileged.
//! 3. The agent `fsmount`/`move_mount`s the now-delegated bpffs, advertises the
//!    received fds via `EBPF_MODULE_BTF_FDS` / `EBPFSENTINEL_PCAP_FDS`, and
//!    re-execs itself so the async runtime starts fresh inside the namespace.
//!    The binary is opened before any namespace changes and executed through
//!    that descriptor, so the second image is the inode the first one ran,
//!    whatever its path resolves to (or fails to) in the new mount namespace.
//!
//! On the second pass `EBPFSENTINEL_USERNS_READY` is set, so the trampoline is a
//! no-op and normal startup creates the BPF token against the mounted bpffs and
//! loads every program. The agent stays in the host network namespace, so
//! conntrack teardown, route programming, gratuitous ARP and packet capture
//! continue to be brokered by the warden over the same socket.
//!
//! [`warden`]: crate

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;

use ebpfsentinel_warden_proto::{Command, PROTOCOL_VERSION, Response, read_frame, write_frame};

use crate::{
    DEFAULT_BPFFS, drop_to_unpriv_if_needed, enter_userns, fsopen_bpf, mount_bpffs, recv_msg_fds,
    send_fd,
};

/// Set to `1` by the trampoline before it re-execs, so the second process image
/// skips the namespace setup and proceeds straight to normal startup.
const READY_ENV: &str = "EBPFSENTINEL_USERNS_READY";
/// Bpffs mount path the trampoline mounts the delegated superblock at; the
/// agent's `bpf_token.bpffs_path` must match. Defaults to [`DEFAULT_BPFFS`].
const BPFFS_ENV: &str = "EBPFSENTINEL_BPFFS";
/// Warden control-socket path; its presence selects the rootless self-bootstrap.
const WARDEN_SOCK_ENV: &str = "EBPFSENTINEL_WARDEN_SOCK";

/// Run the self-bootstrap trampoline when the deployment points the agent at a
/// warden (`EBPFSENTINEL_WARDEN_SOCK`) and it has not bootstrapped yet. Must be
/// called single-threaded, before any async runtime is built. On success it
/// re-execs the process (never returns); on the second pass, or when no warden
/// socket is configured, it returns and normal startup continues. A bootstrap
/// failure is fatal - a token-only agent cannot load eBPF without it.
pub fn maybe_bootstrap_from_env() {
    if std::env::var_os(READY_ENV).is_some() {
        return;
    }
    let Some(sock) = std::env::var_os(WARDEN_SOCK_ENV) else {
        return;
    };
    let sock = sock.to_string_lossy().into_owned();
    if sock.is_empty() {
        return;
    }
    let bpffs = std::env::var(BPFFS_ENV).unwrap_or_else(|_| DEFAULT_BPFFS.to_string());
    if let Err(e) = bootstrap(&bpffs, &sock) {
        eprintln!("[agent] warden self-bootstrap failed: {e}");
        std::process::exit(1);
    }
}

/// Perform the userns + delegation handshake, mount the bpffs, then re-exec.
fn bootstrap(bpffs: &str, sock: &str) -> io::Result<()> {
    // Opened while the process still sees the mount namespace it was started
    // in, under the id that started it: the re-exec below runs this inode, not
    // whatever its path names once the namespaces have changed.
    let exe = SelfExe::open();
    drop_to_unpriv_if_needed();
    enter_userns();

    let mut stream = UnixStream::connect(sock)?;
    write_frame(
        &mut stream,
        &Command::Hello {
            version: PROTOCOL_VERSION,
        },
    )?;
    match read_frame::<_, Response>(&mut stream)? {
        Response::HelloOk { version } if version == PROTOCOL_VERSION => {}
        Response::HelloOk { version } => {
            return Err(io::Error::other(format!(
                "warden protocol v{version} != agent v{PROTOCOL_VERSION}"
            )));
        }
        other => {
            return Err(io::Error::other(format!(
                "unexpected handshake reply: {other:?}"
            )));
        }
    }

    // fsopen the bpffs in this userns, then have the warden delegate it.
    let fs = fsopen_bpf();
    write_frame(&mut stream, &Command::Delegate)?;
    if !send_fd(stream.as_raw_fd(), fs) {
        return Err(io::Error::other("failed to send bpffs fd for delegation"));
    }
    let (btf_names, pcap_count, loader_keyring, load_guard) =
        match read_frame::<_, Response>(&mut stream)? {
            Response::Delegated {
                btf_names,
                pcap_count,
                loader_keyring,
                load_guard,
            } => (btf_names, pcap_count, loader_keyring, load_guard),
            Response::Error { message } => {
                return Err(io::Error::other(format!("warden delegation: {message}")));
            }
            other => {
                return Err(io::Error::other(format!(
                    "unexpected delegate reply: {other:?}"
                )));
            }
        };
    let want = btf_names.len() + pcap_count as usize;
    let fds = recv_msg_fds(stream.as_raw_fd(), want);
    if fds.len() < want {
        return Err(io::Error::other(format!(
            "expected {want} fds from warden, received {}",
            fds.len()
        )));
    }

    // The warden has applied FSCONFIG_CMD_CREATE on the shared fs context; mount
    // the resulting superblock here.
    mount_bpffs(fs, bpffs);

    // Hand the module-BTF + pcap fds to the second pass via the same env vars the
    // all-in-one launcher uses, so the eBPF loader and capture path are unchanged.
    let btf_env = btf_names
        .iter()
        .zip(fds.iter())
        .map(|(name, fd)| format!("{name}={fd}"))
        .collect::<Vec<_>>()
        .join(",");
    let pcap_env = fds[btf_names.len()..]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    setenv("EBPF_MODULE_BTF_FDS", &btf_env);
    if let Some(serial) = loader_keyring {
        setenv(
            crate::loader_keyring::LOADER_KEYRING_ENV,
            &serial.to_string(),
        );
    }
    setenv(
        crate::load_guard::LOAD_GUARD_ENV,
        &crate::load_guard::encode_env(&load_guard),
    );
    if !pcap_env.is_empty() {
        setenv("EBPFSENTINEL_PCAP_FDS", &pcap_env);
    }
    setenv(READY_ENV, "1");

    reexec_self(&exe)
}

/// `setenv(3)` so the value reaches the re-exec'd image through the C `environ`.
fn setenv(key: &str, value: &str) {
    let k = CString::new(key).expect("every variable name here is a literal without NUL");
    let v = CString::new(value).expect(
        "every value here is module names, fd numbers or text with its NUL bytes taken out",
    );
    // SAFETY: single-threaded (pre-runtime); key/value are valid NUL-terminated.
    unsafe { libc::setenv(k.as_ptr(), v.as_ptr(), 1) };
}

/// The binary this process runs, as found before the namespaces change: its
/// path for the error message and the path fallback, and a descriptor on the
/// inode itself.
struct SelfExe {
    path: PathBuf,
    file: Option<File>,
}

impl SelfExe {
    fn open() -> Self {
        let path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/proc/self/exe"));
        // `/proc/self/exe` is the inode the kernel executed, even when the path
        // has since been replaced or removed. `File::open` sets `O_CLOEXEC`,
        // which `execveat` accepts for an ELF image.
        let file = File::open("/proc/self/exe").ok();
        Self { path, file }
    }
}

/// Re-exec this binary with the original argv inside the new namespaces. Never
/// returns: on success control transfers to a fresh process image, on failure
/// the process exits after saying which file it tried and why it failed.
fn reexec_self(exe: &SelfExe) -> ! {
    let argv: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.as_bytes()).expect("argv entries are C strings and hold no NUL"))
        .collect();
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(ptr::null());
    // Read back from the C environment, so the variables `setenv` added above
    // are part of it.
    let envp: Vec<CString> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let mut entry = k.as_bytes().to_vec();
            entry.push(b'=');
            entry.extend_from_slice(v.as_bytes());
            CString::new(entry).ok()
        })
        .collect();
    let mut envp_ptrs: Vec<*const libc::c_char> = envp.iter().map(|e| e.as_ptr()).collect();
    envp_ptrs.push(ptr::null());

    let mut attempts = Vec::new();
    if let Some(file) = &exe.file {
        // SAFETY: the descriptor is open for the duration of the call, the empty
        // path is a NUL-terminated literal, and both arrays are NUL-terminated
        // vectors of pointers into CStrings that outlive the call.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                file.as_raw_fd(),
                c"".as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        attempts.push(format!(
            "execveat on the descriptor opened from {}: {}",
            exe.path.display(),
            io::Error::last_os_error()
        ));
    }
    let exe_c = CString::new(exe.path.as_os_str().as_bytes())
        .expect("a path the kernel returned holds no NUL");
    // SAFETY: `exe_c` and both arrays are NUL-terminated and outlive the call.
    unsafe { libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr()) };
    let path_error = io::Error::last_os_error();
    attempts.push(format!("execve {}: {path_error}", exe.path.display()));
    let enoent = path_error.raw_os_error() == Some(libc::ENOENT);
    eprintln!(
        "[warden] execv self after warden bootstrap: {}",
        reexec_failure(&exe.path, &attempts, enoent, read_file)
    );
    std::process::exit(127);
}

/// What the agent says when it cannot re-exec itself: every attempt with its
/// error, and on `ENOENT` which file was missing. `execve` answers `ENOENT`
/// both when the binary's path does not resolve and when the binary resolves
/// but its ELF interpreter does not, and the two call for different fixes, so
/// the binary is read back (through `read`, in this mount namespace and under
/// this id) to tell them apart.
fn reexec_failure(
    path: &Path,
    attempts: &[String],
    enoent: bool,
    read: impl Fn(&Path) -> io::Result<Vec<u8>>,
) -> String {
    let message = attempts.join("; ");
    if !enoent {
        return message;
    }
    let image = match read(path) {
        Ok(image) => image,
        Err(e) => {
            return format!(
                "{message}; {} cannot be read in the agent's user and mount namespace ({e}): \
                 stage the binary on a path every id can traverse",
                path.display()
            );
        }
    };
    match elf_interpreter(&image) {
        Some(interp) => {
            let interp_path = Path::new(&interp);
            let state = match read(interp_path) {
                Ok(_) => "readable here, so the kernel refused it for another reason".to_string(),
                Err(e) => format!("not reachable here ({e})"),
            };
            format!(
                "{message}; {} is readable here, so the missing file is its ELF interpreter {interp}, {state}",
                path.display()
            )
        }
        None => format!(
            "{message}; {} is readable here and names no ELF interpreter",
            path.display()
        ),
    }
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// The `PT_INTERP` path of a 64-bit ELF image, if it has one.
fn elf_interpreter(image: &[u8]) -> Option<String> {
    use object::read::elf::{ElfFile64, ProgramHeader as _};
    let file = ElfFile64::<object::Endianness, &[u8]>::parse(image).ok()?;
    let endian = file.endian();
    file.elf_program_headers().iter().find_map(|ph| {
        ph.interpreter(endian, image)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A little-endian ELF64 image with one `PT_INTERP` segment naming `interp`.
    fn elf_with_interp(interp: &str) -> Vec<u8> {
        let mut image = vec![0u8; 64 + 56];
        image[0..4].copy_from_slice(b"\x7fELF");
        image[4] = 2; // ELFCLASS64
        image[5] = 1; // ELFDATA2LSB
        image[6] = 1; // EV_CURRENT
        image[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        image[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        image[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        image[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        image[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let offset = image.len() as u64;
        let mut name = interp.as_bytes().to_vec();
        name.push(0);
        let ph = &mut image[64..120];
        ph[0..4].copy_from_slice(&object::elf::PT_INTERP.0.to_le_bytes());
        ph[4..8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        ph[8..16].copy_from_slice(&offset.to_le_bytes());
        ph[32..40].copy_from_slice(&(name.len() as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(name.len() as u64).to_le_bytes());
        image.extend_from_slice(&name);
        image
    }

    #[test]
    fn the_interpreter_is_read_from_the_image() {
        let image = elf_with_interp("/lib64/ld-linux-x86-64.so.2");
        assert_eq!(
            elf_interpreter(&image).as_deref(),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(elf_interpreter(b"#!/bin/sh\n"), None);
    }

    #[test]
    fn a_missing_binary_is_named_with_the_path_tried() {
        let attempts = vec!["execve /tmp/agent: No such file or directory".to_string()];
        let message = reexec_failure(Path::new("/tmp/agent"), &attempts, true, |_| {
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        });
        assert!(message.contains("execve /tmp/agent"), "{message}");
        assert!(message.contains("/tmp/agent cannot be read"), "{message}");
    }

    #[test]
    fn a_present_binary_with_a_missing_interpreter_names_the_interpreter() {
        let image = elf_with_interp("/lib64/ld-linux-x86-64.so.2");
        let message = reexec_failure(Path::new("/tmp/agent"), &[], true, |p| {
            if p == Path::new("/tmp/agent") {
                Ok(image.clone())
            } else {
                Err(io::Error::from_raw_os_error(libc::ENOENT))
            }
        });
        assert!(
            message.contains("missing file is its ELF interpreter /lib64/ld-linux-x86-64.so.2"),
            "{message}"
        );
        assert!(message.contains("not reachable here"), "{message}");
    }

    #[test]
    fn another_error_is_reported_without_a_diagnosis() {
        let attempts = vec!["execve /tmp/agent: Permission denied".to_string()];
        let message = reexec_failure(Path::new("/tmp/agent"), &attempts, false, |_| {
            panic!("only an ENOENT is diagnosed")
        });
        assert_eq!(message, attempts[0]);
    }

    /// The descriptor the re-exec runs is the binary the process started from.
    #[test]
    fn the_running_binary_is_opened_before_the_namespaces_change() {
        use std::os::unix::fs::MetadataExt as _;
        let exe = SelfExe::open();
        let file = exe.file.expect("/proc/self/exe opens");
        let opened = file.metadata().expect("metadata of the descriptor");
        let running = std::fs::metadata("/proc/self/exe").expect("metadata of the running binary");
        assert_eq!((opened.dev(), opened.ino()), (running.dev(), running.ino()));
        assert!(exe.path.is_absolute(), "{}", exe.path.display());
    }
}
