//! `warden` - the privileged kernel-operation control plane for a fully rootless
//! eBPFsentinel agent.
//!
//! The agent runs non-root with every capability dropped, so it can issue
//! `bpf()` only through the token it creates in a user namespace of its own, and
//! no netlink or `mount` operation against the host's namespaces. Its seccomp
//! profile is either `Unconfined` or the tailored one this binary installs on a
//! Kubernetes node with `install-seccomp-profile`; the runtime's default profile
//! would refuse even the user namespace.
//! It connects to this process over an `AF_UNIX` socket and asks for a narrow set
//! of typed operations defined by `ebpfsentinel-warden-proto`. The warden holds
//! the extended privileges (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_NET_RAW`) and
//! does nothing on its own initiative - it only answers validated requests.
//!
//! This binary is a privilege broker: it holds no maps and loads one eBPF program
//! of its own, the guard on program loads (`load_guard`), which refuses a load
//! through the agent's token not signed against the warden's keyring. The
//! rootless agent loads its own programs against the bpffs the warden delegates.
//! The protocol logic itself lives in [`ebpfsentinel_warden::server`].

#![allow(clippy::cast_possible_truncation)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::ExitCode;

use ebpfsentinel_warden::host_ops::LocalHostOps;
use ebpfsentinel_warden::server::serve_loop;
use ebpfsentinel_warden::{
    AGENT_SECCOMP_PROFILE_FILE, ProfileInstall, collect_module_btf_fds, enable_tcp_syncookies,
    install_seccomp_profile, open_pcap_pool, peer_uid_from_args, policy_from_args,
    prepare_state_dir, prioritize_and_cap_btf,
};
use ebpfsentinel_warden_proto::PROTOCOL_VERSION;

/// Default peer uid the warden accepts - the rootless agent's id. Override with
/// `--uid <n>`, or `--user <name>` on a host where the agent has its own user.
const DEFAULT_UID: u32 = 65534;

/// Where the host procfs is, when it is not `/proc`.
///
/// The same name the agent and the enterprise warden already read. A container
/// that was not given the host pid namespace sees only its own processes under
/// `/proc`, so every read keyed on a host pid - the DLP scan, a pod's network
/// namespace, a process's executable - is pointed at the read-only bind mount
/// of the host's instead.
const HOST_PROC_ENV: &str = "EBPFSENTINEL_HOST_PROC";

const USAGE: &str = "usage: warden serve <socket> [--uid <n> | --user <name>] [--policy <file>] [--max-connections <n>] [--tpm-log-dir <dir>]\n       warden prepare-state <dir> [--uid <n> | --user <name>]\n       warden install-seccomp-profile <dir>";

/// The agent's seccomp profile, compiled in from the one file the compose
/// deployment and the release read, so the copy a cluster installs cannot
/// drift from it.
const AGENT_SECCOMP_PROFILE: &[u8] =
    include_bytes!("../../../dist/seccomp/ebpfsentinel-agent.json");

/// The procfs host pids are read from: `EBPFSENTINEL_HOST_PROC` when it is set and
/// not empty, `/proc` otherwise.
fn host_proc_root() -> std::path::PathBuf {
    std::env::var_os(HOST_PROC_ENV)
        .filter(|v| !v.is_empty())
        .map_or_else(
            || std::path::PathBuf::from("/proc"),
            std::path::PathBuf::from,
        )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") => {
            let Some(sock) = args.get(2) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let uid = match peer_uid_from_args(&args) {
                Ok(uid) => uid.unwrap_or(DEFAULT_UID),
                Err(e) => {
                    eprintln!("[warden] {e}");
                    return ExitCode::from(2);
                }
            };
            let policy = match policy_from_args(&args) {
                Ok(policy) => policy,
                Err(e) => {
                    eprintln!("[warden] {e}");
                    return ExitCode::from(2);
                }
            };
            let max_connections = match ebpfsentinel_warden::max_connections_from_args(&args) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("[warden] {e}");
                    return ExitCode::from(2);
                }
            };
            let tpm_log_dir = match ebpfsentinel_warden::tpm_log_dir_from_args(&args) {
                Ok(dir) => dir,
                Err(e) => {
                    eprintln!("[warden] {e}");
                    return ExitCode::from(2);
                }
            };
            serve(sock, uid, policy, max_connections, &tpm_log_dir)
        }
        Some("prepare-state") => {
            let Some(dir) = args.get(2) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let uid = match peer_uid_from_args(&args) {
                Ok(uid) => uid.unwrap_or(DEFAULT_UID),
                Err(e) => {
                    eprintln!("[warden] {e}");
                    return ExitCode::from(2);
                }
            };
            match prepare_state_dir(Path::new(dir), uid) {
                Ok(()) => {
                    eprintln!("[warden] state directory {dir} ready for uid {uid}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[warden] prepare state directory {dir}: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("install-seccomp-profile") => {
            let Some(dir) = args.get(2) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            install_profile(Path::new(dir), AGENT_SECCOMP_PROFILE)
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Install the agent's seccomp profile into `dir` and say what was done.
fn install_profile(dir: &Path, profile: &[u8]) -> ExitCode {
    let target = dir.join(AGENT_SECCOMP_PROFILE_FILE);
    match install_seccomp_profile(dir, profile) {
        Ok(ProfileInstall::Written) => {
            eprintln!("[warden] seccomp profile written to {}", target.display());
            ExitCode::SUCCESS
        }
        Ok(ProfileInstall::Unchanged) => {
            eprintln!(
                "[warden] seccomp profile at {} already current",
                target.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "[warden] install seccomp profile into {}: {e}",
                dir.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Bind the listening socket (mode `0666`, peer-uid gated) and broker for
/// rootless agents.
///
/// The warden is a privilege broker: it holds no maps and loads only its guard
/// on program loads (the rootless agent loads its own programs against the
/// bpffs the warden delegates).
/// It answers only the privileged operations the agent cannot perform from its
/// user namespace - bpffs delegation + module-BTF/pcap fd hand-off (`Delegate`),
/// conntrack read/teardown, route programming, and gratuitous ARP.
fn serve(
    sockpath: &str,
    allowed_uid: u32,
    policy: ebpfsentinel_warden::policy::WardenPolicy,
    max_connections: usize,
    tpm_log_dir: &Path,
) -> ExitCode {
    // Privileged setup the agent cannot perform once rootless: the XDP
    // SYN-cookie answer needs always-on kernel SYN cookies, set only when the
    // configuration turns it on.
    if policy.syn_cookies {
        enable_tcp_syncookies();
    }

    // Open the module-BTF and pcap fds once (privileged: BTF enumeration needs
    // CAP_SYS_ADMIN, the AF_PACKET pool needs CAP_NET_RAW). They are handed to the
    // agent on `Delegate`, alongside the bpffs delegation. Without the
    // capabilities both sets come back empty and delegation simply carries no fds.
    let pcap = open_pcap_pool();
    let btf = prioritize_and_cap_btf(collect_module_btf_fds(), pcap.len());
    eprintln!(
        "[warden] delegation ready: {} module BTF fd(s), {} pcap fd(s)",
        btf.len(),
        pcap.len()
    );

    let _ = fs::remove_file(sockpath);
    let listener = match UnixListener::bind(sockpath) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[warden] bind {sockpath}: {e}");
            return ExitCode::FAILURE;
        }
    };
    // 0666 so the rootless agent (a different uid - nobody under a container
    // runtime) can connect; `SO_PEERCRED == allowed_uid` (not the file mode) is
    // the auth gate, checked at accept, before a thread or a byte is spent.
    // Owning the socket by the agent's uid with 0600 would need `CAP_CHOWN`,
    // which the warden does not hold, and the agent's uid is not the same
    // number in every deployment's view of the file.
    if let Err(e) = fs::set_permissions(sockpath, fs::Permissions::from_mode(0o666)) {
        eprintln!("[warden] chmod {sockpath}: {e}");
    }
    eprintln!(
        "[warden] serving on {sockpath} (allowed peer uid {allowed_uid}, protocol v{PROTOCOL_VERSION})"
    );

    // The warden runs as host root in the init netns, so it performs host-network
    // ops directly. It serves no map elements - the agent holds its own maps.
    // Shared (read-only) across the per-connection threads via `Arc`.
    // The OSS warden installs no extension handler: an `Extension` command
    // answers `Unimplemented`. A downstream build (the enterprise warden) reuses
    // this same `serve_loop` with `Some(handler)` to add privileged operations.
    let proc_root = host_proc_root();
    if proc_root != Path::new("/proc") {
        eprintln!(
            "[warden] host pids are read from the procfs at {} ({HOST_PROC_ENV})",
            proc_root.display()
        );
    }
    // Everything privileged that is not an answer is done: confine before the
    // first connection is read.
    // The loader keyring is made here, while `add_key` and `keyctl` still
    // pass: the seccomp filter kills both.
    ebpfsentinel_warden::loader_keyring::install_from_image("[warden]");
    // The guard on program loads is held to that keyring, so it comes after
    // it, and before the first `Delegated` reports it.
    ebpfsentinel_warden::load_guard::install("[warden]");
    // The TPM device is opened and the measurement log made before the
    // filter, and the guard's first state is written once it is known.
    ebpfsentinel_warden::tpm::install(policy.tpm.as_ref(), tpm_log_dir, "[warden]");
    match ebpfsentinel_warden::confine::confine() {
        Ok(()) => eprintln!("[warden] confined: no new privileges, seccomp filter"),
        Err(e) => {
            eprintln!("[warden] refusing to serve unconfined: {e}");
            return ExitCode::FAILURE;
        }
    }
    serve_loop(
        &listener,
        std::sync::Arc::new(btf),
        std::sync::Arc::new(pcap),
        std::sync::Arc::new(LocalHostOps),
        None,
        allowed_uid,
        std::sync::Arc::new(proc_root),
        std::sync::Arc::new(policy),
        max_connections,
    );
    ExitCode::SUCCESS
}
