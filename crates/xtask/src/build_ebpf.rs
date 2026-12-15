use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result};

pub(crate) const EBPF_PROGRAMS: &[&str] = &[
    "xdp-firewall",
    "xdp-firewall-reject",
    "xdp-ratelimit",
    "xdp-ratelimit-syncookie",
    "xdp-loadbalancer",
    "xdp-vip-announcer",
    "xdp-pass",
    "tc-dns",
    "tc-ids",
    "tc-threatintel",
    "tc-conntrack",
    "tc-nat-ingress",
    "tc-nat-egress",
    "tc-qos",
    "tc-scrub",
    "uprobe-dlp",
    "uprobe-crypto",
    "cgroup-attribution",
    "cgroup-workload-firewall",
    "cgroup-connect-redirect",
    "cgroup-clusterip",
    "tracepoint-process",
    "tracepoint-signal",
    "tracepoint-drop-reason",
    "tracepoint-tcp-health",
    "lsm-exec-network",
    "lsm-exec-digest",
    "lsm-bpf-guard",
    "lsm-tamper-guard",
    "lsm-write-refusal",
    "lsm-host-refuse",
];

/// Objects the warden loads itself, as root and without a token, and never the
/// agent. They are built beside the agent's, but no loader is generated or
/// signed for them and the token load checks do not load them: the guard on
/// program loads refuses every unsigned token load, its own included.
pub(crate) const WARDEN_PROGRAMS: &[&str] = &["lsm-bpf-load-guard"];

// Kernel kfuncs called by the eBPF programs. These resolve to undefined
// `extern "C"` symbols in the object; bpf-linker would otherwise internalize
// them (`declare internal fastcc`), which strips every argument off the call
// and produces a verifier rejection (`arg#0 expected pointer to ctx, but got
// scalar`). Passing each kfunc to `--export` keeps the symbol external so the
// argument-register ABI is preserved; the userspace loader then resolves each
// symbol against kernel/module BTF at load time. Exporting a symbol a given
// program does not reference is a harmless no-op, so a single union list is
// applied to every program.
const KFUNC_EXPORTS: &[&str] = &[
    "bpf_cast_to_kern_ctx",
    "bpf_cgroup_read_xattr",
    "bpf_copy_from_user_task_str",
    "bpf_ct_change_timeout",
    "bpf_ct_release",
    "bpf_dynptr_from_skb",
    "bpf_dynptr_from_xdp",
    "bpf_dynptr_size",
    "bpf_get_task_exe_file",
    "bpf_probe_read_user_dynptr",
    "bpf_put_file",
    "bpf_skb_ct_lookup",
    "bpf_skb_get_xfrm_info",
    "bpf_skb_set_fou_encap",
    "bpf_skb_set_xfrm_info",
    "bpf_sock_ops_enable_tx_tstamp",
    "bpf_strcmp",
    "bpf_xdp_ct_lookup",
    "bpf_xdp_metadata_rx_hash",
    "bpf_xdp_metadata_rx_timestamp",
    "bpf_xdp_metadata_rx_vlan_tag",
];

// Global functions defined by the eBPF programs. The kernel verifies a function
// with global linkage on its own, once, against the signature its BTF gives,
// which is how the firewall's rule scans are verified once rather than once
// per state of the packet path that reaches them. Internalized, the linker
// would be free to rewrite that signature (`fastcc`, dropped or promoted
// arguments) and the registers would no longer say what the BTF does, so each
// is exported like a kfunc.
const GLOBAL_FUNCTION_EXPORTS: &[&str] = &[
    "fw_scan_rules_v4",
    "fw_scan_rules_v6",
    "fw_scan_shadow_v4",
    "fw_scan_shadow_v6",
    "l7_edge_eval",
    "l7_edge_rule",
];

/// Build the `CARGO_ENCODED_RUSTFLAGS` value: base flags plus a
/// `--export <symbol>` link-arg pair for each kfunc and global function.
/// Components are separated by the ASCII unit separator (`\x1f`) as cargo
/// expects.
fn encoded_rustflags() -> String {
    let mut parts: Vec<String> = vec![
        "-C".into(),
        "debuginfo=2".into(),
        "-C".into(),
        "link-arg=--btf".into(),
    ];
    for symbol in KFUNC_EXPORTS.iter().chain(GLOBAL_FUNCTION_EXPORTS) {
        parts.push("-C".into());
        parts.push("link-arg=--export".into());
        parts.push("-C".into());
        parts.push(format!("link-arg={symbol}"));
    }
    parts.join("\x1f")
}

/// The toolchain file the eBPF crates sit under, read at compile time so the
/// date cannot be in two places at once.
const EBPF_TOOLCHAIN_FILE: &str = include_str!("../../ebpf-programs/rust-toolchain.toml");

/// The channel from `crates/ebpf-programs/rust-toolchain.toml`.
///
/// Passed as `cargo +<channel>` rather than left to rustup, because the
/// toolchain file loses to a `RUSTUP_TOOLCHAIN` in the environment and the
/// release build sets one to the workspace MSRV. An explicit `+` argument wins
/// over both, so this is the only form that holds in every caller: a shell, a
/// hosted runner, and a container whose entrypoint exports a toolchain.
fn ebpf_toolchain() -> Result<&'static str> {
    for line in EBPF_TOOLCHAIN_FILE.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "channel" {
            continue;
        }
        let channel = value.trim().trim_matches('"');
        if !channel.is_empty() {
            return Ok(channel);
        }
    }
    anyhow::bail!(
        "no `channel` in crates/ebpf-programs/rust-toolchain.toml: that file is where the \
         nightly date is written, and without it this build would fall back to whatever \
         nightly happens to be installed"
    )
}

/// Adds `rust-src` to the eBPF toolchain before the first build.
///
/// `cargo +<channel>` installs a missing toolchain on its own, but from the
/// command line rather than from the toolchain file, so the `components` list
/// written there is never read and `-Z build-std` then stops on a missing
/// `library/Cargo.lock`. Asking rustup is idempotent: a toolchain that already
/// carries the component costs one local check. A machine without rustup
/// manages its toolchains some other way and is left to it.
fn ensure_rust_src(toolchain: &str) -> Result<()> {
    let status = match Command::new("rustup")
        .args(["component", "add", "rust-src", "--toolchain", toolchain])
        .status()
    {
        Ok(status) => status,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context("failed to run rustup"),
    };
    if !status.success() {
        anyhow::bail!(
            "rustup could not add rust-src to {toolchain}, which -Z build-std needs \
             to build the eBPF programs"
        );
    }
    Ok(())
}

pub fn build_all() -> Result<()> {
    let workspace_root = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_dir().expect("failed to get cwd"));

    let ebpf_base = workspace_root
        .parent()
        .unwrap_or(&workspace_root)
        .join("ebpf-programs");

    let repo_root = workspace_root
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&workspace_root)
        .to_path_buf();

    // Workspace-level output directory expected by integration tests and
    // the agent's dev-fallback path resolution.
    let output_dir = repo_root
        .join("target")
        .join("bpfel-unknown-none")
        .join("release");

    // Every program is its own crate outside the workspace, so each would
    // otherwise get its own target dir and rebuild `core`, `compiler_builtins`
    // and the aya crates from source: ~600 MB per program, ~9 GB for the set,
    // which overruns the disk of a CI runner that also builds an image. One
    // shared dir builds those dependencies once, and the flags are identical
    // across programs so the artifacts are interchangeable.
    let build_dir = repo_root.join("target").join("ebpf");

    std::fs::create_dir_all(&output_dir)
        .with_context(|| format!("failed to create output dir {}", output_dir.display()))?;

    let toolchain = ebpf_toolchain()?;
    println!("eBPF toolchain: {toolchain}");
    ensure_rust_src(toolchain)?;

    for program in EBPF_PROGRAMS.iter().chain(WARDEN_PROGRAMS) {
        let program_dir = ebpf_base.join(program);
        println!("Building eBPF program: {program}");

        let status = Command::new("cargo")
            .arg(format!("+{toolchain}"))
            .arg("build")
            .arg("--release")
            .arg("-Z")
            .arg("build-std=core")
            .arg("--target")
            .arg("bpfel-unknown-none")
            .env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags())
            .env("CARGO_TARGET_DIR", &build_dir)
            .current_dir(&program_dir)
            .status()
            .with_context(|| format!("failed to run cargo for {program}"))?;

        if !status.success() {
            anyhow::bail!("eBPF build failed for {program}");
        }

        // Copy the built binary to the workspace-level target directory
        // so that integration tests and the agent's dev-fallback can find it.
        let src = build_dir
            .join("bpfel-unknown-none")
            .join("release")
            .join(program);
        let dst = output_dir.join(program);
        std::fs::copy(&src, &dst)
            .with_context(|| format!("failed to copy {} -> {}", src.display(), dst.display()))?;
        crate::stack_args::check(&dst)?;
        println!("  -> {}", dst.display());
    }

    println!("All eBPF programs built successfully");
    crate::sign_ebpf::sign_dir(&output_dir, EBPF_PROGRAMS)
}

/// Where `ebpf-build` leaves the objects, the default of `ebpf-sign`.
pub(crate) fn output_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/bpfel-unknown-none/release")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ebpf_toolchain_is_a_dated_nightly() {
        let channel = ebpf_toolchain().expect("the toolchain file must name a channel");
        // A bare `nightly` is what this pin replaced: the compiler that
        // produces the objects the verifier accepts then changes on somebody
        // else's schedule, and a program that stops loading has no second
        // compiler to bisect against.
        assert_ne!(
            channel, "nightly",
            "crates/ebpf-programs/rust-toolchain.toml must pin a date, not float on nightly"
        );
        assert!(
            channel.starts_with("nightly-"),
            "the eBPF objects need `-Z build-std=core`, which only nightly has, so the pin \
             must be a dated nightly: got {channel}"
        );
        // `nightly-YYYY-MM-DD`, which is what rustup installs and what the
        // workflows read out of this file.
        let date = channel.trim_start_matches("nightly-");
        assert_eq!(
            date.len(),
            10,
            "expected nightly-YYYY-MM-DD in the toolchain file, got {channel}"
        );
        assert!(
            date.split('-').count() == 3
                && date
                    .split('-')
                    .all(|p| p.chars().all(|c| c.is_ascii_digit())),
            "expected nightly-YYYY-MM-DD in the toolchain file, got {channel}"
        );
    }
}
