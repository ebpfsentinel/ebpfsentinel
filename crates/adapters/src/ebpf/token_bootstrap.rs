//! High-level BPF token bootstrap.
//!
//! eBPF is loaded **exclusively** through a BPF token
//! (`BPF_TOKEN_CREATE`) created against a delegated bpffs mount. There
//! is no capability-based loading path: the agent never loads eBPF with
//! `CAP_BPF` / `CAP_NET_ADMIN` / `CAP_SYS_ADMIN`. Before the runtime
//! starts, the agent's self-bootstrap has the privileged warden stamp the
//! `delegate_*` options on a bpffs owned by the agent's own user namespace
//! and mounts it; the agent process - which may be fully unprivileged -
//! opens it and creates the token.
//!
//! [`bootstrap`] probes the kernel, creates the token, and returns a
//! [`BpfLoadingHandle`] owning the token + bpffs fds (pinned for the
//! process lifetime). Any failure means eBPF cannot be loaded at all:
//! the caller keeps the API up with no program attached, and there is
//! deliberately no fallback to process capabilities.

use std::os::fd::OwnedFd;
use std::path::PathBuf;

use super::bpf_token::{self, BpfTokenError};
use domain::error_code::{ErrorCode, KRN_BPF_TOKEN_UNAVAILABLE, KRN_KERNEL_BELOW_FLOOR};

use super::kernel_probe::{KernelFeatures, KernelProbeError};

/// Token-creation policy: just the delegated bpffs mount to create the
/// token against. The delegation scope (which commands/maps/programs/
/// attach types are permitted) comes from the bpffs *mount* options, not
/// from here.
#[derive(Debug, Clone)]
pub struct BpfTokenPolicy {
    pub bpffs_path: PathBuf,
}

impl BpfTokenPolicy {
    #[must_use]
    pub fn new(bpffs_path: impl Into<PathBuf>) -> Self {
        Self {
            bpffs_path: bpffs_path.into(),
        }
    }
}

/// Outcome of [`bootstrap`]. Owns the token + bpffs fds so they stay
/// alive for the lifetime of the agent - the kernel authorizes every
/// map/BTF/program load against the token fd, so dropping it would break
/// subsequent loads.
pub struct BpfLoadingHandle {
    pub kernel: KernelFeatures,
    pub reason: String,
    pub token_fd: OwnedFd,
    pub bpffs_fd: OwnedFd,
}

impl std::fmt::Debug for BpfLoadingHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BpfLoadingHandle")
            .field("kernel", &self.kernel.version_string())
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// Errors returned when the token cannot be created. With any of them the
/// agent loads no eBPF: there is no loading path without a token.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("kernel probe failed: {0}")]
    KernelProbe(#[from] KernelProbeError),

    #[error(
        "kernel {major}.{minor} lacks BPF_TOKEN_CREATE - eBPFsentinel loads eBPF \
         only through a BPF token, which needs 6.9, and the agent's floor is 6.18. \
         Upgrade the host kernel.{see}",
        see = KRN_KERNEL_BELOW_FLOOR.see()
    )]
    KernelTooOld { major: u32, minor: u32 },

    #[error(
        "BPF token creation failed against `{bpffs}`: {source}. The bpffs must be \
         delegated by the warden and mounted by the agent's self-bootstrap before \
         the agent starts: point EBPFSENTINEL_WARDEN_SOCK at a running warden.{see}",
        see = KRN_BPF_TOKEN_UNAVAILABLE.see()
    )]
    TokenCreate {
        bpffs: String,
        #[source]
        source: BpfTokenError,
    },
}

impl BootstrapError {
    /// The code the refusal carries.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::KernelProbe(e) => e.code(),
            Self::KernelTooOld { .. } => KRN_KERNEL_BELOW_FLOOR,
            Self::TokenCreate { .. } => KRN_BPF_TOKEN_UNAVAILABLE,
        }
    }
}

/// Probe the kernel and create the BPF token, returning a
/// [`BpfLoadingHandle`] that owns the token + bpffs fds.
///
/// # Errors
/// Returns [`BootstrapError::KernelProbe`] when the kernel cannot be
/// probed, [`BootstrapError::KernelTooOld`] when it is below 6.18, and
/// [`BootstrapError::TokenCreate`] when `BPF_TOKEN_CREATE` fails (most
/// commonly because the delegated bpffs has not been mounted).
pub fn bootstrap(policy: &BpfTokenPolicy) -> Result<BpfLoadingHandle, BootstrapError> {
    let kernel = super::kernel_probe::probe()?;
    bootstrap_with_kernel(policy, kernel)
}

/// Variant of [`bootstrap`] that takes a pre-computed [`KernelFeatures`].
/// Used by the unit tests to inject synthetic kernels and by callers that
/// already probed the kernel themselves.
///
/// # Errors
/// See [`bootstrap`].
pub fn bootstrap_with_kernel(
    policy: &BpfTokenPolicy,
    kernel: KernelFeatures,
) -> Result<BpfLoadingHandle, BootstrapError> {
    // The floor (6.18) is above the kernel that brought BPF tokens (6.9).
    if !kernel.meets_minimum() {
        return Err(BootstrapError::KernelTooOld {
            major: kernel.major,
            minor: kernel.minor,
        });
    }

    match bpf_token::create_enterprise_token(&policy.bpffs_path) {
        Ok((bpffs_fd, token_fd)) => Ok(BpfLoadingHandle {
            kernel,
            reason: format!(
                "BPF_TOKEN_CREATE succeeded against {}",
                policy.bpffs_path.display()
            ),
            token_fd,
            bpffs_fd,
        }),
        Err(source) => Err(BootstrapError::TokenCreate {
            bpffs: policy.bpffs_path.display().to_string(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features(major: u32, minor: u32) -> KernelFeatures {
        KernelFeatures { major, minor }
    }

    #[test]
    fn old_kernel_is_rejected() {
        let policy = BpfTokenPolicy::new("/nonexistent");
        let err = bootstrap_with_kernel(&policy, features(6, 8)).unwrap_err();
        assert!(matches!(err, BootstrapError::KernelTooOld { .. }));
    }

    #[test]
    fn token_create_failure_is_fatal() {
        // /nonexistent is not a bpffs mount, so BPF_TOKEN_CREATE fails.
        // There is no capability fallback: the bootstrap must surface the
        // error instead of silently degrading.
        let policy = BpfTokenPolicy::new("/nonexistent");
        let err = bootstrap_with_kernel(&policy, features(6, 18)).unwrap_err();
        assert!(matches!(err, BootstrapError::TokenCreate { .. }));
    }
}
