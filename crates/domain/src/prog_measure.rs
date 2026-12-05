//! What the agent has measured into the TPM about each program it loads.
//!
//! Before a program is offered to the kernel the agent asks the warden to
//! write a `load` line naming the object it comes from, the SHA-256 of that
//! object's file as read from disk, the program and whether it goes through
//! a loader signed at build; once the kernel answered, an `outcome` line
//! says how. The warden writes and extends both; the agent never sees the
//! TPM. Measuring is a record, never a gate: a warden that cannot measure
//! leaves every load as it was.

/// The name an object is measured under when the agent cannot tell which
/// file its bytes were read from. The digest still names the bytes.
pub const UNNAMED_OBJECT: &str = "unnamed";

/// The object a program comes from, as a verifier compares it with a
/// release's measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectIdentity {
    /// The release name of the object, the file name without directory
    /// (`xdp-firewall`).
    pub object: String,
    /// SHA-256 of the object file as read from disk, before the agent
    /// patches anything in it.
    pub object_sha256: [u8; 32],
}

/// One program about to be offered to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramLoad {
    /// The object it comes from.
    pub identity: ObjectIdentity,
    /// The program's name inside the object.
    pub program: String,
    /// Whether this attempt goes through a loader signed at build.
    pub signed: bool,
}

/// How the kernel answered one measured load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasuredOutcome {
    /// The program is in the kernel.
    Loaded,
    /// Refused on signing grounds: the warden's guard refused an unsigned
    /// load, or the signed loader gave the program up before the kernel
    /// took it, the unsigned attempt then measured as a load of its own.
    Refused,
    /// The kernel refused it for another reason, or the attempt was given up
    /// before the kernel was asked.
    Failed,
}

impl MeasuredOutcome {
    /// The word the measurement log carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// What a measured load ended with, the errno being the kernel's when it
/// gave one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadReport {
    pub outcome: MeasuredOutcome,
    pub errno: Option<i32>,
}

impl LoadReport {
    /// The program loaded.
    #[must_use]
    pub const fn loaded() -> Self {
        Self {
            outcome: MeasuredOutcome::Loaded,
            errno: None,
        }
    }

    /// The guard refused it, which the kernel answers with `EPERM`.
    #[must_use]
    pub const fn refused(eperm: i32) -> Self {
        Self {
            outcome: MeasuredOutcome::Refused,
            errno: Some(eperm),
        }
    }

    /// The signed loader gave the program up, which carries no errno.
    #[must_use]
    pub const fn refused_unsigned() -> Self {
        Self {
            outcome: MeasuredOutcome::Refused,
            errno: None,
        }
    }

    /// The kernel refused it with `errno`, positive whatever sign the
    /// syscall wrapper carried it with, or the attempt never reached the
    /// kernel (`None`).
    #[must_use]
    pub const fn failed(errno: Option<i32>) -> Self {
        Self {
            outcome: MeasuredOutcome::Failed,
            errno: match errno {
                Some(e) => Some(e.saturating_abs()),
                None => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_outcome_words_are_the_measurement_log_words() {
        assert_eq!(MeasuredOutcome::Loaded.as_str(), "loaded");
        assert_eq!(MeasuredOutcome::Refused.as_str(), "refused");
        assert_eq!(MeasuredOutcome::Failed.as_str(), "failed");
    }

    #[test]
    fn a_failed_load_carries_the_errno_positive_or_none() {
        assert_eq!(LoadReport::failed(Some(-22)).errno, Some(22));
        assert_eq!(LoadReport::failed(Some(13)).errno, Some(13));
        assert_eq!(LoadReport::failed(None).errno, None);
        assert_eq!(LoadReport::loaded().errno, None);
        assert_eq!(LoadReport::refused_unsigned().errno, None);
        assert_eq!(
            LoadReport::refused(1),
            LoadReport {
                outcome: MeasuredOutcome::Refused,
                errno: Some(1)
            }
        );
    }
}
