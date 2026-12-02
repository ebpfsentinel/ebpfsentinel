/// Whether a service a response goes through puts it in the datapath.
///
/// A response is only as good as the service carrying it: an IPS in alert
/// mode records a block without dropping a packet, a rate limiter whose
/// program is not loaded keeps a bucket nobody meters. The caller asks
/// before acting and reports what it could not do, with the setting that
/// would make it enforce, rather than answering that it acted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enforcement {
    /// A response written now reaches the kernel.
    Enforces,
    /// A response written now would be recorded but not installed.
    Inert {
        /// The setting, or the missing program, that would make it enforce.
        reason: String,
    },
}

impl Enforcement {
    /// A service that does not enforce, for `reason`.
    pub fn inert(reason: impl Into<String>) -> Self {
        Self::Inert {
            reason: reason.into(),
        }
    }

    /// Whether a response written now reaches the kernel.
    pub fn enforces(&self) -> bool {
        matches!(self, Self::Enforces)
    }

    /// Why a response would not reach the kernel, or `None` when it would.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Enforces => None,
            Self::Inert { reason } => Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_enforcing_service_gives_no_reason() {
        assert!(Enforcement::Enforces.enforces());
        assert_eq!(Enforcement::Enforces.reason(), None);
    }

    #[test]
    fn an_inert_service_names_what_would_make_it_enforce() {
        let inert = Enforcement::inert("ips.mode is alert");
        assert!(!inert.enforces());
        assert_eq!(inert.reason(), Some("ips.mode is alert"));
    }
}
