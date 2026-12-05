use domain::common::error::DomainError;
use domain::hostrule::{HostRefusalPlan, KernelRule};

/// Which mechanism decides the host rules compiled for the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRefusalRoute {
    /// The BPF LSM hooks: an act a rule in force refuses fails with `EPERM`.
    Lsm,
    /// The `sys_enter` tracepoint: acts are reported as they are made and
    /// never refused, a kill after the act standing in where configured.
    Tracepoint,
    /// Nothing is attached.
    None,
}

impl HostRefusalRoute {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::Tracepoint => "tracepoint",
            Self::None => "none",
        }
    }
}

/// The kernel side of the host rules decided at a hook: the rule map, the
/// mode each rule is in, and the cgroups a narrowed rule applies to.
///
/// Implemented by the eBPF adapter over the loaded `lsm-host-refuse` object.
pub trait HostRefusalPort: Send + Sync {
    /// The mechanism attached.
    fn route(&self) -> HostRefusalRoute;

    /// Make the kernel's rules exactly `plan`, a rule named in `enforced`
    /// refusing and every other one counting what it would have refused.
    /// Returns the paths that did not resolve, each in one phrase: their
    /// keys are left out until a later write finds them.
    ///
    /// # Errors
    ///
    /// The first write the kernel refused.
    fn apply(&self, plan: &HostRefusalPlan, enforced: &[&str]) -> Result<Vec<String>, DomainError>;

    /// Turn `rule` from counting to refusing, or back, rewriting its values
    /// and loading nothing.
    ///
    /// # Errors
    ///
    /// The kernel's refusal of the write.
    fn set_enforce(&self, rule: &KernelRule, enforce: bool) -> Result<(), DomainError>;

    /// Hold `cgroup_id` as one of the workloads the narrowed rule in `slot`
    /// applies to.
    ///
    /// # Errors
    ///
    /// The kernel's refusal of the write, a full map included.
    fn learn_cgroup(&self, slot: u32, cgroup_id: u64) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_refusal_port_is_object_safe_and_names_its_routes() {
        fn _check(port: &dyn HostRefusalPort) {
            let _ = port.route();
            let _ = port.apply(&HostRefusalPlan::default(), &[]);
            let _ = port.learn_cgroup(1, 2);
        }
        assert_eq!(HostRefusalRoute::Lsm.as_str(), "lsm");
        assert_eq!(HostRefusalRoute::Tracepoint.as_str(), "tracepoint");
        assert_eq!(HostRefusalRoute::None.as_str(), "none");
    }
}
