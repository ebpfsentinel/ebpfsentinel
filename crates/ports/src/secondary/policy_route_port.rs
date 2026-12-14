use domain::common::error::DomainError;
use domain::routing::policy::PolicyPlan;

/// Writes the routing rules and gateway tables a set of routing policies
/// compiles into.
pub trait PolicyRoutePort: Send + Sync {
    /// Make the kernel hold exactly `plan`: the rules the agent owns that are
    /// not in it are removed, the ones in it are written, and each gateway
    /// table gets its default route.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::EngineError`] when a rule or route cannot be
    /// written (missing `CAP_NET_ADMIN`, unknown interface, rootless agent).
    fn apply_policy_plan(&self, plan: &PolicyPlan) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct Noop;

    impl PolicyRoutePort for Noop {
        fn apply_policy_plan(&self, _plan: &PolicyPlan) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[test]
    fn the_port_is_object_safe() {
        let port: Arc<dyn PolicyRoutePort> = Arc::new(Noop);
        assert!(port.apply_policy_plan(&PolicyPlan::default()).is_ok());
    }
}
