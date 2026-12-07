use domain::common::error::DomainError;
use ebpf_common::l7edge::EdgeRule;

/// The classifier's list of L7 rules it judges on a request's first segment,
/// before the request reaches the server.
///
/// Implemented by the eBPF adapter over the loaded `tc-ids` object. The list
/// holds only rules whose verdict on the first segment is the engine's
/// verdict, compiled by `domain::l7::edge::compile`.
pub trait L7EdgeListPort: Send + Sync {
    /// Replace the whole list. While it is rewritten the classifier sees an
    /// empty list and lets every request through to the engine.
    fn replace(&mut self, rules: &[EdgeRule]) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l7_edge_list_port_is_object_safe() {
        fn _check(port: &mut dyn L7EdgeListPort) {
            let _ = port.replace(&[]);
        }
    }
}
