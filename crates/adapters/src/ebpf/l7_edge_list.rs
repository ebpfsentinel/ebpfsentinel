//! The `L7_EDGE_RULES` list of a loaded tc-ids object, and its length in
//! `L7_EDGE_COUNT`: the rules the classifier judges on a request's first
//! segment, before the request reaches the server.

use aya::maps::{Array, MapData};
use domain::common::error::DomainError;
use ebpf_common::l7edge::{EDGE_MAX_RULES, EdgeRule};
use ports::secondary::l7_edge_list_port::L7EdgeListPort;
use tracing::info;

use crate::ebpf::map_store::MapStore;

/// Owns the list and its length, taken out of the loaded object so they
/// outlive the loader's borrow, the way the other tc-ids tables are.
pub struct L7EdgeList {
    rules: Array<MapData, EdgeRule>,
    count: Array<MapData, u32>,
}

impl L7EdgeList {
    /// Take the list out of a loaded tc-ids object. The list starts empty:
    /// the classifier refuses nothing until the agent writes it.
    ///
    /// # Errors
    ///
    /// Returns an error when the object carries no such tables, or tables of
    /// another shape.
    pub fn new(ebpf: &mut dyn MapStore) -> anyhow::Result<Self> {
        let rules = Array::try_from(
            ebpf.take_map("L7_EDGE_RULES")
                .ok_or_else(|| anyhow::anyhow!("map 'L7_EDGE_RULES' not found"))?,
        )?;
        let count = Array::try_from(
            ebpf.take_map("L7_EDGE_COUNT")
                .ok_or_else(|| anyhow::anyhow!("map 'L7_EDGE_COUNT' not found"))?,
        )?;
        info!("L7_EDGE_RULES map acquired");
        Ok(Self { rules, count })
    }

    fn set_count(&mut self, n: u32) -> Result<(), DomainError> {
        self.count
            .set(0, &n, 0)
            .map_err(|e| DomainError::EngineError(format!("L7_EDGE_COUNT write failed: {e}")))
    }
}

/// The order a list is written in: the length to zero first, so a CPU
/// walking the list meanwhile sees none of it and lets the request through
/// to the engine, then the rules, then the new length.
#[must_use]
pub fn write_plan(rules: &[EdgeRule]) -> (u32, &[EdgeRule]) {
    let n = rules.len().min(EDGE_MAX_RULES as usize);
    (u32::try_from(n).unwrap_or(EDGE_MAX_RULES), &rules[..n])
}

impl L7EdgeListPort for L7EdgeList {
    fn replace(&mut self, rules: &[EdgeRule]) -> Result<(), DomainError> {
        let (n, rules) = write_plan(rules);
        self.set_count(0)?;
        for (index, rule) in (0u32..).zip(rules) {
            self.rules.set(index, rule, 0).map_err(|e| {
                DomainError::EngineError(format!("L7_EDGE_RULES write {index} failed: {e}"))
            })?;
        }
        self.set_count(n)?;
        info!(rules = n, "L7_EDGE_RULES updated");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::common::entity::RuleId;
    use domain::firewall::entity::FirewallAction;
    use domain::l7::edge::compile;
    use domain::l7::entity::{L7Matcher, L7Rule};

    fn deny(i: u32) -> L7Rule {
        L7Rule {
            id: RuleId(format!("r{i}")),
            priority: i,
            action: FirewallAction::Deny,
            matcher: L7Matcher::Http {
                method: Some("GET".to_string()),
                path_pattern: None,
                host_pattern: None,
                content_type: None,
            },
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            src_ip_alias: None,
            dst_ip_alias: None,
            dst_port_alias: None,
            src_country_codes: None,
            dst_country_codes: None,
            enabled: true,
        }
    }

    #[test]
    fn a_list_longer_than_the_table_is_cut_at_its_size() {
        let rules: Vec<L7Rule> = (0..10).map(deny).collect();
        let plan = compile(&rules);
        let (n, written) = write_plan(&plan.rules);
        assert_eq!(n, 10);
        assert_eq!(written.len(), 10);
        let many = vec![plan.rules[0]; 100];
        let (n, written) = write_plan(&many);
        assert_eq!(n, EDGE_MAX_RULES);
        assert_eq!(written.len(), EDGE_MAX_RULES as usize);
    }

    #[test]
    fn an_empty_list_writes_a_zero_length() {
        assert_eq!(write_plan(&[]).0, 0);
    }
}
