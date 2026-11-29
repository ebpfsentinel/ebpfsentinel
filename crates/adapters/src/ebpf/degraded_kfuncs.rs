//! Programs the kernel took only without their optional kfunc calls, and the
//! configured rules that run weaker because of it.
//!
//! A program whose optional kfunc call was neutralized loads and runs, with
//! that call answering `-EOPNOTSUPP`. The start-up log says so once; this
//! registry keeps it for the life of the process, so the kernel-features
//! endpoint answers it on demand and a reload that adds a rule needing the
//! lost call can name that rule too.
//!
//! The registry is process-global for the reason [`super::map_fill`] is: the
//! loaders are created deep in the start-up and reload paths, and the HTTP
//! handler that reads them is built elsewhere.
//!
//! Each program's entry describes its last load: a load that kept every call
//! removes the entry, so loading the module and restarting clears it.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use super::kfunc_loader::DegradedProgram;

/// A configured rule that takes effect only in part on this kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeakenedRule {
    /// The engine the rule belongs to, e.g. `nat`.
    pub area: String,
    /// What the rule loses and how to get it back, in one sentence.
    pub detail: String,
}

#[derive(Default)]
struct Registry {
    programs: BTreeMap<String, DegradedProgram>,
    weakened: BTreeMap<String, Vec<String>>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    // Every write replaces whole entries, so a value left by a panicking
    // writer is still one complete reading.
    REGISTRY
        .get_or_init(|| Mutex::new(Registry::default()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record what the load of an object came to: every program in `loaded`
/// forgets its previous reading, then each one in `degraded` is recorded.
pub fn record_load<'a>(loaded: impl IntoIterator<Item = &'a str>, degraded: &[DegradedProgram]) {
    let mut held = registry();
    for name in loaded {
        held.programs.remove(name);
    }
    for d in degraded {
        held.programs.insert(d.name.clone(), d.clone());
    }
}

/// Every program whose last load neutralized an optional kfunc call, by name.
#[must_use]
pub fn programs() -> Vec<DegradedProgram> {
    registry().programs.values().cloned().collect()
}

/// The degraded readings of the named programs only.
#[must_use]
pub fn programs_named(names: &[&str]) -> Vec<DegradedProgram> {
    registry()
        .programs
        .values()
        .filter(|d| names.contains(&d.name.as_str()))
        .cloned()
        .collect()
}

/// Replace the weakened rules of one engine. An empty list clears it.
pub fn publish_weakened(area: &str, lines: Vec<String>) {
    let mut held = registry();
    if lines.is_empty() {
        held.weakened.remove(area);
    } else {
        held.weakened.insert(area.to_owned(), lines);
    }
}

/// Every weakened rule, engine by engine.
#[must_use]
pub fn weakened() -> Vec<WeakenedRule> {
    registry()
        .weakened
        .iter()
        .flat_map(|(area, lines)| {
            lines.iter().map(move |detail| WeakenedRule {
                area: area.clone(),
                detail: detail.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lost(name: &str, kfunc: &str) -> DegradedProgram {
        DegradedProgram {
            name: name.to_owned(),
            kfuncs: vec![kfunc.to_owned()],
            declared: false,
            reason: "the kernel BTF does not declare it".to_owned(),
        }
    }

    // One test, because the registry is process-wide and tests run in
    // parallel threads.
    #[test]
    fn a_clean_reload_forgets_a_degraded_program_and_weakened_rules_replace() {
        record_load(
            [
                "degraded_kfuncs_test_egress",
                "degraded_kfuncs_test_ingress",
            ],
            &[lost("degraded_kfuncs_test_egress", "bpf_skb_set_fou_encap")],
        );
        let named = programs_named(&["degraded_kfuncs_test_egress"]);
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].kfuncs, vec!["bpf_skb_set_fou_encap".to_owned()]);
        assert!(programs_named(&["degraded_kfuncs_test_ingress"]).is_empty());

        // The module is loaded and the program reloaded: nothing degraded.
        record_load(["degraded_kfuncs_test_egress"], &[]);
        assert!(programs_named(&["degraded_kfuncs_test_egress"]).is_empty());

        publish_weakened(
            "degraded_kfuncs_test",
            vec!["rule a".into(), "rule b".into()],
        );
        publish_weakened("degraded_kfuncs_test", vec!["rule b".into()]);
        let mine: Vec<_> = weakened()
            .into_iter()
            .filter(|w| w.area == "degraded_kfuncs_test")
            .collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].detail, "rule b");
        publish_weakened("degraded_kfuncs_test", Vec::new());
        assert!(weakened().iter().all(|w| w.area != "degraded_kfuncs_test"));
    }
}
