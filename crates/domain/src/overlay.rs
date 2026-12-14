//! What the control API writes, kept beside the configuration file.
//!
//! A rule created through the API used to live in memory only: the next
//! reload rebuilt the section from the file and the rule was gone. The
//! overlay is the record of those writes. Each entry names one section of
//! the configuration, one entry of it by its id, and either the entry as
//! the file would carry it or the fact that it was removed. At every start
//! and every reload the agent composes the file with the overlay, so a
//! write survives both, and the file stays what an operator reads first.
//!
//! The composition rule is the same for every section:
//!
//! * the file's entries come first, in the file's order;
//! * an overlay entry whose id is in the file replaces that entry where it
//!   stands;
//! * an overlay entry whose id is not in the file is appended, in the order
//!   the writes were made;
//! * a removal takes the entry out, whether the file or an earlier write
//!   put it there; a removal of an id nobody carries is reported, never an
//!   error, because the file may have dropped it since.
//!
//! Entries are carried as text in the configuration's own shape, so a field
//! added to a section reaches the overlay without this module knowing it.

use serde::{Deserialize, Serialize};

use crate::common::error::DomainError;

/// The longest id an overlay entry may carry.
pub const OVERLAY_ID_MAX: usize = 256;

/// The most entries the overlay holds across every section.
pub const OVERLAY_ENTRIES_MAX: usize = 10_000;

/// One section of the configuration the API writes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OverlaySection {
    #[serde(rename = "nat.nptv6_rules")]
    NatNptv6Rules,
    #[serde(rename = "qos.pipes")]
    QosPipes,
    #[serde(rename = "qos.queues")]
    QosQueues,
    #[serde(rename = "qos.classifiers")]
    QosClassifiers,
    #[serde(rename = "loadbalancer.services")]
    LbServices,
    #[serde(rename = "loadbalancer.announce")]
    LbAnnounce,
    #[serde(rename = "routing.gateways")]
    RoutingGateways,
    #[serde(rename = "zones.zones")]
    Zones,
    #[serde(rename = "zones.policies")]
    ZonePolicies,
    #[serde(rename = "ddos.policies")]
    DdosPolicies,
    #[serde(rename = "ratelimit.rules")]
    RateLimitRules,
    #[serde(rename = "l7.rules")]
    L7Rules,
    #[serde(rename = "dns.blocklist.domains")]
    DnsBlocklist,
}

/// How the entries of a section are told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryShape {
    /// A list of objects, each named by one field.
    ListById(&'static str),
    /// A list of objects, each named by two fields joined with `__`.
    ListByPair(&'static str, &'static str),
    /// A list of plain values, each its own id.
    Values,
    /// One object, written whole; its id is [`WHOLE_SECTION_ID`].
    Whole,
}

/// The id a section written whole is stored under.
pub const WHOLE_SECTION_ID: &str = "whole";

impl OverlaySection {
    /// Every section, in the order they are composed and listed.
    pub const ALL: [Self; 13] = [
        Self::NatNptv6Rules,
        Self::QosPipes,
        Self::QosQueues,
        Self::QosClassifiers,
        Self::LbServices,
        Self::LbAnnounce,
        Self::RoutingGateways,
        Self::Zones,
        Self::ZonePolicies,
        Self::DdosPolicies,
        Self::RateLimitRules,
        Self::L7Rules,
        Self::DnsBlocklist,
    ];

    /// The dotted path of the section in the configuration file.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::NatNptv6Rules => "nat.nptv6_rules",
            Self::QosPipes => "qos.pipes",
            Self::QosQueues => "qos.queues",
            Self::QosClassifiers => "qos.classifiers",
            Self::LbServices => "loadbalancer.services",
            Self::LbAnnounce => "loadbalancer.announce",
            Self::RoutingGateways => "routing.gateways",
            Self::Zones => "zones.zones",
            Self::ZonePolicies => "zones.policies",
            Self::DdosPolicies => "ddos.policies",
            Self::RateLimitRules => "ratelimit.rules",
            Self::L7Rules => "l7.rules",
            Self::DnsBlocklist => "dns.blocklist.domains",
        }
    }

    /// The keys leading to the section, outermost first.
    #[must_use]
    pub fn path(self) -> Vec<&'static str> {
        self.key().split('.').collect()
    }

    /// How the section's entries are told apart.
    #[must_use]
    pub const fn shape(self) -> EntryShape {
        match self {
            Self::ZonePolicies => EntryShape::ListByPair("from", "to"),
            Self::DnsBlocklist => EntryShape::Values,
            Self::LbAnnounce => EntryShape::Whole,
            _ => EntryShape::ListById("id"),
        }
    }

    /// The section a dotted path names.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }
}

impl std::fmt::Display for OverlaySection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

/// What a write did to one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayChange {
    /// The entry as the file would carry it, as JSON text.
    Put { entry: String },
    /// The entry was removed.
    Remove,
}

/// One write the API made, kept until it is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayEntry {
    pub section: OverlaySection,
    pub id: String,
    pub change: OverlayChange,
    /// When the write was made, in nanoseconds since the Unix epoch.
    pub written_at_ns: u64,
    /// Who made it, as the API knew the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// The tenant the write was made for, where the caller had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl OverlayEntry {
    /// Refuse an entry no section could carry.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.id.is_empty() {
            return Err(DomainError::InvalidConfig(format!(
                "{}: an overlay entry needs an id",
                self.section
            )));
        }
        if self.id.len() > OVERLAY_ID_MAX {
            return Err(DomainError::InvalidConfig(format!(
                "{}: overlay id longer than {OVERLAY_ID_MAX} bytes",
                self.section
            )));
        }
        if self.id.chars().any(char::is_control) {
            return Err(DomainError::InvalidConfig(format!(
                "{}: overlay id carries a control character",
                self.section
            )));
        }
        if self.section.shape() == EntryShape::Whole && self.id != WHOLE_SECTION_ID {
            return Err(DomainError::InvalidConfig(format!(
                "{}: a section written whole is stored as `{WHOLE_SECTION_ID}`",
                self.section
            )));
        }
        Ok(())
    }

    /// The key the entry is stored under: section and id.
    #[must_use]
    pub fn store_key(&self) -> String {
        store_key(self.section, &self.id)
    }
}

/// The key an entry of `section` named `id` is stored under.
#[must_use]
pub fn store_key(section: OverlaySection, id: &str) -> String {
    format!("{}/{id}", section.key())
}

/// The id a zone policy, or any pair-named entry, is stored under.
#[must_use]
pub fn pair_id(first: &str, second: &str) -> String {
    format!("{first}__{second}")
}

/// A section after the overlay was laid over the file, and what changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composition<T> {
    pub entries: Vec<T>,
    /// Ids the overlay added beside the file's.
    pub added: Vec<String>,
    /// Ids the file carries that the overlay replaced.
    pub replaced: Vec<String>,
    /// Ids the file carries that the overlay removed.
    pub removed: Vec<String>,
    /// Removals of an id neither the file nor the overlay carries.
    pub unmatched: Vec<String>,
}

impl<T> Composition<T> {
    /// Whether the overlay makes the section differ from the file.
    #[must_use]
    pub fn differs_from_file(&self) -> bool {
        !(self.added.is_empty() && self.replaced.is_empty() && self.removed.is_empty())
    }
}

/// Lay `overlay` over the entries the file carries for one section.
///
/// `overlay` is in the order the writes were made: `Some` is the entry a
/// write put, `None` a removal. See the module documentation for the rule.
pub fn compose<T, F>(file: Vec<T>, id_of: F, overlay: Vec<(String, Option<T>)>) -> Composition<T>
where
    F: Fn(&T) -> String,
{
    let file_ids: Vec<String> = file.iter().map(&id_of).collect();
    let mut entries = file;
    let mut added = Vec::new();
    let mut replaced = Vec::new();
    let mut removed = Vec::new();
    let mut unmatched = Vec::new();

    for (id, change) in overlay {
        let at = entries.iter().position(|e| id_of(e) == id);
        let in_file = file_ids.contains(&id);
        match (change, at) {
            (Some(entry), Some(i)) => {
                entries[i] = entry;
                let target = if in_file { &mut replaced } else { &mut added };
                note(target, &id);
            }
            (Some(entry), None) => {
                entries.push(entry);
                if in_file {
                    // Removed by an earlier write, put back by a later one.
                    removed.retain(|r| r != &id);
                    note(&mut replaced, &id);
                } else {
                    note(&mut added, &id);
                }
            }
            (None, Some(i)) => {
                entries.remove(i);
                if in_file {
                    replaced.retain(|r| r != &id);
                    note(&mut removed, &id);
                } else {
                    added.retain(|a| a != &id);
                }
            }
            (None, None) => {
                if !in_file {
                    note(&mut unmatched, &id);
                }
            }
        }
    }

    Composition {
        entries,
        added,
        replaced,
        removed,
        unmatched,
    }
}

fn note(list: &mut Vec<String>, id: &str) {
    if !list.iter().any(|x| x == id) {
        list.push(id.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_of(e: &(String, u32)) -> String {
        e.0.clone()
    }

    fn entry(id: &str, v: u32) -> (String, u32) {
        (id.to_string(), v)
    }

    #[test]
    fn every_section_round_trips_through_its_key() {
        for s in OverlaySection::ALL {
            assert_eq!(OverlaySection::from_key(s.key()), Some(s));
            assert_eq!(s.to_string(), s.key());
        }
        assert_eq!(OverlaySection::from_key("firewall.rules"), None);
    }

    #[test]
    fn keys_are_distinct() {
        let mut keys: Vec<_> = OverlaySection::ALL.iter().map(|s| s.key()).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), OverlaySection::ALL.len());
    }

    #[test]
    fn a_put_with_a_file_id_replaces_in_place() {
        let c = compose(
            vec![entry("a", 1), entry("b", 2), entry("c", 3)],
            id_of,
            vec![("b".into(), Some(entry("b", 20)))],
        );
        assert_eq!(
            c.entries,
            vec![entry("a", 1), entry("b", 20), entry("c", 3)]
        );
        assert_eq!(c.replaced, vec!["b".to_string()]);
        assert!(c.added.is_empty());
        assert!(c.differs_from_file());
    }

    #[test]
    fn a_new_id_is_appended_in_written_order() {
        let c = compose(
            vec![entry("a", 1)],
            id_of,
            vec![
                ("z".into(), Some(entry("z", 9))),
                ("m".into(), Some(entry("m", 5))),
            ],
        );
        assert_eq!(c.entries, vec![entry("a", 1), entry("z", 9), entry("m", 5)]);
        assert_eq!(c.added, vec!["z".to_string(), "m".to_string()]);
    }

    #[test]
    fn a_removal_takes_a_file_entry_out() {
        let c = compose(
            vec![entry("a", 1), entry("b", 2)],
            id_of,
            vec![("a".into(), None)],
        );
        assert_eq!(c.entries, vec![entry("b", 2)]);
        assert_eq!(c.removed, vec!["a".to_string()]);
    }

    #[test]
    fn a_removal_of_an_unknown_id_is_reported_not_refused() {
        let c = compose(vec![entry("a", 1)], id_of, vec![("gone".into(), None)]);
        assert_eq!(c.entries, vec![entry("a", 1)]);
        assert_eq!(c.unmatched, vec!["gone".to_string()]);
        assert!(!c.differs_from_file());
    }

    #[test]
    fn a_put_after_a_removal_of_a_file_id_counts_as_replaced() {
        let c = compose(
            vec![entry("a", 1)],
            id_of,
            vec![("a".into(), None), ("a".into(), Some(entry("a", 7)))],
        );
        assert_eq!(c.entries, vec![entry("a", 7)]);
        assert_eq!(c.replaced, vec!["a".to_string()]);
        assert!(c.removed.is_empty());
    }

    #[test]
    fn an_empty_overlay_leaves_the_file_alone() {
        let file = vec![entry("a", 1), entry("b", 2)];
        let c = compose(file.clone(), id_of, Vec::new());
        assert_eq!(c.entries, file);
        assert!(!c.differs_from_file());
    }

    #[test]
    fn validate_refuses_an_empty_long_or_control_id() {
        let mut e = OverlayEntry {
            section: OverlaySection::L7Rules,
            id: String::new(),
            change: OverlayChange::Remove,
            written_at_ns: 0,
            author: None,
            tenant: None,
        };
        assert!(e.validate().is_err());
        e.id = "x".repeat(OVERLAY_ID_MAX + 1);
        assert!(e.validate().is_err());
        e.id = "a\nb".into();
        assert!(e.validate().is_err());
        e.id = "rule-1".into();
        assert!(e.validate().is_ok());
        assert_eq!(e.store_key(), "l7.rules/rule-1");
    }

    #[test]
    fn a_whole_section_is_stored_under_one_id() {
        let mut e = OverlayEntry {
            section: OverlaySection::LbAnnounce,
            id: "vip".into(),
            change: OverlayChange::Put { entry: "{}".into() },
            written_at_ns: 0,
            author: None,
            tenant: None,
        };
        assert!(e.validate().is_err());
        e.id = WHOLE_SECTION_ID.into();
        assert!(e.validate().is_ok());
    }

    #[test]
    fn shapes_name_the_id_fields() {
        assert_eq!(
            OverlaySection::ZonePolicies.shape(),
            EntryShape::ListByPair("from", "to")
        );
        assert_eq!(OverlaySection::DnsBlocklist.shape(), EntryShape::Values);
        assert_eq!(OverlaySection::QosPipes.shape(), EntryShape::ListById("id"));
        assert_eq!(pair_id("lan", "wan"), "lan__wan");
        assert_eq!(
            OverlaySection::DnsBlocklist.path(),
            vec!["dns", "blocklist", "domains"]
        );
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;
        use std::collections::BTreeMap;

        fn file_strategy() -> impl Strategy<Value = Vec<(String, u32)>> {
            proptest::collection::btree_map("[a-f]", 0u32..100, 0..6)
                .prop_map(|m| m.into_iter().collect())
        }

        fn overlay_strategy() -> impl Strategy<Value = Vec<(String, Option<(String, u32)>)>> {
            proptest::collection::vec(("[a-h]", proptest::option::of(0u32..100)), 0..10).prop_map(
                |writes| {
                    writes
                        .into_iter()
                        .map(|(id, v)| {
                            let put = v.map(|v| (id.clone(), v));
                            (id, put)
                        })
                        .collect()
                },
            )
        }

        proptest! {
            #[test]
            fn the_last_write_for_an_id_decides_it(
                file in file_strategy(),
                overlay in overlay_strategy(),
            ) {
                let c = compose(file.clone(), id_of, overlay.clone());
                let mut last: BTreeMap<String, Option<u32>> = BTreeMap::new();
                for (id, put) in &overlay {
                    last.insert(id.clone(), put.as_ref().map(|p| p.1));
                }
                for (id, decided) in &last {
                    let found: Vec<_> = c.entries.iter().filter(|e| &e.0 == id).collect();
                    match decided {
                        Some(v) => {
                            prop_assert_eq!(found.len(), 1);
                            prop_assert_eq!(found[0].1, *v);
                        }
                        None => prop_assert!(found.is_empty()),
                    }
                }
            }

            #[test]
            fn untouched_file_entries_keep_their_value_and_order(
                file in file_strategy(),
                overlay in overlay_strategy(),
            ) {
                let c = compose(file.clone(), id_of, overlay.clone());
                let touched: Vec<&String> = overlay.iter().map(|(id, _)| id).collect();
                let kept: Vec<_> = file.iter().filter(|e| !touched.contains(&&e.0)).cloned().collect();
                let seen: Vec<_> = c.entries.iter().filter(|e| !touched.contains(&&e.0)).cloned().collect();
                prop_assert_eq!(kept, seen);
            }

            #[test]
            fn composing_twice_changes_nothing_more(
                file in file_strategy(),
                overlay in overlay_strategy(),
            ) {
                // The store keeps one row per section and id, so the overlay
                // handed to the composition carries each id once: its last
                // write, at the place of that write.
                let mut seen = std::collections::HashSet::new();
                let mut overlay: Vec<_> = overlay
                    .into_iter()
                    .rev()
                    .filter(|(id, _)| seen.insert(id.clone()))
                    .collect();
                overlay.reverse();
                let once = compose(file, id_of, overlay.clone()).entries;
                let twice = compose(once.clone(), id_of, overlay).entries;
                prop_assert_eq!(once, twice);
            }

            #[test]
            fn ids_stay_unique(
                file in file_strategy(),
                overlay in overlay_strategy(),
            ) {
                let c = compose(file, id_of, overlay);
                let mut ids: Vec<_> = c.entries.iter().map(|e| e.0.clone()).collect();
                let n = ids.len();
                ids.sort();
                ids.dedup();
                prop_assert_eq!(ids.len(), n);
            }

            #[test]
            fn the_report_matches_the_file(
                file in file_strategy(),
                overlay in overlay_strategy(),
            ) {
                let c = compose(file.clone(), id_of, overlay);
                for id in &c.added {
                    prop_assert!(!file.iter().any(|e| &e.0 == id));
                }
                for id in c.replaced.iter().chain(&c.removed) {
                    prop_assert!(file.iter().any(|e| &e.0 == id));
                }
                for id in &c.removed {
                    prop_assert!(!c.entries.iter().any(|e| &e.0 == id));
                }
            }
        }
    }
}
