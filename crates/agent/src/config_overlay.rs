//! The configuration overlay, composed over the file at start and at every
//! reload.
//!
//! What the control API writes to a section listed in
//! [`domain::overlay::OverlaySection`] is recorded in a store beside the
//! other state files (`config_overlay.redb`, next to the audit store). Every
//! time the agent reads its configuration file it lays those records over
//! the sections they name, by the rule written in [`domain::overlay`], so a
//! rule created through the API survives a reload and a restart and is
//! taken back only when it is dropped.
//!
//! The composition works on the configuration's own serialized shape: a
//! section is turned into JSON, the overlay entries are laid over its list,
//! and the result is read back into the typed section, through the same
//! deserializer and the same checks a file goes through. A field added to a
//! section therefore reaches the overlay without anything here changing.
//!
//! The store is held once per process, like the other things start-up
//! installs before it serves, so the reload path, the handlers and a binary
//! building its own boot sequence around these crates reach the same one.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use domain::overlay::{
    Composition, EntryShape, OverlayChange, OverlayEntry, OverlaySection, WHOLE_SECTION_ID,
    compose as compose_entries, pair_id,
};
use infrastructure::config::AgentConfig;
use ports::secondary::config_overlay_store::ConfigOverlayStore;
use ports::secondary::metrics_port::ConfigMetrics;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The file the store is kept in, beside the audit store.
pub const STORE_FILE: &str = "config_overlay.redb";

static STORE: OnceLock<Arc<dyn ConfigOverlayStore>> = OnceLock::new();
static METRICS: OnceLock<Arc<dyn ConfigMetrics>> = OnceLock::new();
static HELD: Mutex<BTreeMap<OverlaySection, u64>> = Mutex::new(BTreeMap::new());

/// What composing the overlay did to one section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SectionReport {
    pub section: String,
    /// Entries the overlay holds for the section.
    pub held: usize,
    pub added: Vec<String>,
    pub replaced: Vec<String>,
    pub removed: Vec<String>,
    /// Removals of an id the file no longer carries.
    pub unmatched: Vec<String>,
    /// Entries that could not be read back into the section.
    pub unreadable: Vec<String>,
}

impl SectionReport {
    /// Whether the overlay makes the section differ from the file.
    #[must_use]
    pub fn differs_from_file(&self) -> bool {
        !(self.added.is_empty() && self.replaced.is_empty() && self.removed.is_empty())
    }
}

/// What composing the overlay did, section by section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OverlayReport {
    pub sections: Vec<SectionReport>,
}

impl OverlayReport {
    /// Whether the overlay changed anything the file says.
    #[must_use]
    pub fn differs_from_file(&self) -> bool {
        self.sections.iter().any(SectionReport::differs_from_file)
    }

    /// Entries the overlay holds across every section.
    #[must_use]
    pub fn held(&self) -> usize {
        self.sections.iter().map(|s| s.held).sum()
    }

    /// One line per section the overlay changes, at info level.
    pub fn log(&self) {
        for s in self.sections.iter().filter(|s| s.differs_from_file()) {
            tracing::info!(
                section = %s.section,
                added = ?s.added,
                replaced = ?s.replaced,
                removed = ?s.removed,
                "configuration overlay changes what the file says for this section; \
                 GET /api/v1/config/overlay lists it, DELETE drops it"
            );
        }
        for s in self.sections.iter().filter(|s| !s.unreadable.is_empty()) {
            tracing::warn!(
                section = %s.section,
                ids = ?s.unreadable,
                "configuration overlay entries skipped: they no longer read as this section"
            );
        }
    }
}

/// Open the store beside the audit store. `None`, logged, when it cannot be
/// opened: API writes then last until the next reload, as they did before
/// the store existed.
#[must_use]
pub fn open(config: &AgentConfig) -> Option<Arc<dyn ConfigOverlayStore>> {
    use adapters::storage::redb_config_overlay_store::RedbConfigOverlayStore;

    let path = Path::new(&config.audit.storage_path).with_file_name(STORE_FILE);
    match RedbConfigOverlayStore::open(&path) {
        Ok(store) => {
            tracing::info!(path = %path.display(), "configuration overlay store initialized (redb)");
            Some(Arc::new(store))
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "configuration overlay store unavailable, rules written through the API last until the next reload"
            );
            None
        }
    }
}

/// Make `store` the one this process composes from and writes to. The first
/// installed stays.
pub fn install(store: Arc<dyn ConfigOverlayStore>) {
    let _ = STORE.set(store);
}

/// The store this process writes to, when one was installed.
#[must_use]
pub fn installed() -> Option<Arc<dyn ConfigOverlayStore>> {
    STORE.get().cloned()
}

/// Publish the per-section entry count on `metrics`, now and after every
/// change.
pub fn install_metrics(metrics: Arc<dyn ConfigMetrics>) {
    let _ = METRICS.set(metrics);
    publish();
}

/// Lay the installed store's entries over `config`. Without a store, nothing
/// changes.
///
/// # Errors
///
/// The store could not be read, or an entry made a section the loader
/// refuses: the caller keeps the configuration it runs.
pub fn compose_installed(config: &mut AgentConfig) -> Result<OverlayReport, String> {
    let Some(store) = installed() else {
        return Ok(OverlayReport::default());
    };
    let entries = store
        .load_all()
        .map_err(|e| format!("configuration overlay unreadable: {e}"))?;
    let report = compose(config, &entries)?;
    remember(&entries);
    report.log();
    Ok(report)
}

/// Open the store, install it, and lay it over the configuration the agent
/// starts from.
///
/// A composed configuration the start-up checks refuse is not run: the
/// agent starts from the file alone, says which overlay it set aside, and
/// keeps the store, so the entries can be listed and dropped.
#[must_use]
pub fn at_start(config: AgentConfig) -> AgentConfig {
    // A boot sequence that builds the datapath on more than one path (a
    // standby promoted later, a fallback after a failed setup) reaches the
    // store it opened first: the file is held open once per process.
    if installed().is_none() {
        let Some(store) = open(&config) else {
            return config;
        };
        install(store);
    }
    let mut composed = config.clone();
    match compose_installed(&mut composed) {
        Ok(report) if report.held() == 0 => config,
        Ok(report) => match crate::reload::validate_config(&composed) {
            Ok(()) => {
                tracing::info!(
                    entries = report.held(),
                    "configuration overlay applied over the file"
                );
                composed
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    entries = report.held(),
                    "the configuration overlay makes the file one the agent refuses; starting from \
                     the file alone. GET /api/v1/config/overlay lists the entries, DELETE drops them"
                );
                config
            }
        },
        Err(e) => {
            tracing::error!(
                error = %e,
                "configuration overlay not applied; starting from the file alone"
            );
            config
        }
    }
}

/// Lay `entries` over `config`, oldest write first.
///
/// # Errors
///
/// A section that, with the overlay laid over it, no longer reads as the
/// configuration, or a configuration the loader's own checks refuse.
pub fn compose(
    config: &mut AgentConfig,
    entries: &[OverlayEntry],
) -> Result<OverlayReport, String> {
    let mut by_section: BTreeMap<OverlaySection, Vec<&OverlayEntry>> = BTreeMap::new();
    for entry in entries {
        by_section.entry(entry.section).or_default().push(entry);
    }
    let mut report = OverlayReport::default();
    for section in OverlaySection::ALL {
        let Some(mut held) = by_section.remove(&section) else {
            continue;
        };
        held.sort_by_key(|e| e.written_at_ns);
        let section_report = rewrite_section(config, section, &held)?;
        report.sections.push(section_report);
    }
    if report.differs_from_file() {
        config
            .validate()
            .map_err(|e| format!("with the configuration overlay applied: {e}"))?;
    }
    Ok(report)
}

/// Record a write: the entry as the file would carry it.
///
/// # Errors
///
/// The entry could not be serialized or the store refused it.
pub fn record_put<T: Serialize>(
    section: OverlaySection,
    id: &str,
    entry: &T,
    author: Option<String>,
    tenant: Option<String>,
) -> Result<bool, String> {
    let entry =
        serde_json::to_string(entry).map_err(|e| format!("overlay entry not serializable: {e}"))?;
    record(section, id, OverlayChange::Put { entry }, author, tenant)
}

/// Record a removal.
///
/// # Errors
///
/// The store refused it.
pub fn record_remove(
    section: OverlaySection,
    id: &str,
    author: Option<String>,
    tenant: Option<String>,
) -> Result<bool, String> {
    record(section, id, OverlayChange::Remove, author, tenant)
}

/// Write one entry to the installed store. Answers whether a store kept it:
/// `false` means the write lasts until the next reload.
fn record(
    section: OverlaySection,
    id: &str,
    change: OverlayChange,
    author: Option<String>,
    tenant: Option<String>,
) -> Result<bool, String> {
    let Some(store) = installed() else {
        return Ok(false);
    };
    let entry = OverlayEntry {
        section,
        id: id.to_string(),
        change,
        written_at_ns: now_ns(),
        author,
        tenant,
    };
    store
        .put(&entry)
        .map_err(|e| format!("configuration overlay refused the write: {e}"))?;
    refresh(store.as_ref());
    Ok(true)
}

/// The overlay sections a write of the file's `key` (dotted, as
/// `PUT /api/v1/config/{section}` names it) covers: the section itself, the
/// sections below it, and the one above when the key lies inside it.
#[must_use]
pub fn sections_under(key: &str) -> Vec<OverlaySection> {
    OverlaySection::ALL
        .into_iter()
        .filter(|section| {
            let name = section.key();
            name == key
                || name
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with('.'))
                || key
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
        .collect()
}

/// Forget every entry of the sections a write of the file's `key` covers.
///
/// A section written to the file is written from what the agent runs, the
/// overlay already laid over, so the file now states those entries itself;
/// kept, an entry would lay an older write over the newer file at the next
/// reload. Answers how many entries were forgotten.
///
/// # Errors
///
/// The store refused to forget a section.
pub fn forget_under(key: &str) -> Result<usize, String> {
    let Some(store) = installed() else {
        return Ok(0);
    };
    let mut forgotten = 0;
    for section in sections_under(key) {
        forgotten += store
            .clear_section(section)
            .map_err(|e| format!("configuration overlay refused to forget {section}: {e}"))?;
    }
    refresh(store.as_ref());
    Ok(forgotten)
}

/// Read the store again and publish what it holds.
pub fn refresh(store: &dyn ConfigOverlayStore) {
    match store.load_all() {
        Ok(entries) => remember(&entries),
        Err(e) => tracing::warn!(error = %e, "configuration overlay unreadable"),
    }
}

fn remember(entries: &[OverlayEntry]) {
    {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        held.clear();
        for entry in entries {
            *held.entry(entry.section).or_insert(0) += 1;
        }
    }
    publish();
}

fn publish() {
    let Some(metrics) = METRICS.get() else {
        return;
    };
    let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    for section in OverlaySection::ALL {
        metrics.set_config_overlay_entries(section.key(), held.get(&section).copied().unwrap_or(0));
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The id of a section's entry in its serialized shape.
#[must_use]
pub fn id_of(shape: EntryShape, value: &Value) -> String {
    fn scalar(v: Option<&Value>) -> String {
        match v {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    }
    match shape {
        EntryShape::ListById(field) => scalar(value.get(field)),
        EntryShape::ListByPair(a, b) => pair_id(&scalar(value.get(a)), &scalar(value.get(b))),
        EntryShape::Values => scalar(Some(value)),
        EntryShape::Whole => WHOLE_SECTION_ID.to_string(),
    }
}

fn rewrite_section(
    config: &mut AgentConfig,
    section: OverlaySection,
    held: &[&OverlayEntry],
) -> Result<SectionReport, String> {
    let path = section.path();
    let Some((top, rest)) = path.split_first() else {
        return Err(format!("{section}: empty section path"));
    };
    let mut report = SectionReport {
        section: section.key().to_string(),
        held: held.len(),
        ..SectionReport::default()
    };
    let apply =
        |slot: &mut Value, report: &mut SectionReport| lay_over(slot, section, held, report);
    match *top {
        "nat" => in_block(&mut config.nat, rest, &mut report, apply),
        "qos" => in_block(&mut config.qos, rest, &mut report, apply),
        "loadbalancer" => in_block(&mut config.loadbalancer, rest, &mut report, apply),
        "routing" => in_block(&mut config.routing, rest, &mut report, apply),
        "zones" => in_block(&mut config.zones, rest, &mut report, apply),
        "ddos" => in_block(&mut config.ddos, rest, &mut report, apply),
        "ratelimit" => in_block(&mut config.ratelimit, rest, &mut report, apply),
        "l7" => in_block(&mut config.l7, rest, &mut report, apply),
        "dns" => in_block(&mut config.dns, rest, &mut report, apply),
        other => Err(format!("{section}: no configuration block `{other}`")),
    }?;
    Ok(report)
}

/// Serialize `block`, hand the value at `rest` to `apply`, and read the
/// block back through its own deserializer.
fn in_block<T, F>(
    block: &mut T,
    rest: &[&str],
    report: &mut SectionReport,
    apply: F,
) -> Result<(), String>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce(&mut Value, &mut SectionReport),
{
    let mut value = serde_json::to_value(&*block)
        .map_err(|e| format!("{}: not serializable: {e}", report.section))?;
    let mut slot = &mut value;
    for key in rest {
        let Value::Object(map) = slot else {
            return Err(format!(
                "{}: `{key}` is not inside an object",
                report.section
            ));
        };
        slot = map.entry((*key).to_string()).or_insert(Value::Null);
    }
    apply(slot, report);
    *block = serde_json::from_value(value).map_err(|e| {
        format!(
            "{} with the configuration overlay applied: {e}",
            report.section
        )
    })?;
    Ok(())
}

fn lay_over(
    slot: &mut Value,
    section: OverlaySection,
    held: &[&OverlayEntry],
    report: &mut SectionReport,
) {
    let shape = section.shape();
    let mut overlay: Vec<(String, Option<Value>)> = Vec::with_capacity(held.len());
    for entry in held {
        match &entry.change {
            OverlayChange::Remove => overlay.push((entry.id.clone(), None)),
            OverlayChange::Put { entry: text } => match serde_json::from_str::<Value>(text) {
                Ok(value) if id_of(shape, &value) == entry.id => {
                    overlay.push((entry.id.clone(), Some(value)));
                }
                _ => report.unreadable.push(entry.id.clone()),
            },
        }
    }

    if shape == EntryShape::Whole {
        // The keys the write carried replace the file's; a key the write
        // does not carry (the BGP block beside a VIP set, say) stays as the
        // file has it.
        if let Some((_, Some(value))) = overlay.into_iter().last() {
            match (slot, value) {
                (Value::Object(file), Value::Object(written)) => file.extend(written),
                (slot, value) => *slot = value,
            }
            report.replaced.push(WHOLE_SECTION_ID.to_string());
        }
        return;
    }

    let file = match std::mem::take(slot) {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    let Composition {
        entries,
        added,
        replaced,
        removed,
        unmatched,
    } = compose_entries(file, |v| id_of(shape, v), overlay);
    *slot = Value::Array(entries);
    report.added = added;
    report.replaced = replaced;
    report.removed = removed;
    report.unmatched = unmatched;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_section_write_covers_the_sections_inside_it_and_the_one_around_it() {
        assert_eq!(
            sections_under("qos"),
            vec![
                OverlaySection::QosPipes,
                OverlaySection::QosQueues,
                OverlaySection::QosClassifiers
            ]
        );
        assert_eq!(sections_under("qos.pipes"), vec![OverlaySection::QosPipes]);
        assert_eq!(
            sections_under("dns.blocklist.domains.extra"),
            vec![OverlaySection::DnsBlocklist]
        );
        assert_eq!(sections_under("dns"), vec![OverlaySection::DnsBlocklist]);
        assert!(sections_under("qosx").is_empty());
        assert!(sections_under("firewall").is_empty());
    }

    fn config(yaml: &str) -> AgentConfig {
        AgentConfig::from_yaml(yaml).unwrap()
    }

    fn put(section: OverlaySection, id: &str, entry: &str, at: u64) -> OverlayEntry {
        OverlayEntry {
            section,
            id: id.to_string(),
            change: OverlayChange::Put {
                entry: entry.to_string(),
            },
            written_at_ns: at,
            author: None,
            tenant: None,
        }
    }

    fn remove(section: OverlaySection, id: &str, at: u64) -> OverlayEntry {
        OverlayEntry {
            section,
            id: id.to_string(),
            change: OverlayChange::Remove,
            written_at_ns: at,
            author: None,
            tenant: None,
        }
    }

    const BASE: &str = "agent:\n  interfaces: [eth0]\n";

    #[test]
    fn a_rate_limit_rule_written_through_the_api_joins_the_file() {
        let mut c = config(&format!(
            "{BASE}ratelimit:\n  enabled: true\n  rules:\n    - id: file-1\n      rate: 100\n      burst: 200\n      src_ip: 10.0.0.1\n"
        ));
        let written = r#"{"id":"api-1","rate":5,"burst":10,"src_ip":"10.0.0.2"}"#;
        let report = compose(
            &mut c,
            &[put(OverlaySection::RateLimitRules, "api-1", written, 1)],
        )
        .unwrap();
        let ids: Vec<_> = c.ratelimit.rules.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids, vec!["file-1", "api-1"]);
        assert_eq!(report.sections[0].added, vec!["api-1".to_string()]);
        assert!(report.differs_from_file());
    }

    #[test]
    fn a_removal_takes_a_file_entry_out() {
        let mut c = config(&format!(
            "{BASE}zones:\n  enabled: true\n  zones:\n    - id: lan\n      interfaces: [eth0]\n    - id: dmz\n      interfaces: [eth1]\n"
        ));
        compose(&mut c, &[remove(OverlaySection::Zones, "dmz", 1)]).unwrap();
        let ids: Vec<_> = c.zones.zones.iter().map(|z| z.id.clone()).collect();
        assert_eq!(ids, vec!["lan"]);
    }

    #[test]
    fn a_zone_policy_is_named_by_its_pair() {
        let mut c = config(&format!(
            "{BASE}zones:\n  zones:\n    - id: lan\n      interfaces: [eth0]\n    - id: wan\n      interfaces: [eth1]\n"
        ));
        let written = r#"{"from":"lan","to":"wan","policy":"allow"}"#;
        compose(
            &mut c,
            &[put(OverlaySection::ZonePolicies, "lan__wan", written, 1)],
        )
        .unwrap();
        assert_eq!(c.zones.policies.len(), 1);
        assert_eq!(c.zones.policies[0].policy, "allow");
    }

    #[test]
    fn a_domain_is_its_own_id() {
        let mut c = config(&format!(
            "{BASE}dns:\n  blocklist:\n    domains: [a.example]\n"
        ));
        compose(
            &mut c,
            &[
                put(
                    OverlaySection::DnsBlocklist,
                    "b.example",
                    "\"b.example\"",
                    1,
                ),
                remove(OverlaySection::DnsBlocklist, "a.example", 2),
            ],
        )
        .unwrap();
        assert_eq!(c.dns.blocklist.domains, vec!["b.example".to_string()]);
    }

    #[test]
    fn an_entry_whose_id_does_not_match_is_skipped_and_named() {
        let mut c = config(BASE);
        let report = compose(
            &mut c,
            &[put(
                OverlaySection::RateLimitRules,
                "api-1",
                r#"{"id":"other","rate":5,"burst":10,"src_ip":"10.0.0.2"}"#,
                1,
            )],
        )
        .unwrap();
        assert!(c.ratelimit.rules.is_empty());
        assert_eq!(report.sections[0].unreadable, vec!["api-1".to_string()]);
    }

    #[test]
    fn an_entry_the_loader_refuses_refuses_the_composition() {
        let mut c = config(BASE);
        let err = compose(
            &mut c,
            &[put(
                OverlaySection::RateLimitRules,
                "api-1",
                r#"{"id":"api-1","rate":"fast"}"#,
                1,
            )],
        )
        .unwrap_err();
        assert!(err.contains("ratelimit.rules"), "{err}");
    }

    #[test]
    fn the_oldest_write_is_laid_first() {
        let mut c = config(BASE);
        compose(
            &mut c,
            &[
                put(
                    OverlaySection::RateLimitRules,
                    "late",
                    r#"{"id":"late","rate":1,"burst":1,"src_ip":"10.0.0.4"}"#,
                    9,
                ),
                put(
                    OverlaySection::RateLimitRules,
                    "early",
                    r#"{"id":"early","rate":1,"burst":1,"src_ip":"10.0.0.3"}"#,
                    1,
                ),
            ],
        )
        .unwrap();
        let ids: Vec<_> = c.ratelimit.rules.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids, vec!["early", "late"]);
    }

    #[test]
    fn a_whole_section_keeps_the_keys_the_write_did_not_carry() {
        let mut c = config(&format!(
            "{BASE}loadbalancer:\n  announce:\n    role: primary\n    interface: eth0\n    vips: [{{name: web, addr: 192.0.2.10}}]\n    bgp:\n      local_asn: 64513\n"
        ));
        let written =
            r#"{"role":"standby","interface":"eth1","vips":[{"name":"api","addr":"192.0.2.11"}]}"#;
        compose(
            &mut c,
            &[put(
                OverlaySection::LbAnnounce,
                WHOLE_SECTION_ID,
                written,
                1,
            )],
        )
        .unwrap();
        let announce = &c.loadbalancer.announce;
        assert_eq!(announce.role, "standby");
        assert_eq!(announce.interface, "eth1");
        assert_eq!(announce.vips[0].name, "api");
        assert_eq!(announce.bgp.local_asn, 64513);
    }

    #[test]
    fn a_section_with_no_entry_is_left_as_the_file_says() {
        let mut c = config(BASE);
        let before = serde_json::to_value(&c).unwrap();
        let report = compose(&mut c, &[]).unwrap();
        assert!(report.sections.is_empty());
        assert_eq!(serde_json::to_value(&c).unwrap(), before);
    }

    #[test]
    fn every_section_is_reachable_in_the_configuration() {
        for section in OverlaySection::ALL {
            let mut c = config(BASE);
            let report = compose(&mut c, &[remove(section, WHOLE_SECTION_ID, 1)]);
            assert!(report.is_ok(), "{section}: {report:?}");
        }
    }

    #[test]
    fn ids_read_numbers_and_pairs() {
        let v: Value = serde_json::json!({"id": 3, "from": "a", "to": "b"});
        assert_eq!(id_of(EntryShape::ListById("id"), &v), "3");
        assert_eq!(id_of(EntryShape::ListByPair("from", "to"), &v), "a__b");
        assert_eq!(
            id_of(EntryShape::Values, &Value::from("x.example")),
            "x.example"
        );
    }
}
