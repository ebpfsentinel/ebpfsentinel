use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use domain::alert::entity::Alert;
use domain::alert::error::AlertError;
use domain::alert::query::AlertQuery;
use domain::alert::triage::{AlertTriage, TriageChange};
use ports::secondary::alert_store::{AlertStore, AlertTriageStore};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};

/// redb table: key = `alert_id`, value = JSON-serialized `Alert`.
const ALERT_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("alerts");

/// redb table: key = (`timestamp_ns`, `alert_id`), no value.
///
/// Every stored alert has one row, so the oldest alerts are the first keys and
/// eviction reads only the rows it removes rather than decoding the whole store.
const AGE_TABLE: TableDefinition<(u64, &str), ()> = TableDefinition::new("alerts_by_age");

/// redb table: key = `alert_id`, value = JSON-serialized `AlertTriage`.
/// Only an alert somebody touched has a row.
const TRIAGE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("alert_triage");

/// Maximum number of alerts to keep. Oldest are evicted when exceeded.
const DEFAULT_MAX_ALERTS: usize = 50_000;

/// How long an alert may sit committed but not yet on disk.
///
/// An alert is readable as soon as it is stored; reaching the disk costs a
/// `fdatasync`, which under a flood of alerts would be paid per alert. At
/// most one alert commit a second waits for the disk, and [`RedbAlertStore::sync`]
/// (called on this period by the agent, and on drop) writes out whatever
/// came after it. A crash loses at most this window of alerts, which the
/// sinks the pipeline sends them to have already received.
pub const ALERT_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Writes serialized by the store's lock, and when the disk last caught up.
struct WriteState {
    /// When an alert commit last waited for the disk.
    last_durable: Option<Instant>,
    /// An alert was committed since, and is not on disk yet.
    pending: bool,
}

/// How many alerts an eviction removes past the bound, as a fraction of it.
///
/// Finding the oldest alerts reads every stored one, so evicting one at a
/// time would make every alert past the bound cost a scan of the whole
/// store. Going a tenth under the bound pays that scan once per tenth.
const EVICTION_SLACK_DIVISOR: usize = 10;

/// Persistent alert store backed by redb.
///
/// Stores alerts keyed by their unique ID. Supports query with filters,
/// false-positive marking, and automatic eviction when the store exceeds
/// `max_alerts`.
pub struct RedbAlertStore {
    db: Database,
    max_alerts: usize,
    /// Serialize writes so eviction + insert is atomic.
    write_lock: Mutex<WriteState>,
}

impl RedbAlertStore {
    /// Open (or create) a redb database at `path`.
    pub fn open(path: &Path) -> Result<Self, AlertError> {
        Self::open_with_max(path, DEFAULT_MAX_ALERTS)
    }

    /// Open with a custom max alerts limit (useful for testing).
    pub fn open_with_max(path: &Path, max_alerts: usize) -> Result<Self, AlertError> {
        let db = super::create_database(path)
            .map_err(|e| AlertError::StoreFailed(format!("redb open failed: {e}")))?;

        // Ensure the table exists.
        let txn = db
            .begin_write()
            .map_err(|e| AlertError::StoreFailed(format!("redb txn begin: {e}")))?;
        {
            let table = txn
                .open_table(ALERT_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb table create: {e}")))?;
            let _triage = txn
                .open_table(TRIAGE_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb table create: {e}")))?;
            let mut age = txn
                .open_table(AGE_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb table create: {e}")))?;
            // A store written before the age index existed gets it once here.
            if age
                .is_empty()
                .map_err(|e| AlertError::StoreFailed(format!("redb age len: {e}")))?
            {
                for entry in table
                    .iter()
                    .map_err(|e| AlertError::StoreFailed(format!("redb iter: {e}")))?
                {
                    let (k, v) =
                        entry.map_err(|e| AlertError::StoreFailed(format!("redb iter: {e}")))?;
                    let ts = serde_json::from_slice::<Alert>(v.value())
                        .map_or(0, |alert| alert.timestamp_ns);
                    age.insert((ts, k.value()), ())
                        .map_err(|e| AlertError::StoreFailed(format!("redb age insert: {e}")))?;
                }
            }
        }
        txn.commit()
            .map_err(|e| AlertError::StoreFailed(format!("redb commit: {e}")))?;

        Ok(Self {
            db,
            max_alerts,
            write_lock: Mutex::new(WriteState {
                last_durable: None,
                pending: false,
            }),
        })
    }

    /// Write out every alert committed since the disk last caught up.
    ///
    /// Cheap when nothing is pending: no transaction is opened.
    pub fn sync(&self) -> Result<(), AlertError> {
        let mut state = self
            .write_lock
            .lock()
            .map_err(|e| AlertError::StoreFailed(format!("lock poisoned: {e}")))?;
        if !state.pending {
            return Ok(());
        }
        let txn = self
            .db
            .begin_write()
            .map_err(|e| AlertError::StoreFailed(format!("redb sync txn: {e}")))?;
        txn.commit()
            .map_err(|e| AlertError::StoreFailed(format!("redb sync commit: {e}")))?;
        state.pending = false;
        state.last_durable = Some(Instant::now());
        Ok(())
    }

    /// Call [`Self::sync`] every [`ALERT_SYNC_INTERVAL`] on the runtime,
    /// until the last strong reference to the store is gone.
    pub fn spawn_periodic_sync(store: &std::sync::Arc<Self>) {
        let store = std::sync::Arc::downgrade(store);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(ALERT_SYNC_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(store) = store.upgrade() else { break };
                match tokio::task::spawn_blocking(move || store.sync()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "alert store sync failed"),
                    Err(_) => break,
                }
            }
        });
    }

    /// Evict the oldest alerts, a tenth under `max_alerts`, once the store
    /// exceeds it, inside the transaction that stored the newest one.
    ///
    /// The age index hands over the oldest keys in order, so the cost is the
    /// rows removed, never a pass over the store.
    fn evict_if_needed(&self, txn: &redb::WriteTransaction) -> Result<(), AlertError> {
        let mut table = txn
            .open_table(ALERT_TABLE)
            .map_err(|e| AlertError::StoreFailed(format!("redb evict table: {e}")))?;
        let count = usize::try_from(
            table
                .len()
                .map_err(|e| AlertError::StoreFailed(format!("redb evict len: {e}")))?,
        )
        .unwrap_or(usize::MAX);
        if count <= self.max_alerts {
            return Ok(());
        }
        let to_remove = count - self.max_alerts + self.max_alerts / EVICTION_SLACK_DIVISOR;

        let mut age = txn
            .open_table(AGE_TABLE)
            .map_err(|e| AlertError::StoreFailed(format!("redb evict age: {e}")))?;
        let mut oldest: Vec<(u64, String)> = Vec::with_capacity(to_remove);
        for entry in age
            .iter()
            .map_err(|e| AlertError::StoreFailed(format!("redb evict iter: {e}")))?
            .take(to_remove)
        {
            let (k, _) =
                entry.map_err(|e| AlertError::StoreFailed(format!("redb evict iter: {e}")))?;
            let (ts, id) = k.value();
            oldest.push((ts, id.to_string()));
        }
        // An evicted alert takes what people decided about it along.
        let mut triage = txn
            .open_table(TRIAGE_TABLE)
            .map_err(|e| AlertError::StoreFailed(format!("redb evict triage: {e}")))?;
        for (ts, id) in &oldest {
            age.remove((*ts, id.as_str()))
                .map_err(|e| AlertError::StoreFailed(format!("redb evict age: {e}")))?;
            table
                .remove(id.as_str())
                .map_err(|e| AlertError::StoreFailed(format!("redb evict alert: {e}")))?;
            triage
                .remove(id.as_str())
                .map_err(|e| AlertError::StoreFailed(format!("redb evict triage: {e}")))?;
        }
        Ok(())
    }
}

impl Drop for RedbAlertStore {
    /// A clean stop leaves every stored alert on disk.
    fn drop(&mut self) {
        if let Err(e) = self.sync() {
            tracing::warn!(error = %e, "alerts committed in the last second were not written out");
        }
    }
}

impl AlertStore for RedbAlertStore {
    fn store_alert(&self, alert: &Alert) -> Result<(), AlertError> {
        let mut state = self
            .write_lock
            .lock()
            .map_err(|e| AlertError::StoreFailed(format!("lock poisoned: {e}")))?;

        let value = serde_json::to_vec(alert)
            .map_err(|e| AlertError::StoreFailed(format!("serialize: {e}")))?;

        let mut txn = self
            .db
            .begin_write()
            .map_err(|e| AlertError::StoreFailed(format!("redb write txn: {e}")))?;
        let now = Instant::now();
        let durable = state
            .last_durable
            .is_none_or(|at| now.duration_since(at) >= ALERT_SYNC_INTERVAL);
        if !durable {
            txn.set_durability(Durability::None)
                .map_err(|e| AlertError::StoreFailed(format!("redb durability: {e}")))?;
        }
        {
            let mut table = txn
                .open_table(ALERT_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb write table: {e}")))?;
            let replaced = table
                .insert(alert.id.as_str(), value.as_slice())
                .map_err(|e| AlertError::StoreFailed(format!("redb insert: {e}")))?
                .and_then(|old| serde_json::from_slice::<Alert>(old.value()).ok());
            let mut age = txn
                .open_table(AGE_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb write age: {e}")))?;
            if let Some(old) = replaced {
                age.remove((old.timestamp_ns, alert.id.as_str()))
                    .map_err(|e| AlertError::StoreFailed(format!("redb age remove: {e}")))?;
            }
            age.insert((alert.timestamp_ns, alert.id.as_str()), ())
                .map_err(|e| AlertError::StoreFailed(format!("redb age insert: {e}")))?;
        }
        self.evict_if_needed(&txn)?;
        txn.commit()
            .map_err(|e| AlertError::StoreFailed(format!("redb write commit: {e}")))?;
        if durable {
            state.last_durable = Some(now);
            state.pending = false;
        } else {
            state.pending = true;
        }

        Ok(())
    }

    fn get_alert(&self, id: &str) -> Result<Option<Alert>, AlertError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| AlertError::QueryFailed(format!("redb read txn: {e}")))?;
        let table = txn
            .open_table(ALERT_TABLE)
            .map_err(|e| AlertError::QueryFailed(format!("redb read table: {e}")))?;

        let result = table
            .get(id)
            .map_err(|e| AlertError::QueryFailed(format!("redb get: {e}")))?;

        match result {
            Some(guard) => {
                let alert: Alert = serde_json::from_slice(guard.value())
                    .map_err(|e| AlertError::QueryFailed(format!("deserialize: {e}")))?;
                Ok(Some(alert))
            }
            None => Ok(None),
        }
    }

    fn mark_false_positive(&self, id: &str) -> Result<bool, AlertError> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|e| AlertError::StoreFailed(format!("lock poisoned: {e}")))?;

        // Read the existing alert.
        let txn = self
            .db
            .begin_read()
            .map_err(|e| AlertError::QueryFailed(format!("redb read txn: {e}")))?;
        let table = txn
            .open_table(ALERT_TABLE)
            .map_err(|e| AlertError::QueryFailed(format!("redb read table: {e}")))?;

        let existing = table
            .get(id)
            .map_err(|e| AlertError::QueryFailed(format!("redb get: {e}")))?;

        let mut alert: Alert = match existing {
            Some(guard) => serde_json::from_slice(guard.value())
                .map_err(|e| AlertError::QueryFailed(format!("deserialize: {e}")))?,
            None => return Ok(false),
        };
        drop(table);
        drop(txn);

        // Update and write back.
        alert.false_positive = true;
        let value = serde_json::to_vec(&alert)
            .map_err(|e| AlertError::StoreFailed(format!("serialize: {e}")))?;

        let wtxn = self
            .db
            .begin_write()
            .map_err(|e| AlertError::StoreFailed(format!("redb write txn: {e}")))?;
        {
            let mut table = wtxn
                .open_table(ALERT_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb write table: {e}")))?;
            table
                .insert(id, value.as_slice())
                .map_err(|e| AlertError::StoreFailed(format!("redb insert: {e}")))?;
        }
        wtxn.commit()
            .map_err(|e| AlertError::StoreFailed(format!("redb write commit: {e}")))?;

        Ok(true)
    }

    fn query_alerts(&self, query: &AlertQuery) -> Result<Vec<Alert>, AlertError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| AlertError::QueryFailed(format!("redb read txn: {e}")))?;
        let table = txn
            .open_table(ALERT_TABLE)
            .map_err(|e| AlertError::QueryFailed(format!("redb read table: {e}")))?;

        let mut alerts: Vec<Alert> = table
            .iter()
            .map_err(|e| AlertError::QueryFailed(format!("redb iter: {e}")))?
            .filter_map(Result::ok)
            .filter_map(|(_k, v)| serde_json::from_slice::<Alert>(v.value()).ok())
            .filter(|a| query.matches(a))
            .collect();

        // Sort newest first by timestamp.
        alerts.sort_by_key(|a| std::cmp::Reverse(a.timestamp_ns));

        // Apply offset/limit.
        let total = alerts.len();
        let start = query.offset.min(total);
        let end = start.saturating_add(query.limit).min(total);

        Ok(alerts.drain(start..end).collect())
    }

    fn alert_count(&self) -> Result<usize, AlertError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| AlertError::QueryFailed(format!("redb count txn: {e}")))?;
        let table = txn
            .open_table(ALERT_TABLE)
            .map_err(|e| AlertError::QueryFailed(format!("redb count table: {e}")))?;
        let count = table
            .len()
            .map_err(|e| AlertError::QueryFailed(format!("redb count: {e}")))?;
        #[allow(clippy::cast_possible_truncation)]
        Ok(count as usize)
    }
}

impl AlertTriageStore for RedbAlertStore {
    fn triage_all(&self) -> Result<HashMap<String, AlertTriage>, AlertError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| AlertError::QueryFailed(format!("redb read txn: {e}")))?;
        let table = txn
            .open_table(TRIAGE_TABLE)
            .map_err(|e| AlertError::QueryFailed(format!("redb read triage: {e}")))?;
        let held = table
            .iter()
            .map_err(|e| AlertError::QueryFailed(format!("redb iter: {e}")))?
            .filter_map(Result::ok)
            .filter_map(|(k, v)| {
                let triage: AlertTriage = serde_json::from_slice(v.value()).ok()?;
                Some((k.value().to_string(), triage))
            })
            .collect();
        Ok(held)
    }

    fn update_triage(
        &self,
        id: &str,
        change: &TriageChange,
        now_ns: u64,
    ) -> Result<Option<AlertTriage>, AlertError> {
        change.validate()?;
        let _lock = self
            .write_lock
            .lock()
            .map_err(|e| AlertError::StoreFailed(format!("lock poisoned: {e}")))?;

        let wtxn = self
            .db
            .begin_write()
            .map_err(|e| AlertError::StoreFailed(format!("redb write txn: {e}")))?;
        let updated = {
            let alerts = wtxn
                .open_table(ALERT_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb write table: {e}")))?;
            let exists = alerts
                .get(id)
                .map_err(|e| AlertError::QueryFailed(format!("redb get: {e}")))?
                .is_some();
            if !exists {
                return Ok(None);
            }
            let mut table = wtxn
                .open_table(TRIAGE_TABLE)
                .map_err(|e| AlertError::StoreFailed(format!("redb write triage: {e}")))?;
            let mut triage: AlertTriage = match table
                .get(id)
                .map_err(|e| AlertError::QueryFailed(format!("redb get: {e}")))?
            {
                Some(guard) => serde_json::from_slice(guard.value())
                    .map_err(|e| AlertError::QueryFailed(format!("deserialize: {e}")))?,
                None => AlertTriage::default(),
            };
            triage.apply(change, now_ns)?;
            let value = serde_json::to_vec(&triage)
                .map_err(|e| AlertError::StoreFailed(format!("serialize: {e}")))?;
            table
                .insert(id, value.as_slice())
                .map_err(|e| AlertError::StoreFailed(format!("redb insert: {e}")))?;
            triage
        };
        wtxn.commit()
            .map_err(|e| AlertError::StoreFailed(format!("redb write commit: {e}")))?;
        Ok(Some(updated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::common::entity::{DomainMode, RuleId, Severity};
    use tempfile::NamedTempFile;

    fn make_store(max: usize) -> (RedbAlertStore, NamedTempFile) {
        let tmp = NamedTempFile::new().unwrap();
        let store = RedbAlertStore::open_with_max(tmp.path(), max).unwrap();
        (store, tmp)
    }

    fn make_alert(id: &str, component: &str, severity: Severity, rule_id: &str, ts: u64) -> Alert {
        Alert {
            id: id.to_string(),
            timestamp_ns: ts,
            component: component.to_string(),
            severity,
            rule_id: RuleId(rule_id.to_string()),
            action: DomainMode::Alert,
            src_addr: [0xC0A8_0001, 0, 0, 0],
            dst_addr: [0x0A00_0001, 0, 0, 0],
            src_port: 12345,
            dst_port: 80,
            protocol: 6,
            is_ipv6: false,
            message: "test alert".to_string(),
            false_positive: false,
            src_domain: None,
            dst_domain: None,
            src_domain_score: None,
            dst_domain_score: None,
            src_geo: None,
            dst_geo: None,
            confidence: None,
            threat_type: None,
            data_type: None,
            pid: None,
            tgid: None,
            direction: None,
            matched_domain: None,
            attack_type: None,
            peak_pps: None,
            current_pps: None,
            mitigation_status: None,
            total_packets: None,
            mitre_attack: None,
            ja4_fingerprint: None,
            ml_anomaly_score: None,
            ml_top_feature: None,
            ml_engine: None,
            ai_provider: None,
            ai_sni: None,
            ai_bytes_sent: None,
            ai_exfil_type: None,
            tls_threat_category: None,
            tls_pqc_status: None,
            container: None,
            container_metadata: None,
            executable_path: None,
            executable_dev: None,
            executable_inode: None,
            executable_source: None,
            flow_source: None,
            workload: None,
        }
    }

    #[test]
    fn store_and_get_alert() {
        let (store, _tmp) = make_store(100);
        let alert = make_alert("a1", "ids", Severity::High, "ids-001", 1000);
        store.store_alert(&alert).unwrap();

        let result = store.get_alert("a1").unwrap();
        assert!(result.is_some());
        let a = result.unwrap();
        assert_eq!(a.id, "a1");
        assert_eq!(a.component, "ids");
        assert!(!a.false_positive);
    }

    #[test]
    fn get_nonexistent_returns_none() {
        let (store, _tmp) = make_store(100);
        assert!(store.get_alert("missing").unwrap().is_none());
    }

    #[test]
    fn mark_false_positive() {
        let (store, _tmp) = make_store(100);
        let alert = make_alert("a1", "ids", Severity::High, "ids-001", 1000);
        store.store_alert(&alert).unwrap();

        let marked = store.mark_false_positive("a1").unwrap();
        assert!(marked);

        let a = store.get_alert("a1").unwrap().unwrap();
        assert!(a.false_positive);
    }

    #[test]
    fn mark_false_positive_not_found() {
        let (store, _tmp) = make_store(100);
        let marked = store.mark_false_positive("missing").unwrap();
        assert!(!marked);
    }

    #[test]
    fn query_all() {
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        store
            .store_alert(&make_alert("a2", "dlp", Severity::Low, "dlp-001", 200))
            .unwrap();

        let q = AlertQuery {
            limit: 100,
            ..Default::default()
        };
        let results = store.query_alerts(&q).unwrap();
        assert_eq!(results.len(), 2);
        // Newest first
        assert_eq!(results[0].id, "a2");
        assert_eq!(results[1].id, "a1");
    }

    #[test]
    fn query_with_false_positive_filter() {
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        store
            .store_alert(&make_alert("a2", "ids", Severity::High, "ids-002", 200))
            .unwrap();
        store.mark_false_positive("a1").unwrap();

        let q = AlertQuery {
            false_positive: Some(true),
            limit: 100,
            ..Default::default()
        };
        let results = store.query_alerts(&q).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "a1");
    }

    #[test]
    fn query_with_component_filter() {
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        store
            .store_alert(&make_alert("a2", "dlp", Severity::Low, "dlp-001", 200))
            .unwrap();

        let q = AlertQuery {
            component: Some("dlp".to_string()),
            limit: 100,
            ..Default::default()
        };
        let results = store.query_alerts(&q).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].component, "dlp");
    }

    #[test]
    fn query_with_severity_filter() {
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::Low, "ids-001", 100))
            .unwrap();
        store
            .store_alert(&make_alert("a2", "ids", Severity::High, "ids-002", 200))
            .unwrap();
        store
            .store_alert(&make_alert("a3", "ids", Severity::Critical, "ids-003", 300))
            .unwrap();

        let q = AlertQuery {
            min_severity: Some(Severity::High),
            limit: 100,
            ..Default::default()
        };
        let results = store.query_alerts(&q).unwrap();
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn query_offset_and_limit() {
        let (store, _tmp) = make_store(100);
        for i in 1..=10 {
            store
                .store_alert(&make_alert(
                    &format!("a{i}"),
                    "ids",
                    Severity::High,
                    "ids-001",
                    i * 100,
                ))
                .unwrap();
        }

        let q = AlertQuery {
            limit: 3,
            offset: 2,
            ..Default::default()
        };
        let results = store.query_alerts(&q).unwrap();
        assert_eq!(results.len(), 3);
        // Newest first: a10(1000), a9(900), a8(800), a7(700)...
        // offset 2: skip a10, a9 → a8, a7, a6
        assert_eq!(results[0].timestamp_ns, 800);
    }

    #[test]
    fn eviction_enforces_max() {
        let (store, _tmp) = make_store(5);
        for i in 1..=10 {
            store
                .store_alert(&make_alert(
                    &format!("a{i}"),
                    "ids",
                    Severity::High,
                    "ids-001",
                    i * 100,
                ))
                .unwrap();
        }
        assert!(store.alert_count().unwrap() <= 5);
    }

    #[test]
    fn alert_count_accurate() {
        let (store, _tmp) = make_store(100);
        assert_eq!(store.alert_count().unwrap(), 0);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        assert_eq!(store.alert_count().unwrap(), 1);
        store
            .store_alert(&make_alert("a2", "ids", Severity::High, "ids-002", 200))
            .unwrap();
        assert_eq!(store.alert_count().unwrap(), 2);
    }

    #[test]
    fn count_follows_the_filter_and_not_the_page() {
        let (store, _tmp) = make_store(100);
        for i in 1..=3 {
            store
                .store_alert(&make_alert(
                    &format!("d{i}"),
                    "ddos",
                    Severity::Critical,
                    "ddos-1",
                    i * 100,
                ))
                .unwrap();
        }
        store
            .store_alert(&make_alert("i1", "ids", Severity::High, "ids-001", 400))
            .unwrap();

        let query = AlertQuery {
            component: Some("ddos".to_string()),
            limit: 1,
            ..AlertQuery::default()
        };
        assert_eq!(store.query_alerts(&query).unwrap().len(), 1);
        assert_eq!(store.count_alerts(&query).unwrap(), 3);
    }

    #[test]
    fn triage_is_kept_beside_the_alert_and_read_back() {
        use domain::alert::triage::{AlertNote, AlertStatus, AssigneeChange};
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        assert!(store.triage_all().unwrap().is_empty());

        let change = TriageChange {
            status: Some(AlertStatus::Acknowledged),
            assignee: AssigneeChange::Set("bob".to_string()),
            note: Some(AlertNote {
                author: "alice".to_string(),
                via: "dashboard".to_string(),
                at_ns: 0,
                text: "seen".to_string(),
            }),
        };
        let t = store.update_triage("a1", &change, 7).unwrap().unwrap();
        assert_eq!(t.status, AlertStatus::Acknowledged);

        let all = store.triage_all().unwrap();
        assert_eq!(all["a1"].assignee.as_deref(), Some("bob"));
        assert_eq!(all["a1"].notes[0].at_ns, 7);
        // The detection itself is untouched.
        assert!(!store.get_alert("a1").unwrap().unwrap().false_positive);
    }

    #[test]
    fn triage_refuses_an_unknown_alert_and_an_empty_change() {
        use domain::alert::triage::AlertStatus;
        let (store, _tmp) = make_store(100);
        let change = TriageChange {
            status: Some(AlertStatus::Resolved),
            ..TriageChange::default()
        };
        assert!(
            store
                .update_triage("missing", &change, 1)
                .unwrap()
                .is_none()
        );
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        assert!(
            store
                .update_triage("a1", &TriageChange::default(), 1)
                .is_err()
        );
        assert!(store.triage_all().unwrap().is_empty());
    }

    #[test]
    fn eviction_goes_a_tenth_under_the_bound_so_it_scans_once_per_tenth() {
        let (store, _tmp) = make_store(10);
        for i in 1..=11 {
            store
                .store_alert(&make_alert(
                    &format!("a{i}"),
                    "ids",
                    Severity::High,
                    "ids-001",
                    i * 100,
                ))
                .unwrap();
        }
        assert_eq!(store.alert_count().unwrap(), 9);
        assert!(store.get_alert("a1").unwrap().is_none());
        assert!(store.get_alert("a2").unwrap().is_none());
        assert!(store.get_alert("a11").unwrap().is_some());
    }

    #[test]
    fn a_store_written_before_the_age_index_gets_it_on_open_and_evicts_by_age() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("alerts.redb");
        {
            let db = super::super::create_database(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(ALERT_TABLE).unwrap();
                for (id, ts) in [("z-oldest", 100), ("a-newer", 300), ("m-middle", 200)] {
                    let value = serde_json::to_vec(&make_alert(id, "ids", Severity::High, "r", ts))
                        .unwrap();
                    table.insert(id, value.as_slice()).unwrap();
                }
            }
            txn.commit().unwrap();
        }
        let store = RedbAlertStore::open_with_max(&path, 3).unwrap();
        store
            .store_alert(&make_alert("b-newest", "ids", Severity::High, "r", 400))
            .unwrap();
        assert!(store.get_alert("z-oldest").unwrap().is_none());
        assert!(store.get_alert("m-middle").unwrap().is_some());
        assert!(store.get_alert("a-newer").unwrap().is_some());
        assert!(store.get_alert("b-newest").unwrap().is_some());
    }

    #[test]
    fn an_alert_stored_again_under_its_id_ages_from_its_new_timestamp() {
        let (store, _tmp) = make_store(2);
        store
            .store_alert(&make_alert("x", "ids", Severity::High, "r", 100))
            .unwrap();
        store
            .store_alert(&make_alert("y", "ids", Severity::High, "r", 200))
            .unwrap();
        store
            .store_alert(&make_alert("x", "ids", Severity::High, "r", 300))
            .unwrap();
        store
            .store_alert(&make_alert("w", "ids", Severity::High, "r", 400))
            .unwrap();
        assert!(store.get_alert("y").unwrap().is_none());
        assert!(store.get_alert("x").unwrap().is_some());
        assert!(store.get_alert("w").unwrap().is_some());
    }

    #[test]
    fn an_alert_inside_the_sync_window_is_readable_at_once_and_on_disk_after_a_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("alerts.redb");
        {
            let store = RedbAlertStore::open(&path).unwrap();
            for i in 1..=3 {
                store
                    .store_alert(&make_alert(
                        &format!("a{i}"),
                        "ids",
                        Severity::High,
                        "ids-001",
                        i * 100,
                    ))
                    .unwrap();
            }
            assert!(store.write_lock.lock().unwrap().pending);
            assert!(store.get_alert("a3").unwrap().is_some());
        }
        let store = RedbAlertStore::open(&path).unwrap();
        assert_eq!(store.alert_count().unwrap(), 3);
        assert!(!store.write_lock.lock().unwrap().pending);
    }

    #[test]
    fn sync_writes_out_what_is_pending_and_then_does_nothing() {
        let (store, _tmp) = make_store(100);
        store
            .store_alert(&make_alert("a1", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        store
            .store_alert(&make_alert("a2", "ids", Severity::High, "ids-001", 200))
            .unwrap();
        assert!(store.write_lock.lock().unwrap().pending);
        store.sync().unwrap();
        assert!(!store.write_lock.lock().unwrap().pending);
        store.sync().unwrap();
    }

    #[test]
    fn eviction_takes_the_triage_along() {
        use domain::alert::triage::AlertStatus;
        let (store, _tmp) = make_store(1);
        store
            .store_alert(&make_alert("old", "ids", Severity::High, "ids-001", 100))
            .unwrap();
        let change = TriageChange {
            status: Some(AlertStatus::Resolved),
            ..TriageChange::default()
        };
        store.update_triage("old", &change, 1).unwrap();
        store
            .store_alert(&make_alert("new", "ids", Severity::High, "ids-001", 200))
            .unwrap();
        assert!(store.get_alert("old").unwrap().is_none());
        assert!(store.triage_all().unwrap().is_empty());
    }
}
