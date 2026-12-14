use std::path::Path;
use std::sync::Mutex;

use domain::common::error::DomainError;
use domain::overlay::{OVERLAY_ENTRIES_MAX, OverlayEntry, OverlaySection, store_key};
use ports::secondary::config_overlay_store::ConfigOverlayStore;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

/// One row per section and id, the key `<section>/<id>`, the value the
/// entry as JSON. The table name carries its version: a later shape gets a
/// new table and a migration, never a silent reinterpretation.
const OVERLAY_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("config_overlay_v1");

/// redb-backed record of what the control API wrote to the configuration.
pub struct RedbConfigOverlayStore {
    db: Database,
    write_lock: Mutex<()>,
}

impl RedbConfigOverlayStore {
    /// Open or create the store.
    ///
    /// # Errors
    ///
    /// Returns the redb error when the file cannot be created or the table
    /// cannot be opened.
    pub fn open(path: &Path) -> Result<Self, redb::Error> {
        let db = super::create_database(path)?;
        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(OVERLAY_TABLE)?;
        }
        txn.commit()?;
        Ok(Self {
            db,
            write_lock: Mutex::new(()),
        })
    }

    fn remove_where(&self, keep: impl Fn(&OverlayEntry) -> bool) -> Result<usize, DomainError> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|e| storage_error("lock", &e))?;
        let doomed: Vec<String> = self
            .read_all()?
            .into_iter()
            .filter(|e| !keep(e))
            .map(|e| e.store_key())
            .collect();
        let txn = self
            .db
            .begin_write()
            .map_err(|e| storage_error("write transaction", &e))?;
        {
            let mut table = txn
                .open_table(OVERLAY_TABLE)
                .map_err(|e| storage_error("table open", &e))?;
            for key in &doomed {
                table
                    .remove(key.as_str())
                    .map_err(|e| storage_error("remove", &e))?;
            }
        }
        txn.commit().map_err(|e| storage_error("commit", &e))?;
        Ok(doomed.len())
    }

    fn read_all(&self) -> Result<Vec<OverlayEntry>, DomainError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| storage_error("read transaction", &e))?;
        let table = txn
            .open_table(OVERLAY_TABLE)
            .map_err(|e| storage_error("table open", &e))?;
        let mut entries = Vec::new();
        for row in table.iter().map_err(|e| storage_error("iteration", &e))? {
            let (key, value) = row.map_err(|e| storage_error("read", &e))?;
            match serde_json::from_slice::<OverlayEntry>(value.value()) {
                Ok(entry) => entries.push(entry),
                Err(e) => {
                    // Kept on disk and named, never dropped: it is an
                    // operator's write, and a later build may read it.
                    tracing::warn!(key = key.value(), error = %e, "unreadable overlay entry skipped");
                }
            }
        }
        entries.sort_by_key(|e| e.written_at_ns);
        Ok(entries)
    }
}

fn storage_error(what: &str, e: &dyn std::fmt::Display) -> DomainError {
    DomainError::EngineError(format!("configuration overlay {what} failed: {e}"))
}

impl ConfigOverlayStore for RedbConfigOverlayStore {
    fn put(&self, entry: &OverlayEntry) -> Result<(), DomainError> {
        entry.validate()?;
        let _lock = self
            .write_lock
            .lock()
            .map_err(|e| storage_error("lock", &e))?;
        let encoded = serde_json::to_vec(entry).map_err(|e| storage_error("serialisation", &e))?;
        let key = entry.store_key();
        let txn = self
            .db
            .begin_write()
            .map_err(|e| storage_error("write transaction", &e))?;
        {
            let mut table = txn
                .open_table(OVERLAY_TABLE)
                .map_err(|e| storage_error("table open", &e))?;
            let exists = table
                .get(key.as_str())
                .map_err(|e| storage_error("read", &e))?
                .is_some();
            let held = table.len().map_err(|e| storage_error("count", &e))?;
            if !exists && usize::try_from(held).unwrap_or(usize::MAX) >= OVERLAY_ENTRIES_MAX {
                return Err(DomainError::InvalidConfig(format!(
                    "the configuration overlay holds {OVERLAY_ENTRIES_MAX} entries; \
                     drop some or move them into the configuration file"
                )));
            }
            table
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|e| storage_error("insert", &e))?;
        }
        txn.commit().map_err(|e| storage_error("commit", &e))
    }

    fn remove(&self, section: OverlaySection, id: &str) -> Result<bool, DomainError> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|e| storage_error("lock", &e))?;
        let key = store_key(section, id);
        let txn = self
            .db
            .begin_write()
            .map_err(|e| storage_error("write transaction", &e))?;
        let found = {
            let mut table = txn
                .open_table(OVERLAY_TABLE)
                .map_err(|e| storage_error("table open", &e))?;
            table
                .remove(key.as_str())
                .map_err(|e| storage_error("remove", &e))?
                .is_some()
        };
        txn.commit().map_err(|e| storage_error("commit", &e))?;
        Ok(found)
    }

    fn clear_section(&self, section: OverlaySection) -> Result<usize, DomainError> {
        self.remove_where(|e| e.section != section)
    }

    fn clear_all(&self) -> Result<usize, DomainError> {
        self.remove_where(|_| false)
    }

    fn load_all(&self) -> Result<Vec<OverlayEntry>, DomainError> {
        self.read_all()
    }
}

#[cfg(test)]
mod tests {
    use domain::overlay::OverlayChange;

    use super::*;

    fn put(section: OverlaySection, id: &str, at: u64) -> OverlayEntry {
        OverlayEntry {
            section,
            id: id.to_string(),
            change: OverlayChange::Put {
                entry: format!("{{\"id\":\"{id}\"}}"),
            },
            written_at_ns: at,
            author: Some("admin".to_string()),
            tenant: None,
        }
    }

    fn open(dir: &tempfile::TempDir) -> RedbConfigOverlayStore {
        RedbConfigOverlayStore::open(&dir.path().join("config_overlay.redb")).expect("open")
    }

    #[test]
    fn entries_come_back_oldest_first_with_their_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&dir);
        store
            .put(&put(OverlaySection::L7Rules, "b", 20))
            .expect("put");
        store
            .put(&put(OverlaySection::L7Rules, "a", 10))
            .expect("put");
        let mut removal = put(OverlaySection::QosPipes, "p", 30);
        removal.change = OverlayChange::Remove;
        store.put(&removal).expect("put");

        let all = store.load_all().expect("load");
        let ids: Vec<_> = all.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "p"]);
        assert_eq!(all[2].change, OverlayChange::Remove);
        assert_eq!(all[0].author.as_deref(), Some("admin"));
    }

    #[test]
    fn the_same_section_and_id_is_one_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&dir);
        store
            .put(&put(OverlaySection::Zones, "dmz", 1))
            .expect("put");
        store
            .put(&put(OverlaySection::Zones, "dmz", 2))
            .expect("put");
        store
            .put(&put(OverlaySection::RateLimitRules, "dmz", 3))
            .expect("put");
        assert_eq!(store.load_all().expect("load").len(), 2);
    }

    #[test]
    fn drops_by_entry_section_and_all() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&dir);
        store
            .put(&put(OverlaySection::QosPipes, "p1", 1))
            .expect("put");
        store
            .put(&put(OverlaySection::QosPipes, "p2", 2))
            .expect("put");
        store
            .put(&put(OverlaySection::QosQueues, "q1", 3))
            .expect("put");
        store
            .put(&put(OverlaySection::DdosPolicies, "d1", 4))
            .expect("put");

        assert!(
            store
                .remove(OverlaySection::QosPipes, "p1")
                .expect("remove")
        );
        assert!(
            !store
                .remove(OverlaySection::QosPipes, "p1")
                .expect("remove")
        );
        assert_eq!(
            store
                .clear_section(OverlaySection::QosQueues)
                .expect("clear section"),
            1
        );
        assert_eq!(store.clear_all().expect("clear all"), 2);
        assert!(store.load_all().expect("load").is_empty());
    }

    #[test]
    fn an_invalid_entry_is_refused_before_it_is_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&dir);
        assert!(store.put(&put(OverlaySection::L7Rules, "", 1)).is_err());
        assert!(store.load_all().expect("load").is_empty());
    }

    #[test]
    fn what_a_previous_run_wrote_is_read_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let store = open(&dir);
            store
                .put(&put(OverlaySection::RoutingGateways, "3", 1))
                .expect("put");
        }
        let reopened = open(&dir);
        let all = reopened.load_all().expect("load");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].section, OverlaySection::RoutingGateways);
    }
}
