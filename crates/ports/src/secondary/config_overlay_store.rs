use domain::common::error::DomainError;
use domain::overlay::{OverlayEntry, OverlaySection};

/// Secondary port for the writes the control API makes to the
/// configuration, kept so a reload and a restart compose them over the file.
///
/// One entry per section and id: writing an entry that exists replaces it.
/// The store is the only record of these writes, so unlike the caches the
/// agent rebuilds from the file, losing it loses what operators wrote.
pub trait ConfigOverlayStore: Send + Sync {
    /// Write down an entry, replacing the one with the same section and id.
    fn put(&self, entry: &OverlayEntry) -> Result<(), DomainError>;

    /// Forget one entry. Answers whether there was one.
    fn remove(&self, section: OverlaySection, id: &str) -> Result<bool, DomainError>;

    /// Forget every entry of one section. Answers how many there were.
    fn clear_section(&self, section: OverlaySection) -> Result<usize, DomainError>;

    /// Forget every entry. Answers how many there were.
    fn clear_all(&self) -> Result<usize, DomainError>;

    /// Every entry, oldest write first.
    fn load_all(&self) -> Result<Vec<OverlayEntry>, DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::overlay::OverlayChange;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct InMemoryOverlay {
        entries: Mutex<BTreeMap<String, OverlayEntry>>,
    }

    impl ConfigOverlayStore for InMemoryOverlay {
        fn put(&self, entry: &OverlayEntry) -> Result<(), DomainError> {
            entry.validate()?;
            self.entries
                .lock()
                .unwrap()
                .insert(entry.store_key(), entry.clone());
            Ok(())
        }

        fn remove(&self, section: OverlaySection, id: &str) -> Result<bool, DomainError> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .remove(&domain::overlay::store_key(section, id))
                .is_some())
        }

        fn clear_section(&self, section: OverlaySection) -> Result<usize, DomainError> {
            let mut entries = self.entries.lock().unwrap();
            let before = entries.len();
            entries.retain(|_, e| e.section != section);
            Ok(before - entries.len())
        }

        fn clear_all(&self) -> Result<usize, DomainError> {
            let mut entries = self.entries.lock().unwrap();
            let n = entries.len();
            entries.clear();
            Ok(n)
        }

        fn load_all(&self) -> Result<Vec<OverlayEntry>, DomainError> {
            let mut all: Vec<_> = self.entries.lock().unwrap().values().cloned().collect();
            all.sort_by_key(|e| e.written_at_ns);
            Ok(all)
        }
    }

    fn entry(section: OverlaySection, id: &str, at: u64) -> OverlayEntry {
        OverlayEntry {
            section,
            id: id.to_string(),
            change: OverlayChange::Remove,
            written_at_ns: at,
            author: None,
            tenant: None,
        }
    }

    #[test]
    fn the_port_is_object_safe_and_keyed_by_section_and_id() {
        let store: Box<dyn ConfigOverlayStore> = Box::new(InMemoryOverlay::default());
        store
            .put(&entry(OverlaySection::QosPipes, "p1", 2))
            .unwrap();
        store
            .put(&entry(OverlaySection::QosQueues, "p1", 1))
            .unwrap();
        store
            .put(&entry(OverlaySection::QosPipes, "p1", 3))
            .unwrap();
        let all = store.load_all().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].section, OverlaySection::QosQueues);
        assert!(store.remove(OverlaySection::QosPipes, "p1").unwrap());
        assert!(!store.remove(OverlaySection::QosPipes, "p1").unwrap());
        assert_eq!(store.clear_section(OverlaySection::QosQueues).unwrap(), 1);
        assert_eq!(store.clear_all().unwrap(), 0);
    }
}
