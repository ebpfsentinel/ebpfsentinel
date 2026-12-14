use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::ebpf::feature_gates::{self, Feature};
use crate::ebpf::map_store::MapStore;
use crate::ebpf::ringbuf_observer::boottime_now_ns;
use aya::maps::MapData;
use aya::maps::lpm_trie::{Key, LpmTrie};
use domain::common::error::DomainError;
use ebpf_common::firewall::{FirewallLpmEntryV4, FirewallLpmEntryV6, LPM_NO_DEADLINE, LpmValue};
use ports::secondary::lpm_coordinator_port::LpmCoordinatorPort;
use tracing::info;

/// Direction of an LPM entry (source vs destination).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Src,
    Dst,
}

/// A tracked LPM entry with its provenance metadata.
///
/// `expires_at_ns` is the boot-time instant the datapath stops honouring the
/// entry, [`LPM_NO_DEADLINE`] for one that holds until removed. It is kept
/// here, absolute, so writing the entry again never extends it.
#[derive(Debug, Clone)]
enum TrackedEntry {
    V4 {
        prefix_len: u32,
        addr: [u8; 4],
        action: u8,
        direction: Direction,
        expires_at_ns: u64,
    },
    V6 {
        prefix_len: u32,
        addr: [u8; 16],
        action: u8,
        direction: Direction,
        expires_at_ns: u64,
    },
}

/// Internal state protected by a mutex.
struct Inner {
    lpm_src_v4: LpmTrie<MapData, [u8; 4], LpmValue>,
    lpm_dst_v4: LpmTrie<MapData, [u8; 4], LpmValue>,
    lpm_src_v6: LpmTrie<MapData, [u8; 16], LpmValue>,
    lpm_dst_v6: LpmTrie<MapData, [u8; 16], LpmValue>,
    /// Entries tracked by source tag.
    entries_by_source: HashMap<String, Vec<TrackedEntry>>,
}

/// Coordinated multi-source manager for the 4 firewall LPM Trie maps.
///
/// Tracks the provenance (source tag) of every entry so that reloading
/// one source does not erase entries belonging to another.
///
/// All public methods take `&self` and use an internal `Mutex` for the
/// tracking state. The underlying `LpmTrie` operations are individually
/// thread-safe (kernel BPF map locking).
pub struct LpmCoordinator {
    inner: Mutex<Inner>,
}

impl LpmCoordinator {
    /// Create a new `LpmCoordinator` by taking ownership of the 4 LPM Trie
    /// maps from the loaded xdp-firewall eBPF program.
    ///
    /// Must be created **before** `FirewallMapManager` since `take_map()` is
    /// destructive.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let lpm_src_v4 = LpmTrie::try_from(
            ebpf.take_map("FW_LPM_SRC_V4")
                .ok_or_else(|| anyhow::anyhow!("map 'FW_LPM_SRC_V4' not found"))?,
        )?;
        let lpm_dst_v4 = LpmTrie::try_from(
            ebpf.take_map("FW_LPM_DST_V4")
                .ok_or_else(|| anyhow::anyhow!("map 'FW_LPM_DST_V4' not found"))?,
        )?;
        let lpm_src_v6 = LpmTrie::try_from(
            ebpf.take_map("FW_LPM_SRC_V6")
                .ok_or_else(|| anyhow::anyhow!("map 'FW_LPM_SRC_V6' not found"))?,
        )?;
        let lpm_dst_v6 = LpmTrie::try_from(
            ebpf.take_map("FW_LPM_DST_V6")
                .ok_or_else(|| anyhow::anyhow!("map 'FW_LPM_DST_V6' not found"))?,
        )?;

        // The four tries were just created by this load, so nothing is in them
        // and the datapath can reach the same verdict without reading them.
        feature_gates::publish(Feature::LpmV4, true);
        feature_gates::publish(Feature::LpmV6, true);

        info!("LPM Coordinator acquired 4 LPM Trie maps from xdp-firewall");
        Ok(Self {
            inner: Mutex::new(Inner {
                lpm_src_v4,
                lpm_dst_v4,
                lpm_src_v6,
                lpm_dst_v6,
                entries_by_source: HashMap::new(),
            }),
        })
    }

    /// Add entries for `source`, each honoured by the datapath until
    /// `expires_at_ns`.
    fn insert_tracked(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
        expires_at_ns: u64,
    ) -> Result<(), DomainError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| DomainError::EngineError(format!("LPM coordinator lock poisoned: {e}")))?;

        open_lookups();

        let added: Vec<TrackedEntry> = src_v4
            .iter()
            .map(|e| TrackedEntry::v4_until(e, Direction::Src, expires_at_ns))
            .chain(
                src_v6
                    .iter()
                    .map(|e| TrackedEntry::v6_until(e, Direction::Src, expires_at_ns)),
            )
            .collect();
        // Only what the trie took is put on the source's books, so a refused
        // entry is never released later as if it had been written.
        let mut first_error = None;
        for entry in added {
            match write(&mut inner, &entry) {
                Ok(()) => inner
                    .entries_by_source
                    .entry(source.to_string())
                    .or_default()
                    .push(entry),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }

        republish(&inner);
        if let Some(e) = first_error {
            return Err(e);
        }

        info!(
            source,
            src_v4 = src_v4.len(),
            src_v6 = src_v6.len(),
            timed = expires_at_ns != LPM_NO_DEADLINE,
            "LPM coordinator inserted entries for source"
        );
        Ok(())
    }
}

impl TrackedEntry {
    fn v4(entry: &FirewallLpmEntryV4, direction: Direction) -> Self {
        Self::v4_until(entry, direction, LPM_NO_DEADLINE)
    }

    fn v6(entry: &FirewallLpmEntryV6, direction: Direction) -> Self {
        Self::v6_until(entry, direction, LPM_NO_DEADLINE)
    }

    fn v4_until(entry: &FirewallLpmEntryV4, direction: Direction, expires_at_ns: u64) -> Self {
        Self::V4 {
            prefix_len: entry.prefix_len,
            addr: entry.addr,
            action: entry.action,
            direction,
            expires_at_ns,
        }
    }

    fn v6_until(entry: &FirewallLpmEntryV6, direction: Direction, expires_at_ns: u64) -> Self {
        Self::V6 {
            prefix_len: entry.prefix_len,
            addr: entry.addr,
            action: entry.action,
            direction,
            expires_at_ns,
        }
    }

    fn expires_at_ns(&self) -> u64 {
        match self {
            Self::V4 { expires_at_ns, .. } | Self::V6 { expires_at_ns, .. } => *expires_at_ns,
        }
    }

    /// Whether both name the same key of the same trie, whatever the verdict.
    fn same_slot(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    prefix_len: p1,
                    addr: a1,
                    direction: d1,
                    ..
                },
                Self::V4 {
                    prefix_len: p2,
                    addr: a2,
                    direction: d2,
                    ..
                },
            ) => p1 == p2 && a1 == a2 && d1 == d2,
            (
                Self::V6 {
                    prefix_len: p1,
                    addr: a1,
                    direction: d1,
                    ..
                },
                Self::V6 {
                    prefix_len: p2,
                    addr: a2,
                    direction: d2,
                    ..
                },
            ) => p1 == p2 && a1 == a2 && d1 == d2,
            _ => false,
        }
    }
}

impl LpmCoordinatorPort for LpmCoordinator {
    fn replace_source_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        dst_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
        dst_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| DomainError::EngineError(format!("LPM coordinator lock poisoned: {e}")))?;

        open_lookups();

        // The new entries go in before the old ones come out, so a prefix
        // present in both is never absent from the trie in between.
        let tracked: Vec<TrackedEntry> = src_v4
            .iter()
            .map(|e| TrackedEntry::v4(e, Direction::Src))
            .chain(dst_v4.iter().map(|e| TrackedEntry::v4(e, Direction::Dst)))
            .chain(src_v6.iter().map(|e| TrackedEntry::v6(e, Direction::Src)))
            .chain(dst_v6.iter().map(|e| TrackedEntry::v6(e, Direction::Dst)))
            .collect();
        let mut first_error = None;
        for entry in &tracked {
            if let Err(e) = write(&mut inner, entry) {
                first_error.get_or_insert(e);
            }
        }
        let old = inner
            .entries_by_source
            .insert(source.to_string(), tracked)
            .unwrap_or_default();
        for entry in old {
            let kept = inner
                .entries_by_source
                .get(source)
                .is_some_and(|new| new.iter().any(|n| n.same_slot(&entry)));
            if !kept {
                release(&mut inner, &entry);
            }
        }
        republish(&inner);
        if let Some(e) = first_error {
            return Err(e);
        }

        info!(
            source,
            src_v4 = src_v4.len(),
            dst_v4 = dst_v4.len(),
            src_v6 = src_v6.len(),
            dst_v6 = dst_v6.len(),
            "LPM coordinator replaced entries for source"
        );
        Ok(())
    }

    fn insert_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError> {
        self.insert_tracked(source, src_v4, src_v6, LPM_NO_DEADLINE)
    }

    fn insert_entries_until(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
        ttl: Duration,
    ) -> Result<(), DomainError> {
        self.insert_tracked(
            source,
            src_v4,
            src_v6,
            deadline_after(boottime_now_ns(), ttl),
        )
    }

    fn remove_entries(
        &self,
        source: &str,
        src_v4: &[FirewallLpmEntryV4],
        src_v6: &[FirewallLpmEntryV6],
    ) -> Result<(), DomainError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| DomainError::EngineError(format!("LPM coordinator lock poisoned: {e}")))?;

        // Out of this source's books first, so a prefix another source still
        // holds is written back with that source's verdict.
        if let Some(tracked) = inner.entries_by_source.get_mut(source) {
            tracked.retain(|t| {
                !matches_any_v4(t, src_v4, Direction::Src)
                    && !matches_any_v6(t, src_v6, Direction::Src)
            });
        }
        let gone: Vec<TrackedEntry> = src_v4
            .iter()
            .map(|e| TrackedEntry::v4(e, Direction::Src))
            .chain(src_v6.iter().map(|e| TrackedEntry::v6(e, Direction::Src)))
            .collect();
        for entry in &gone {
            release(&mut inner, entry);
        }

        republish(&inner);

        info!(
            source,
            src_v4 = src_v4.len(),
            src_v6 = src_v6.len(),
            "LPM coordinator removed specific entries for source"
        );
        Ok(())
    }

    fn remove_all_for_source(&self, source: &str) -> Result<(), DomainError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| DomainError::EngineError(format!("LPM coordinator lock poisoned: {e}")))?;

        remove_source_entries_inner(&mut inner, source);
        republish(&inner);

        info!(source, "LPM coordinator removed all entries for source");
        Ok(())
    }
}

/// Tell the datapath both families are worth looking up.
///
/// Called before a mutation rather than after it, so a write that fails
/// half-way leaves the datapath reading tries it did not have to read, which
/// is slower and never wrong.
fn open_lookups() {
    feature_gates::publish(Feature::LpmV4, false);
    feature_gates::publish(Feature::LpmV6, false);
}

/// Recompute, from what every source is tracking, whether either family holds
/// a prefix, and tell the datapath.
fn republish(inner: &Inner) {
    let mut v4 = false;
    let mut v6 = false;
    for entries in inner.entries_by_source.values() {
        for entry in entries {
            match entry {
                TrackedEntry::V4 { .. } => v4 = true,
                TrackedEntry::V6 { .. } => v6 = true,
            }
        }
    }
    feature_gates::publish(Feature::LpmV4, !v4);
    feature_gates::publish(Feature::LpmV6, !v6);
}

/// Remove all tracked entries for a source from the kernel maps.
fn remove_source_entries_inner(inner: &mut Inner, source: &str) {
    if let Some(entries) = inner.entries_by_source.remove(source) {
        for entry in &entries {
            release(inner, entry);
        }
    }
}

/// Take a prefix no longer held by the source that let it go out of its
/// trie, unless another source still holds the same prefix in the same
/// direction: that source's verdict is written back instead, so one source
/// letting go never lifts another's block.
fn release(inner: &mut Inner, entry: &TrackedEntry) {
    let holder = inner
        .entries_by_source
        .values()
        .flatten()
        .find(|t| t.same_slot(entry))
        .cloned();
    if let Some(holder) = holder {
        if let Err(e) = write(inner, &holder) {
            tracing::warn!("LPM coordinator could not restore a shared prefix: {e}");
        }
        return;
    }
    match entry {
        TrackedEntry::V4 {
            prefix_len,
            addr,
            direction,
            ..
        } => {
            let key = Key::new(*prefix_len, *addr);
            let map = match direction {
                Direction::Src => &mut inner.lpm_src_v4,
                Direction::Dst => &mut inner.lpm_dst_v4,
            };
            let _ = map.remove(&key);
        }
        TrackedEntry::V6 {
            prefix_len,
            addr,
            direction,
            ..
        } => {
            let key = Key::new(*prefix_len, *addr);
            let map = match direction {
                Direction::Src => &mut inner.lpm_src_v6,
                Direction::Dst => &mut inner.lpm_dst_v6,
            };
            let _ = map.remove(&key);
        }
    }
}

/// Put one tracked entry in its trie.
///
/// The deadline written is the latest any source holding the same prefix
/// asked for, so a timed block never takes away, when it ends in the kernel,
/// a block another source holds for longer or for good.
fn write(inner: &mut Inner, entry: &TrackedEntry) -> Result<(), DomainError> {
    let expires_at_ns = latest_deadline(
        std::iter::once(entry.expires_at_ns()).chain(
            inner
                .entries_by_source
                .values()
                .flatten()
                .filter(|t| t.same_slot(entry))
                .map(TrackedEntry::expires_at_ns),
        ),
    );
    match *entry {
        TrackedEntry::V4 {
            prefix_len,
            addr,
            action,
            direction,
            ..
        } => {
            let key = Key::new(prefix_len, addr);
            let value = lpm_value(action, prefix_len, expires_at_ns);
            let (map, label) = match direction {
                Direction::Src => (&mut inner.lpm_src_v4, "LPM src V4"),
                Direction::Dst => (&mut inner.lpm_dst_v4, "LPM dst V4"),
            };
            map.insert(&key, &value, 0)
                .map_err(|e| DomainError::EngineError(format!("{label} insert failed: {e}")))
        }
        TrackedEntry::V6 {
            prefix_len,
            addr,
            action,
            direction,
            ..
        } => {
            let key = Key::new(prefix_len, addr);
            let value = lpm_value(action, prefix_len, expires_at_ns);
            let (map, label) = match direction {
                Direction::Src => (&mut inner.lpm_src_v6, "LPM src V6"),
                Direction::Dst => (&mut inner.lpm_dst_v6, "LPM dst V6"),
            };
            map.insert(&key, &value, 0)
                .map_err(|e| DomainError::EngineError(format!("{label} insert failed: {e}")))
        }
    }
}

/// The value a trie holds for one prefix.
fn lpm_value(action: u8, prefix_len: u32, expires_at_ns: u64) -> LpmValue {
    LpmValue::new(
        action,
        u8::try_from(prefix_len).unwrap_or(u8::MAX),
        expires_at_ns,
    )
}

/// The latest of several deadlines, where [`LPM_NO_DEADLINE`] (holds until
/// removed) is later than any instant.
fn latest_deadline(deadlines: impl Iterator<Item = u64>) -> u64 {
    let mut latest = None;
    for deadline in deadlines {
        if deadline == LPM_NO_DEADLINE {
            return LPM_NO_DEADLINE;
        }
        latest = Some(latest.map_or(deadline, |l: u64| l.max(deadline)));
    }
    latest.unwrap_or(LPM_NO_DEADLINE)
}

/// The boot-time instant `ttl` after `now_ns`. A clock that could not be read
/// (`now_ns` of zero) gives no deadline at all, the userspace sweep still
/// lifting the entry, rather than one already past that would end the block
/// at once.
fn deadline_after(now_ns: u64, ttl: Duration) -> u64 {
    if now_ns == 0 {
        return LPM_NO_DEADLINE;
    }
    let ttl_ns = u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX);
    now_ns.saturating_add(ttl_ns)
}

/// Check if a tracked entry matches any of the given V4 entries in the specified direction.
fn matches_any_v4(tracked: &TrackedEntry, entries: &[FirewallLpmEntryV4], dir: Direction) -> bool {
    match tracked {
        TrackedEntry::V4 {
            prefix_len,
            addr,
            direction,
            ..
        } if *direction == dir => entries
            .iter()
            .any(|e| e.prefix_len == *prefix_len && e.addr == *addr),
        _ => false,
    }
}

/// Check if a tracked entry matches any of the given V6 entries in the specified direction.
fn matches_any_v6(tracked: &TrackedEntry, entries: &[FirewallLpmEntryV6], dir: Direction) -> bool {
    match tracked {
        TrackedEntry::V6 {
            prefix_len,
            addr,
            direction,
            ..
        } if *direction == dir => entries
            .iter()
            .any(|e| e.prefix_len == *prefix_len && e.addr == *addr),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timed_entry_ends_its_ttl_after_now() {
        assert_eq!(deadline_after(1_000, Duration::from_secs(2)), 2_000_001_000);
    }

    #[test]
    fn an_unreadable_clock_gives_no_deadline_rather_than_a_past_one() {
        assert_eq!(deadline_after(0, Duration::from_secs(60)), LPM_NO_DEADLINE);
    }

    #[test]
    fn a_deadline_beyond_the_clock_saturates() {
        assert_eq!(deadline_after(5, Duration::MAX), u64::MAX);
    }

    #[test]
    fn the_latest_deadline_wins_and_none_beats_any() {
        assert_eq!(latest_deadline([10, 30, 20].into_iter()), 30);
        assert_eq!(
            latest_deadline([10, LPM_NO_DEADLINE, 20].into_iter()),
            LPM_NO_DEADLINE
        );
        assert_eq!(latest_deadline(std::iter::empty()), LPM_NO_DEADLINE);
    }

    #[test]
    fn the_value_carries_the_key_prefix_and_the_deadline() {
        let value = lpm_value(1, 32, 99);
        assert_eq!(value.action, 1);
        assert_eq!(value.prefix_len, 32);
        assert_eq!(value.expires_at_ns(), 99);
        assert_eq!(lpm_value(1, 128, 0).prefix_len, 128);
    }

    #[test]
    fn a_tracked_entry_keeps_its_deadline_and_the_plain_one_has_none() {
        let entry = FirewallLpmEntryV4 {
            prefix_len: 32,
            addr: [192, 0, 2, 7],
            action: 1,
        };
        let timed = TrackedEntry::v4_until(&entry, Direction::Src, 42);
        assert_eq!(timed.expires_at_ns(), 42);
        assert_eq!(
            TrackedEntry::v4(&entry, Direction::Src).expires_at_ns(),
            LPM_NO_DEADLINE
        );
        assert!(timed.same_slot(&TrackedEntry::v4(&entry, Direction::Src)));
    }
}
