#![allow(unsafe_code)] // mmap(2) of the firewall's port table.

//! The firewall's port table, written through a memory mapping.
//!
//! `FW_PORT_TABLE` holds one 4-byte value per address family, bank, protocol
//! and destination port ([`port_table_index`]): 524 288 slots. The kernel
//! lays an array's elements out 8 bytes apart, so the mapping is 4 MiB and the
//! value of slot `i` sits at byte `8 * i`, followed by 4 bytes nobody reads. Written
//! one `bpf(2)` call at a time, clearing a bank would cost 131 072 calls;
//! mapped, it is a store per slot, so a reload clears the bank it is about to
//! write and the bank it just retired whole, and a slot left by an earlier run
//! of the agent on a reused pin is cleared with them rather than tracked.
//!
//! A slot is one aligned `u32` stored atomically, so the datapath reads either
//! the old entry or the new one, never half of each. The bank a reload writes
//! is not read until the generation word flips, and that flip is a `bpf(2)`
//! call made after the stores, which orders them before it.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};

use aya::maps::{Map, MapData};
use ebpf_common::firewall::{
    FIREWALL_RULE_BANKS, FwHashValue, PORT_TABLE_BANK_SLOTS, PORT_TABLE_ENTRIES,
    port_table_bank_start,
};

/// Slots of one bank of one family.
const BANK_SLOTS: usize = PORT_TABLE_BANK_SLOTS as usize;

/// The mapped port table.
pub struct PortTable {
    /// Keeps the map alive for as long as the mapping is.
    _map: MapData,
    base: NonNull<AtomicU32>,
}

// SAFETY: the mapping is shared memory addressed only through `AtomicU32`,
// which is `Sync`; the pointer is never handed out.
unsafe impl Send for PortTable {}
// SAFETY: as above, every access is an atomic operation.
unsafe impl Sync for PortTable {}

/// Bytes between two elements of an array map: the value size rounded up to
/// 8, which the kernel does for every array, mapped or not.
const STRIDE: usize = 8;

/// `u32` words between two elements.
const WORDS_PER_SLOT: usize = STRIDE / size_of::<u32>();

/// The bytes the mapping covers.
const LEN: usize = PORT_TABLE_ENTRIES as usize * STRIDE;

impl PortTable {
    /// Map the table. Refuses a map of another shape, which a pin left by an
    /// object built with other sizes would be.
    pub fn open(map: Map) -> io::Result<Self> {
        let Map::Array(data) = map else {
            return Err(io::Error::other("FW_PORT_TABLE is not an array"));
        };
        let info = data.info().map_err(io::Error::other)?;
        if info.max_entries() != PORT_TABLE_ENTRIES || info.value_size() != 4 {
            return Err(io::Error::other(format!(
                "FW_PORT_TABLE has {} slots of {} bytes, {} slots of 4 expected",
                info.max_entries(),
                info.value_size(),
                PORT_TABLE_ENTRIES
            )));
        }
        let fd = data.fd().as_fd().as_raw_fd();
        // SAFETY: a shared read-write mapping of an mmapable array map, of
        // exactly the size the map holds (checked above); the kernel refuses
        // it on a map created without `BPF_F_MMAPABLE`, which is an error here.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = NonNull::new(addr.cast::<AtomicU32>())
            .ok_or_else(|| io::Error::other("mmap returned a null address"))?;
        Ok(Self { _map: data, base })
    }

    fn slots(&self) -> &[AtomicU32] {
        // SAFETY: `base` addresses `LEN` bytes of aligned `u32` words, mapped
        // until `drop`, and only ever reached atomically.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), LEN / size_of::<u32>()) }
    }

    /// The word holding the value of slot `index`.
    fn slot(&self, index: usize) -> Option<&AtomicU32> {
        self.slots().get(index.checked_mul(WORDS_PER_SLOT)?)
    }

    /// Write `value` at `index`. An index past the table is ignored, since
    /// [`port_table_index`](ebpf_common::firewall::port_table_index) never
    /// gives one.
    pub fn set(&self, index: u32, value: FwHashValue) {
        let [lo, hi] = value.hit.to_ne_bytes();
        let word = u32::from_ne_bytes([value.action, value.set, lo, hi]);
        if let Some(slot) = self.slot(index as usize) {
            slot.store(word, Ordering::Release);
        }
    }

    /// Read the slot at `index`.
    #[must_use]
    pub fn get(&self, index: u32) -> Option<FwHashValue> {
        let word = self.slot(index as usize)?.load(Ordering::Acquire);
        let [action, set, lo, hi] = word.to_ne_bytes();
        Some(FwHashValue {
            action,
            set,
            hit: u16::from_ne_bytes([lo, hi]),
        })
    }

    /// Clear every slot of `bank` of the IPv4 set or the IPv6 one.
    pub fn clear_bank(&self, v6: bool, bank: u32) {
        if bank >= FIREWALL_RULE_BANKS {
            return;
        }
        let start = port_table_bank_start(v6, bank) as usize;
        for index in start..start + BANK_SLOTS {
            if let Some(slot) = self.slot(index) {
                slot.store(0, Ordering::Release);
            }
        }
    }
}

impl Drop for PortTable {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `open`, of the same length, unmapped once.
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), LEN);
        }
    }
}
