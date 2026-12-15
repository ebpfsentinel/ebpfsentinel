//! How many DLP events one process may emit per second.
//!
//! The probes share one ring buffer across every process on the node, so a
//! process writing TLS fast enough keeps it full and every other process's
//! plaintext is dropped unread. The probes count each process's events over a
//! one-second window and leave its plaintext in the kernel once it reaches the
//! budget, counting it under `over_budget` so the cut is visible.

use crate::ebpf::map_store::MapStore;

/// Write the per-process budget into the probes. Zero is no budget.
///
/// # Errors
///
/// Returns an error when the object carries no `DLP_PROCESS_BUDGET` map or the
/// write is refused.
pub fn push_dlp_process_budget(ebpf: &mut dyn MapStore, events: u32) -> anyhow::Result<()> {
    let map = ebpf
        .map_mut("DLP_PROCESS_BUDGET")
        .ok_or_else(|| anyhow::anyhow!("DLP_PROCESS_BUDGET map not found"))?;
    let mut arr = aya::maps::Array::<_, u32>::try_from(map)?;
    arr.set(0, &events, 0)?;
    Ok(())
}
