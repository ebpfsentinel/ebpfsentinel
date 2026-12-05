//! Measuring each program the agent loads into the TPM, by way of the warden.
//!
//! The loader asks before it offers a program to the kernel and reports how
//! the kernel answered. Neither call can fail a load: an implementation that
//! cannot measure answers `None` and the program loads as it would have.

use domain::prog_measure::{LoadReport, ProgramLoad};

/// Writes one `load` line per program and the `outcome` line that answers
/// it.
pub trait ProgramMeasurer: Send + Sync {
    /// Measure `load` before the kernel sees it. The sequence number the
    /// outcome refers to, or `None` when nothing was measured.
    fn measure_load(&self, load: &ProgramLoad) -> Option<u64>;

    /// Measure how the load the sequence number `of_seq` names ended.
    fn report_outcome(&self, of_seq: u64, report: LoadReport);
}
