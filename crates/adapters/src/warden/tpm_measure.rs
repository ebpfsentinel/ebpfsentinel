//! Program loads measured into the TPM by the warden.
//!
//! The agent never opens the TPM: it hands the warden a `load` line before
//! each program and an `outcome` line after, and the warden appends them to
//! its measurement log and extends the PCR with them. A warden that answers
//! the TPM is not ready stops the measuring for the life of the process,
//! said once in the log; any other failure is said once and the next load
//! asks again. No answer ever fails a load.
//!
//! What the warden answered about its TPM is kept for the capability report,
//! which reads it rather than asking again.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use domain::prog_measure::{LoadReport, MeasuredOutcome, ProgramLoad};
use ebpfsentinel_warden_client::{
    LoadOutcome, ReconnectingClient, TpmEvent, TpmNotReady, TpmStatus,
};
use ports::secondary::program_measure_port::ProgramMeasurer;

/// What this process knows about the warden's TPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmReading {
    /// The warden was not asked, and why.
    NotAsked(String),
    /// What the warden answered last.
    Answered(TpmStatus),
}

static READING: Mutex<Option<TpmReading>> = Mutex::new(None);

fn set_reading(reading: TpmReading) {
    *READING.lock().unwrap_or_else(PoisonError::into_inner) = Some(reading);
}

/// What the warden last said about its TPM, `None` before start-up decided
/// whether to ask.
#[must_use]
pub fn tpm_reading() -> Option<TpmReading> {
    READING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Record that the warden is not asked, for the capability report.
pub fn record_not_asked(reason: impl Into<String>) {
    set_reading(TpmReading::NotAsked(reason.into()));
}

/// The two calls the measurer makes, over the warden's socket in production.
pub trait TpmLink: Send {
    fn status(&mut self) -> io::Result<TpmStatus>;
    fn measure(&mut self, event: TpmEvent) -> io::Result<u64>;
}

impl TpmLink for ReconnectingClient {
    fn status(&mut self) -> io::Result<TpmStatus> {
        self.tpm_status()
    }

    fn measure(&mut self, event: TpmEvent) -> io::Result<u64> {
        self.tpm_measure(&event)
    }
}

/// Asks the warden to measure each program load.
pub struct WardenProgramMeasurer<L: TpmLink = ReconnectingClient> {
    link: Mutex<L>,
    /// The warden said its TPM is not ready: nothing more is asked.
    stopped: AtomicBool,
    /// A failure other than not ready was logged already.
    warned: AtomicBool,
}

impl WardenProgramMeasurer<ReconnectingClient> {
    /// Ask the warden at `socket` about its TPM once. The measurer when the
    /// TPM is ready, `None` otherwise, said once in the log; either way the
    /// answer is kept for the capability report.
    #[must_use]
    pub fn connect(socket: &Path) -> Option<Self> {
        Self::over(ReconnectingClient::new(socket))
    }
}

impl<L: TpmLink> WardenProgramMeasurer<L> {
    /// Ask `link` about the TPM once; see [`WardenProgramMeasurer::connect`].
    pub fn over(mut link: L) -> Option<Self> {
        match link.status() {
            Ok(status @ TpmStatus::Ready { .. }) => {
                tracing::info!(tpm = %status, "program loads are measured into the TPM");
                set_reading(TpmReading::Answered(status));
                Some(Self {
                    link: Mutex::new(link),
                    stopped: AtomicBool::new(false),
                    warned: AtomicBool::new(false),
                })
            }
            Ok(status) => {
                tracing::warn!(
                    tpm = %status,
                    "attestation.tpm.enabled is set and the warden cannot measure: \
                     programs load unmeasured"
                );
                set_reading(TpmReading::Answered(status));
                None
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "attestation.tpm.enabled is set and the warden did not answer about its \
                     TPM: programs load unmeasured"
                );
                set_reading(TpmReading::NotAsked(format!(
                    "the warden did not answer about its TPM: {e}"
                )));
                None
            }
        }
    }

    fn ask(&self, event: TpmEvent) -> Option<u64> {
        if self.stopped.load(Ordering::Relaxed) {
            return None;
        }
        let answer = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .measure(event);
        match answer {
            Ok(seq) => Some(seq),
            Err(e) => {
                self.failed(&e);
                None
            }
        }
    }

    fn failed(&self, e: &io::Error) {
        let not_ready = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<TpmNotReady>());
        if let Some(TpmNotReady(status)) = not_ready {
            if !self.stopped.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    tpm = %status,
                    "the warden stopped measuring: later programs load unmeasured"
                );
                set_reading(TpmReading::Answered(status.clone()));
            }
            return;
        }
        if e.kind() == io::ErrorKind::Unsupported {
            if !self.stopped.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    error = %e,
                    "the warden does not measure program loads: programs load unmeasured"
                );
            }
            return;
        }
        if !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                error = %e,
                "a program load could not be measured, it loads unmeasured; the next asks again"
            );
        }
    }
}

const fn wire_outcome(outcome: MeasuredOutcome) -> LoadOutcome {
    match outcome {
        MeasuredOutcome::Loaded => LoadOutcome::Loaded,
        MeasuredOutcome::Refused => LoadOutcome::Refused,
        MeasuredOutcome::Failed => LoadOutcome::Failed,
    }
}

impl<L: TpmLink> ProgramMeasurer for WardenProgramMeasurer<L> {
    fn measure_load(&self, load: &ProgramLoad) -> Option<u64> {
        self.ask(TpmEvent::Load {
            object: load.identity.object.clone(),
            object_sha256: load.identity.object_sha256,
            program: load.program.clone(),
            signed: load.signed,
        })
    }

    fn report_outcome(&self, of_seq: u64, report: LoadReport) {
        let _ = self.ask(TpmEvent::Outcome {
            of_seq,
            outcome: wire_outcome(report.outcome),
            errno: report.errno,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use domain::prog_measure::ObjectIdentity;

    use super::*;

    /// A warden answering from a script: the status, then one answer per
    /// measure, the events kept.
    struct Scripted {
        status: io::Result<TpmStatus>,
        answers: Vec<io::Result<u64>>,
        events: Arc<Mutex<Vec<TpmEvent>>>,
    }

    impl TpmLink for Scripted {
        fn status(&mut self) -> io::Result<TpmStatus> {
            std::mem::replace(&mut self.status, Ok(TpmStatus::Disabled))
        }

        fn measure(&mut self, event: TpmEvent) -> io::Result<u64> {
            self.events.lock().unwrap().push(event);
            if self.answers.is_empty() {
                return Err(io::Error::other("script ran out"));
            }
            self.answers.remove(0)
        }
    }

    fn ready() -> TpmStatus {
        TpmStatus::Ready {
            pcr: 13,
            log_full: false,
            executable_in_ima: false,
        }
    }

    fn load() -> ProgramLoad {
        ProgramLoad {
            identity: ObjectIdentity {
                object: "xdp-firewall".to_owned(),
                object_sha256: [7; 32],
            },
            program: "xdp_firewall".to_owned(),
            signed: true,
        }
    }

    fn not_ready(status: TpmStatus) -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, TpmNotReady(status))
    }

    fn scripted(
        status: io::Result<TpmStatus>,
        answers: Vec<io::Result<u64>>,
    ) -> (
        Option<WardenProgramMeasurer<Scripted>>,
        Arc<Mutex<Vec<TpmEvent>>>,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let m = WardenProgramMeasurer::over(Scripted {
            status,
            answers,
            events: Arc::clone(&events),
        });
        (m, events)
    }

    #[test]
    fn a_ready_tpm_measures_the_load_then_its_outcome() {
        let (m, events) = scripted(Ok(ready()), vec![Ok(4), Ok(5)]);
        let m = m.expect("a ready TPM measures");
        assert_eq!(m.measure_load(&load()), Some(4));
        m.report_outcome(4, LoadReport::failed(Some(-13)));
        let events = events.lock().unwrap();
        assert_eq!(
            events[0],
            TpmEvent::Load {
                object: "xdp-firewall".to_owned(),
                object_sha256: [7; 32],
                program: "xdp_firewall".to_owned(),
                signed: true,
            }
        );
        assert_eq!(
            events[1],
            TpmEvent::Outcome {
                of_seq: 4,
                outcome: LoadOutcome::Failed,
                errno: Some(13),
            }
        );
    }

    #[test]
    fn a_tpm_that_is_not_ready_at_start_measures_nothing() {
        let (m, events) = scripted(
            Ok(TpmStatus::Unavailable {
                reason: "no device".to_owned(),
            }),
            Vec::new(),
        );
        assert!(m.is_none());
        assert!(events.lock().unwrap().is_empty());
        let (m, _) = scripted(Ok(TpmStatus::Disabled), Vec::new());
        assert!(m.is_none());
        let (m, _) = scripted(Err(io::Error::other("no socket")), Vec::new());
        assert!(m.is_none());
    }

    #[test]
    fn not_ready_mid_run_stops_asking_for_the_life_of_the_process() {
        let (m, events) = scripted(
            Ok(ready()),
            vec![
                Ok(1),
                Err(not_ready(TpmStatus::Unavailable {
                    reason: "log full".to_owned(),
                })),
            ],
        );
        let m = m.expect("ready");
        assert_eq!(m.measure_load(&load()), Some(1));
        assert_eq!(m.measure_load(&load()), None);
        assert_eq!(m.measure_load(&load()), None);
        m.report_outcome(1, LoadReport::loaded());
        assert_eq!(
            events.lock().unwrap().len(),
            2,
            "nothing asked once stopped"
        );
    }

    #[test]
    fn another_failure_is_one_load_unmeasured_and_the_next_asks_again() {
        let (m, events) = scripted(
            Ok(ready()),
            vec![Err(io::Error::other("broken pipe")), Ok(9)],
        );
        let m = m.expect("ready");
        assert_eq!(m.measure_load(&load()), None);
        assert_eq!(m.measure_load(&load()), Some(9));
        assert_eq!(events.lock().unwrap().len(), 2);
    }

    #[test]
    fn each_outcome_goes_over_the_wire_as_its_word() {
        assert_eq!(wire_outcome(MeasuredOutcome::Loaded), LoadOutcome::Loaded);
        assert_eq!(wire_outcome(MeasuredOutcome::Refused), LoadOutcome::Refused);
        assert_eq!(wire_outcome(MeasuredOutcome::Failed), LoadOutcome::Failed);
    }
}
