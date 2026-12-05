use crate::secondary::metrics_port::{
    AlertMetrics, AuditMetrics, ConfigMetrics, ConntrackMetrics, ContainerMetrics, CtMetrics,
    DdosMetrics, DlpMetrics, DnsMetrics, DomainMetrics, EventMetrics, FingerprintMetrics,
    FirewallMetrics, IpsMetrics, LbMetrics, PacketMetrics, RoutingMetrics, SystemMetrics,
    ThreatIntelMetrics, ZoneMetrics,
};

/// No-op implementation of all metrics sub-traits for use in tests.
///
/// All methods inherit the default no-op implementations from the sub-traits.
pub struct NoopMetrics;

impl PacketMetrics for NoopMetrics {}
impl FirewallMetrics for NoopMetrics {}
impl AlertMetrics for NoopMetrics {}
impl IpsMetrics for NoopMetrics {}
impl DnsMetrics for NoopMetrics {}
impl DomainMetrics for NoopMetrics {}
impl SystemMetrics for NoopMetrics {}
impl ConfigMetrics for NoopMetrics {}
impl EventMetrics for NoopMetrics {}
impl DlpMetrics for NoopMetrics {}
impl DdosMetrics for NoopMetrics {}
impl ConntrackMetrics for NoopMetrics {}
impl RoutingMetrics for NoopMetrics {}
impl AuditMetrics for NoopMetrics {}
impl LbMetrics for NoopMetrics {}
impl FingerprintMetrics for NoopMetrics {}
impl ContainerMetrics for NoopMetrics {}
impl CtMetrics for NoopMetrics {}
impl ThreatIntelMetrics for NoopMetrics {}
impl ZoneMetrics for NoopMetrics {}

/// One call a [`RecordingMeasurer`] received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasuredCall {
    Load(domain::prog_measure::ProgramLoad),
    Outcome(u64, domain::prog_measure::LoadReport),
}

/// A program measurer that records every call, numbers loads from 1, and
/// measures nothing once `refuse` is set.
#[derive(Debug, Default)]
pub struct RecordingMeasurer {
    pub calls: std::sync::Mutex<Vec<MeasuredCall>>,
    pub refuse: std::sync::atomic::AtomicBool,
}

impl RecordingMeasurer {
    /// What was asked so far, in order.
    pub fn calls(&self) -> Vec<MeasuredCall> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl crate::secondary::program_measure_port::ProgramMeasurer for RecordingMeasurer {
    fn measure_load(&self, load: &domain::prog_measure::ProgramLoad) -> Option<u64> {
        if self.refuse.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls.push(MeasuredCall::Load(load.clone()));
        let loads = calls
            .iter()
            .filter(|c| matches!(c, MeasuredCall::Load(_)))
            .count();
        u64::try_from(loads).ok()
    }

    fn report_outcome(&self, of_seq: u64, report: domain::prog_measure::LoadReport) {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(MeasuredCall::Outcome(of_seq, report));
    }
}
