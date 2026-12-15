//! Which capability above the floor is active on this host, and why each
//! other one is not.
//!
//! The report asks the kernel nothing. It reads what the probes already
//! cached and what each adapter published once it tried to attach, and gives
//! every catalogue entry one answer: active, or inactive for exactly one
//! reason. When more than one reason holds, the most actionable is kept,
//! in a fixed order: a probe that could not run says so first, because it
//! proves nothing about the kernel; a kfunc the kernel does not declare comes
//! next; the BPF LSM missing from the boot comes before a refusal, because a refusal on a host without it is a
//! consequence rather than a cause.
//!
//! A version never enables anything and never disables anything: every entry
//! rests on something the floor guarantees exists, so an entry is active only
//! on evidence that the kernel offers it, and inactive on evidence that it
//! does not.

use std::sync::OnceLock;

use domain::ransom::refusal::WriteRefusalRoute;
use ebpfsentinel_warden_client::TpmStatus;
use ports::secondary::host_refusal_port::HostRefusalRoute;

use crate::warden::tpm_measure::TpmReading;

use super::capabilities::{CATALOGUE, Capability, KernelVersion};
use super::dlp_record::DlpRecordStatus;
use super::file_kfunc_probe::FileKfuncStatus;
use super::kernel_probe::distribution_family;
use super::kfunc_feature_probe::KfuncFeature;
use super::lsm_probe::BpfLsmStatus;
use super::prog_signing_probe::ProgSigningStatus;
use super::signal_task::DirectSignalProbe;
use super::workload_firewall_attach::CgroupLabelProbe;
use super::xdp_pull_probe::XdpPullStatus;

/// What to do where the BPF LSM is not active and the probe named no remedy.
const LSM_BOOT_PARAMETER: &str =
    "add bpf to the lsm= kernel boot parameter, keeping the modules already active, and reboot";

/// Where the running kernel names its release.
const OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

/// Why a capability is not active here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inactive {
    /// The kernel does not declare it: a configuration leaving it out.
    NotDeclared,
    /// It rests on the BPF LSM, which is not among the active security
    /// modules.
    LsmInactive,
    /// Nothing on this host was asked, for the reason given: a privilege the
    /// deployment does not grant, or a configuration that does not use it.
    /// Never a statement about the kernel.
    NotProbed(String),
    /// The kernel declares it and refused it, with the kernel's reason.
    Refused(String),
}

impl Inactive {
    /// The word an API reader and a metric match on.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::LsmInactive => "lsm_inactive",
            Self::NotProbed(_) => "not_probed",
            Self::Refused(_) => "refused",
        }
    }

    /// The error code whose page explains this cause and its fix.
    #[must_use]
    pub const fn error_code(&self) -> domain::error_code::ErrorCode {
        use domain::error_code::{
            KRN_BPF_LSM_INACTIVE, KRN_CAPABILITY_NOT_BUILT, KRN_CAPABILITY_NOT_PROBED,
            KRN_CAPABILITY_REFUSED,
        };
        match self {
            Self::NotDeclared => KRN_CAPABILITY_NOT_BUILT,
            Self::LsmInactive => KRN_BPF_LSM_INACTIVE,
            Self::NotProbed(_) => KRN_CAPABILITY_NOT_PROBED,
            Self::Refused(_) => KRN_CAPABILITY_REFUSED,
        }
    }

    /// The reason in one sentence.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::NotDeclared => {
                "the kernel does not declare it: its configuration leaves it out".to_string()
            }
            Self::LsmInactive => "the BPF LSM is not among the active security modules".to_string(),
            Self::NotProbed(why) => format!("not probed: {why}"),
            Self::Refused(why) => format!("refused by the kernel: {why}"),
        }
    }
}

/// How a load the probe attempted ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Load {
    /// The program loaded.
    Loaded,
    /// The kernel refused it for a reason a privilege would not change.
    Refused(String),
    /// The load could not be attempted, for this reason.
    NotRun(String),
    /// The entry is read from BTF alone and nothing is loaded.
    NotAttempted,
}

/// What a probe or an adapter said about one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// Kfuncs read from BTF, and the load that confirms them where there is
    /// one. `declared` is `None` when the BTF could not be read.
    Kfunc { declared: Option<bool>, load: Load },
    /// The BPF LSM itself.
    Lsm {
        active: bool,
        built: Option<bool>,
        /// The modules list could be read.
        read: bool,
    },
    /// An attach an adapter tried, or did not try.
    Attach {
        active: bool,
        /// Whether anything was attempted on this host.
        attempted: bool,
        reason: Option<String>,
    },
}

/// One entry and its answer here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityState {
    pub capability: &'static Capability,
    /// `None` when active.
    pub inactive: Option<Inactive>,
    /// How to switch it on, where something on the host can: a boot
    /// parameter to set. `None` when active, and when the
    /// probe could not run or the kernel refused, since neither names a
    /// change that would help.
    pub hint: Option<String>,
}

impl CapabilityState {
    #[must_use]
    pub const fn active(&self) -> bool {
        self.inactive.is_none()
    }
}

/// Every catalogue entry, answered for this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    /// The release string, kept for the hint.
    pub release: Option<String>,
    pub kernel: Option<KernelVersion>,
    pub entries: Vec<CapabilityState>,
}

impl CapabilityReport {
    /// How many entries are active.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.active()).count()
    }
}

/// Decide one entry from its evidence, in the fixed order of reasons.
#[must_use]
pub fn classify(
    capability: &Capability,
    lsm_active: bool,
    evidence: &Evidence,
) -> Option<Inactive> {
    let lsm_ok = !capability.needs_lsm || lsm_active;
    match evidence {
        Evidence::Lsm {
            active,
            built,
            read,
        } => {
            if *active {
                None
            } else if !*read {
                Some(Inactive::NotProbed(
                    "the list of active security modules could not be read".to_string(),
                ))
            } else if *built == Some(false) {
                Some(Inactive::NotDeclared)
            } else {
                Some(Inactive::LsmInactive)
            }
        }
        Evidence::Kfunc { declared, load } => {
            let confirmed = matches!(load, Load::Loaded | Load::NotAttempted);
            if *declared == Some(true) && confirmed && lsm_ok {
                return None;
            }
            if let Load::NotRun(why) = load {
                return Some(Inactive::NotProbed(why.clone()));
            }
            if declared.is_none() {
                return Some(Inactive::NotProbed(
                    "the kernel BTF could not be read".to_string(),
                ));
            }
            if *declared == Some(false) {
                return Some(Inactive::NotDeclared);
            }
            if !lsm_ok {
                return Some(Inactive::LsmInactive);
            }
            match load {
                Load::Refused(why) => Some(Inactive::Refused(why.clone())),
                // Declared, confirmed and the LSM answered: handled above.
                Load::Loaded | Load::NotAttempted | Load::NotRun(_) => None,
            }
        }
        Evidence::Attach {
            active,
            attempted,
            reason,
        } => {
            if *active && lsm_ok {
                return None;
            }
            if !*attempted {
                return Some(Inactive::NotProbed(reason.clone().unwrap_or_else(|| {
                    "nothing in the configuration uses it, so no attach was attempted".to_string()
                })));
            }
            if !lsm_ok {
                return Some(Inactive::LsmInactive);
            }
            Some(Inactive::Refused(reason.clone().unwrap_or_else(|| {
                "the attach did not complete and gave no reason".to_string()
            })))
        }
    }
}

/// How to switch an inactive entry on, for the reason it is off.
fn hint_for(
    capability: &Capability,
    inactive: &Inactive,
    lsm_remedy: Option<&str>,
) -> Option<String> {
    let lsm = || lsm_remedy.unwrap_or(LSM_BOOT_PARAMETER).to_string();
    match inactive {
        Inactive::LsmInactive => Some(lsm()),
        // The LSM itself is switched on at boot, or by a kernel built with it,
        // which is what the LSM probe's remedy already says.
        Inactive::NotDeclared if capability.id == "bpf_lsm" => Some(lsm()),
        Inactive::NotDeclared | Inactive::NotProbed(_) | Inactive::Refused(_) => None,
    }
}

/// Build the report from evidence keyed by catalogue identifier. An entry
/// with no evidence is not probed.
#[must_use]
pub fn build(
    release: Option<String>,
    lsm_active: bool,
    lsm_remedy: Option<&str>,
    evidence: &dyn Fn(&str) -> Option<Evidence>,
) -> CapabilityReport {
    let kernel = release.as_deref().and_then(KernelVersion::parse);
    let entries = CATALOGUE
        .iter()
        .map(|capability| {
            let inactive = match evidence(capability.id) {
                Some(e) => classify(capability, lsm_active, &e),
                None => Some(Inactive::NotProbed(
                    "startup has not reached the probe that answers for it".to_string(),
                )),
            };
            let hint = inactive
                .as_ref()
                .and_then(|i| hint_for(capability, i, lsm_remedy));
            CapabilityState {
                capability,
                inactive,
                hint,
            }
        })
        .collect();
    CapabilityReport {
        release,
        kernel,
        entries,
    }
}

/// The BPF LSM, restated as evidence.
#[must_use]
pub fn lsm_evidence(lsm: &BpfLsmStatus) -> Evidence {
    Evidence::Lsm {
        active: lsm.active,
        built: lsm.built,
        read: !lsm.modules.is_empty(),
    }
}

/// The file kfunc probe, restated as evidence for its one entry.
#[must_use]
pub fn file_kfunc_evidence(status: Option<&FileKfuncStatus>) -> Evidence {
    let Some(status) = status else {
        return Evidence::Kfunc {
            declared: None,
            load: Load::NotRun("startup has not run the file kfunc probe".to_string()),
        };
    };
    let declared = fold_declared(status.kfuncs.iter().map(|k| k.declared));
    let why = || status.sleepable.reason.clone().unwrap_or_default();
    let load = match status.sleepable.loads {
        Some(true) => Load::Loaded,
        Some(false) => Load::Refused(why()),
        None => Load::NotRun(why()),
    };
    Evidence::Kfunc { declared, load }
}

/// The XDP pull probe's answer, restated as evidence.
#[must_use]
pub fn xdp_pull_evidence(status: Option<&XdpPullStatus>) -> Evidence {
    let Some(status) = status else {
        return Evidence::Kfunc {
            declared: None,
            load: Load::NotRun("startup has not run the XDP pull probe".to_string()),
        };
    };
    let why = || status.reason.clone().unwrap_or_default();
    let load = match status.loads {
        Some(true) => Load::Loaded,
        Some(false) => Load::Refused(why()),
        None => Load::NotRun(why()),
    };
    Evidence::Kfunc {
        declared: status.declared,
        load,
    }
}

/// The signed-load probe, restated as evidence. The kernel reading the
/// signature fields is what it declares; nothing is confirmed by a load,
/// because the probe's signature is one no key verifies.
#[must_use]
pub fn prog_signing_evidence(status: Option<&ProgSigningStatus>) -> Evidence {
    let Some(status) = status else {
        return Evidence::Kfunc {
            declared: None,
            load: Load::NotRun("startup has not run the signed-load probe".to_string()),
        };
    };
    let why = || status.reason.clone().unwrap_or_default();
    match status.verifies {
        Some(true) => Evidence::Kfunc {
            declared: Some(true),
            load: Load::NotAttempted,
        },
        Some(false) => Evidence::Kfunc {
            declared: Some(false),
            load: Load::Refused(why()),
        },
        None => Evidence::Kfunc {
            declared: None,
            load: Load::NotRun(why()),
        },
    }
}

/// One kfunc fact, restated as evidence.
#[must_use]
pub fn kfunc_feature_evidence(feature: &KfuncFeature) -> Evidence {
    let declared = fold_declared(feature.kfuncs.iter().map(|k| k.declared));
    let why = || feature.reason.clone().unwrap_or_default();
    let load = if feature.load_tested {
        match feature.usable {
            Some(true) => Load::Loaded,
            Some(false) => Load::Refused(why()),
            None => Load::NotRun(why()),
        }
    } else {
        Load::NotAttempted
    };
    Evidence::Kfunc { declared, load }
}

/// An adapter's published attach status, restated as evidence. A status
/// carrying no reason and nothing attached was never tried; one whose reason
/// says the configuration turned it off was not tried either.
#[must_use]
pub fn attach_evidence(active: bool, reason: Option<String>) -> Evidence {
    let attempted = active
        || reason
            .as_deref()
            .is_some_and(|r| !r.contains("off in the configuration"));
    Evidence::Attach {
        active,
        attempted,
        reason,
    }
}

/// The shaper's departure-time interfaces, restated as evidence: active on
/// one interface at least whose root qdisc is `fq`.
#[must_use]
pub fn departure_time_evidence(interfaces: Option<usize>) -> Evidence {
    match interfaces {
        Some(n) if n > 0 => attach_evidence(true, None),
        Some(_) => attach_evidence(
            false,
            Some(
                "no interface the shaper is attached to has fq at its root, or nothing is \
                 shaped: set qos.install_fq or run `tc qdisc replace dev <iface> root fq`"
                    .to_string(),
            ),
        ),
        None => attach_evidence(
            false,
            Some("tc-qos is not loaded: QoS is off in the configuration".to_string()),
        ),
    }
}

/// The routing policies, restated as evidence: active once the agent wrote
/// at least one rule, inactive with the reason when the write was refused,
/// not probed while no policy was ever applied.
#[must_use]
pub fn routing_policy_evidence(written: Option<(usize, Option<String>)>) -> Evidence {
    match written {
        Some((n, None)) if n > 0 => attach_evidence(true, None),
        Some((_, Some(reason))) => attach_evidence(false, Some(reason)),
        Some((_, None)) => attach_evidence(
            false,
            Some(
                "no policy is in force: every one is disabled or routed through a gateway \
                 that is down"
                    .to_string(),
            ),
        ),
        None => attach_evidence(
            false,
            Some(
                "routing policies are off in the configuration: routing.policies is empty"
                    .to_string(),
            ),
        ),
    }
}

/// The program that signals at once, restated as evidence. Nothing was
/// offered to the kernel while stopping a process is off.
#[must_use]
pub fn immediate_signal_evidence(probe: &DirectSignalProbe) -> Evidence {
    let why = || probe.reason.clone().unwrap_or_default();
    let load = match (probe.loaded, probe.declared) {
        (true, _) => Load::Loaded,
        (false, None) => Load::NotRun(probe.reason.clone().unwrap_or_else(|| {
            "the program is offered to the kernel only when stopping a process is turned on"
                .to_string()
        })),
        (false, Some(_)) => Load::Refused(why()),
    };
    Evidence::Kfunc {
        declared: probe.declared,
        load,
    }
}

/// The DLP probes' whole-record read, restated as evidence. Nothing was
/// offered to the kernel while DLP is off.
#[must_use]
pub fn dlp_record_evidence(status: &DlpRecordStatus) -> Evidence {
    let load = match (status.loaded, status.declared) {
        (true, _) => Load::Loaded,
        (false, None) => Load::NotRun(status.reason.clone().unwrap_or_else(|| {
            "the DLP probes are loaded only when dlp.enabled is true".to_string()
        })),
        (false, Some(_)) => Load::Refused(status.reason.clone().unwrap_or_default()),
    };
    Evidence::Kfunc {
        declared: status.declared,
        load,
    }
}

/// The labelled builds of the workload firewall, restated as evidence.
/// Nothing was offered to the kernel while the workload firewall did not
/// load.
#[must_use]
pub fn cgroup_label_evidence(probe: &CgroupLabelProbe) -> Evidence {
    let load = match (probe.loaded, probe.declared) {
        (true, _) => Load::Loaded,
        (false, None) => Load::NotRun(probe.reason.clone().unwrap_or_else(|| {
            "the labelled programs are offered to the kernel with the workload firewall".to_string()
        })),
        (false, Some(_)) => Load::Refused(probe.reason.clone().unwrap_or_default()),
    };
    Evidence::Kfunc {
        declared: probe.declared,
        load,
    }
}

/// What the warden answered about its TPM, restated as evidence for one of
/// the two entries it answers for. The warden is asked only with TPM
/// attestation on, so anything short of an answer is not probed.
#[must_use]
pub fn warden_tpm_evidence(id: &str, reading: Option<&TpmReading>) -> Evidence {
    let not_asked = |why: &str| Evidence::Attach {
        active: false,
        attempted: false,
        reason: Some(why.to_owned()),
    };
    let refused = |why: &str| Evidence::Attach {
        active: false,
        attempted: true,
        reason: Some(why.to_owned()),
    };
    let in_ima = match reading {
        None => return not_asked("startup has not asked the warden about its TPM"),
        Some(TpmReading::NotAsked(why)) => return not_asked(why),
        Some(TpmReading::Answered(TpmStatus::Disabled)) => {
            return not_asked("the warden's policy does not give it the TPM");
        }
        Some(TpmReading::Answered(TpmStatus::Unavailable { reason })) => {
            return if id == "ima_executables" {
                not_asked("the warden reads IMA's list only once it reaches the TPM")
            } else {
                refused(reason)
            };
        }
        Some(TpmReading::Answered(TpmStatus::Ready {
            executable_in_ima, ..
        })) => *executable_in_ima,
    };
    if id == "ima_executables" && !in_ima {
        return refused("IMA's list does not hold the warden's executable with a SHA-256 digest");
    }
    attach_evidence(true, None)
}

/// All declared, any not declared, or unreadable.
fn fold_declared(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut all = Some(true);
    for answer in answers {
        match answer {
            None => return None,
            Some(false) => all = Some(false),
            Some(true) => {}
        }
    }
    all
}

/// The evidence the running agent holds for one catalogue entry.
fn host_evidence(id: &str) -> Option<Evidence> {
    use super::{
        attribution_attach, bpf_guard, dlp_record, exec_digest, exec_network, file_kfunc_probe,
        kfunc_feature_probe, lsm_probe, process_attach, prog_signing_probe, quarantine_map_manager,
        signal_attach, tamper_guard, tcp_health, workload_firewall_attach, write_refusal,
        xdp_pull_probe,
    };
    match id {
        "bpf_lsm" => Some(lsm_evidence(lsm_probe::status())),
        "bpf_prog_signing" => Some(prog_signing_evidence(prog_signing_probe::cached())),
        "file_kfuncs" => Some(file_kfunc_evidence(file_kfunc_probe::cached())),
        "xdp_pull_data" => Some(xdp_pull_evidence(xdp_pull_probe::cached())),
        "attribution" => {
            let s = attribution_attach::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "process_tracing" => {
            let s = process_attach::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "workload_firewall" => {
            let s = workload_firewall_attach::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "cgroup_labels" => Some(cgroup_label_evidence(
            &workload_firewall_attach::label_probe(),
        )),
        "quarantine" => {
            let s = quarantine_map_manager::status();
            Some(attach_evidence(s.armed, s.reason))
        }
        "process_signal" => {
            let s = signal_attach::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "immediate_signal" => Some(immediate_signal_evidence(
            &signal_attach::status().immediate,
        )),
        "dlp_whole_record" => Some(dlp_record_evidence(&dlp_record::status())),
        "network_executables" => {
            let s = exec_network::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "executable_digest" => {
            let s = exec_digest::status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "self_protection" => {
            let s = bpf_guard::status();
            Some(attach_evidence(s.protected, s.reason))
        }
        "tamper_protection" => {
            let s = tamper_guard::status();
            Some(attach_evidence(s.protected, s.reason))
        }
        "tcp_send_timestamps" => {
            let s = tcp_health::send_status();
            Some(attach_evidence(s.attached, s.reason))
        }
        "write_refusal" => {
            let s = write_refusal::status();
            if s.attached && s.route == Some(WriteRefusalRoute::Fanotify) {
                // Refusing, through the fallback: the capability itself is
                // the kernel deciding at the LSM hook.
                Some(Evidence::Attach {
                    active: false,
                    attempted: true,
                    reason: Some("the fanotify fallback refuses instead".to_string()),
                })
            } else {
                Some(attach_evidence(s.attached, s.reason))
            }
        }
        "qos_departure_time" => Some(departure_time_evidence(
            super::qos_cgroup_shaping::departure_time_interfaces(),
        )),
        "routing_policies" => Some(routing_policy_evidence(
            crate::net::policy_routes::policy_rules_written(),
        )),
        "host_refuse" | "host_refuse_host_hooks" => Some(host_refuse_evidence(id)),
        "tpm_quote" | "ima_executables" => Some(warden_tpm_evidence(
            id,
            crate::warden::tpm_measure::tpm_reading().as_ref(),
        )),
        other => kfunc_feature_probe::cached()
            .and_then(|features| features.iter().find(|f| f.name == other))
            .map(kfunc_feature_evidence),
    }
}

/// The host refusal's two entries: the hooks with a fallback, and the ones
/// heard at the BPF LSM or not at all.
fn host_refuse_evidence(id: &str) -> Evidence {
    let s = super::host_refuse::status();
    if id == "host_refuse_host_hooks" {
        let lsm = s.route == HostRefusalRoute::Lsm;
        let reason = if lsm {
            s.host_hooks.clone()
        } else {
            s.reason
                .or_else(|| Some("the BPF LSM is not active on this host".to_string()))
        };
        return attach_evidence(lsm && s.host_hooks.is_none(), reason);
    }
    if s.attached && s.route == HostRefusalRoute::Tracepoint {
        // Reporting, through the fallback: the capability itself is the
        // kernel refusing at the LSM hooks.
        Evidence::Attach {
            active: false,
            attempted: true,
            reason: Some("the sys_enter fallback reports instead".to_string()),
        }
    } else {
        attach_evidence(s.attached, s.reason)
    }
}

/// Build the report off what this process has already learned.
#[must_use]
pub fn from_host() -> CapabilityReport {
    let release = std::fs::read_to_string(OSRELEASE_PATH)
        .ok()
        .map(|r| r.trim().to_string());
    let lsm = super::lsm_probe::status();
    build(release, lsm.active, lsm.remedy.as_deref(), &host_evidence)
}

/// Say what is on, what is off and how to switch it on: one summary line, then
/// one line per inactive entry. Always `info`, because an optional capability
/// a host does not offer is not a fault.
pub fn log(report: &CapabilityReport) {
    let release = report.release.as_deref().unwrap_or("unknown");
    let kernel = report
        .kernel
        .map_or_else(|| "unknown".to_string(), |k| k.to_string());
    tracing::info!(
        kernel = %kernel,
        release,
        family = distribution_family(release),
        active = report.active_count(),
        of = report.entries.len(),
        "kernel capabilities above the floor"
    );
    for entry in &report.entries {
        let Some(inactive) = entry.inactive.as_ref() else {
            continue;
        };
        let capability = entry.capability.id;
        let reason = inactive.describe();
        let fallback = entry.capability.fallback;
        let code = inactive.error_code();
        if let Some(hint) = entry.hint.as_deref() {
            tracing::info!(
                capability,
                cause = inactive.code(),
                error.code = %code,
                error.doc = %code.doc_url(),
                error.message = %reason,
                fallback,
                hint,
                "capability inactive"
            );
        } else {
            tracing::info!(
                capability,
                cause = inactive.code(),
                error.code = %code,
                error.doc = %code.doc_url(),
                error.message = %reason,
                fallback,
                "capability inactive"
            );
        }
    }
}

static REPORT: OnceLock<CapabilityReport> = OnceLock::new();

/// Build the report once, after every probe and attach of the start-up has
/// answered, log it, and keep it. Later calls return the same report and log
/// nothing, so a reload or a timer never repeats the lines.
pub fn init_cached() -> &'static CapabilityReport {
    REPORT.get_or_init(|| {
        let report = from_host();
        log(&report);
        report
    })
}

/// The report the start-up built, or `None` before it has.
#[must_use]
pub fn cached() -> Option<&'static CapabilityReport> {
    REPORT.get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::capabilities::find;

    fn k(major: u32, minor: u32) -> KernelVersion {
        KernelVersion { major, minor }
    }

    #[test]
    fn a_kernel_that_lacks_the_kfunc_is_not_declared_not_active() {
        let signal = find("immediate_signal").expect("entry");
        let e = Evidence::Kfunc {
            declared: Some(false),
            load: Load::Refused("not declared".into()),
        };
        let inactive = classify(signal, true, &e).expect("inactive");
        assert_eq!(inactive, Inactive::NotDeclared);
        assert!(
            !inactive.describe().contains("needs"),
            "no version is named"
        );
    }

    #[test]
    fn a_probe_that_could_not_run_says_nothing_about_the_kernel() {
        let e = Evidence::Kfunc {
            declared: Some(false),
            load: Load::NotRun("the load needs a BPF token and none was granted".into()),
        };
        let signal = find("immediate_signal").expect("entry");
        let inactive = classify(signal, true, &e).expect("inactive");
        assert_eq!(inactive.code(), "not_probed");
        let said = inactive.describe();
        assert!(!said.contains("needs 6."), "{said}");
        assert!(!said.contains("found 6."), "{said}");
        assert!(!said.contains("kernel does not"), "{said}");
        assert!(said.contains("BPF token"), "{said}");
    }

    #[test]
    fn the_lsm_comes_before_a_refusal() {
        let file = find("file_kfuncs").expect("entry");
        let e = Evidence::Kfunc {
            declared: Some(true),
            load: Load::Refused("sleepable programs refused".into()),
        };
        assert_eq!(classify(file, false, &e), Some(Inactive::LsmInactive));
        assert_eq!(
            classify(file, true, &e),
            Some(Inactive::Refused("sleepable programs refused".into()))
        );
    }

    #[test]
    fn declared_and_loaded_is_still_inactive_without_the_lsm_it_needs() {
        let file = find("file_kfuncs").expect("entry");
        let e = Evidence::Kfunc {
            declared: Some(true),
            load: Load::Loaded,
        };
        assert_eq!(classify(file, false, &e), Some(Inactive::LsmInactive));
        assert_eq!(classify(file, true, &e), None);
    }

    #[test]
    fn the_xdp_pull_is_active_only_where_its_probe_loaded() {
        let pull = find("xdp_pull_data").expect("entry");
        let loaded = xdp_pull_evidence(Some(&XdpPullStatus {
            declared: Some(true),
            loads: Some(true),
            reason: None,
        }));
        assert_eq!(classify(pull, false, &loaded), None);

        let undeclared = xdp_pull_evidence(Some(&XdpPullStatus {
            declared: Some(false),
            loads: Some(false),
            reason: Some("this kernel does not declare bpf_xdp_pull_data".into()),
        }));
        assert_eq!(
            classify(pull, false, &undeclared),
            Some(Inactive::NotDeclared)
        );

        let refused = xdp_pull_evidence(Some(&XdpPullStatus {
            declared: Some(true),
            loads: Some(false),
            reason: Some("the verifier said no".into()),
        }));
        assert_eq!(
            classify(pull, false, &refused),
            Some(Inactive::Refused("the verifier said no".into()))
        );

        let unprobed = xdp_pull_evidence(None);
        assert_eq!(
            classify(pull, false, &unprobed).expect("inactive").code(),
            "not_probed"
        );
    }

    #[test]
    fn program_signing_is_active_only_where_the_kernel_read_the_signature() {
        let signing = find("bpf_prog_signing").expect("entry");
        let read = prog_signing_evidence(Some(&ProgSigningStatus {
            verifies: Some(true),
            reason: None,
        }));
        assert_eq!(classify(signing, false, &read), None);

        let absent = prog_signing_evidence(Some(&ProgSigningStatus {
            verifies: Some(false),
            reason: Some("no signature field".into()),
        }));
        assert_eq!(
            classify(signing, true, &absent),
            Some(Inactive::NotDeclared)
        );

        let not_asked = prog_signing_evidence(Some(&ProgSigningStatus {
            verifies: None,
            reason: Some("no bpf system call".into()),
        }));
        assert_eq!(
            classify(signing, true, &not_asked),
            Some(Inactive::NotProbed("no bpf system call".into()))
        );

        let unprobed = prog_signing_evidence(None);
        assert_eq!(
            classify(signing, true, &unprobed).expect("inactive").code(),
            "not_probed"
        );
    }

    #[test]
    fn the_immediate_signal_says_which_of_the_kernel_or_the_configuration_is_why() {
        let entry = find("immediate_signal").expect("entry");
        let loaded = immediate_signal_evidence(&DirectSignalProbe {
            declared: Some(true),
            loaded: true,
            reason: None,
        });
        assert_eq!(classify(entry, false, &loaded), None);

        let undeclared = immediate_signal_evidence(&DirectSignalProbe {
            declared: Some(false),
            loaded: false,
            reason: Some("the kernel does not declare bpf_send_signal_task".into()),
        });
        assert_eq!(
            classify(entry, false, &undeclared),
            Some(Inactive::NotDeclared)
        );

        let refused = immediate_signal_evidence(&DirectSignalProbe {
            declared: Some(true),
            loaded: false,
            reason: Some("the kernel refused the signal program (errno 22)".into()),
        });
        assert_eq!(
            classify(entry, false, &refused),
            Some(Inactive::Refused(
                "the kernel refused the signal program (errno 22)".into()
            ))
        );

        let off = immediate_signal_evidence(&DirectSignalProbe::default());
        assert_eq!(
            classify(entry, false, &off).expect("inactive").code(),
            "not_probed"
        );
    }

    #[test]
    fn the_whole_record_says_which_of_the_kernel_or_the_configuration_is_why() {
        let entry = find("dlp_whole_record").expect("entry");
        let kept = dlp_record_evidence(&DlpRecordStatus {
            declared: Some(true),
            loaded: true,
            reason: None,
            record_bytes: 16_384,
        });
        assert_eq!(classify(entry, false, &kept), None);

        let undeclared = dlp_record_evidence(&DlpRecordStatus {
            declared: Some(false),
            loaded: false,
            reason: Some("the kernel BTF does not declare it".into()),
            record_bytes: 0,
        });
        assert_eq!(
            classify(entry, false, &undeclared),
            Some(Inactive::NotDeclared)
        );

        let refused = dlp_record_evidence(&DlpRecordStatus {
            declared: Some(true),
            loaded: false,
            reason: Some("the verifier refused the call".into()),
            record_bytes: 0,
        });
        assert_eq!(
            classify(entry, false, &refused),
            Some(Inactive::Refused("the verifier refused the call".into()))
        );

        let off = dlp_record_evidence(&DlpRecordStatus::default());
        let Some(Inactive::NotProbed(why)) = classify(entry, false, &off) else {
            panic!("DLP off is not probed");
        };
        assert!(why.contains("dlp.enabled"), "{why}");
    }

    #[test]
    fn the_cgroup_label_read_says_whether_the_kernel_or_the_agent_reads_it() {
        let entry = find("cgroup_labels").expect("entry");
        let loaded = cgroup_label_evidence(&CgroupLabelProbe {
            declared: Some(true),
            loaded: true,
            reason: None,
        });
        assert_eq!(classify(entry, false, &loaded), None);

        let undeclared = cgroup_label_evidence(&CgroupLabelProbe {
            declared: Some(false),
            loaded: false,
            reason: Some("the kernel does not declare bpf_cgroup_read_xattr".into()),
        });
        assert_eq!(
            classify(entry, false, &undeclared),
            Some(Inactive::NotDeclared)
        );

        let refused = cgroup_label_evidence(&CgroupLabelProbe {
            declared: Some(true),
            loaded: false,
            reason: Some("the verifier refused workload_connect4_labelled: R1 invalid".into()),
        });
        assert_eq!(
            classify(entry, false, &refused).expect("inactive").code(),
            "refused"
        );

        let not_loaded = cgroup_label_evidence(&CgroupLabelProbe::default());
        assert_eq!(
            classify(entry, false, &not_loaded)
                .expect("inactive")
                .code(),
            "not_probed"
        );
    }

    #[test]
    fn an_attach_turned_off_in_the_configuration_is_not_probed() {
        let signal = find("process_signal").expect("entry");
        let e = attach_evidence(
            false,
            Some("stopping a process is turned off in the configuration".into()),
        );
        assert_eq!(
            classify(signal, true, &e),
            Some(Inactive::NotProbed(
                "stopping a process is turned off in the configuration".into()
            ))
        );
        let never = attach_evidence(false, None);
        assert_eq!(
            classify(signal, true, &never).expect("inactive").code(),
            "not_probed"
        );
    }

    #[test]
    fn departure_time_is_active_only_where_fq_sits_under_the_shaper() {
        let edt = find("qos_departure_time").expect("entry");
        assert_eq!(classify(edt, true, &departure_time_evidence(Some(1))), None);
        let without_fq = classify(edt, true, &departure_time_evidence(Some(0))).expect("inactive");
        assert_ne!(without_fq.code(), "not_probed");
        assert_eq!(
            classify(edt, true, &departure_time_evidence(None))
                .expect("inactive")
                .code(),
            "not_probed"
        );
    }

    #[test]
    fn routing_policies_are_active_only_once_a_rule_is_written() {
        let entry = find("routing_policies").expect("entry");
        assert_eq!(
            classify(entry, true, &routing_policy_evidence(Some((2, None)))),
            None
        );
        let refused = classify(
            entry,
            true,
            &routing_policy_evidence(Some((0, Some("CAP_NET_ADMIN".into())))),
        )
        .expect("inactive");
        assert_ne!(refused.code(), "not_probed");
        assert_eq!(
            classify(entry, true, &routing_policy_evidence(None))
                .expect("inactive")
                .code(),
            "not_probed"
        );
    }

    #[test]
    fn an_lsm_attach_refused_on_a_host_without_the_lsm_names_the_lsm() {
        let guard = find("self_protection").expect("entry");
        let e = attach_evidence(false, Some("the LSM hook did not attach".into()));
        assert_eq!(classify(guard, false, &e), Some(Inactive::LsmInactive));
        assert_eq!(
            classify(guard, true, &e),
            Some(Inactive::Refused("the LSM hook did not attach".into()))
        );
    }

    #[test]
    fn the_lsm_entry_separates_a_build_from_a_boot() {
        let lsm = find("bpf_lsm").expect("entry");
        let booted_without = Evidence::Lsm {
            active: false,
            built: Some(true),
            read: true,
        };
        assert_eq!(
            classify(lsm, false, &booted_without),
            Some(Inactive::LsmInactive)
        );
        let built_without = Evidence::Lsm {
            active: false,
            built: Some(false),
            read: true,
        };
        assert_eq!(
            classify(lsm, false, &built_without),
            Some(Inactive::NotDeclared)
        );
        let unread = Evidence::Lsm {
            active: false,
            built: None,
            read: false,
        };
        assert_eq!(
            classify(lsm, false, &unread).expect("inactive").code(),
            "not_probed"
        );
    }

    #[test]
    fn the_report_answers_every_entry_and_a_missing_one_is_not_probed() {
        let report = build(Some("6.18.12+deb13-amd64".into()), true, None, &|id| {
            (id == "bpf_lsm").then_some(Evidence::Lsm {
                active: true,
                built: Some(true),
                read: true,
            })
        });
        assert_eq!(report.kernel, Some(k(6, 18)));
        assert_eq!(report.entries.len(), CATALOGUE.len());
        assert_eq!(report.active_count(), 1);
        for e in report.entries.iter().filter(|e| !e.active()) {
            assert_eq!(e.inactive.as_ref().expect("inactive").code(), "not_probed");
        }
    }

    #[test]
    fn each_reason_gets_the_hint_that_could_change_it() {
        let lsm_off = "add bpf to the lsm= kernel boot parameter: lsm=landlock,bpf";
        let report = build(
            Some("6.18.12+deb13-amd64".into()),
            false,
            Some(lsm_off),
            &|id| match id {
                "bpf_lsm" => Some(Evidence::Lsm {
                    active: false,
                    built: Some(true),
                    read: true,
                }),
                "immediate_signal" => Some(Evidence::Kfunc {
                    declared: Some(false),
                    load: Load::Refused("not declared".into()),
                }),
                "dlp_whole_record" => Some(Evidence::Kfunc {
                    declared: Some(true),
                    load: Load::Refused("invalid argument".into()),
                }),
                _ => None,
            },
        );
        let entry = |id: &str| {
            report
                .entries
                .iter()
                .find(|e| e.capability.id == id)
                .expect("entry")
        };
        assert_eq!(entry("bpf_lsm").hint.as_deref(), Some(lsm_off));
        assert_eq!(
            entry("write_refusal").hint,
            None,
            "not probed names no change"
        );
        assert_eq!(
            entry("immediate_signal").hint,
            None,
            "the floor guarantees it exists, so no kernel is named"
        );
        assert_eq!(
            entry("dlp_whole_record").hint,
            None,
            "a refusal names no change"
        );
    }

    /// Collects every formatted line a subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_log(report: &CapabilityReport) -> Vec<String> {
        let sink = Captured::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::with_default(subscriber, || log(report));
        let bytes = sink
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes)
            .expect("utf-8")
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_debian_612_host_without_the_lsm_logs_what_is_off_and_how_to_switch_it_on() {
        let lsm_off = "add bpf to the lsm= kernel boot parameter, keeping the modules already \
                       active, and reboot: lsm=landlock,yama,apparmor,bpf";
        let report = build(
            Some("6.18.12+deb13-amd64".into()),
            false,
            Some(lsm_off),
            &|id| match id {
                "bpf_lsm" => Some(Evidence::Lsm {
                    active: false,
                    built: Some(true),
                    read: true,
                }),
                "file_kfuncs" | "copy_from_user_str" => Some(Evidence::Kfunc {
                    declared: Some(true),
                    load: Load::Refused("sleepable programs need the BPF LSM".into()),
                }),
                "xdp_pull_data" | "dlp_whole_record" => Some(Evidence::Kfunc {
                    declared: Some(true),
                    load: Load::Loaded,
                }),
                "attribution" | "process_tracing" | "workload_firewall" | "quarantine" => {
                    Some(attach_evidence(true, None))
                }
                "process_signal" => Some(attach_evidence(
                    false,
                    Some("stopping a process is turned off in the configuration".into()),
                )),
                "immediate_signal" => Some(Evidence::Kfunc {
                    declared: Some(false),
                    load: Load::Refused("the kernel does not declare bpf_send_signal_task".into()),
                }),
                "network_executables"
                | "write_refusal"
                | "self_protection"
                | "tamper_protection" => Some(attach_evidence(
                    false,
                    Some("the LSM program did not attach".into()),
                )),
                _ => None,
            },
        );
        let lines = captured_log(&report);
        assert!(lines.iter().all(|l| l.contains(" INFO ")), "{lines:#?}");
        let summary: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("kernel capabilities above the floor"))
            .collect();
        assert_eq!(summary.len(), 1, "{lines:#?}");
        assert!(summary[0].contains("kernel=6.18"), "{}", summary[0]);
        assert!(summary[0].contains("family=\"debian\""), "{}", summary[0]);
        assert!(summary[0].contains("active=6"), "{}", summary[0]);

        let inactive: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("capability inactive"))
            .collect();
        assert_eq!(inactive.len(), report.entries.len() - report.active_count());
        for entry in report.entries.iter().filter(|e| !e.active()) {
            let line = inactive
                .iter()
                .find(|l| l.contains(&format!("capability=\"{}\"", entry.capability.id)))
                .expect("a line for every inactive entry");
            assert!(line.contains(entry.capability.fallback), "{line}");
            match entry.inactive.as_ref().expect("inactive") {
                Inactive::LsmInactive => assert!(line.contains("lsm="), "{line}"),
                Inactive::NotProbed(_) => {
                    assert!(!line.contains("hint="), "{line}");
                    assert!(!line.contains("kernel stream"), "{line}");
                    assert!(!line.contains("backports"), "{line}");
                }
                _ => {}
            }
        }
        let signal = inactive
            .iter()
            .find(|l| l.contains("capability=\"process_signal\""))
            .expect("signal line");
        assert!(signal.contains("cause=\"not_probed\""), "{signal}");
        assert!(signal.contains("off in the configuration"), "{signal}");
        for id in ["bpf_lsm", "file_kfuncs", "write_refusal", "self_protection"] {
            let line = inactive
                .iter()
                .find(|l| l.contains(&format!("capability=\"{id}\"")))
                .expect("line");
            assert!(line.contains("cause=\"lsm_inactive\""), "{line}");
            assert!(line.contains("lsm=landlock,yama,apparmor,bpf"), "{line}");
        }
    }

    #[test]
    fn declarations_fold_to_all_any_missing_or_unreadable() {
        assert_eq!(
            fold_declared([Some(true), Some(true)].into_iter()),
            Some(true)
        );
        assert_eq!(
            fold_declared([Some(true), Some(false)].into_iter()),
            Some(false)
        );
        assert_eq!(fold_declared([Some(false), None].into_iter()), None);
    }

    #[test]
    fn the_tpm_entries_read_what_the_warden_answered() {
        let quote = find("tpm_quote").expect("entry");
        let ima = find("ima_executables").expect("entry");
        let judge = |c: &Capability, reading: Option<TpmReading>| {
            classify(c, false, &warden_tpm_evidence(c.id, reading.as_ref()))
        };
        let ready = |in_ima: bool| {
            Some(TpmReading::Answered(TpmStatus::Ready {
                pcr: 13,
                log_full: false,
                executable_in_ima: in_ima,
            }))
        };

        assert_eq!(judge(quote, ready(false)), None);
        assert_eq!(judge(ima, ready(true)), None);
        assert_eq!(
            judge(ima, ready(false)),
            Some(Inactive::Refused(
                "IMA's list does not hold the warden's executable with a SHA-256 digest".into()
            ))
        );

        let off = Some(TpmReading::NotAsked(
            "attestation.tpm.enabled is false".into(),
        ));
        for c in [quote, ima] {
            assert_eq!(
                judge(c, off.clone()),
                Some(Inactive::NotProbed(
                    "attestation.tpm.enabled is false".into()
                ))
            );
            assert_eq!(judge(c, None).expect("inactive").code(), "not_probed");
            assert_eq!(
                judge(c, Some(TpmReading::Answered(TpmStatus::Disabled)))
                    .expect("inactive")
                    .code(),
                "not_probed"
            );
        }

        let unavailable = Some(TpmReading::Answered(TpmStatus::Unavailable {
            reason: "no TPM at /dev/tpmrm0".into(),
        }));
        assert_eq!(
            judge(quote, unavailable.clone()),
            Some(Inactive::Refused("no TPM at /dev/tpmrm0".into()))
        );
        assert_eq!(
            judge(ima, unavailable).expect("inactive").code(),
            "not_probed",
            "IMA is read only once the TPM answers"
        );
    }
}
