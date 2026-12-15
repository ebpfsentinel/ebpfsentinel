use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use infrastructure::config::{AgentConfig, ConfigError};
use serde::Serialize;
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::state::AppState;

// ── Response types ────────────────────────────────────────────────

/// What a reload, or a configuration write that reloads, left running.
#[derive(Serialize, ToSchema)]
pub struct ReloadResponse {
    /// `ok` once the agent runs the file, `pending` when the reload had not
    /// finished within the bound the endpoint waits.
    pub status: String,
    pub message: String,
    /// Settings the file changes since the agent started that a reload does
    /// not apply: they take effect at the next restart. Blocks are named by
    /// their key, a key inside a reloaded block by its dotted path. Empty
    /// when the agent runs everything the file says, or when the reload is
    /// still pending.
    pub pending_restart: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ProgramStatus {
    pub name: String,
    pub loaded: bool,
    /// Code of the last failure of a program that is not loaded, absent for
    /// one that is or that nobody asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// The page that code names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// The failure as the loader worded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The last failure of one program, with its code and the page that fixes it.
#[derive(Serialize, ToSchema)]
pub struct LoadFailureEntry {
    pub program: String,
    pub error_code: String,
    pub doc: String,
    pub error: String,
}

impl From<adapters::ebpf::load_failure::LoadFailure> for LoadFailureEntry {
    fn from(f: adapters::ebpf::load_failure::LoadFailure) -> Self {
        Self {
            program: f.program,
            error_code: f.code.as_str().to_string(),
            doc: f.code.doc_url(),
            error: f.message,
        }
    }
}

/// One attach the kernel refused, and what is standing in the way.
#[derive(Serialize, ToSchema)]
pub struct AttachBlockEntry {
    /// Always `EBPF-005`, with the page that explains a refused attach.
    pub error_code: String,
    pub doc: String,
    pub program: String,
    pub interface: String,
    /// Operator-readable sentence: what the kernel said, translated against
    /// what is actually on the interface right now.
    pub reason: String,
    /// True when the interface already carries somebody else's XDP program,
    /// the nested-XDP case that Docker and Kubernetes produce.
    pub nested_xdp: bool,
}

#[derive(Serialize, ToSchema)]
pub struct EbpfStatusResponse {
    pub programs: Vec<ProgramStatus>,
    /// Attaches that lost, if any. `programs[].loaded` says a program is in
    /// the kernel; this says whether it reached the wire.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attach_blocked: Vec<AttachBlockEntry>,
}

/// One `(program type, helper)` answer from the startup probe.
#[derive(Serialize, ToSchema)]
pub struct HelperSupportEntry {
    pub program_type: String,
    pub helper: String,
    pub supported: bool,
}

/// A helper an object needs that this kernel does not offer for its type.
#[derive(Serialize, ToSchema)]
pub struct MissingHelperEntry {
    pub object: String,
    pub program_type: String,
    pub helper: String,
    /// The same fact as one sentence, for logs and support tickets.
    pub detail: String,
}

/// A program the kernel took only with an optional kfunc call neutralized:
/// it runs, on its fallback path, until a restart after the kfunc's module
/// is loaded.
#[derive(Serialize, ToSchema)]
pub struct DegradedProgramEntry {
    /// Program name as keyed in its object.
    pub program: String,
    /// The kfuncs whose calls answer `-EOPNOTSUPP`.
    pub kfuncs: Vec<String>,
    /// Whether the kernel BTF declares them; `false` usually means the
    /// module registering them is not loaded.
    pub declared: bool,
    /// Why, in one sentence.
    pub reason: String,
}

/// A configured rule that takes effect only in part because a program it
/// runs in is degraded.
#[derive(Serialize, ToSchema)]
pub struct WeakenedRuleEntry {
    /// The engine the rule belongs to, e.g. `nat`.
    pub area: String,
    /// The rule, what it loses and how to get it back.
    pub detail: String,
}

/// One uprobe the DLP module currently holds a link for.
#[derive(Serialize, ToSchema)]
pub struct UprobeEntry {
    /// Library basename.
    pub lib: String,
    /// Path the link was created against, as the loader saw it.
    pub path: String,
    /// Block device of the probed file.
    pub dev: u64,
    /// Inode of the probed file. With `dev`, the identity two runs are compared
    /// on: the same path can name a different file after a package upgrade.
    pub ino: u64,
    /// Loader name of the eBPF program behind the probe.
    pub program: String,
    /// Exported symbol the probe sits on.
    pub symbol: String,
    /// File offset the link was created at. A changed offset for an unchanged
    /// inode is a resolution regression, not a new build.
    pub offset: u64,
    /// The probe fires on return rather than on entry.
    pub retprobe: bool,
    /// `BPF_LINK_CREATE` was issued by the warden (rootless posture) rather than
    /// by the agent itself.
    pub brokered: bool,
    /// The attachment survives a reconcile that finds no process mapping the
    /// inode - the cold-start system-library fallback.
    pub sticky: bool,
}

/// The uprobe set the DLP module currently holds.
///
/// An empty list is a real answer, and always the same one: no TLS payload is
/// being read. It covers a DLP module that is not loaded, a scan that resolved
/// nothing, and a datapath that has been detached.
#[derive(Serialize, ToSchema)]
pub struct UprobeInventoryResponse {
    /// Distinct libraries carrying probes.
    pub libraries: usize,
    /// Every probe, ordered by inode then symbol so two runs diff cleanly.
    pub probes: Vec<UprobeEntry>,
}

/// What the kernel answered when the agent probed it at startup.
///
/// `probed = false` means the probe could not run, **not** that the kernel
/// lacks anything: `helpers` and `missing_required` are then empty because
/// nothing was measured, and `reason` says why. Treating that as a capability
/// report would invert its meaning.
#[derive(Serialize, ToSchema)]
pub struct KernelFeaturesResponse {
    pub probed: bool,
    pub reason: Option<String>,
    /// How the agent loads its objects, which is why a probe needing
    /// `CAP_BPF` can be unavailable on a host where every program loads.
    pub load_mode: String,
    pub program_types: Vec<ProgramTypeSupport>,
    pub helpers: Vec<HelperSupportEntry>,
    pub missing_required: Vec<MissingHelperEntry>,
    /// Whether the socket-attribution hooks are on this host's cgroup, and
    /// why not where they are not. Read from what the attach actually did,
    /// not from the probe: a kernel that supports the program type can still
    /// refuse the attach, and a flow with no workload on it is the same
    /// silence either way.
    pub attribution: AttributionReport,
    /// Whether the exec and exit tracepoints behind the process table are on
    /// this host, and why not where they are not. Read the same way as the
    /// attribution block above: from what the attach did.
    pub process_tracing: ProcessTracingReport,
    /// Whether the hooks deciding a workload rule are on this host's cgroup.
    /// Read the same way as the two blocks above, and asked more often than
    /// either: a rule naming a binary is the one kind of rule whose absence
    /// nothing on the wire makes visible.
    pub workload_firewall: WorkloadFirewallReport,
    /// Whether this node can stop the process behind a flow, and with what.
    /// Reported whether or not the capability is on, because the blast radius
    /// of an action has to be readable before somebody arms it.
    pub process_signal: ProcessSignalReport,
    /// Whether this node can cut a workload off the network while leaving it
    /// running, and whether that cut reaches the flows it already holds.
    /// Reported whether or not the capability is on, for the same reason as
    /// the block above.
    pub quarantine: QuarantineReport,
    /// Whether an LSM program can attach on this host. Read from the host
    /// rather than from any attach, because it is asked before anything that
    /// needs it is configured, and the kernel version does not answer it.
    pub bpf_lsm: BpfLsmReport,
    /// Whether the kernel reads a signature in a program load and checks it
    /// against a keyring. Asked by loading a trivial program with a
    /// signature attached, never by the kernel version.
    pub bpf_prog_signing: BpfProgSigningReport,
    /// Whether the kernel decides which executables reach the network, and
    /// whether it refuses or only reports. Reported whether or not the list is
    /// configured, with the reason it is not in force.
    pub network_executables: NetworkExecutablesReport,
    /// Whether the kernel refuses a write-open past a count under the
    /// watched data paths, or the first by an unexpected executable under
    /// the system paths, and whether it refuses or only counts. Reported
    /// whether or not it is configured, with the reason it is not in force.
    pub write_refusal: WriteRefusalReport,
    /// Whether the kernel refuses every other task a writable descriptor to
    /// the agent's maps and a descriptor to its links. A node without the
    /// BPF LSM says it is unprotected and why, rather than saying nothing.
    pub self_protection: SelfProtectionReport,
    /// Whether the agent loaded the programs that read the kernel before it
    /// read any input and handed those attached by name to the warden, and
    /// which the warden holds. Without a warden nothing is handed over, and
    /// it says why.
    pub preload: PreloadReport,
    /// Whether the kfuncs that read a task's executable and a file's path
    /// and attributes are usable here. Each is declared or not by the
    /// kernel's BTF, and usable only where a sleepable LSM program loads and
    /// the BPF LSM is active, so the report says which of the three failed.
    pub file_kfuncs: FileKfuncReport,
    /// Kernel facts a shipped program rests on, each with the program it
    /// serves, which is attached only where this host confirmed the fact.
    pub kfunc_features: KfuncFeaturesReport,
    /// Every capability above the kernel floor, active or not, with why not
    /// and how to switch it on. The blocks above are the detail each probe
    /// or attach gives; this is the one answer an estate compares host by
    /// host. A capability is active on evidence from this host, never because
    /// of the kernel's version.
    pub capabilities: Vec<CapabilityEntry>,
    /// Every program whose last load neutralized an optional kfunc call.
    /// Empty means every loaded program kept every call.
    pub degraded_programs: Vec<DegradedProgramEntry>,
    /// The configured rules those programs cannot apply in full, each
    /// naming the rule and saying to restart after loading the module.
    pub weakened_rules: Vec<WeakenedRuleEntry>,
    /// The last load failure of each program that failed, with its code and
    /// the page that fixes it. Empty where every program asked for loaded.
    pub load_failures: Vec<LoadFailureEntry>,
}

/// One capability above the kernel floor, as this host answers it.
#[derive(Serialize, ToSchema)]
pub struct CapabilityEntry {
    /// Stable identifier, the same as the metric's `capability` label.
    pub id: String,
    /// What it gives where it is active.
    pub unlocks: String,
    pub active: bool,
    /// Why not, as a word to match on: `not_declared`, `lsm_inactive`,
    /// `not_probed` or `refused`. Absent when active.
    /// `not_probed` says nothing about the kernel.
    pub cause: Option<String>,
    /// Why not, in one sentence. Absent when active.
    pub reason: Option<String>,
    /// The error code of the cause, such as `KRN-004`. Absent when active.
    pub error_code: Option<String>,
    /// The page that explains the cause and its fix. Absent when active.
    pub doc: Option<String>,
    /// The kernel that introduced what it rests on, or the floor. Never used
    /// to decide `active`.
    pub since: String,
    /// What runs where it is absent.
    pub fallback: String,
    /// How to switch it on here: a boot parameter to set. Absent when
    /// active, when the probe could not run and when the kernel refused,
    /// since none of those names a change that would help.
    pub hint: Option<String>,
}

impl CapabilityEntry {
    fn all(report: &adapters::ebpf::capability_report::CapabilityReport) -> Vec<Self> {
        report
            .entries
            .iter()
            .map(|entry| Self {
                id: entry.capability.id.to_string(),
                unlocks: entry.capability.unlocks.to_string(),
                active: entry.active(),
                cause: entry.inactive.as_ref().map(|i| i.code().to_string()),
                reason: entry
                    .inactive
                    .as_ref()
                    .map(adapters::ebpf::capability_report::Inactive::describe),
                error_code: entry.inactive.as_ref().map(|i| i.error_code().to_string()),
                doc: entry.inactive.as_ref().map(|i| i.error_code().doc_url()),
                since: entry.capability.since.to_string(),
                fallback: entry.capability.fallback.to_string(),
                hint: entry.hint.clone(),
            })
            .collect()
    }
}

/// What this host answered about the kfuncs a future program would rest on.
#[derive(Serialize, ToSchema)]
pub struct KfuncFeaturesReport {
    /// False until startup has run the probe; `features` is then empty.
    pub probed: bool,
    pub features: Vec<KfuncFeatureEntry>,
}

/// One kernel fact, the kfuncs it rests on and what it would be used for.
#[derive(Serialize, ToSchema)]
pub struct KfuncFeatureEntry {
    pub name: String,
    /// What the agent would use it for.
    pub consumer: String,
    pub kfuncs: Vec<DeclaredKfuncEntry>,
    /// Whether a program was loaded to confirm it, or the BTF alone was read.
    pub load_tested: bool,
    /// True when a load confirmed it, false when the kernel lacks or refused
    /// it, absent when nothing could confirm it either way.
    pub usable: Option<bool>,
    /// Why it is not confirmed, in one sentence.
    pub reason: Option<String>,
}

/// One kfunc and whether the kernel declares it.
#[derive(Serialize, ToSchema)]
pub struct DeclaredKfuncEntry {
    pub name: String,
    /// Absent when the kernel's BTF could not be read.
    pub declared: Option<bool>,
}

impl From<Option<&[adapters::ebpf::kfunc_feature_probe::KfuncFeature]>> for KfuncFeaturesReport {
    fn from(features: Option<&[adapters::ebpf::kfunc_feature_probe::KfuncFeature]>) -> Self {
        let Some(features) = features else {
            return Self {
                probed: false,
                features: Vec::new(),
            };
        };
        Self {
            probed: true,
            features: features
                .iter()
                .map(|f| KfuncFeatureEntry {
                    name: f.name.to_string(),
                    consumer: f.consumer.to_string(),
                    kfuncs: f
                        .kfuncs
                        .iter()
                        .map(|k| DeclaredKfuncEntry {
                            name: k.name.to_string(),
                            declared: k.declared,
                        })
                        .collect(),
                    load_tested: f.load_tested,
                    usable: f.usable,
                    reason: f.reason.clone(),
                })
                .collect(),
        }
    }
}

/// What this host answered about the file kfuncs.
#[derive(Serialize, ToSchema)]
pub struct FileKfuncReport {
    /// False until startup has run the probe; every other field is then empty.
    pub probed: bool,
    /// Whether a sleepable LSM program loads. Absent when the probe could not
    /// run, which proves nothing either way.
    pub sleepable_lsm: Option<bool>,
    /// Why it does not load, or why nothing was measured.
    pub sleepable_reason: Option<String>,
    pub kfuncs: Vec<FileKfuncEntry>,
    /// The one change on this host that would make them usable, when there is one.
    pub remedy: Option<String>,
}

/// One file kfunc on this host.
#[derive(Serialize, ToSchema)]
pub struct FileKfuncEntry {
    pub name: String,
    /// Whether the kernel's BTF declares it. Absent when the BTF could not be read.
    pub declared: Option<bool>,
    pub usable: bool,
    /// The first condition that failed, when it is not usable.
    pub reason: Option<String>,
}

impl From<Option<&adapters::ebpf::file_kfunc_probe::FileKfuncStatus>> for FileKfuncReport {
    fn from(status: Option<&adapters::ebpf::file_kfunc_probe::FileKfuncStatus>) -> Self {
        let Some(status) = status else {
            return Self {
                probed: false,
                sleepable_lsm: None,
                sleepable_reason: Some("startup has not run the file kfunc probe".to_string()),
                kfuncs: Vec::new(),
                remedy: None,
            };
        };
        Self {
            probed: true,
            sleepable_lsm: status.sleepable.loads,
            sleepable_reason: status.sleepable.reason.clone(),
            kfuncs: status
                .kfuncs
                .iter()
                .map(|k| FileKfuncEntry {
                    name: k.name.to_string(),
                    declared: k.declared,
                    usable: k.usable,
                    reason: k.reason.clone(),
                })
                .collect(),
            remedy: status.remedy.clone(),
        }
    }
}

/// Whether the agent's own maps and links are guarded on this host.
#[derive(Serialize, ToSchema)]
pub struct SelfProtectionReport {
    /// Both hooks are attached and the agent's objects are in the sets.
    pub protected: bool,
    /// How many of the agent's maps no other task may open for writing.
    pub maps: usize,
    /// How many of the agent's links no other task may open.
    pub links: usize,
    /// How many thread groups are allowed past the guard: the agent, and
    /// the warden when the agent runs rootless.
    pub tasks: usize,
    /// Why the node is unprotected, in one sentence.
    pub reason: Option<String>,
}

impl From<adapters::ebpf::bpf_guard::BpfGuardStatus> for SelfProtectionReport {
    fn from(status: adapters::ebpf::bpf_guard::BpfGuardStatus) -> Self {
        let reason = match (status.protected, status.reason) {
            (true, _) => None,
            (false, Some(reason)) => Some(reason),
            (false, None) => Some("the agent has not loaded the guard yet".to_string()),
        };
        Self {
            protected: status.protected,
            maps: status.maps,
            links: status.links,
            tasks: status.tasks,
            reason,
        }
    }
}

/// Whether the kernel-reading programs were loaded before input and handed
/// over to the warden.
#[derive(Serialize, ToSchema)]
pub struct PreloadReport {
    /// Start-up loaded them before reading input and handed those attached
    /// by name to the warden; an object it did not load is refused after.
    pub handed_over: bool,
    /// The programs the warden holds and attaches to their listed target.
    pub held: Vec<String>,
    /// Why nothing was handed over, in one sentence.
    pub reason: Option<String>,
}

impl From<adapters::ebpf::preload::PreloadStatus> for PreloadReport {
    fn from(status: adapters::ebpf::preload::PreloadStatus) -> Self {
        Self {
            handed_over: status.handed_over,
            held: status.held,
            reason: status.reason,
        }
    }
}

/// What became of the network executables list on this host.
#[derive(Serialize, ToSchema)]
pub struct NetworkExecutablesReport {
    /// Both hooks are attached and deciding.
    pub attached: bool,
    /// An executable outside the list is refused rather than reported.
    pub enforcing: bool,
    /// How many distinct executables the kernel holds, the agent included.
    pub executables: usize,
    /// Why the list is not in force, in one sentence.
    pub reason: Option<String>,
}

impl From<adapters::ebpf::exec_network::ExecNetworkStatus> for NetworkExecutablesReport {
    fn from(status: adapters::ebpf::exec_network::ExecNetworkStatus) -> Self {
        Self {
            attached: status.attached,
            enforcing: status.enforcing,
            executables: status.executables,
            reason: status.reason,
        }
    }
}

/// What became of the write refusal on this host.
#[derive(Serialize, ToSchema)]
pub struct WriteRefusalReport {
    /// Both hooks are attached and deciding.
    pub attached: bool,
    /// A writer past the threshold is refused rather than counted.
    pub enforcing: bool,
    /// How many watched paths the kernel holds, both regimes.
    pub directories: usize,
    /// How many of them are system paths, refused at the first write by an
    /// executable not expected there.
    pub system_paths: usize,
    /// How many expected writers of the system paths the kernel holds.
    pub expected_writers: usize,
    /// Which mechanism refuses: `bpf_lsm`, or `fanotify` where the BPF LSM
    /// is not active. Absent while nothing does.
    pub route: Option<String>,
    /// How many inode marks the fanotify route holds; zero on the BPF LSM.
    pub marks: usize,
    /// Why the refusal is not in force, in one sentence.
    pub reason: Option<String>,
}

impl From<adapters::ebpf::write_refusal::WriteRefusalStatus> for WriteRefusalReport {
    fn from(status: adapters::ebpf::write_refusal::WriteRefusalStatus) -> Self {
        Self {
            attached: status.attached,
            enforcing: status.enforcing,
            directories: status.directories,
            system_paths: status.system,
            expected_writers: status.writers,
            route: status.route.map(|r| r.as_str().to_string()),
            marks: status.marks,
            reason: status.reason,
        }
    }
}

/// Whether the BPF LSM runs on this host, and what would make it run.
#[derive(Serialize, ToSchema)]
pub struct BpfLsmReport {
    /// `bpf` is among the active security modules.
    pub active: bool,
    /// Whether the kernel was built with the BPF LSM, read from its BTF.
    /// Absent when the BTF could not be read, which proves nothing either way.
    pub built: Option<bool>,
    /// The active security modules in the order the kernel runs them, empty
    /// when the list could not be read.
    pub modules: Vec<String>,
    /// Why an LSM program cannot attach here, in one sentence.
    pub reason: Option<String>,
    /// What would make it attach, in one sentence.
    pub remedy: Option<String>,
}

impl From<&adapters::ebpf::BpfLsmStatus> for BpfLsmReport {
    fn from(status: &adapters::ebpf::BpfLsmStatus) -> Self {
        Self {
            active: status.active,
            built: status.built,
            modules: status.modules.clone(),
            reason: status.reason.clone(),
            remedy: status.remedy.clone(),
        }
    }
}

/// Whether the kernel verifies BPF program signatures, as start-up asked it.
#[derive(Serialize, ToSchema)]
pub struct BpfProgSigningReport {
    /// Start-up asked the kernel. When false, `verifies` claims nothing.
    pub probed: bool,
    /// The kernel reads a signature and a keyring in a program load and
    /// checks one against the other.
    pub verifies: bool,
    /// Why it does not, or why nothing was asked, in one sentence.
    pub reason: Option<String>,
}

impl From<Option<&adapters::ebpf::prog_signing_probe::ProgSigningStatus>> for BpfProgSigningReport {
    fn from(status: Option<&adapters::ebpf::prog_signing_probe::ProgSigningStatus>) -> Self {
        let Some(status) = status else {
            return Self {
                probed: false,
                verifies: false,
                reason: Some("startup has not run the signed-load probe".to_string()),
            };
        };
        Self {
            probed: status.verifies.is_some(),
            verifies: status.verifies(),
            reason: status.reason.clone(),
        }
    }
}

/// What became of the cgroup socket hooks on this host.
#[derive(Serialize, ToSchema)]
pub struct AttributionReport {
    /// True only when every hook attached. A partial set is reported as not
    /// attached, because half the hooks make an absent workload mean two
    /// different things with nothing on the wire to tell them apart.
    pub attached: bool,
    /// The cgroup the hooks were attached to, or asked for.
    pub cgroup: String,
    /// The hooks that attached, named as the kernel programs are.
    pub hooks: Vec<String>,
    /// Why nothing is attached, in the words the attach failed with.
    pub reason: Option<String>,
    /// Whether the warden created the links, which is the rootless posture.
    pub brokered: bool,
}

/// What became of the workload firewall hooks on this host.
#[derive(Serialize, ToSchema)]
pub struct WorkloadFirewallReport {
    /// True only when every hook attached. There is no optional hook here:
    /// half the hooks is a policy that reads as in force and is not.
    pub attached: bool,
    /// The cgroup the hooks were attached to, or asked for.
    pub cgroup: String,
    /// The hooks that attached, named as the kernel programs are.
    pub hooks: Vec<String>,
    /// Why nothing is attached, in the words the attach failed with. A
    /// document carrying no workload rule loads no object, and says so here.
    pub reason: Option<String>,
    /// Whether the warden created the links, which is the rootless posture.
    pub brokered: bool,
    /// The rule on the DNS ports, absent while `firewall.dns_clients` is
    /// off. Carries what it does not see in the same answer, so a policy on
    /// two ports never reads as a policy on DNS as a whole.
    pub dns_rule: Option<DnsRuleReport>,
}

/// Which processes may resolve, and what a rule on the DNS ports leaves out.
#[derive(Serialize, ToSchema)]
pub struct DnsRuleReport {
    /// `observe` or `enforce`.
    pub mode: String,
    /// The destination ports the rule is decided on.
    pub ports: Vec<u16>,
    /// The resolvers every process may send DNS to, as CIDRs.
    pub resolvers: Vec<String>,
    /// How many workloads may send DNS anywhere, the agent not counted.
    pub clients: usize,
    /// What the rule does not decide, one sentence each: DNS over HTTPS, a
    /// query handed to a proxy, a resolver on another port, and what a
    /// listed resolver forwards.
    pub not_covered: Vec<String>,
}

/// What became of the two process tracepoints on this host.
// Each flag is a separate fact reported as it stands, not a state of one
// machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize, ToSchema)]
pub struct ProcessTracingReport {
    /// True only when every tracepoint attached. A partial set is reported
    /// as not attached: a table fed by exec alone never forgets a process,
    /// and one fed by exit alone never learns of one.
    pub attached: bool,
    /// The tracepoints that attached, named as the kernel programs are.
    pub tracepoints: Vec<String>,
    /// Why nothing is attached, in the words the attach failed with.
    pub reason: Option<String>,
    /// Whether the table keeps command lines, which is off unless the
    /// configuration asked for it.
    pub command_line: bool,
    /// The kernel copies each started process's arguments at exec. False
    /// means they are read from `/proc/<pid>/cmdline` once the exec is seen,
    /// which a process that has already exited leaves empty.
    pub command_line_kernel: bool,
    /// Why the kernel does not read the arguments, in one sentence. `None`
    /// when it does, or when command lines are not kept.
    pub command_line_reason: Option<String>,
    /// The kernel reads each process's parent and start time, and forks are
    /// followed. False on a kernel whose BTF does not describe the fields,
    /// where the parent comes from `/proc` once the process is seen.
    pub lineage: bool,
    /// Why the kernel does not read the parent, in one sentence.
    pub lineage_reason: Option<String>,
}

/// What this node can do to the process behind a flow.
#[derive(Serialize, ToSchema)]
pub struct ProcessSignalReport {
    /// True only when the capability is on in the configuration and the
    /// tracepoint attached. False is the ordinary answer: the capability is
    /// off unless a configuration asked for it.
    pub attached: bool,
    /// Why nothing can be stopped on this node, in one sentence.
    pub reason: Option<String>,
    /// The signal a kill would send, zero when nothing is armed.
    pub signal: u32,
    /// How long a target stays armed before the arming lapses. A target that
    /// makes no syscall in that window is reported as a survivor rather than
    /// assumed dead.
    pub window_ms: u64,
    /// How many thread group ids the kernel refuses to signal whatever a rule
    /// asks, the agent's own among them.
    pub protected: usize,
    /// True when a signal reaches its target at once, even a process making
    /// no syscall; false when it waits for the target's next syscall.
    pub immediate: bool,
    /// Why a signal waits for the target's next syscall, in one sentence.
    pub immediate_reason: Option<String>,
}

/// What this node can do to a workload short of stopping it.
#[derive(Serialize, ToSchema)]
pub struct QuarantineReport {
    /// True only when the capability is on in the configuration and the maps
    /// behind it are held. False is the ordinary answer: the capability is off
    /// unless a configuration asked for it.
    pub armed: bool,
    /// Why nothing can be quarantined on this node, in one sentence.
    pub reason: Option<String>,
    /// How long a cgroup stays cut off before the arming lapses, zero when
    /// nothing is armed. A rule may ask for less.
    pub window_ms: u64,
    /// Whether arming also tears down the flows the workload already holds. A
    /// false here is the difference between a workload that can open nothing
    /// new and one that is actually off the network.
    pub tears_down_flows: bool,
    /// How many cgroups are refused whatever a rule asks, the agent's own and
    /// the hierarchy root among them.
    pub protected: usize,
}

#[derive(Serialize, ToSchema)]
pub struct ProgramTypeSupport {
    pub program_type: String,
    pub supported: bool,
}
/// How long the reload endpoint waits for the reload task to confirm before
/// answering. Past this the answer says `pending` rather than `ok`.
const RELOAD_CONFIRM_TIMEOUT: Duration = Duration::from_secs(8);

// ── Handlers ──────────────────────────────────────────────────────

/// Trigger a configuration reload via the API.
#[utoipa::path(
    post, path = "/api/v1/config/reload",
    tag = "Operations",
    responses(
        (status = 200, description = "The agent runs the file, or the reload is still in progress (`pending`); `pending_restart` names what waits for a restart", body = ReloadResponse),
        (status = 500, description = "Failed to trigger reload", body = ErrorBody),
        (status = 400, description = "The file is refused, by the checks start-up runs (its `CFG` code) or by the reload itself (`RELOAD_REFUSED`); the running configuration stays", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn reload_config(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ReloadResponse>, ApiError> {
    // Validate the on-disk config before triggering the reload so a bad edit
    // is rejected up front instead of crashing the reload task. The load
    // reads files and compiles every rule regex, which measured 16 s cold on
    // a test VM - far too long to run on a runtime worker, where it would
    // stall every other request in flight. Hand it to a blocking thread.
    // The checks are the ones start-up runs, so a file accepted here is one
    // the next start accepts too.
    if let Some(path) = state.config_path.as_deref() {
        let path = path.to_string();
        let validated = tokio::task::spawn_blocking(move || load_and_validate(Path::new(&path)))
            .await
            .map_err(|e| ApiError::Internal {
                message: format!("config validation task failed: {e}"),
            })?;
        if let Err(e) = validated {
            return Err(ApiError::BadRequest {
                code: e.code(),
                message: format!("config reload rejected: {e}"),
            });
        }
    }

    Ok(Json(trigger_and_confirm_reload(&state).await?))
}

/// Why a configuration document is refused.
#[derive(Debug)]
pub(crate) enum DocumentRefusal {
    /// The loader refused it: not YAML, a key or a value the schema refuses,
    /// a check of the configuration itself, or a file anyone can read.
    Load(ConfigError),
    /// It loads, and a conversion start-up runs on the loaded configuration
    /// refuses it.
    Startup(String),
}

impl DocumentRefusal {
    /// The code of the refusal: the loader's own, or a value refused when
    /// a conversion start-up runs does not take it.
    pub(crate) fn code(&self) -> domain::error_code::ErrorCode {
        match self {
            Self::Load(e) => e.code(),
            Self::Startup(_) => domain::error_code::CFG_VALUE_REFUSED,
        }
    }
}

impl std::fmt::Display for DocumentRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load(e) => write!(f, "{e}"),
            Self::Startup(e) => f.write_str(e),
        }
    }
}

/// Parse the file at `path` and run on it the checks start-up runs.
///
/// Reads files and compiles every rule regex: call it off the runtime.
pub(crate) fn load_and_validate(path: &Path) -> Result<AgentConfig, DocumentRefusal> {
    let text = AgentConfig::read_file(path).map_err(DocumentRefusal::Load)?;
    validate_text(&text)
}

/// Run on the text of a configuration file the checks start-up runs on the
/// file, without the file existing.
///
/// Compiles every rule regex: call it off the runtime.
pub(crate) fn validate_text(text: &str) -> Result<AgentConfig, DocumentRefusal> {
    let config = AgentConfig::from_file_text(text).map_err(DocumentRefusal::Load)?;
    crate::reload::validate_config(&config).map_err(DocumentRefusal::Startup)?;
    Ok(config)
}

/// Trigger a reload and wait, bounded, for the reload task's verdict.
///
/// Shared with the configuration write route, which has to do exactly this
/// once the new file is on disk: two copies of a notify-before-trigger
/// sequence is one copy away from a route that misses the signal.
///
/// Where the reload task reports its verdict, a refused file is an error
/// naming why, and an applied one is answered with the settings that wait
/// for a restart. A caller that only wires the completion signal is told the
/// reload ran.
pub(crate) async fn trigger_and_confirm_reload(
    state: &AppState,
) -> Result<ReloadResponse, ApiError> {
    // Register for the completion signal *before* triggering so we never
    // miss the notify_waiters() fired by the reload task.
    let notified = state.reload_complete.as_ref().map(|n| {
        let mut fut = Box::pin(n.notified());
        fut.as_mut().enable();
        fut
    });
    // Reloads run one at a time: one that starts after this reading reads
    // the file after the caller wrote it.
    let mut outcome = state.reload_outcome.clone();
    let started_before = outcome.as_mut().map(|rx| rx.borrow_and_update().started);

    state
        .reload_trigger
        .try_send(())
        .map_err(|_| ApiError::Internal {
            message: "reload already in progress or channel unavailable".to_string(),
        })?;

    // Wait for the reload to actually complete (bounded), so callers that
    // read state immediately after see the new config. If the bound expires
    // the reload is still running: say so instead of reporting success, or a
    // caller that reads state next would be told it is looking at the new
    // config when it may still be the old one.
    let confirmed = match (outcome.as_mut(), started_before) {
        (Some(rx), Some(seen)) => {
            match tokio::time::timeout(RELOAD_CONFIRM_TIMEOUT, rx.wait_for(|o| o.finished > seen))
                .await
            {
                Ok(Ok(verdict)) => match verdict.refused.clone() {
                    Some(reason) => {
                        return Err(ApiError::BadRequest {
                            code: domain::error_code::CFG_RELOAD_REFUSED,
                            message: format!(
                                "the agent refused the file and keeps running the previous \
                                 configuration: {reason}"
                            ),
                        });
                    }
                    None => true,
                },
                // The reload task is gone: nothing will apply the file.
                Ok(Err(_)) => {
                    return Err(ApiError::Internal {
                        message: "the reload task has stopped".to_string(),
                    });
                }
                Err(_) => false,
            }
        }
        _ => match notified {
            Some(fut) => tokio::time::timeout(RELOAD_CONFIRM_TIMEOUT, fut)
                .await
                .is_ok(),
            None => false,
        },
    };

    if confirmed {
        let pending_restart = match state.boot_config.as_deref() {
            Some(boot) => crate::reload::pending_restart(boot, &*state.config.read().await),
            None => Vec::new(),
        };
        let message = if pending_restart.is_empty() {
            "configuration reloaded".to_string()
        } else {
            format!(
                "configuration reloaded; {} take effect at the next restart",
                pending_restart.join(", ")
            )
        };
        Ok(ReloadResponse {
            status: "ok".to_string(),
            message,
            pending_restart,
        })
    } else {
        Ok(ReloadResponse {
            status: "pending".to_string(),
            message: format!(
                "reload triggered but not confirmed within {}s; it is still in progress",
                RELOAD_CONFIRM_TIMEOUT.as_secs()
            ),
            pending_restart: Vec::new(),
        })
    }
}

/// Return the current (sanitized) agent configuration.
#[utoipa::path(
    get, path = "/api/v1/config",
    tag = "Operations",
    responses(
        (status = 200, description = "Current sanitized configuration, secrets removed", body = Object),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_config(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let config = state.config.read().await;
    let sanitized = config.sanitized();
    // Serialize to JSON value to avoid exposing the Rust struct directly
    let value = serde_json::to_value(&sanitized).unwrap_or_default();
    Json(value)
}

/// Return the load status of each eBPF program.
#[utoipa::path(
    get, path = "/api/v1/ebpf/status",
    tag = "Operations",
    responses(
        (status = 200, description = "eBPF program status", body = EbpfStatusResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_ebpf_status(State(state): State<Arc<AppState>>) -> Json<EbpfStatusResponse> {
    let status_map = state.ebpf_program_status.read().await;
    let failures = adapters::ebpf::load_failure::load_failures();
    let programs: Vec<ProgramStatus> = status_map
        .iter()
        .map(|(name, loaded)| {
            let failure = (!*loaded)
                .then(|| failures.iter().find(|f| &f.program == name))
                .flatten();
            ProgramStatus {
                name: name.clone(),
                loaded: *loaded,
                error_code: failure.map(|f| f.code.as_str().to_string()),
                doc: failure.map(|f| f.code.doc_url()),
                error: failure.map(|f| f.message.clone()),
            }
        })
        .collect();
    let attach_blocked = adapters::ebpf::blocked_attaches()
        .into_iter()
        .map(|b| AttachBlockEntry {
            error_code: domain::error_code::EBPF_ATTACH_REFUSED.as_str().to_string(),
            doc: domain::error_code::EBPF_ATTACH_REFUSED.doc_url(),
            program: b.program,
            interface: b.interface,
            reason: b.reason,
            nested_xdp: b.nested_xdp,
        })
        .collect();
    Json(EbpfStatusResponse {
        programs,
        attach_blocked,
    })
}

/// Return the DLP uprobe set the agent currently holds links for.
#[utoipa::path(
    get, path = "/api/v1/ebpf/uprobes",
    tag = "Operations",
    responses(
        (status = 200, description = "Attached DLP uprobes with their resolved offsets", body = UprobeInventoryResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_uprobes() -> Json<UprobeInventoryResponse> {
    Json(uprobe_inventory_body(adapters::ebpf::attached_uprobes()))
}

/// Build the response from an attach set.
///
/// Takes the set as an argument so the shape of the answer is testable without
/// a kernel, a loaded program, or the process-wide registry.
fn uprobe_inventory_body(probes: Vec<adapters::ebpf::AttachedUprobe>) -> UprobeInventoryResponse {
    let mut inodes: Vec<(u64, u64)> = probes.iter().map(|p| (p.dev, p.ino)).collect();
    inodes.sort_unstable();
    inodes.dedup();
    UprobeInventoryResponse {
        libraries: inodes.len(),
        probes: probes
            .into_iter()
            .map(|p| UprobeEntry {
                lib: p.lib,
                path: p.path,
                dev: p.dev,
                ino: p.ino,
                program: p.program.to_string(),
                symbol: p.symbol.clone(),
                offset: p.offset,
                retprobe: p.retprobe,
                brokered: p.brokered,
                sticky: p.sticky,
            })
            .collect(),
    }
}

/// Return what the startup helper probe learned about this kernel.
#[utoipa::path(
    get, path = "/api/v1/ebpf/kernel-features",
    tag = "Operations",
    responses(
        (status = 200, description = "Kernel helper support as probed at startup", body = KernelFeaturesResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_kernel_features() -> Json<KernelFeaturesResponse> {
    // Read the cache rather than probe, so hitting the endpoint never issues
    // a syscall pass of its own.
    Json(kernel_features_body(adapters::ebpf::cached_kernel_helpers()))
}

/// Build the response from a probe report, or from its absence.
///
/// Takes the report as an argument so the shape of the answer is testable
/// without a kernel and without the process-wide cache.
fn kernel_features_body(report: Option<&adapters::ebpf::HelperReport>) -> KernelFeaturesResponse {
    use adapters::ebpf::ProbeStatus;

    // Read once, so both arms below answer from the same reading.
    let attribution = attribution_report(adapters::ebpf::attribution_attach::status());
    let process_tracing = process_tracing_report(adapters::ebpf::process_attach::status());
    let workload_firewall =
        workload_firewall_report(adapters::ebpf::workload_firewall_attach::status());
    let process_signal = process_signal_report(adapters::ebpf::signal_attach::status());
    let quarantine = quarantine_report(adapters::ebpf::quarantine_map_manager::status());
    let bpf_lsm = BpfLsmReport::from(adapters::ebpf::lsm_probe::status());
    let bpf_prog_signing = BpfProgSigningReport::from(adapters::ebpf::prog_signing_probe::cached());
    let network_executables =
        NetworkExecutablesReport::from(adapters::ebpf::exec_network::status());
    let write_refusal = WriteRefusalReport::from(adapters::ebpf::write_refusal::status());
    let self_protection = SelfProtectionReport::from(adapters::ebpf::bpf_guard::status());
    let preload = PreloadReport::from(adapters::ebpf::preload::status());
    let file_kfuncs = FileKfuncReport::from(adapters::ebpf::file_kfunc_probe::cached());
    let kfunc_features = KfuncFeaturesReport::from(adapters::ebpf::kfunc_feature_probe::cached());
    // Read live, like every block above, so an attach that came up or went
    // away since start-up is answered as it is now. `capability_report::cached()`
    // is deliberately not used here: it is the start-up snapshot behind the log
    // lines and the metric, and serving it would let this block contradict the
    // `self_protection`, `write_refusal` or `network_executables` block of the
    // same response once one of them changes. The rebuild costs one read of
    // `osrelease` plus in-memory status reads, and issues no probe syscall.
    let capabilities = CapabilityEntry::all(&adapters::ebpf::capability_report::from_host());
    let (degraded_programs, weakened_rules) = degraded_report(
        &adapters::ebpf::degraded_kfuncs::programs(),
        &adapters::ebpf::degraded_kfuncs::weakened(),
    );

    let load_failures = adapters::ebpf::load_failure::load_failures()
        .into_iter()
        .map(LoadFailureEntry::from)
        .collect();

    let (probed, reason, load_mode, program_types, helpers, missing_required) = match report {
        None => (
            false,
            Some("startup has not run the kernel helper probe".to_string()),
            adapters::ebpf::helper_probe::LOAD_MODE.to_string(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
        Some(report) => (
            report.status.probed(),
            match &report.status {
                ProbeStatus::Probed => None,
                ProbeStatus::NotProbed { reason } => Some(reason.clone()),
            },
            report.load_mode.to_string(),
            report
                .program_types
                .iter()
                .map(|(program_type, supported)| ProgramTypeSupport {
                    program_type: (*program_type).to_string(),
                    supported: *supported,
                })
                .collect(),
            report
                .helpers
                .iter()
                .map(|h| HelperSupportEntry {
                    program_type: h.program_type.to_string(),
                    helper: h.helper.to_string(),
                    supported: h.supported,
                })
                .collect(),
            report
                .missing_required
                .iter()
                .map(|m| MissingHelperEntry {
                    object: m.object.to_string(),
                    program_type: m.program_type.to_string(),
                    helper: m.helper.to_string(),
                    detail: m.to_string(),
                })
                .collect(),
        ),
    };

    KernelFeaturesResponse {
        probed,
        reason,
        load_mode,
        program_types,
        helpers,
        missing_required,
        attribution,
        process_tracing,
        workload_firewall,
        process_signal,
        quarantine,
        bpf_lsm,
        bpf_prog_signing,
        network_executables,
        write_refusal,
        self_protection,
        preload,
        file_kfuncs,
        kfunc_features,
        capabilities,
        degraded_programs,
        weakened_rules,
        load_failures,
    }
}

/// Restate the degraded programs and the rules they weaken as the endpoint
/// publishes them.
fn degraded_report(
    programs: &[adapters::ebpf::kfunc_loader::DegradedProgram],
    weakened: &[adapters::ebpf::degraded_kfuncs::WeakenedRule],
) -> (Vec<DegradedProgramEntry>, Vec<WeakenedRuleEntry>) {
    (
        programs
            .iter()
            .map(|d| DegradedProgramEntry {
                program: d.name.clone(),
                kfuncs: d.kfuncs.clone(),
                declared: d.declared,
                reason: d.reason.clone(),
            })
            .collect(),
        weakened
            .iter()
            .map(|w| WeakenedRuleEntry {
                area: w.area.clone(),
                detail: w.detail.clone(),
            })
            .collect(),
    )
}

/// Restate a quarantine status as the endpoint publishes it.
fn quarantine_report(status: adapters::ebpf::QuarantineStatus) -> QuarantineReport {
    QuarantineReport {
        armed: status.armed,
        reason: status.reason,
        window_ms: status.window_ms,
        tears_down_flows: status.tears_down_flows,
        protected: status.protected,
    }
}

/// Restate a signal status as the endpoint publishes it.
fn process_signal_report(status: adapters::ebpf::SignalStatus) -> ProcessSignalReport {
    ProcessSignalReport {
        attached: status.attached,
        reason: status.reason,
        signal: status.signal,
        window_ms: status.window_ms,
        protected: status.protected,
        immediate: status.immediate.loaded,
        immediate_reason: status.immediate.reason,
    }
}

/// Restate a workload firewall status as the endpoint publishes it.
fn workload_firewall_report(
    status: adapters::ebpf::workload_firewall_attach::WorkloadFirewallStatus,
) -> WorkloadFirewallReport {
    WorkloadFirewallReport {
        attached: status.attached,
        cgroup: status.cgroup,
        hooks: status.hooks,
        reason: status.reason,
        brokered: status.brokered,
        dns_rule: adapters::ebpf::workload_firewall_attach::dns_rule().map(|rule| DnsRuleReport {
            mode: rule.mode,
            ports: rule.ports,
            resolvers: rule.resolvers,
            clients: rule.clients,
            not_covered: rule.not_covered,
        }),
    }
}

/// Restate a process-tracing status as the endpoint publishes it.
fn process_tracing_report(status: adapters::ebpf::ProcessTracingStatus) -> ProcessTracingReport {
    ProcessTracingReport {
        attached: status.attached,
        tracepoints: status.tracepoints,
        reason: status.reason,
        command_line: status.command_line,
        command_line_kernel: status.command_line_kernel,
        command_line_reason: status.command_line_reason,
        lineage: status.lineage,
        lineage_reason: status.lineage_reason,
    }
}

/// Restate an attach status as the endpoint publishes it.
fn attribution_report(status: adapters::ebpf::AttributionStatus) -> AttributionReport {
    AttributionReport {
        attached: status.attached,
        cgroup: status.cgroup,
        hooks: status.hooks,
        reason: status.reason,
        brokered: status.brokered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;

    use adapters::metrics::AgentMetrics;
    use application::audit_service_impl::AuditAppService;
    use application::firewall_service_impl::FirewallAppService;
    use application::ips_service_impl::IpsAppService;
    use application::l7_service_impl::L7AppService;
    use application::ratelimit_service_impl::RateLimitAppService;
    use application::threatintel_service_impl::ThreatIntelAppService;
    use domain::audit::entity::AuditEntry;
    use domain::audit::error::AuditError;
    use domain::firewall::engine::FirewallEngine;
    use domain::ips::engine::IpsEngine;
    use domain::l7::engine::L7Engine;
    use domain::ratelimit::engine::RateLimitEngine;
    use domain::threatintel::engine::ThreatIntelEngine;
    use infrastructure::config::AgentConfig;
    use ports::secondary::audit_sink::AuditSink;
    use ports::secondary::metrics_port::MetricsPort;
    use ports::test_utils::NoopMetrics;
    use tokio::sync::RwLock;

    struct NoopSink;
    impl AuditSink for NoopSink {
        fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
            Ok(())
        }
    }

    fn make_state() -> (Arc<AppState>, tokio::sync::mpsc::Receiver<()>) {
        let noop: Arc<dyn MetricsPort> = Arc::new(NoopMetrics);
        let fw_svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::clone(&noop));
        let ips_svc = IpsAppService::new(IpsEngine::default(), Arc::clone(&noop));
        let l7_svc = L7AppService::new(L7Engine::new(), Arc::clone(&noop));
        let rl_svc = RateLimitAppService::new(RateLimitEngine::new(), Arc::clone(&noop));
        let ti_svc = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&noop),
            vec![],
        );
        let audit_svc = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(AppState::new(
            Arc::new(AgentMetrics::new()),
            Arc::new(AtomicBool::new(false)),
            Arc::new(RwLock::new(fw_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ips_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(l7_svc)),
            Arc::new(RwLock::new(rl_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ti_svc)),
            Arc::new(audit_svc),
            Arc::new(RwLock::new(
                AgentConfig::from_yaml("agent:\n  interfaces: [eth0]").unwrap(),
            )),
            reload_tx,
            Arc::new(RwLock::new(HashMap::new())),
        ));
        (state, reload_rx)
    }

    /// Same state, un-wrapped, so a test can set optional fields before use.
    fn make_state_mut() -> (AppState, tokio::sync::mpsc::Receiver<()>) {
        let (state, rx) = make_state();
        let inner = Arc::try_unwrap(state).unwrap_or_else(|_| {
            panic!("make_state must return a uniquely-owned Arc");
        });
        (inner, rx)
    }

    #[tokio::test]
    async fn reload_without_a_completion_signal_reports_pending() {
        // No `reload_complete` notifier: the handler triggers the reload but
        // has no way to observe it finishing, so it must not claim success.
        let (state, _rx) = make_state();
        let result = reload_config(State(state)).await;
        let Json(resp) = result.expect("reload should be accepted");
        assert_eq!(resp.status, "pending");
        assert!(
            resp.message.contains("not confirmed"),
            "message should say why: {}",
            resp.message
        );
    }

    #[tokio::test]
    async fn reload_reports_ok_once_the_reload_task_confirms() {
        let (mut state, _rx) = make_state_mut();
        let notify = Arc::new(tokio::sync::Notify::new());
        state.reload_complete = Some(Arc::clone(&notify));
        let state = Arc::new(state);

        // Confirm shortly after the handler starts waiting.
        let notifier = Arc::clone(&notify);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            notifier.notify_waiters();
        });

        let result = reload_config(State(state)).await;
        let Json(resp) = result.expect("reload should succeed");
        assert_eq!(resp.status, "ok");
    }

    /// A reload task that answers every trigger with `refused`, counting each
    /// reload the way the real one does.
    fn answering_reload_task(
        mut rx: tokio::sync::mpsc::Receiver<()>,
        refused: Option<&'static str>,
    ) -> tokio::sync::watch::Receiver<crate::reload::ReloadOutcome> {
        let (tx, outcome) = tokio::sync::watch::channel(crate::reload::ReloadOutcome::default());
        tokio::spawn(async move {
            while rx.recv().await.is_some() {
                tx.send_modify(|o| o.started += 1);
                tokio::time::sleep(Duration::from_millis(20)).await;
                tx.send_modify(|o| {
                    o.finished = o.started;
                    o.refused = refused.map(str::to_string);
                });
            }
        });
        outcome
    }

    #[tokio::test]
    async fn a_refused_reload_is_an_error_not_an_ok() {
        let (mut state, rx) = make_state_mut();
        state.reload_outcome = Some(answering_reload_task(
            rx,
            Some("invalid firewall rules: interface 'eth9' is not in agent.interfaces"),
        ));
        // The completion signal alone would have been read as success.
        state.reload_complete = Some(Arc::new(tokio::sync::Notify::new()));

        let result = reload_config(State(Arc::new(state))).await;
        match result {
            Err(ApiError::BadRequest { code, message }) => {
                assert_eq!(code, domain::error_code::CFG_RELOAD_REFUSED);
                assert!(message.contains("eth9"), "{message}");
            }
            Err(other) => panic!("expected RELOAD_REFUSED, got {other:?}"),
            Ok(Json(resp)) => panic!("a refused reload answered {}", resp.status),
        }
    }

    #[tokio::test]
    async fn an_applied_reload_names_what_waits_for_a_restart() {
        let (mut state, rx) = make_state_mut();
        state.reload_outcome = Some(answering_reload_task(rx, None));
        let boot = state.config.read().await.clone();
        state.boot_config = Some(Arc::new(boot));
        *state.config.write().await = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nalerting:\n  dedup_window_secs: 7\n\
             firewall:\n  default_policy: drop\n",
        )
        .unwrap();

        let Json(resp) = reload_config(State(Arc::new(state)))
            .await
            .expect("an applied reload is ok");
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.pending_restart, vec!["alerting".to_string()]);
        assert!(resp.message.contains("alerting"), "{}", resp.message);
    }

    #[tokio::test]
    async fn reload_config_returns_error_when_channel_full() {
        let (state, _rx) = make_state();
        // Fill the channel (capacity 1)
        let _ = state.reload_trigger.try_send(());
        let result = reload_config(State(state)).await;
        assert!(matches!(result, Err(ApiError::Internal { .. })));
    }

    #[tokio::test]
    async fn get_config_returns_sanitized_json() {
        let (state, _rx) = make_state();
        let Json(value) = get_config(State(state)).await;
        assert!(value.is_object());
        // Should have the "agent" key
        assert!(value.get("agent").is_some());
    }

    #[tokio::test]
    async fn get_config_masks_api_keys() {
        let yaml = "agent:\n  interfaces: [eth0]\nauth:\n  enabled: true\n  api_keys:\n    - name: test\n      key: secret-value\n      role: admin";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let (state, _rx) = make_state();
        *state.config.write().await = config;

        let Json(value) = get_config(State(state)).await;
        let keys = value["auth"]["api_keys"].as_array().unwrap();
        assert_eq!(keys[0]["key"].as_str().unwrap(), "***");
    }

    #[test]
    fn an_empty_uprobe_set_reports_no_libraries_rather_than_omitting_the_field() {
        // "DLP is not inspecting anything" has to be readable as an answer, not
        // inferred from a missing key.
        let resp = uprobe_inventory_body(Vec::new());
        assert_eq!(resp.libraries, 0);
        assert!(resp.probes.is_empty());
    }

    #[test]
    fn the_uprobe_inventory_counts_libraries_by_inode_not_by_probe() {
        // Three probes on one library is one library. Counting probes would make
        // a single-library host look like three.
        let probe =
            |ino: u64, symbol: &'static str, retprobe: bool| adapters::ebpf::AttachedUprobe {
                lib: "libssl.so.3".to_string(),
                path: "/lib/libssl.so.3".to_string(),
                dev: 1,
                ino,
                program: "ssl_write",
                symbol: symbol.to_owned(),
                offset: 0x1000 + ino,
                retprobe,
                brokered: true,
                sticky: false,
            };
        let resp = uprobe_inventory_body(vec![
            probe(10, "SSL_read", false),
            probe(10, "SSL_read", true),
            probe(10, "SSL_write", false),
            probe(20, "SSL_write", false),
        ]);

        assert_eq!(resp.libraries, 2);
        assert_eq!(resp.probes.len(), 4);
        // The offset is the whole point of the endpoint: it must survive the
        // conversion, per probe, unrounded.
        assert_eq!(resp.probes[0].offset, 0x100A);
        assert_eq!(resp.probes[3].offset, 0x1014);
        assert!(resp.probes.iter().all(|p| p.brokered));
    }

    #[tokio::test]
    async fn get_ebpf_status_empty() {
        let (state, _rx) = make_state();
        let Json(resp) = get_ebpf_status(State(state)).await;
        assert!(resp.programs.is_empty());
    }

    #[tokio::test]
    async fn get_ebpf_status_with_programs() {
        let (state, _rx) = make_state();
        {
            let mut status = state.ebpf_program_status.write().await;
            status.insert("xdp-firewall".to_string(), true);
            status.insert("tc-ids".to_string(), false);
        }

        let Json(resp) = get_ebpf_status(State(state)).await;
        assert_eq!(resp.programs.len(), 2);

        let fw = resp.programs.iter().find(|p| p.name == "xdp-firewall");
        assert!(fw.is_some());
        assert!(fw.unwrap().loaded);

        let ids = resp.programs.iter().find(|p| p.name == "tc-ids");
        assert!(ids.is_some());
        assert!(!ids.unwrap().loaded);
    }

    #[test]
    fn a_degraded_program_and_its_weakened_rule_are_restated_as_published() {
        let programs = [adapters::ebpf::kfunc_loader::DegradedProgram {
            name: "tc_nat_egress".to_owned(),
            kfuncs: vec!["bpf_skb_set_fou_encap".to_owned()],
            declared: false,
            reason: "the kernel BTF does not declare it".to_owned(),
        }];
        let weakened = [adapters::ebpf::degraded_kfuncs::WeakenedRule {
            area: "nat".to_owned(),
            detail: "NAT rule via-fou adds a FOU header".to_owned(),
        }];
        let (p, w) = degraded_report(&programs, &weakened);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].program, "tc_nat_egress");
        assert_eq!(p[0].kfuncs, vec!["bpf_skb_set_fou_encap".to_owned()]);
        assert!(!p[0].declared);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].area, "nat");
        assert!(w[0].detail.contains("via-fou"));
        let (p, w) = degraded_report(&[], &[]);
        assert!(p.is_empty() && w.is_empty());
    }

    #[test]
    fn kernel_features_says_not_probed_rather_than_unsupported() {
        // The distinction is the whole point of the field: an empty helper
        // list under `probed: false` means nothing was measured, and a reader
        // that took it for "this kernel has no helpers" would be inverted.
        let resp = kernel_features_body(None);
        assert!(!resp.probed);
        assert!(resp.reason.is_some());
        assert!(resp.helpers.is_empty());
        assert!(resp.missing_required.is_empty());

        let refused = adapters::ebpf::HelperReport::not_probed("operation not permitted");
        let resp = kernel_features_body(Some(&refused));
        assert!(!resp.probed);
        assert_eq!(resp.reason.as_deref(), Some("operation not permitted"));
        assert!(resp.missing_required.is_empty());
    }

    #[test]
    fn kernel_features_reports_the_network_executables_list_even_unprobed() {
        let resp = kernel_features_body(None);
        let held = adapters::ebpf::exec_network::status();
        assert_eq!(resp.network_executables.attached, held.attached);
        assert_eq!(resp.network_executables.enforcing, held.enforcing);
        assert_eq!(resp.network_executables.reason, held.reason);
    }

    #[test]
    fn kernel_features_reports_the_write_refusal_even_unprobed() {
        let resp = kernel_features_body(None);
        let held = adapters::ebpf::write_refusal::status();
        assert_eq!(resp.write_refusal.attached, held.attached);
        assert_eq!(resp.write_refusal.enforcing, held.enforcing);
        assert_eq!(resp.write_refusal.directories, held.directories);
        assert_eq!(resp.write_refusal.system_paths, held.system);
        assert_eq!(resp.write_refusal.expected_writers, held.writers);
        assert_eq!(resp.write_refusal.reason, held.reason);
    }

    #[test]
    fn an_unprotected_node_always_says_why() {
        let report =
            SelfProtectionReport::from(adapters::ebpf::bpf_guard::BpfGuardStatus::default());
        assert!(!report.protected);
        assert!(report.reason.is_some());
        let report = SelfProtectionReport::from(adapters::ebpf::bpf_guard::BpfGuardStatus {
            protected: true,
            maps: 300,
            links: 12,
            tasks: 2,
            reason: Some("stale".to_string()),
        });
        assert!(report.protected);
        assert_eq!((report.maps, report.links, report.tasks), (300, 12, 2));
        assert_eq!(report.reason, None);
        let resp = kernel_features_body(None);
        assert!(resp.self_protection.protected || resp.self_protection.reason.is_some());
    }

    #[test]
    fn kernel_features_answers_the_bpf_lsm_question_even_unprobed() {
        // Whether an LSM program can attach is read from the host, not from
        // the helper probe, so a refused probe must not hide it.
        let host = adapters::ebpf::lsm_probe::status();
        let resp = kernel_features_body(None);
        assert_eq!(resp.bpf_lsm.active, host.active);
        assert_eq!(resp.bpf_lsm.modules, host.modules);
        assert_eq!(resp.bpf_lsm.remedy, host.remedy);
        assert_eq!(resp.bpf_lsm.active, resp.bpf_lsm.remedy.is_none());
    }

    #[test]
    fn program_signing_before_startup_probed_says_so_and_claims_nothing() {
        let report = BpfProgSigningReport::from(None);
        assert!(!report.probed);
        assert!(!report.verifies);
        assert!(report.reason.is_some());
        let resp = kernel_features_body(None);
        assert!(resp.bpf_prog_signing.probed || resp.bpf_prog_signing.reason.is_some());
    }

    #[test]
    fn program_signing_restates_each_probe_answer() {
        use adapters::ebpf::prog_signing_probe::ProgSigningStatus;
        let status = |verifies, reason: Option<&str>| ProgSigningStatus {
            verifies,
            reason: reason.map(str::to_string),
        };
        let present = BpfProgSigningReport::from(Some(&status(Some(true), None)));
        assert!(present.probed && present.verifies);
        assert_eq!(present.reason, None);

        let absent = BpfProgSigningReport::from(Some(&status(Some(false), Some("no field"))));
        assert!(absent.probed && !absent.verifies);
        assert_eq!(absent.reason.as_deref(), Some("no field"));

        let not_asked = BpfProgSigningReport::from(Some(&status(None, Some("no syscall"))));
        assert!(!not_asked.probed && !not_asked.verifies);
        assert_eq!(not_asked.reason.as_deref(), Some("no syscall"));
    }

    #[test]
    fn program_signing_serializes_as_two_booleans_and_a_reason() {
        let json = serde_json::to_value(BpfProgSigningReport {
            probed: true,
            verifies: true,
            reason: None,
        })
        .expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({ "probed": true, "verifies": true, "reason": null })
        );
    }

    #[test]
    fn file_kfuncs_before_startup_probed_say_so_and_claim_nothing() {
        // The endpoint never runs the load itself: before startup has asked,
        // the block is empty and says why, rather than reading as absent.
        let report = FileKfuncReport::from(None);
        assert!(!report.probed);
        assert_eq!(report.sleepable_lsm, None);
        assert!(report.kfuncs.is_empty());
        assert!(
            report
                .sleepable_reason
                .as_deref()
                .is_some_and(|r| r.contains("has not run"))
        );
    }

    #[test]
    fn file_kfuncs_carry_each_kfunc_and_the_condition_that_failed() {
        use adapters::ebpf::file_kfunc_probe::{FileKfunc, FileKfuncStatus, SleepableStatus};
        let status = FileKfuncStatus {
            sleepable: SleepableStatus {
                loads: Some(true),
                reason: None,
            },
            kfuncs: vec![
                FileKfunc {
                    name: "bpf_path_d_path",
                    declared: Some(true),
                    usable: true,
                    reason: None,
                },
                FileKfunc {
                    name: "bpf_get_dentry_xattr",
                    declared: Some(false),
                    usable: false,
                    reason: Some("this kernel does not declare it".to_string()),
                },
            ],
            remedy: Some("run a kernel that declares every file kfunc".to_string()),
        };
        let report = FileKfuncReport::from(Some(&status));
        let json = serde_json::to_value(&report).expect("serialise");
        assert_eq!(json["probed"], true);
        assert_eq!(json["sleepable_lsm"], true);
        assert_eq!(json["kfuncs"][0]["usable"], true);
        assert_eq!(json["kfuncs"][1]["declared"], false);
        assert_eq!(
            json["kfuncs"][1]["reason"],
            "this kernel does not declare it"
        );
    }

    #[test]
    fn kfunc_features_before_startup_probed_claim_nothing() {
        let report = KfuncFeaturesReport::from(None);
        assert!(!report.probed);
        assert!(report.features.is_empty());
    }

    #[test]
    fn kfunc_features_keep_the_difference_between_confirmed_and_unprobed() {
        use adapters::ebpf::kfunc_feature_probe::{DeclaredKfunc, KfuncFeature};
        let copy = |usable, reason: Option<&str>| KfuncFeature {
            name: "copy_from_user_str",
            consumer: "the real argument vector of a process, read at exec",
            kfuncs: vec![DeclaredKfunc {
                name: "bpf_copy_from_user_task_str",
                declared: Some(true),
            }],
            load_tested: true,
            usable,
            reason: reason.map(str::to_string),
        };
        let features = vec![
            copy(Some(true), None),
            copy(None, Some("the probe could not load it")),
        ];
        let report = KfuncFeaturesReport::from(Some(features.as_slice()));
        let json = serde_json::to_value(&report).expect("serialise");
        assert_eq!(json["probed"], true);
        assert_eq!(json["features"][0]["usable"], true);
        assert_eq!(json["features"][0]["load_tested"], true);
        assert_eq!(json["features"][0]["kfuncs"][0]["declared"], true);
        assert!(json["features"][0]["reason"].is_null());
        assert!(json["features"][1]["usable"].is_null());
        assert_eq!(json["features"][1]["reason"], "the probe could not load it");
    }

    #[test]
    fn kernel_features_reports_each_gap_with_object_type_and_helper() {
        let report = adapters::ebpf::HelperReport {
            status: adapters::ebpf::ProbeStatus::Probed,
            load_mode: "bpf-token",
            program_types: vec![("xdp", true), ("sched_cls", true), ("kprobe", false)],
            helpers: vec![adapters::ebpf::HelperSupport {
                program_type: "sched_cls",
                helper: "bpf_skb_ecn_set_ce",
                supported: false,
            }],
            missing_required: vec![adapters::ebpf::MissingHelper {
                object: "tc-qos",
                program_type: "sched_cls",
                helper: "bpf_skb_ecn_set_ce",
            }],
        };

        let resp = kernel_features_body(Some(&report));
        assert!(resp.probed);
        assert!(resp.reason.is_none());
        assert_eq!(resp.program_types.len(), 3);
        let gap = &resp.missing_required[0];
        assert_eq!(gap.object, "tc-qos");
        assert_eq!(gap.program_type, "sched_cls");
        assert_eq!(gap.helper, "bpf_skb_ecn_set_ce");
        assert!(gap.detail.contains("tc-qos"));
        assert!(gap.detail.contains("bpf_skb_ecn_set_ce"));
    }
}
