//! Every capability that switches on host by host, in one table.
//!
//! The floor guarantees the base programs load. Above it, each entry here is
//! something a host may or may not offer: a kfunc a kernel was built without, a
//! configuration left out, the BPF LSM that only a boot parameter turns on, or
//! a hook a deployment's privilege lets the agent attach. Each entry says what
//! it unlocks, how the agent asks for it, the kernel that introduced it and
//! what runs where it is absent, so an operator reading why a host has less
//! than another reads it from one place.
//!
//! The table asks nothing itself. Each entry points at a probe or an attach
//! status that already exists and that the agent already publishes; the
//! report built from it reads those answers rather than asking again.
//!
//! A capability is enabled by a probe, never by a version. Every entry rests
//! on something the floor already guarantees exists, so what can still turn
//! one off is a kernel built without it, the BPF LSM missing from the boot, a
//! sleepable context refused, or a configuration that does not use it.

use super::kernel_probe::{MIN_KERNEL_MAJOR, MIN_KERNEL_MINOR, parse_version};

/// A kernel release, as far as a hint needs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
}

impl KernelVersion {
    /// The floor the agent refuses below.
    pub const FLOOR: Self = Self {
        major: MIN_KERNEL_MAJOR,
        minor: MIN_KERNEL_MINOR,
    };

    /// The version a release string such as `6.18.12+deb13-amd64` names, or
    /// `None` when it names none.
    #[must_use]
    pub fn parse(release: &str) -> Option<Self> {
        parse_version(release)
            .ok()
            .map(|(major, minor)| Self { major, minor })
    }
}

impl std::fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// How the running kernel is asked whether it offers a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    /// A small program calling the kfuncs is loaded through the agent's token
    /// and closed.
    Loaded,
    /// A sleepable LSM program is loaded through the token and the BPF LSM is
    /// read off the active security modules.
    SleepableLsm,
    /// The active security modules, fixed at boot by `lsm=`.
    ActiveSecurityModules,
    /// The attach status the adapter behind the capability publishes once it
    /// has tried.
    AttachStatus,
    /// A trivial program is loaded with a signature and a keyring named in
    /// its load, and the kernel's answer says whether it read them.
    SignedLoad,
    /// What the warden answered about the TPM it was given, asked once at
    /// start-up when TPM attestation is on.
    WardenReport,
}

impl ProbeKind {
    /// The word an API reader matches on.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::SleepableLsm => "sleepable_lsm",
            Self::ActiveSecurityModules => "active_security_modules",
            Self::AttachStatus => "attach_status",
            Self::SignedLoad => "signed_load",
            Self::WardenReport => "warden_report",
        }
    }
}

/// One capability above the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// Stable identifier: a metric label and an API field, so renaming one is
    /// a breaking change.
    pub id: &'static str,
    /// What it gives where it is active, in one sentence.
    pub unlocks: &'static str,
    /// How the kernel is asked.
    pub probe: ProbeKind,
    /// The kernel that introduced what it rests on, or the floor when that is
    /// older; published, never used to enable anything or to word a hint.
    pub since: KernelVersion,
    /// Whether it rests on the BPF LSM being active at boot.
    pub needs_lsm: bool,
    /// What runs where it is absent, in one sentence.
    pub fallback: &'static str,
}

/// Every capability above the floor, in the order they are reported.
pub const CATALOGUE: &[Capability] = &[
    Capability {
        id: "bpf_lsm",
        unlocks: "programs attached at security module hooks, which is where the kernel \
                  decides a call before it happens",
        probe: ProbeKind::ActiveSecurityModules,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "each capability resting on it runs its own fallback, listed beside it",
    },
    Capability {
        id: "bpf_prog_signing",
        unlocks: "a BPF program load checked by the kernel against a signature and a named \
                  keyring, and refused when the signature does not verify",
        probe: ProbeKind::SignedLoad,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "programs load unsigned, as on every other node, and the crypto posture \
                   says the kernel does not verify signatures here",
    },
    Capability {
        id: "file_kfuncs",
        unlocks: "a task's executable, a rendered path and a file's extended attribute read \
                  in the kernel",
        probe: ProbeKind::SleepableLsm,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "executables are identified by the device and inode read in userspace, and \
                   paths and attributes are read off the filesystem",
    },
    Capability {
        id: "copy_from_user_str",
        unlocks: "the real argument vector of a process, read at exec",
        probe: ProbeKind::SleepableLsm,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "arguments are read from /proc/<pid>/cmdline after the exec, which a \
                   process that has already exited leaves empty",
    },
    Capability {
        id: "xdp_pull_data",
        unlocks: "frames larger than one buffer, such as jumbo frames and hardware GRO \
                  aggregates, parsed by the XDP firewall and load balancer when their headers \
                  fall past the first buffer",
        probe: ProbeKind::Loaded,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "the XDP programs load without declaring multi-buffer frames, as they \
                   loaded before the pull was used",
    },
    Capability {
        id: "attribution",
        unlocks: "the workload that opened a socket, named on every flow",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "flows carry no workload name and everything else is unchanged",
    },
    Capability {
        id: "process_tracing",
        unlocks: "the process behind a flow or an alert, with its command line and lineage",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "flows and alerts carry no process and everything else is unchanged",
    },
    Capability {
        id: "workload_firewall",
        unlocks: "rules on what a named workload may connect to, send to or bind, decided in \
                  the syscall",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "no workload rule is enforced, and a configuration that needs one refuses \
                   to start rather than running unenforced",
    },
    Capability {
        id: "cgroup_labels",
        unlocks: "a workload label set on a cgroup directory read by the kernel at the call, \
                  for a cgroup the agent has not resolved yet",
        probe: ProbeKind::Loaded,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "labels are read by the agent off the cgroup directory when it resolves the \
                   cgroup",
    },
    Capability {
        id: "quarantine",
        unlocks: "a workload cut off from the network in the kernel for a bounded time",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "a quarantine is refused with the reason and the alert still fires",
    },
    Capability {
        id: "process_signal",
        unlocks: "a process stopped by a signal sent from the kernel",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "a signal is refused with the reason and the alert still fires",
    },
    Capability {
        id: "immediate_signal",
        unlocks: "a signal that reaches its target at once, even a process making no syscall",
        probe: ProbeKind::Loaded,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "the signal waits for the target's next syscall, and a target making none \
                   within the window is reported as a survivor",
    },
    Capability {
        id: "dlp_whole_record",
        unlocks: "a DLP event carrying a whole TLS record, up to dlp.record_bytes of \
                  plaintext, read straight into the ring buffer",
        probe: ProbeKind::Loaded,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "the DLP probes copy at most 4,096 bytes of each buffer, and a pattern past \
                   them is not seen",
    },
    Capability {
        id: "network_executables",
        unlocks: "the list of executables allowed to reach the network, decided before the \
                  socket exists",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "an observing list is skipped with the reason and an enforcing list refuses \
                   to start the agent",
    },
    Capability {
        id: "executable_digest",
        unlocks: "each executable's SHA-256 taken from IMA's hash at the exec, on hosts where \
                  IMA is also active, and kept on the file until it is written",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "the agent reads each executable itself, once per file, and the digest it \
                   keeps is the same SHA-256",
    },
    Capability {
        id: "write_refusal",
        unlocks: "a write-open refused past a count, before a byte is written",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "a fanotify permission group refuses on at most 4,096 marked inodes, and \
                   where that cannot run the mass encryption detection and its stop remain",
    },
    Capability {
        id: "host_refuse",
        unlocks: "a host rule refusing an exec, a connect, a bind, a chroot or an AF_ALG bind \
                  with EPERM, before the act",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "the act is reported once made, and a rule in force stops the process after \
                   it where response.kill_process is enabled",
    },
    Capability {
        id: "host_refuse_host_hooks",
        unlocks: "a host rule hearing or refusing a gain of root, a kernel module load, a \
                  ptrace attach or a mount, before the act",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "nothing hears those acts: a rule naming them is not applicable and says \
                   why",
    },
    Capability {
        id: "self_protection",
        unlocks: "the agent's own maps and links refused to every other task",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "the agent's objects are guarded only by the privilege it takes to reach \
                   them, and the node reports itself unprotected",
    },
    Capability {
        id: "tamper_protection",
        unlocks: "a signal, a trace or an unpin aimed at the agent refused unless a signed \
                  stop opened the window",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: true,
        fallback: "root stops the agent like any process, and the fleet raises the silence \
                   after the fact",
    },
    Capability {
        id: "tcp_send_timestamps",
        unlocks: "the time each write waits to be queued, handed to the driver and \
                  acknowledged, timed by the kernel per edge",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "round-trip times are still sampled when a connection opens and closes, \
                   and no write is timed",
    },
    Capability {
        id: "qos_departure_time",
        unlocks: "an egress pipe or workload held to its rate by a departure time the fq \
                  qdisc honours, so traffic above the rate waits instead of being dropped",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "the pipe polices: packets above the rate are dropped by a token bucket, \
                   and TCP backs off on the losses",
    },
    Capability {
        id: "routing_policies",
        unlocks: "traffic selected by source, zone, mark or DSCP leaving through a named \
                  gateway or table, by kernel routing rules the agent writes and withdraws \
                  while the gateway's health check fails",
        probe: ProbeKind::AttachStatus,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "every packet follows the main table's default route, which the gateway \
                   failover elects",
    },
    Capability {
        id: "tpm_quote",
        unlocks: "every program the agent loads measured into a PCR of the node's TPM by the \
                  warden, before the kernel is asked and with the kernel's answer after",
        probe: ProbeKind::WardenReport,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "programs load unmeasured, said once in the log, and every load runs as it \
                   does without attestation",
    },
    Capability {
        id: "ima_executables",
        unlocks: "IMA's measurement list holding the warden's own executable with a SHA-256 \
                  digest, read as evidence that IMA attests the executables this host runs",
        probe: ProbeKind::WardenReport,
        since: KernelVersion::FLOOR,
        needs_lsm: false,
        fallback: "the PCR holds the program loads alone, and the binaries that loaded them \
                   are not attested by IMA",
    },
];

impl Capability {
    /// The code a host missing this capability most often reports: the
    /// BPF LSM for an entry resting on it, a kernel built without it
    /// otherwise. The report on a host gives the cause it actually found.
    #[must_use]
    pub const fn refusal(&self) -> domain::error_code::ErrorCode {
        if self.needs_lsm {
            domain::error_code::KRN_BPF_LSM_INACTIVE
        } else {
            domain::error_code::KRN_CAPABILITY_NOT_BUILT
        }
    }

    /// What a host needs for this entry to be active, in one sentence. The
    /// same words travel to every page that states the capability, so a claim
    /// never reaches a reader without its condition.
    #[must_use]
    pub fn condition(&self) -> String {
        if self.needs_lsm {
            return "the BPF LSM active at boot, with bpf listed in the lsm= kernel parameter"
                .to_owned();
        }
        match self.probe {
            ProbeKind::AttachStatus if self.id == "qos_departure_time" => {
                "fq as the root qdisc of the interface the traffic leaves on, or mq with fq under \
                 every queue, put there by qos.install_fq or by hand"
                    .to_owned()
            }
            ProbeKind::AttachStatus if self.id == "routing_policies" => {
                "routing turned on in the configuration and CAP_NET_ADMIN held in the host \
                 network namespace, which the rootless split does not give the agent"
                    .to_owned()
            }
            ProbeKind::AttachStatus => {
                "turned on in the configuration and attached on the node".to_owned()
            }
            ProbeKind::WardenReport if self.id == "ima_executables" => {
                "attestation.tpm turned on, and an IMA policy measuring executables with \
                 SHA-256 digests, such as ima_policy=tcb with ima_hash=sha256"
                    .to_owned()
            }
            ProbeKind::WardenReport => {
                "attestation.tpm turned on and a TPM the warden reaches through its resource \
                 manager"
                    .to_owned()
            }
            ProbeKind::Loaded
            | ProbeKind::SleepableLsm
            | ProbeKind::ActiveSecurityModules
            | ProbeKind::SignedLoad => "a kernel built with it".to_owned(),
        }
    }
}

/// The catalogue as the documentation, the website and the sales material
/// read it, through the `capabilities.json` file at the root of this
/// repository rather than through this source.
#[must_use]
pub fn published() -> serde_json::Value {
    let entries: Vec<serde_json::Value> = CATALOGUE
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "unlocks": c.unlocks,
                "condition": c.condition(),
                "fallback": c.fallback,
                "probe": c.probe.as_str(),
                "since": c.since.to_string(),
                "needs_lsm": c.needs_lsm,
                "refusal": c.refusal().as_str(),
            })
        })
        .collect();
    serde_json::json!({
        "floor": KernelVersion::FLOOR.to_string(),
        "capabilities": entries,
    })
}

/// The entry with this identifier.
#[must_use]
pub fn find(id: &str) -> Option<&'static Capability> {
    CATALOGUE.iter().find(|c| c.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::kfunc_feature_probe;

    /// The identifiers as they are published. A rename is a breaking change
    /// for every dashboard, alert and script reading the metric or the API,
    /// so it has to be made here on purpose.
    const PUBLISHED_IDS: &[&str] = &[
        "bpf_lsm",
        "bpf_prog_signing",
        "file_kfuncs",
        "copy_from_user_str",
        "xdp_pull_data",
        "attribution",
        "process_tracing",
        "workload_firewall",
        "cgroup_labels",
        "quarantine",
        "process_signal",
        "immediate_signal",
        "dlp_whole_record",
        "network_executables",
        "executable_digest",
        "write_refusal",
        "host_refuse",
        "host_refuse_host_hooks",
        "self_protection",
        "tamper_protection",
        "tcp_send_timestamps",
        "qos_departure_time",
        "routing_policies",
        "tpm_quote",
        "ima_executables",
    ];

    #[test]
    fn every_entry_says_what_it_unlocks_what_replaces_it_and_how_it_is_asked() {
        for c in CATALOGUE {
            assert!(!c.unlocks.trim().is_empty(), "{} unlocks nothing", c.id);
            assert!(!c.fallback.trim().is_empty(), "{} has no fallback", c.id);
            assert_eq!(
                c.since,
                KernelVersion::FLOOR,
                "{} names {}, not the floor: an entry above it needs its version hint back",
                c.id,
                c.since
            );
            assert!(!c.probe.as_str().is_empty());
            assert!(
                !c.unlocks.ends_with('.') && !c.fallback.ends_with('.'),
                "{} is a sentence fragment read inside a line",
                c.id
            );
        }
    }

    #[test]
    fn identifiers_are_unique_and_stable() {
        let ids: Vec<&str> = CATALOGUE.iter().map(|c| c.id).collect();
        assert_eq!(ids, PUBLISHED_IDS);
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "an identifier is repeated");
        for id in ids {
            assert!(
                id.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{id} is not a label a metric can carry as is"
            );
        }
    }

    #[test]
    fn every_probed_kfunc_fact_keeps_its_consumer_sentence() {
        for (name, consumer) in kfunc_feature_probe::entry_consumers() {
            let entry = find(name).expect("every probed kfunc fact is in the catalogue");
            assert_eq!(entry.unlocks, consumer, "{name} lost its consumer sentence");
        }
    }

    /// An entry no shipped program rests on is a probe without a consumer:
    /// it costs a load at start-up and a line on every report, and changes
    /// nothing either way. It joins the catalogue with the program using it.
    #[test]
    fn every_entry_has_a_program_resting_on_it() {
        for c in CATALOGUE {
            assert!(
                !c.fallback.starts_with("nothing changes"),
                "{} changes nothing where it is absent: drop it until a program uses it",
                c.id
            );
            assert!(
                !c.fallback.contains("no shipped program"),
                "{} says no shipped program rests on it",
                c.id
            );
        }
    }

    #[test]
    fn an_lsm_probe_is_only_ever_an_lsm_capability() {
        for c in CATALOGUE {
            if matches!(
                c.probe,
                ProbeKind::SleepableLsm | ProbeKind::ActiveSecurityModules
            ) {
                assert!(c.needs_lsm, "{} is asked through the LSM", c.id);
            }
        }
    }

    #[test]
    fn the_published_file_is_the_catalogue() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../../../../capabilities.json"))
                .expect("capabilities.json is valid JSON");
        assert_eq!(
            file,
            published(),
            "capabilities.json is stale: run cargo xtask emit-capabilities"
        );
    }

    #[test]
    fn every_condition_names_what_a_host_needs() {
        for c in CATALOGUE {
            let condition = c.condition();
            assert!(!condition.ends_with('.'), "{}", c.id);
            if c.needs_lsm {
                assert!(condition.contains("lsm="), "{}", c.id);
            }
        }
    }

    #[test]
    fn the_compatibility_page_lists_every_capability_needing_the_lsm() {
        let page = include_str!("../../../../COMPATIBILITY.md");
        for c in CATALOGUE.iter().filter(|c| c.needs_lsm) {
            assert!(
                page.contains(&format!("| `{}` |", c.id)),
                "{} needs the BPF LSM and is missing from COMPATIBILITY.md",
                c.id
            );
        }
    }

    #[test]
    fn a_warden_report_names_the_configuration_never_a_kernel() {
        let quote = find("tpm_quote").expect("entry");
        let ima = find("ima_executables").expect("entry");
        for c in [quote, ima] {
            assert_eq!(c.probe.as_str(), "warden_report");
            assert!(!c.needs_lsm, "{}", c.id);
            assert!(c.condition().contains("attestation.tpm"), "{}", c.id);
            assert!(!c.condition().contains("kernel built"), "{}", c.id);
        }
        assert!(ima.condition().contains("ima_hash=sha256"));
    }

    #[test]
    fn the_floor_is_the_one_the_agent_refuses_below() {
        assert_eq!(KernelVersion::FLOOR.to_string(), "6.18");
    }
}
