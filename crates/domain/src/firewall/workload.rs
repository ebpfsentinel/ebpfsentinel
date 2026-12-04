//! A firewall rule that names a workload, and what it is allowed to reach.
//!
//! The address matchers answer "from where to where". They cannot answer the
//! question a host firewall is actually asked, which is "which program on
//! this node may leave it, and for what". A selector is that half of the
//! rule: an executable, a systemd unit, a cgroup or a container, and on a
//! Kubernetes node the labels of the pod, the labels of its namespace and
//! its service account, any combination of them, all narrowing together.
//!
//! Three decisions are written into the types rather than left to a caller.
//!
//! A selector with no address matcher beside it is legal and means what it
//! reads: this workload, anywhere. A selector with one is an intersection,
//! so a rule refusing `nginx` to `10.0.0.0/8` refuses nothing else. Products
//! disagree about which of the two the empty case means, and an operator who
//! guesses wrong gets either a hole or an outage, so both are asserted here.
//!
//! A matcher that is set and a fact that is absent never match. The agent
//! cannot always see which unit a task belongs to or which image it came
//! from, and a rule that fires on "we do not know" would refuse traffic for
//! a reason nobody can read afterwards. The cost is the other direction: an
//! enforcing deny-by-default policy leaks for whatever the agent failed to
//! resolve, which is why the counters say how often that happened.
//!
//! [`WorkloadMode::Observe`] is the default and the rule it carries decides
//! nothing. Enforcement is written down per rule, the same way the intrusion
//! engine distinguishes detecting from blocking, because the first policy
//! anybody writes is wrong and the kernel refusing a `connect()` is not a
//! thing a deployment should walk into.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use ebpf_common::workload_policy::{
    WORKLOAD_HOOK_BIND, WORKLOAD_HOOK_CONNECT, WORKLOAD_HOOK_INGRESS, WORKLOAD_HOOK_SENDMSG,
    WORKLOAD_LABEL_MAX_LEN, WORKLOAD_POLICY_MAX_RULES, WORKLOAD_POLICY_MAX_SELECTORS,
};

use crate::common::entity::{Protocol, RuleId};
use crate::guest::GuestIdentity;
use crate::netpol::LabelSelector;
use crate::process::digest::ExeHash;

use super::entity::{FirewallAction, FirewallRule, IpNetwork, PortRange};
use super::error::FirewallError;
use super::fqdn::{FqdnPattern, WorkloadDnsSettings};
use super::workload_peer::PeerSelector;

/// Longest value one matcher may carry.
///
/// A path on Linux is bounded at 4096 bytes and a unit name at 256, so this
/// is the path bound and the rest sit well inside it. The bound exists so a
/// document cannot make the kernel-side table unbounded by way of a rule
/// nobody reads.
pub const WORKLOAD_MATCHER_MAX_LEN: usize = 4096;

/// The shortest container id prefix a matcher may be written as.
///
/// Runtimes print twelve characters and people copy what they are shown. A
/// shorter prefix than that starts matching containers nobody meant, so it
/// is refused rather than accepted and warned about.
pub const CONTAINER_ID_MIN_PREFIX: usize = 12;

/// Which program, unit, cgroup or container a rule is about.
///
/// Every matcher that is set has to match. None of them being set is not a
/// selector at all and is refused by the constructor, because the rule it
/// would make is "every workload", which is the address-only rule the
/// language already has.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkloadSelector {
    /// Absolute path of the executable, compared exactly.
    ///
    /// A path is what the task's own `/proc/<pid>/exe` points at, and it is
    /// forgeable: a process that can write a binary somewhere and exec it
    /// under a name a rule allows is allowed by that rule. A path matcher is
    /// a statement about the name and not about the bytes behind it, which
    /// is what `exe_hash` is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Digest of the executable, compared exactly, source included: an
    /// fs-verity digest never matches a content digest of the same file.
    ///
    /// This is the matcher a copied or bind-mounted binary does not pass,
    /// because other bytes have another digest whatever their name. A task
    /// whose executable the agent could not hash has no digest to compare
    /// and is not matched, so a rule allowing by digest refuses rather than
    /// opens when the hash is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<ExeHash>,
    /// systemd unit name, such as `nginx.service`, compared exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Absolute cgroup v2 path, matching that cgroup and everything under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// Container id, an id prefix of at least twelve characters, or the name
    /// the runtime gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Workload label carried by the cgroup the task runs in, compared
    /// exactly: the value of the `user.ebpfsentinel.workload` extended
    /// attribute on that cgroup's directory, set by whoever starts the
    /// workload. At most 63 bytes.
    ///
    /// Read by the kernel at the call where it can read a cgroup's
    /// attributes, and by the agent when it resolves the cgroup everywhere,
    /// so a label is a name the workload's launcher gives it rather than one
    /// the agent has to infer from a path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_label: Option<String>,
    /// Labels of the pod the task runs in, read with the Kubernetes
    /// selector semantics. An empty selector names every pod, and never a
    /// task outside one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pods: Option<LabelSelector>,
    /// Labels of the namespace that pod sits in. Every namespace carries
    /// `kubernetes.io/metadata.name`, which is how a namespace is named by
    /// its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<LabelSelector>,
    /// Name of the service account the pod runs as, compared exactly. A
    /// service account is namespaced, so the same name in two namespaces is
    /// two accounts, and `namespaces` is what tells them apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    /// Absolute path of the executable the task's parent runs, compared on
    /// the file rather than on the name: the kernel resolves the path to its
    /// device and inode when the policy is loaded and compares those against
    /// the parent's executable at the moment of the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Absolute path of an executable that any ancestor of the task runs,
    /// the parent included, compared the same way as `parent`. This is how
    /// "`curl` under `nginx`" is written: the shell between them does not
    /// break the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor: Option<String>,
    /// A virtual machine, by the name or the identifier its hypervisor
    /// gives it: the libvirt domain name or UUID, the Proxmox VM name or
    /// VMID.
    ///
    /// A guest runs its own kernel, so none of its processes, units or
    /// cgroups exist on the host, and the only thing of it the host sees is
    /// the tap or macvtap device its traffic crosses. A guest is therefore
    /// named alone, decided on that device by the packet path, and never by
    /// a hook that runs on a host task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<String>,
}

/// The lineage half of a selector: what the task was started under.
///
/// Decided by the kernel at the socket hook, from the task's own chain of
/// parents, so a task matched this way is matched before its first packet
/// and not after userspace has read its exec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineageMatchers {
    /// Executable of the direct parent.
    pub parent: Option<String>,
    /// Executable of any ancestor.
    pub ancestor: Option<String>,
}

/// How many generations the kernel walks up from the task to find an
/// ancestor.
///
/// A process tree deeper than this between a service and the program it
/// started is a tree nobody wrote a rule about; the walk is bounded because
/// it runs inside every `connect()` of a task a lineage rule could name, and
/// an ancestor above the bound is not seen.
pub const WORKLOAD_LINEAGE_MAX_DEPTH: usize = 16;

/// The Kubernetes half of a selector: what a pod is, rather than what runs
/// in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KubernetesMatchers {
    /// Pod label selector.
    pub pods: Option<LabelSelector>,
    /// Namespace label selector.
    pub namespaces: Option<LabelSelector>,
    /// Service account name.
    pub service_account: Option<String>,
}

/// Longest service account name the API server accepts, a DNS subdomain.
const SERVICE_ACCOUNT_MAX_LEN: usize = 253;

impl WorkloadSelector {
    /// Build a selector, refusing one that names nothing or names it badly.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::InvalidWorkloadSelector`] when no matcher is
    /// set, when a matcher is blank, longer than
    /// [`WORKLOAD_MATCHER_MAX_LEN`], carries a newline, when `exe` or
    /// `cgroup` is not absolute, or when `container` is an id prefix shorter
    /// than [`CONTAINER_ID_MIN_PREFIX`].
    pub fn new(
        exe: Option<String>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
    ) -> Result<Self, FirewallError> {
        Self::with_kubernetes(exe, unit, cgroup, container, KubernetesMatchers::default())
    }

    /// Build a selector that may also name pods, namespaces and a service
    /// account.
    ///
    /// # Errors
    ///
    /// The refusals [`Self::new`] documents, plus a label selector the API
    /// server would refuse and a service account name that is not a DNS
    /// subdomain.
    pub fn with_kubernetes(
        exe: Option<String>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
        kubernetes: KubernetesMatchers,
    ) -> Result<Self, FirewallError> {
        Self::with_lineage(
            exe,
            unit,
            cgroup,
            container,
            kubernetes,
            LineageMatchers::default(),
        )
    }

    /// Build a selector that may also name what the task was started under.
    ///
    /// # Errors
    ///
    /// The refusals [`Self::with_kubernetes`] documents, plus a lineage path
    /// that is not absolute and a selector naming both a parent and an
    /// ancestor: the kernel carries one lineage condition per selector, and
    /// the parent is an ancestor already.
    pub fn with_lineage(
        exe: Option<String>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
        kubernetes: KubernetesMatchers,
        lineage: LineageMatchers,
    ) -> Result<Self, FirewallError> {
        Self::with_digest(
            exe, None, unit, cgroup, container, None, kubernetes, lineage,
        )
    }

    /// Build a selector that may also name the executable by its digest and
    /// the workload by the label its cgroup carries.
    ///
    /// # Errors
    ///
    /// The refusals [`Self::with_lineage`] documents, and a label longer than
    /// the kernel reads off a cgroup. A digest alone is a selector: it names
    /// a workload more narrowly than a path does. So is a label alone.
    #[allow(clippy::too_many_arguments)]
    pub fn with_digest(
        exe: Option<String>,
        exe_hash: Option<ExeHash>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
        cgroup_label: Option<String>,
        kubernetes: KubernetesMatchers,
        lineage: LineageMatchers,
    ) -> Result<Self, FirewallError> {
        let selector = Self {
            exe_hash,
            cgroup_label: trimmed(cgroup_label),
            ..Self::assemble(exe, unit, cgroup, container, kubernetes, lineage, None)
        };
        selector.validate()?;
        Ok(selector)
    }

    /// Build a selector that may also name a virtual machine.
    ///
    /// # Errors
    ///
    /// The refusals [`Self::with_lineage`] documents, plus a guest named
    /// beside anything else: what else a selector can name lives inside the
    /// guest's own kernel, where the host sees none of it.
    pub fn with_guest(
        exe: Option<String>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
        kubernetes: KubernetesMatchers,
        lineage: LineageMatchers,
        guest: Option<String>,
    ) -> Result<Self, FirewallError> {
        let selector = Self::assemble(exe, unit, cgroup, container, kubernetes, lineage, guest);
        selector.validate()?;
        Ok(selector)
    }

    /// The fields, blanks trimmed, before anything is checked.
    fn assemble(
        exe: Option<String>,
        unit: Option<String>,
        cgroup: Option<String>,
        container: Option<String>,
        kubernetes: KubernetesMatchers,
        lineage: LineageMatchers,
        guest: Option<String>,
    ) -> Self {
        Self {
            exe: trimmed(exe),
            exe_hash: None,
            unit: trimmed(unit),
            cgroup: trimmed(cgroup),
            container: trimmed(container),
            cgroup_label: None,
            pods: kubernetes.pods,
            namespaces: kubernetes.namespaces,
            service_account: trimmed(kubernetes.service_account),
            parent: trimmed(lineage.parent),
            ancestor: trimmed(lineage.ancestor),
            guest: trimmed(guest),
        }
    }

    /// The same selector also naming the executable by its digest.
    ///
    /// # Errors
    ///
    /// The refusals [`Self::validate`] documents, which here means a guest
    /// named beside a digest.
    pub fn with_exe_hash(mut self, exe_hash: Option<ExeHash>) -> Result<Self, FirewallError> {
        self.exe_hash = exe_hash;
        self.validate()?;
        Ok(self)
    }

    /// Check every matcher this selector carries.
    ///
    /// # Errors
    ///
    /// The same refusals [`Self::new`] documents.
    pub fn validate(&self) -> Result<(), FirewallError> {
        if self.is_empty() {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: "a workload selector must name at least one of exe, exe_hash, unit, \
                         cgroup, container, cgroup_label, pods, namespaces, service_account, \
                         parent, ancestor or guest"
                    .to_string(),
            });
        }
        for (field, value) in self.matchers() {
            if value.is_empty() {
                return Err(FirewallError::InvalidWorkloadSelector {
                    reason: format!("{field} must not be empty"),
                });
            }
            if value.len() > WORKLOAD_MATCHER_MAX_LEN {
                return Err(FirewallError::InvalidWorkloadSelector {
                    reason: format!(
                        "{field} is {} bytes, more than the {WORKLOAD_MATCHER_MAX_LEN} a matcher \
                         may carry",
                        value.len()
                    ),
                });
            }
            if value.contains(['\n', '\r', '\0']) {
                return Err(FirewallError::InvalidWorkloadSelector {
                    reason: format!("{field} contains a control character"),
                });
            }
        }
        if self.guest.is_some()
            && (self.matchers().count() > 1
                || self.exe_hash.is_some()
                || self.label_selectors().next().is_some())
        {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: "a guest is named alone: its processes, units, cgroups and containers \
                         run in its own kernel, where the host sees none of them"
                    .to_string(),
            });
        }
        self.validate_cgroup_label()?;
        if self.parent.is_some() && self.ancestor.is_some() {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: "a workload selector names a parent or an ancestor, not both: the \
                         parent is an ancestor already, so write the narrower one"
                    .to_string(),
            });
        }
        for (field, value) in [
            ("exe", self.exe.as_deref()),
            ("cgroup", self.cgroup.as_deref()),
            ("parent", self.parent.as_deref()),
            ("ancestor", self.ancestor.as_deref()),
        ] {
            if let Some(value) = value
                && !value.starts_with('/')
            {
                return Err(FirewallError::InvalidWorkloadSelector {
                    reason: format!("{field} must be an absolute path: '{value}'"),
                });
            }
        }
        if let Some(container) = self.container.as_deref()
            && is_id_like(container)
            && container.len() < CONTAINER_ID_MIN_PREFIX
        {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: format!(
                    "container '{container}' reads as an id prefix and is shorter than the \
                     {CONTAINER_ID_MIN_PREFIX} characters a runtime prints"
                ),
            });
        }
        for (field, selector) in self.label_selectors() {
            selector
                .validate()
                .map_err(|reason| FirewallError::InvalidWorkloadSelector {
                    reason: format!("{field}: {reason}"),
                })?;
        }
        if let Some(account) = self.service_account.as_deref()
            && (account.len() > SERVICE_ACCOUNT_MAX_LEN
                || !account.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                })
                || !account.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !account.ends_with(|c: char| c.is_ascii_alphanumeric()))
        {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: format!(
                    "service_account '{account}' is not a name the API server accepts: lowercase \
                     letters, digits, '-' and '.', starting and ending alphanumeric, at most \
                     {SERVICE_ACCOUNT_MAX_LEN} characters"
                ),
            });
        }
        Ok(())
    }

    /// A cgroup label the kernel can read whole and the agent can compare
    /// byte for byte: no longer than the value read off the cgroup, and no
    /// control character.
    fn validate_cgroup_label(&self) -> Result<(), FirewallError> {
        let Some(label) = self.cgroup_label.as_deref() else {
            return Ok(());
        };
        if label.len() > WORKLOAD_LABEL_MAX_LEN {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: format!(
                    "cgroup_label is {} bytes, more than the {WORKLOAD_LABEL_MAX_LEN} the kernel \
                     reads off a cgroup",
                    label.len()
                ),
            });
        }
        if label.chars().any(char::is_control) {
            return Err(FirewallError::InvalidWorkloadSelector {
                reason: "cgroup_label contains a control character".to_string(),
            });
        }
        Ok(())
    }

    /// Whether no matcher is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matchers().next().is_none()
            && self.exe_hash.is_none()
            && self.label_selectors().next().is_none()
    }

    /// Whether the selector names anything only a Kubernetes node can tell:
    /// a pod's labels, its namespace's labels or its service account.
    #[must_use]
    pub fn names_kubernetes(&self) -> bool {
        self.pods.is_some() || self.namespaces.is_some() || self.service_account.is_some()
    }

    /// The label selectors that are set, as field name and selector.
    pub fn label_selectors(&self) -> impl Iterator<Item = (&'static str, &LabelSelector)> {
        [
            ("pods", self.pods.as_ref()),
            ("namespaces", self.namespaces.as_ref()),
        ]
        .into_iter()
        .filter_map(|(field, value)| value.map(|value| (field, value)))
    }

    /// Whether this selector can only be decided against a task.
    ///
    /// A cgroup, a unit and a container are properties of the cgroup the
    /// task sits in, so the kernel can carry them on a cgroup id that
    /// outlives every process in it. An executable belongs to one task, and
    /// the only thing that knows it is the process table, which learns it at
    /// `execve`. The two resolve into different kernel maps and this is the
    /// predicate that decides which.
    #[must_use]
    pub fn names_executable(&self) -> bool {
        self.exe.is_some() || self.exe_hash.is_some()
    }

    /// Whether this selector names what the task was started under.
    ///
    /// Such a selector is decided in two halves: everything else it names is
    /// resolved in userspace like any other selector, and the lineage is
    /// checked by the kernel at the call, which is what keeps a task from
    /// slipping out in the moment between its exec and userspace reading it.
    #[must_use]
    pub fn names_lineage(&self) -> bool {
        self.parent.is_some() || self.ancestor.is_some()
    }

    /// Whether the lineage is the only thing this selector names, so the
    /// kernel can decide it alone for every task on the node.
    #[must_use]
    pub fn lineage_only(&self) -> bool {
        self.names_lineage()
            && self.exe.is_none()
            && self.exe_hash.is_none()
            && self.unit.is_none()
            && self.cgroup.is_none()
            && self.container.is_none()
            && self.cgroup_label.is_none()
            && !self.names_kubernetes()
    }

    /// Whether the executable path is the only thing this selector names
    /// beside a lineage, so the kernel can decide it from the file the
    /// calling task runs, at the call, without waiting for userspace to read
    /// the exec. A digest is not: the kernel does not read a whole file.
    #[must_use]
    pub fn exe_only(&self) -> bool {
        self.exe.is_some()
            && self.exe_hash.is_none()
            && self.unit.is_none()
            && self.cgroup.is_none()
            && self.container.is_none()
            && self.cgroup_label.is_none()
            && self.guest.is_none()
            && !self.names_kubernetes()
    }

    /// Whether the workload label is the only thing this selector names, so
    /// the kernel can decide it from the label it reads off the calling
    /// task's cgroup, without waiting for userspace to resolve the cgroup.
    #[must_use]
    pub fn cgroup_label_only(&self) -> bool {
        self.cgroup_label.is_some()
            && self.matchers().count() == 1
            && self.exe_hash.is_none()
            && self.label_selectors().next().is_none()
    }

    /// The matchers that are set, as field name and value.
    pub fn matchers(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            ("exe", self.exe.as_deref()),
            ("unit", self.unit.as_deref()),
            ("cgroup", self.cgroup.as_deref()),
            ("container", self.container.as_deref()),
            ("cgroup_label", self.cgroup_label.as_deref()),
            ("service_account", self.service_account.as_deref()),
            ("parent", self.parent.as_deref()),
            ("ancestor", self.ancestor.as_deref()),
            ("guest", self.guest.as_deref()),
        ]
        .into_iter()
        .filter_map(|(field, value)| value.map(|value| (field, value)))
    }

    /// Whether the selector names a virtual machine, which is decided on the
    /// guest's device and never against a host task.
    #[must_use]
    pub fn names_guest(&self) -> bool {
        self.guest.is_some()
    }

    /// Whether this selector names `guest`, by its name or by the
    /// identifier its hypervisor gives it.
    #[must_use]
    pub fn matches_guest(&self, guest: &GuestIdentity) -> bool {
        self.guest
            .as_deref()
            .is_some_and(|wanted| wanted == guest.name || wanted == guest.id)
    }

    /// Whether `facts` satisfy every matcher this selector carries.
    ///
    /// A matcher with nothing to compare against is a mismatch, never a
    /// match: see the module header for why absence is read that way.
    #[must_use]
    pub fn matches(&self, facts: &WorkloadFacts<'_>) -> bool {
        if let Some(parent) = self.parent.as_deref()
            && facts
                .ancestry
                .and_then(<[String]>::first)
                .map(String::as_str)
                != Some(parent)
        {
            return false;
        }
        if let Some(ancestor) = self.ancestor.as_deref()
            && !facts
                .ancestry
                .is_some_and(|chain| chain.iter().any(|exe| exe == ancestor))
        {
            return false;
        }
        self.matches_besides_lineage(facts)
    }

    /// Whether `facts` satisfy every matcher but the parent and the
    /// ancestor, which the kernel checks against the live chain of parents
    /// at the call.
    #[must_use]
    pub fn matches_besides_lineage(&self, facts: &WorkloadFacts<'_>) -> bool {
        // A host task is never a guest.
        if self.guest.is_some() {
            return false;
        }
        if let Some(exe) = self.exe.as_deref()
            && facts.exe != Some(exe)
        {
            return false;
        }
        if let Some(hash) = self.exe_hash
            && facts.exe_hash != Some(hash)
        {
            return false;
        }
        if let Some(unit) = self.unit.as_deref()
            && facts.unit != Some(unit)
        {
            return false;
        }
        if let Some(cgroup) = self.cgroup.as_deref()
            && !facts
                .cgroup
                .is_some_and(|path| cgroup_contains(cgroup, path))
        {
            return false;
        }
        if let Some(container) = self.container.as_deref()
            && !container_matches(container, facts)
        {
            return false;
        }
        if let Some(label) = self.cgroup_label.as_deref()
            && facts.cgroup_label != Some(label)
        {
            return false;
        }
        if let Some(pods) = self.pods.as_ref()
            && !facts.pod_labels.is_some_and(|labels| pods.matches(labels))
        {
            return false;
        }
        if let Some(namespaces) = self.namespaces.as_ref()
            && !facts
                .namespace_labels
                .is_some_and(|labels| namespaces.matches(labels))
        {
            return false;
        }
        if let Some(account) = self.service_account.as_deref()
            && facts.service_account != Some(account)
        {
            return false;
        }
        true
    }

    /// The selector as one line, for a log, an alert and the command line.
    /// An empty label selector reads `*`, which is what it selects.
    #[must_use]
    pub fn describe(&self) -> String {
        self.matchers()
            .map(|(field, value)| format!("{field}={value}"))
            .chain(self.exe_hash.map(|hash| format!("exe_hash={hash}")))
            .chain(self.label_selectors().map(|(field, selector)| {
                if selector.is_empty() {
                    format!("{field}=*")
                } else {
                    format!("{field}={{{}}}", selector.describe())
                }
            }))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What a rule naming a workload does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadMode {
    /// Say so and let the syscall through. The default, and what a policy
    /// being written for the first time should run as for a while.
    #[default]
    Observe,
    /// Refuse the syscall. The task gets `EPERM` from its own `connect()` or
    /// `bind()`, which is an ordinary error it may handle any way it likes.
    Enforce,
}

impl WorkloadMode {
    /// The word a configuration file, an API response and the command line
    /// use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }

    /// Whether the kernel refuses rather than reports.
    #[must_use]
    pub fn enforces(self) -> bool {
        matches!(self, Self::Enforce)
    }

    /// Read the word a configuration file carries.
    ///
    /// # Errors
    ///
    /// Returns the unknown word so the caller can name the field it was on.
    pub fn parse(value: &str) -> Result<Self, &str> {
        match value.trim() {
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => Err(other),
        }
    }
}

/// The workload half of a firewall rule: who, and whether it is enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadMatch {
    /// Which workload the rule is about.
    pub selector: WorkloadSelector,
    /// Whether a match refuses the syscall or only reports it.
    #[serde(default)]
    pub mode: WorkloadMode,
    /// Destinations named by DNS name, in place of an address.
    ///
    /// The addresses come from the answers the workload itself is given, and
    /// each opens for that workload alone; see [`super::fqdn`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fqdn: Vec<FqdnPattern>,
    /// The destination named as a workload on another node, in place of an
    /// address; see [`super::workload_peer`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerSelector>,
    /// Whether the rule speaks only about what the workload sends.
    ///
    /// A workload rule is otherwise also decided when a socket takes a local
    /// address, so a refusal on a port would stop a server on the node from
    /// listening on it. A rule about where a workload may send sets this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outbound_only: bool,
}

impl WorkloadMatch {
    /// A match in the mode a rule that does not say runs in.
    #[must_use]
    pub fn observing(selector: WorkloadSelector) -> Self {
        Self {
            selector,
            mode: WorkloadMode::Observe,
            fqdn: Vec::new(),
            peer: None,
            outbound_only: false,
        }
    }

    /// A match that refuses the syscall.
    #[must_use]
    pub fn enforcing(selector: WorkloadSelector) -> Self {
        Self {
            selector,
            mode: WorkloadMode::Enforce,
            fqdn: Vec::new(),
            peer: None,
            outbound_only: false,
        }
    }
}

/// What the agent knows about one task, as a selector is matched against it.
///
/// Every field is optional because every one of them can fail to resolve: a
/// process gone before `/proc` was read has no executable, a node with no
/// container runtime has no container, and a host that is not running
/// systemd has no unit. The borrowed form is deliberate - this is built per
/// evaluation from a process table entry and nothing here is stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkloadFacts<'a> {
    /// Absolute path of the executable, as the process table resolved it.
    pub exe: Option<&'a str>,
    /// Digest of the executable, where the process table holds one.
    pub exe_hash: Option<ExeHash>,
    /// systemd unit the task belongs to, such as `nginx.service`.
    pub unit: Option<&'a str>,
    /// Absolute cgroup v2 path of the task.
    pub cgroup: Option<&'a str>,
    /// Container id as the runtime names it, in full.
    pub container_id: Option<&'a str>,
    /// Container name, where a runtime enricher could read one.
    pub container_name: Option<&'a str>,
    /// Workload label set on the task's cgroup.
    pub cgroup_label: Option<&'a str>,
    /// Labels of the pod the task runs in, on a Kubernetes node whose pod
    /// was found.
    pub pod_labels: Option<&'a BTreeMap<String, String>>,
    /// Labels of that pod's namespace, once the namespace has been seen.
    pub namespace_labels: Option<&'a BTreeMap<String, String>>,
    /// Service account the pod runs as.
    pub service_account: Option<&'a str>,
    /// Executables of the task's ancestors, the parent first, as far up as
    /// they were read.
    pub ancestry: Option<&'a [String]>,
}

/// Where a task is trying to go, as the socket hook sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadDestination {
    /// The address the task passed to `connect()`, `sendmsg()` or `bind()`.
    pub addr: DestinationAddr,
    /// The port, host order.
    pub port: u16,
    /// The protocol of the socket.
    pub protocol: Protocol,
}

/// The destination address of a socket operation, in the width it came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationAddr {
    /// IPv4, host byte order, as the firewall rules store addresses.
    V4(u32),
    /// IPv6, network order bytes.
    V6([u8; 16]),
}

impl DestinationAddr {
    /// Whether `network` contains this address. A network of the other
    /// family never contains it.
    #[must_use]
    pub fn inside(self, network: &IpNetwork) -> bool {
        match self {
            Self::V4(addr) => network.contains_v4(addr),
            Self::V6(addr) => network.contains_v6(&addr),
        }
    }
}

/// One firewall rule, reduced to what a socket hook can decide.
///
/// The source side is gone on purpose: at `connect()` the kernel has not
/// chosen a source address or a source port yet, so a rule matching on
/// either would be matching on nothing. That is refused when the rule is
/// read rather than dropped here, so an operator finds out from the
/// configuration error and not from traffic that was never matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadRule {
    /// The rule's own identifier, which is what an alert and a counter carry.
    pub id: RuleId,
    /// Lower is examined first, as everywhere else in the firewall.
    pub priority: u32,
    /// Whether this rule lets the workload through or refuses it.
    pub action: FirewallAction,
    /// Whether a refusal is carried out or only reported.
    pub mode: WorkloadMode,
    /// Which workload the rule is about.
    pub selector: WorkloadSelector,
    /// Protocol of the socket, or [`Protocol::Any`].
    pub protocol: Protocol,
    /// Destination network, absent for "anywhere".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<IpNetwork>,
    /// Destination port range, absent for "any port".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortRange>,
    /// Destinations named by DNS name, empty for a rule naming an address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_fqdn: Vec<FqdnPattern>,
    /// The destination named as a workload on another node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_peer: Option<PeerSelector>,
    /// Whether the rule is left out where a socket takes a local address,
    /// being about what the workload sends and not about what it serves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outbound_only: bool,
    /// Whether the rule is in force.
    pub enabled: bool,
}

impl WorkloadRule {
    /// Whether this rule's destination half admits `destination`.
    ///
    /// A rule with no address matcher admits every destination, which is the
    /// "this workload, anywhere" half of the contract. A rule naming its
    /// destinations by DNS name admits nothing here: which address a name
    /// stands for is known only to the kernel map the answers filled, per
    /// workload, and a guess from userspace would be a second opinion. A rule
    /// naming a remote workload admits nothing here either, for the same
    /// reason: the list of remote identities is read in the kernel.
    #[must_use]
    pub fn admits_destination(&self, destination: &WorkloadDestination) -> bool {
        if !self.dst_fqdn.is_empty() || self.dst_peer.is_some() {
            return false;
        }
        if self.protocol != Protocol::Any && self.protocol != destination.protocol {
            return false;
        }
        if let Some(ref network) = self.dst_ip
            && !destination.addr.inside(network)
        {
            return false;
        }
        if let Some(range) = self.dst_port
            && !range.contains(destination.port)
        {
            return false;
        }
        true
    }

    /// Whether the rule refuses what it matches rather than reporting it.
    #[must_use]
    pub fn enforces(&self) -> bool {
        self.mode.enforces() && self.refuses()
    }

    /// Whether the rule's action is a refusal.
    #[must_use]
    pub fn refuses(&self) -> bool {
        matches!(self.action, FirewallAction::Deny)
    }

    /// The destination half as one line, for the command line and a log.
    #[must_use]
    pub fn describe_destination(&self) -> String {
        let mut parts = Vec::new();
        if self.protocol != Protocol::Any {
            parts.push(format!("proto {}", self.protocol.to_u8()));
        }
        match self.dst_ip {
            Some(network) => parts.push(format!("to {}", describe_network(&network))),
            None if self.dst_peer.is_some() => {
                if let Some(peer) = self.dst_peer.as_ref() {
                    parts.push(format!("to {}", peer.describe()));
                }
            }
            None if !self.dst_fqdn.is_empty() => parts.push(format!(
                "to {}",
                self.dst_fqdn
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            None => parts.push("to anywhere".to_string()),
        }
        if let Some(range) = self.dst_port {
            parts.push(if range.start == range.end {
                format!("port {}", range.start)
            } else {
                format!("ports {}-{}", range.start, range.end)
            });
        }
        parts.join(" ")
    }
}

/// What a policy decided about one socket operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadVerdict {
    /// A rule matched and lets the operation through.
    Allowed { rule: RuleId },
    /// A rule matched and refuses the operation. `enforced` is false when the
    /// rule is observing, in which case the syscall still goes through and
    /// the only thing produced is the alert.
    Refused { rule: RuleId, enforced: bool },
    /// No rule named this workload and this destination, so the policy has
    /// no opinion and the packet path decides as it did before.
    NoRule,
}

/// The component name a workload policy alert and its counters carry.
///
/// One constant rather than a literal per surface: the alert, the metric
/// label, the API response and the command line all have to agree, and the
/// first place they stopped agreeing would be the place somebody filters on.
pub const WORKLOAD_FIREWALL_COMPONENT: &str = "workload-firewall";

/// Which socket operation a decision was taken on.
///
/// It is part of the refusal rather than a detail of it: the same rule
/// refusing a `connect()` and refusing a `bind()` are two different
/// sentences, one about where a workload may go and one about where it may
/// listen, and an operator reading the alert needs to know which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadHook {
    /// `connect()`, on either family.
    Connect,
    /// `sendmsg()` on an unconnected socket, which is the path most DNS
    /// takes.
    Sendmsg,
    /// `bind()`, where the address is the local one the workload is taking.
    Bind,
    /// A connection arriving at the workload from a workload on another
    /// node, decided on its opening segment. The address is the peer's and
    /// the port is the workload's own.
    Ingress,
}

impl WorkloadHook {
    /// The word an API response, an alert and the command line use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Sendmsg => "sendmsg",
            Self::Bind => "bind",
            Self::Ingress => "ingress",
        }
    }

    /// What the workload was doing, as a sentence fragment.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Connect => "connecting to",
            Self::Sendmsg => "sending to",
            Self::Bind => "binding to",
            Self::Ingress => "accepting a connection from",
        }
    }

    /// The hook a kernel record names, or nothing for a value this build
    /// does not know.
    #[must_use]
    pub fn from_kernel(value: u8) -> Option<Self> {
        match value {
            WORKLOAD_HOOK_CONNECT => Some(Self::Connect),
            WORKLOAD_HOOK_SENDMSG => Some(Self::Sendmsg),
            WORKLOAD_HOOK_BIND => Some(Self::Bind),
            WORKLOAD_HOOK_INGRESS => Some(Self::Ingress),
            _ => None,
        }
    }
}

/// One refusal the kernel took, named.
///
/// The kernel reports a slot and a task; this is what that becomes once the
/// rule it refers to and the workload behind the task have been looked up.
/// `enforced` is false for an observing rule, where the syscall went through
/// and the only thing produced is this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadDenial {
    /// The rule that refused.
    pub rule: RuleId,
    /// Which operation was refused.
    pub hook: WorkloadHook,
    /// Where the workload was going.
    pub destination: WorkloadDestination,
    /// Whether the syscall was actually refused.
    pub enforced: bool,
    /// Thread group id of the calling task.
    pub tgid: u32,
    /// Effective user id of the calling task.
    pub uid: u32,
    /// The cgroup the task sat in.
    pub cgroup_id: u64,
    /// `bpf_ktime_get_boot_ns` at the hook.
    pub at_ns: u64,
}

impl WorkloadDenial {
    /// The destination as an address and a port.
    #[must_use]
    pub fn destination_text(&self) -> String {
        match self.destination.addr {
            DestinationAddr::V4(addr) => {
                let octets = addr.to_be_bytes();
                format!(
                    "{}.{}.{}.{}:{}",
                    octets[0], octets[1], octets[2], octets[3], self.destination.port
                )
            }
            DestinationAddr::V6(addr) => {
                format!("[{}]:{}", describe_v6(&addr), self.destination.port)
            }
        }
    }

    /// The one line an alert and a log carry.
    ///
    /// The rule is named first because it is the answer to the question the
    /// refusal raises: a connection that failed is read backwards, from the
    /// rule to the workload, and not the other way round.
    #[must_use]
    pub fn message(&self) -> String {
        let verb = if self.enforced {
            "refused"
        } else {
            "would refuse"
        };
        format!(
            "workload rule {} {} pid {} {} {}",
            self.rule.0,
            verb,
            self.tgid,
            self.hook.describe(),
            self.destination_text()
        )
    }
}

/// A refusal as the kernel reported it, before the slot is a rule.
///
/// The kernel knows a position in its own array and nothing about the
/// identifier an operator wrote, so the two halves are separate types: this
/// one is what the ring buffer carries, and [`WorkloadDenial`] is what it
/// becomes once the policy in force has been asked what sits in that slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadDenialRecord {
    /// Position in the kernel's rule array, which is the rule's position
    /// among the enabled rules.
    pub slot: u16,
    /// Which operation was refused.
    pub hook: WorkloadHook,
    /// Where the workload was going.
    pub destination: WorkloadDestination,
    /// Whether the syscall was actually refused.
    pub enforced: bool,
    /// Thread group id of the calling task.
    pub tgid: u32,
    /// Effective user id of the calling task.
    pub uid: u32,
    /// The cgroup the task sat in.
    pub cgroup_id: u64,
    /// `bpf_ktime_get_boot_ns` at the hook.
    pub at_ns: u64,
}

impl WorkloadDenialRecord {
    /// The same refusal with the rule it names resolved.
    #[must_use]
    pub fn named(self, rule: RuleId) -> WorkloadDenial {
        WorkloadDenial {
            rule,
            hook: self.hook,
            destination: self.destination,
            enforced: self.enforced,
            tgid: self.tgid,
            uid: self.uid,
            cgroup_id: self.cgroup_id,
            at_ns: self.at_ns,
        }
    }
}

/// One line of the answer to "what may this workload reach".
///
/// The question is asked of a policy rather than of a connection, so the
/// destination is the rule's own half of the match written out and not an
/// address somebody tried: what an operator is looking for when an
/// application cannot connect is the rule above the one they expected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadReach {
    /// The rule, as the operator wrote its identifier.
    pub rule: RuleId,
    /// Whether this rule lets the workload through.
    pub allows: bool,
    /// Whether a refusal is carried out rather than only reported.
    pub mode: WorkloadMode,
    /// Which workload the rule names.
    pub selector: String,
    /// The destination half, in the words the command line prints.
    pub destination: String,
    /// What this rule has refused since the policy was published, from the
    /// kernel's own counter.
    pub denials: u64,
    /// For a rule naming a workload on another node, which ends decide it.
    pub peer_ends: Option<super::workload_peer::PeerEnds>,
    /// Why the node a connection arrives at cannot decide it, for a rule
    /// decided where the connection leaves alone.
    pub peer_reason: Option<String>,
}

/// An IPv6 address as the eight groups it is written in.
///
/// Deliberately not the shortest form: the domain has no address formatter
/// and a half-written `::` compression is worse than the long spelling,
/// which every reader and every tool still parses.
#[must_use]
fn describe_v6(addr: &[u8; 16]) -> String {
    let mut groups = Vec::with_capacity(8);
    for pair in addr.as_chunks::<2>().0 {
        groups.push(format!(
            "{:x}",
            u16::from(pair[0]) << 8 | u16::from(pair[1])
        ));
    }
    groups.join(":")
}

/// The rules of one configuration that name a workload, in the order the
/// kernel walks them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkloadPolicy {
    rules: Vec<WorkloadRule>,
    dns: WorkloadDnsSettings,
    /// Which bit of the kernel's mask each selector holds, once a policy was
    /// put in force after another one. Empty means first-seen order.
    bits: Vec<Option<WorkloadSelector>>,
}

impl WorkloadPolicy {
    /// Pick the workload rules out of a firewall configuration.
    ///
    /// Rules with no selector are left alone: they are the address rules the
    /// packet path already enforces, and nothing here touches them.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::WorkloadPolicyTooLarge`] past
    /// [`WORKLOAD_POLICY_MAX_RULES`] rules, and whatever
    /// [`FirewallRule::validate_workload`] refuses.
    pub fn from_rules(rules: &[FirewallRule]) -> Result<Self, FirewallError> {
        let mut selected = Vec::new();
        for rule in rules {
            let Some(workload) = rule.workload.as_ref() else {
                continue;
            };
            rule.validate_workload()?;
            selected.push(WorkloadRule {
                id: rule.id.clone(),
                priority: rule.priority,
                action: rule.action,
                mode: workload.mode,
                selector: workload.selector.clone(),
                protocol: rule.protocol,
                dst_ip: rule.dst_ip,
                dst_port: rule.dst_port,
                dst_fqdn: workload.fqdn.clone(),
                dst_peer: workload.peer.clone(),
                outbound_only: workload.outbound_only,
                enabled: rule.enabled,
            });
        }
        selected.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        Self::new(selected)
    }

    /// Hold a list of workload rules, bounded the way the kernel is.
    ///
    /// Bounding the rules is what bounds the selectors: every rule names one,
    /// so a policy inside the rule ceiling names at most that many workloads,
    /// and [`WORKLOAD_POLICY_MAX_SELECTORS`] is the width of the mask that
    /// has to hold them. The two are held in that order by an assertion in
    /// `ebpf_common`, so there is one ceiling to check here rather than two.
    ///
    /// [`WORKLOAD_POLICY_MAX_SELECTORS`]: ebpf_common::workload_policy::WORKLOAD_POLICY_MAX_SELECTORS
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::WorkloadPolicyTooLarge`] past the rule
    /// ceiling.
    pub fn new(rules: Vec<WorkloadRule>) -> Result<Self, FirewallError> {
        if rules.len() > WORKLOAD_POLICY_MAX_RULES {
            return Err(FirewallError::WorkloadPolicyTooLarge {
                count: rules.len(),
                maximum: WORKLOAD_POLICY_MAX_RULES,
            });
        }
        Ok(Self {
            rules,
            dns: WorkloadDnsSettings::default(),
            bits: Vec::new(),
        })
    }

    /// Attach the resolvers answers are believed from.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::InvalidWorkloadDns`] for settings out of
    /// bounds, and for a policy naming a destination by DNS name with no
    /// resolver to believe: every answer would be dropped and the rule would
    /// read as an allowance that never opens.
    pub fn with_dns(mut self, dns: WorkloadDnsSettings) -> Result<Self, FirewallError> {
        dns.validate()?;
        if dns.resolvers.is_empty() && self.names_destinations() {
            return Err(FirewallError::InvalidWorkloadDns {
                reason: "a workload rule names a destination by DNS name and \
                         firewall.workload_dns.resolvers is empty"
                    .to_string(),
            });
        }
        self.dns = dns;
        Ok(self)
    }

    /// The resolvers and grace answers are read under.
    #[must_use]
    pub fn dns(&self) -> &WorkloadDnsSettings {
        &self.dns
    }

    /// Whether any enabled rule names its destinations by DNS name, which is
    /// what turns the capture of the workloads' DNS packets on.
    #[must_use]
    pub fn names_destinations(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && !rule.dst_fqdn.is_empty())
    }

    /// The rules, in the order they are examined.
    #[must_use]
    pub fn rules(&self) -> &[WorkloadRule] {
        &self.rules
    }

    /// Whether the policy decides nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The distinct selectors the enabled rules name, in first-seen order.
    ///
    /// This is what the kernel-side bitmap is built from: two rules about the
    /// same workload share one bit, so the ceiling is on workloads and not on
    /// rules.
    pub fn selectors(&self) -> impl Iterator<Item = &WorkloadSelector> {
        let mut seen: Vec<&WorkloadSelector> = Vec::new();
        self.rules
            .iter()
            .filter(|rule| rule.enabled)
            .filter_map(move |rule| {
                if seen.contains(&&rule.selector) {
                    return None;
                }
                seen.push(&rule.selector);
                Some(&rule.selector)
            })
    }

    /// Every selector with the bit of the kernel's mask it holds, in bit
    /// order.
    ///
    /// The bits are the positions in [`Self::selectors`] unless the policy
    /// was told which bits the policy before it used, in which case a
    /// selector both name keeps its bit.
    #[must_use]
    pub fn selector_bits(&self) -> Vec<(usize, &WorkloadSelector)> {
        if self.bits.is_empty() {
            return self.selectors().enumerate().collect();
        }
        self.bits
            .iter()
            .enumerate()
            .filter_map(|(bit, held)| held.as_ref().map(|selector| (bit, selector)))
            .collect()
    }

    /// The bit `selector` holds, `None` for a selector no enabled rule names.
    #[must_use]
    pub fn bit_of(&self, selector: &WorkloadSelector) -> Option<usize> {
        self.selector_bits()
            .into_iter()
            .find(|(_, held)| *held == selector)
            .map(|(bit, _)| bit)
    }

    /// This policy, with every selector `previous` also names on the bit it
    /// had there.
    ///
    /// The kernel decides on masks written per cgroup and per task, and a
    /// reload cannot rewrite them all in the instant it writes the rules. A
    /// selector that keeps its bit is decided rightly by the masks already
    /// written throughout, and only a selector new to this policy waits for
    /// its masks. A new selector takes a bit `previous` left unused before
    /// one it just gave up, because a bit given up is still set in masks
    /// written for the old meaning until they are written again.
    #[must_use]
    pub fn keeping_bits_of(mut self, previous: &Self) -> Self {
        let width = WORKLOAD_POLICY_MAX_SELECTORS;
        let mut bits: Vec<Option<WorkloadSelector>> = vec![None; width];
        let old = previous.selector_bits();
        let mut fresh = Vec::new();
        for selector in self.selectors() {
            match old.iter().find(|(_, held)| *held == selector) {
                Some((bit, _)) if *bit < width => bits[*bit] = Some(selector.clone()),
                _ => fresh.push(selector.clone()),
            }
        }
        let given_up: Vec<usize> = old
            .iter()
            .map(|(bit, _)| *bit)
            .filter(|bit| *bit < width && bits[*bit].is_none())
            .collect();
        let mut free = (0..width)
            .filter(|bit| bits[*bit].is_none() && !given_up.contains(bit))
            .chain(given_up.iter().copied())
            .collect::<Vec<_>>()
            .into_iter();
        for selector in fresh {
            // Never short: a policy holds at most as many selectors as the
            // mask has bits, which `new` bounds through the rule count.
            if let Some(bit) = free.next() {
                bits[bit] = Some(selector);
            }
        }
        while bits.last().is_some_and(Option::is_none) {
            bits.pop();
        }
        if bits.is_empty() {
            bits.push(None);
        }
        self.bits = bits;
        self
    }

    /// Whether any enabled rule would have the kernel refuse a syscall.
    ///
    /// The agent refuses to start when this is true and the programs did not
    /// attach, because a policy that says it refuses and does not is worse
    /// than no policy: the deployment reports healthy and the rule is a line
    /// in a file nothing reads.
    #[must_use]
    pub fn enforces(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.enforces())
    }

    /// The enabled rules, in the order the kernel's rule array holds them.
    ///
    /// Slot n of that array is the nth enabled rule, because that is how the
    /// policy is written out, and it is the only way back from a refusal the
    /// kernel reported to the rule an operator wrote. Disabled rules take no
    /// slot, so counting them in would shift every rule after the first one
    /// somebody turned off.
    pub fn in_slot_order(&self) -> impl Iterator<Item = &WorkloadRule> {
        self.rules.iter().filter(|rule| rule.enabled)
    }

    /// The rule the kernel's slot `slot` holds, if the policy still has one
    /// there.
    ///
    /// Nothing is the honest answer for a record that crossed a reload: the
    /// slot it names belonged to the policy that was in force when it was
    /// written, and guessing at the new one would attribute a refusal to a
    /// rule that did not take it.
    #[must_use]
    pub fn rule_in_slot(&self, slot: u16) -> Option<&WorkloadRule> {
        self.in_slot_order().nth(usize::from(slot))
    }

    /// The enabled rules naming `facts`, in the order they are examined.
    ///
    /// This is what answers "what may this workload reach", which is the
    /// first question asked of any policy that refuses something.
    pub fn rules_for<'a>(
        &'a self,
        facts: &'a WorkloadFacts<'a>,
    ) -> impl Iterator<Item = &'a WorkloadRule> {
        self.rules
            .iter()
            .filter(|rule| rule.enabled && rule.selector.matches(facts))
    }

    /// Decide one socket operation the way the kernel decides it: the first
    /// enabled rule naming this workload and admitting this destination wins.
    #[must_use]
    pub fn evaluate(
        &self,
        facts: &WorkloadFacts<'_>,
        destination: &WorkloadDestination,
    ) -> WorkloadVerdict {
        for rule in self.rules_for(facts) {
            if !rule.admits_destination(destination) {
                continue;
            }
            return if rule.refuses() {
                WorkloadVerdict::Refused {
                    rule: rule.id.clone(),
                    enforced: rule.mode.enforces(),
                }
            } else {
                WorkloadVerdict::Allowed {
                    rule: rule.id.clone(),
                }
            };
        }
        WorkloadVerdict::NoRule
    }
}

/// A network as an operator wrote it, for a line of output.
fn describe_network(network: &IpNetwork) -> String {
    match *network {
        IpNetwork::V4 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv4Addr::from(addr))
        }
        IpNetwork::V6 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv6Addr::from(addr))
        }
    }
}

/// Trim a matcher and drop it when nothing is left.
fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Whether a container matcher reads as an id rather than as a name.
///
/// Runtimes name containers in words and identify them in hex, so a value
/// that is nothing but hex digits is read as an id and held to the prefix
/// length. A name that happens to be hex is a name somebody will regret
/// either way.
#[must_use]
pub fn is_id_like(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `path` is `selector` or sits under it.
///
/// Both sides are compared without the mount point, because `/proc` reports
/// a cgroup path relative to the v2 root and an operator writes the one they
/// see under `/sys/fs/cgroup`. Comparing those two literally is the mistake
/// that makes every cgroup rule silently match nothing.
#[must_use]
pub fn cgroup_contains(selector: &str, path: &str) -> bool {
    let selector = strip_mount(selector);
    let path = strip_mount(path);
    if selector == "/" {
        return true;
    }
    let selector = selector.trim_end_matches('/');
    path == selector
        || path
            .strip_prefix(selector)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The cgroup v2 path a `/proc/<pid>/cgroup` payload reports.
///
/// One line, `0::/system.slice/nginx.service`, and the path is what comes
/// after the two colons. A host running cgroup v1 alone reports no such
/// line, and the answer there is `None` rather than one of the v1
/// controller paths: the kernel keys every hook here on a v2 id, so a v1
/// path would be a string that matches an operator's rule and names a
/// hierarchy nothing enforces on.
#[must_use]
pub fn cgroup_path_of(payload: &str) -> Option<&str> {
    payload
        .lines()
        .find_map(|line| line.trim().strip_prefix("0::"))
        .filter(|path| path.starts_with('/'))
}

/// The systemd unit a cgroup path belongs to, where it belongs to one.
///
/// systemd puts a unit's processes in a cgroup named after the unit, so the
/// unit is the last segment carrying a unit suffix: `nginx.service` under
/// `/system.slice/nginx.service`, and `session-3.scope` under the two slices
/// above it. The last rather than the first, because a unit inside a slice
/// is written below it and the innermost name is the one a person means.
///
/// A slice is not a unit for this purpose even though systemd calls it one:
/// a rule naming `system.slice` would name every service on the host, which
/// is what the cgroup matcher is for and says so in the rule.
#[must_use]
pub fn unit_of(cgroup_path: &str) -> Option<&str> {
    const SUFFIXES: [&str; 5] = [".service", ".scope", ".socket", ".mount", ".timer"];
    cgroup_path
        .rsplit('/')
        .find(|segment| SUFFIXES.iter().any(|suffix| segment.ends_with(suffix)))
}

/// Drop the v2 mount point from a cgroup path, leaving the path the kernel
/// itself reports.
fn strip_mount(path: &str) -> &str {
    let path = path.strip_prefix("/sys/fs/cgroup").unwrap_or(path);
    if path.is_empty() { "/" } else { path }
}

/// Whether a container matcher names the container in `facts`.
fn container_matches(matcher: &str, facts: &WorkloadFacts<'_>) -> bool {
    if facts.container_name == Some(matcher) {
        return true;
    }
    facts
        .container_id
        .is_some_and(|id| id == matcher || (is_id_like(matcher) && id.starts_with(matcher)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::entity::{ConnState, Scope};

    fn selector(exe: &str) -> WorkloadSelector {
        WorkloadSelector::new(Some(exe.to_string()), None, None, None).expect("a valid selector")
    }

    const CURL: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn digest(written: &str) -> ExeHash {
        ExeHash::parse(written).expect("a digest")
    }

    #[test]
    fn only_a_bare_path_is_decided_from_the_running_file() {
        let path = |exe: &str| WorkloadSelector {
            exe: Some(exe.to_string()),
            ..WorkloadSelector::default()
        };
        assert!(path("/usr/bin/curl").exe_only());
        let under = WorkloadSelector {
            parent: Some("/usr/sbin/nginx".to_string()),
            ..path("/usr/bin/curl")
        };
        assert!(under.exe_only());
        let in_unit = WorkloadSelector {
            unit: Some("nginx.service".to_string()),
            ..path("/usr/bin/curl")
        };
        assert!(!in_unit.exe_only());
        assert!(!WorkloadSelector::default().exe_only());
    }

    #[test]
    fn a_digest_alone_is_a_selector_that_names_an_executable() {
        let selector = WorkloadSelector::default()
            .with_exe_hash(Some(digest(CURL)))
            .expect("a digest names a workload");
        assert!(!selector.is_empty());
        assert!(selector.names_executable());
        assert!(!selector.lineage_only());
        assert_eq!(selector.describe(), format!("exe_hash={CURL}"));
    }

    #[test]
    fn a_digest_matches_the_bytes_and_not_the_name() {
        let selector = selector("/usr/bin/curl")
            .with_exe_hash(Some(digest(CURL)))
            .expect("valid");
        let genuine = WorkloadFacts {
            exe: Some("/usr/bin/curl"),
            exe_hash: Some(digest(CURL)),
            ..WorkloadFacts::default()
        };
        assert!(selector.matches(&genuine));

        let copied = WorkloadFacts {
            exe_hash: Some(digest(&CURL.replace("e3b0", "0000"))),
            ..genuine
        };
        assert!(!selector.matches(&copied), "same name, other bytes");

        let unhashed = WorkloadFacts {
            exe_hash: None,
            ..genuine
        };
        assert!(!selector.matches(&unhashed), "no digest is no match");

        let verity = WorkloadFacts {
            exe_hash: Some(digest(&CURL.replace("sha256:", "fsverity-sha256:"))),
            ..genuine
        };
        assert!(
            !selector.matches(&verity),
            "a verity digest is another function of the file"
        );
    }

    fn labelled(label: &str, unit: Option<&str>) -> Result<WorkloadSelector, FirewallError> {
        WorkloadSelector::with_digest(
            None,
            None,
            unit.map(str::to_string),
            None,
            None,
            Some(label.to_string()),
            KubernetesMatchers::default(),
            LineageMatchers::default(),
        )
    }

    #[test]
    fn a_cgroup_label_alone_is_a_selector_the_kernel_can_decide() {
        let alone = labelled("payments-batch", None).expect("a label names a workload");
        assert!(!alone.is_empty());
        assert!(alone.cgroup_label_only());
        assert!(!alone.exe_only());
        assert!(!alone.lineage_only());
        assert_eq!(alone.describe(), "cgroup_label=payments-batch");

        let with_unit = labelled("payments-batch", Some("batch.service")).expect("valid");
        assert!(!with_unit.cgroup_label_only());
        assert!(!WorkloadSelector::default().cgroup_label_only());
    }

    #[test]
    fn a_cgroup_label_matches_exactly_and_only_where_the_cgroup_carries_it() {
        let selector = labelled("payments-batch", None).expect("valid");
        let carried = WorkloadFacts {
            cgroup_label: Some("payments-batch"),
            ..WorkloadFacts::default()
        };
        assert!(selector.matches(&carried));
        for other in [Some("payments"), Some("payments-batch-2"), None] {
            let facts = WorkloadFacts {
                cgroup_label: other,
                ..WorkloadFacts::default()
            };
            assert!(!selector.matches(&facts), "{other:?}");
        }
    }

    #[test]
    fn a_cgroup_label_the_kernel_could_not_read_whole_is_refused() {
        assert!(labelled(&"a".repeat(WORKLOAD_LABEL_MAX_LEN), None).is_ok());
        assert!(labelled(&"a".repeat(WORKLOAD_LABEL_MAX_LEN + 1), None).is_err());
        assert!(labelled("pay\nments", None).is_err());
    }

    #[test]
    fn a_guest_is_not_named_beside_a_digest() {
        let guest = WorkloadSelector::with_guest(
            None,
            None,
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers::default(),
            Some("vm-1".to_string()),
        )
        .expect("a guest alone");
        assert!(guest.with_exe_hash(Some(digest(CURL))).is_err());
    }

    #[test]
    fn a_selector_reads_its_digest_from_the_written_form() {
        let selector: WorkloadSelector =
            serde_json::from_str(&format!(r#"{{"exe_hash":"{CURL}"}}"#)).expect("parses");
        assert_eq!(selector.exe_hash, Some(digest(CURL)));
        assert!(serde_json::from_str::<WorkloadSelector>(r#"{"exe_hash":"abc"}"#).is_err());
    }

    fn rule(id: &str, priority: u32, action: FirewallAction) -> FirewallRule {
        FirewallRule {
            mode: crate::firewall::entity::RuleMode::Enforce,
            id: RuleId(id.to_string()),
            priority,
            action,
            protocol: Protocol::Any,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: Scope::Global,
            enabled: true,
            vlan_id: None,
            src_alias: None,
            dst_alias: None,
            src_port_alias: None,
            dst_port_alias: None,
            src_mac_alias: None,
            dst_mac_alias: None,
            ct_states: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            negate_src: false,
            negate_dst: false,
            dscp_match: None,
            dscp_mark: None,
            max_states: None,
            src_mac: None,
            dst_mac: None,
            schedule: None,
            system: false,
            group_mask: 0,
            tenant_id: 0,
            workload: Some(WorkloadMatch::observing(selector("/usr/sbin/nginx"))),
            description: None,
        }
    }

    fn nginx() -> WorkloadFacts<'static> {
        WorkloadFacts {
            exe: Some("/usr/sbin/nginx"),
            unit: Some("nginx.service"),
            cgroup: Some("/system.slice/nginx.service"),
            container_id: None,
            container_name: None,
            ..WorkloadFacts::default()
        }
    }

    fn guest_selector(guest: &str) -> Result<WorkloadSelector, FirewallError> {
        WorkloadSelector::with_guest(
            None,
            None,
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers::default(),
            Some(guest.to_string()),
        )
    }

    fn web01() -> GuestIdentity {
        GuestIdentity {
            name: "web01".into(),
            id: "102".into(),
            source: crate::guest::GuestSource::Proxmox,
            tags: Vec::new(),
        }
    }

    #[test]
    fn a_guest_selector_matches_the_guest_by_name_or_by_id() {
        assert!(guest_selector("web01").unwrap().matches_guest(&web01()));
        assert!(guest_selector("102").unwrap().matches_guest(&web01()));
        assert!(!guest_selector("db01").unwrap().matches_guest(&web01()));
        assert!(!selector("/usr/sbin/nginx").matches_guest(&web01()));
        assert_eq!(guest_selector("web01").unwrap().describe(), "guest=web01");
    }

    #[test]
    fn a_guest_selector_never_matches_a_host_task() {
        assert!(!guest_selector("web01").unwrap().matches(&nginx()));
    }

    #[test]
    fn a_guest_is_named_alone() {
        let err = WorkloadSelector::with_guest(
            None,
            Some("qemu.service".into()),
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers::default(),
            Some("web01".into()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("a guest is named alone"), "{err}");
        assert!(guest_selector("  ").is_err());
    }

    #[test]
    fn a_firewall_workload_rule_refuses_a_guest() {
        let mut rule = rule("vm", 10, FirewallAction::Deny);
        rule.workload = Some(WorkloadMatch::enforcing(guest_selector("web01").unwrap()));
        let err = rule.validate_workload().unwrap_err();
        assert!(err.to_string().contains("tap or macvtap"), "{err}");
    }

    fn to(addr: [u8; 4], port: u16) -> WorkloadDestination {
        WorkloadDestination {
            addr: DestinationAddr::V4(u32::from_be_bytes(addr)),
            port,
            protocol: Protocol::Tcp,
        }
    }

    fn network(addr: [u8; 4], prefix_len: u8) -> IpNetwork {
        IpNetwork::V4 {
            addr: u32::from_be_bytes(addr),
            prefix_len,
        }
    }

    #[test]
    fn a_selector_naming_nothing_is_not_a_selector() {
        let refused = WorkloadSelector::new(None, None, None, None);
        assert!(matches!(
            refused,
            Err(FirewallError::InvalidWorkloadSelector { .. })
        ));
    }

    fn under(parent: Option<&str>, ancestor: Option<&str>, exe: Option<&str>) -> WorkloadSelector {
        WorkloadSelector::with_lineage(
            exe.map(str::to_string),
            None,
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers {
                parent: parent.map(str::to_string),
                ancestor: ancestor.map(str::to_string),
            },
        )
        .expect("a valid lineage selector")
    }

    #[test]
    fn a_lineage_alone_is_a_selector_and_names_no_other_fact() {
        let alone = under(None, Some("/usr/sbin/nginx"), None);
        assert!(alone.names_lineage());
        assert!(alone.lineage_only());
        let narrowed = under(Some("/usr/sbin/nginx"), None, Some("/usr/bin/curl"));
        assert!(narrowed.names_lineage());
        assert!(!narrowed.lineage_only());
        assert!(!selector("/usr/bin/curl").names_lineage());
    }

    #[test]
    fn a_selector_names_a_parent_or_an_ancestor_and_never_both() {
        let both = WorkloadSelector::with_lineage(
            None,
            None,
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers {
                parent: Some("/usr/sbin/nginx".to_string()),
                ancestor: Some("/usr/sbin/sshd".to_string()),
            },
        );
        assert!(matches!(
            both,
            Err(FirewallError::InvalidWorkloadSelector { .. })
        ));
        let relative = WorkloadSelector::with_lineage(
            None,
            None,
            None,
            None,
            KubernetesMatchers::default(),
            LineageMatchers {
                parent: Some("nginx".to_string()),
                ancestor: None,
            },
        );
        assert!(relative.is_err());
    }

    #[test]
    fn a_parent_is_the_first_link_and_an_ancestor_is_any_of_them() {
        let chain = ["/usr/bin/bash".to_string(), "/usr/sbin/nginx".to_string()];
        let facts = WorkloadFacts {
            exe: Some("/usr/bin/curl"),
            ancestry: Some(&chain),
            ..WorkloadFacts::default()
        };
        assert!(under(Some("/usr/bin/bash"), None, None).matches(&facts));
        assert!(!under(Some("/usr/sbin/nginx"), None, None).matches(&facts));
        assert!(under(None, Some("/usr/sbin/nginx"), None).matches(&facts));
        assert!(under(None, Some("/usr/bin/bash"), None).matches(&facts));
        assert!(!under(None, Some("/usr/sbin/sshd"), None).matches(&facts));
        // The other matchers still apply on top of the lineage.
        assert!(!under(None, Some("/usr/sbin/nginx"), Some("/usr/bin/wget")).matches(&facts));
        assert!(
            under(None, Some("/usr/sbin/nginx"), Some("/usr/bin/wget")).matches_besides_lineage(
                &WorkloadFacts {
                    exe: Some("/usr/bin/wget"),
                    ..WorkloadFacts::default()
                }
            )
        );
    }

    #[test]
    fn a_chain_the_agent_could_not_read_satisfies_no_lineage() {
        let facts = WorkloadFacts {
            exe: Some("/usr/bin/curl"),
            ..WorkloadFacts::default()
        };
        assert!(!under(None, Some("/usr/sbin/nginx"), None).matches(&facts));
        assert!(!under(Some("/usr/sbin/nginx"), None, None).matches(&facts));
    }

    #[test]
    fn a_matcher_that_is_only_whitespace_names_nothing_either() {
        let refused = WorkloadSelector::new(Some("   ".to_string()), None, None, None);
        assert!(refused.is_err());
    }

    #[test]
    fn an_executable_and_a_cgroup_are_absolute_paths() {
        assert!(WorkloadSelector::new(Some("nginx".to_string()), None, None, None).is_err());
        assert!(WorkloadSelector::new(None, None, Some("system.slice".to_string()), None).is_err());
        assert!(WorkloadSelector::new(None, Some("nginx.service".to_string()), None, None).is_ok());
    }

    #[test]
    fn a_container_id_shorter_than_a_runtime_prints_is_refused() {
        assert!(WorkloadSelector::new(None, None, None, Some("3f2a1b".to_string())).is_err());
        assert!(WorkloadSelector::new(None, None, None, Some("3f2a1b4c5d6e".to_string())).is_ok());
        assert!(WorkloadSelector::new(None, None, None, Some("web".to_string())).is_ok());
    }

    #[test]
    fn every_matcher_set_has_to_match_and_the_others_are_ignored() {
        let both = WorkloadSelector::new(
            Some("/usr/sbin/nginx".to_string()),
            Some("nginx.service".to_string()),
            None,
            None,
        )
        .expect("a valid selector");

        assert!(both.matches(&nginx()));
        assert!(!both.matches(&WorkloadFacts {
            unit: Some("httpd.service"),
            ..nginx()
        }));
    }

    #[test]
    fn a_fact_the_agent_could_not_read_never_matches() {
        // The other reading would have a rule fire on "we do not know", which
        // is a refusal nobody can explain afterwards.
        let selector = WorkloadSelector::new(None, Some("nginx.service".to_string()), None, None)
            .expect("a valid selector");

        assert!(!selector.matches(&WorkloadFacts {
            unit: None,
            ..nginx()
        }));
    }

    #[test]
    fn a_cgroup_matches_itself_and_everything_under_it_mount_point_or_not() {
        let selector = WorkloadSelector::new(None, None, Some("/system.slice".to_string()), None)
            .expect("a valid selector");

        assert!(selector.matches(&nginx()));
        assert!(selector.matches(&WorkloadFacts {
            cgroup: Some("/sys/fs/cgroup/system.slice/nginx.service"),
            ..nginx()
        }));
        assert!(!selector.matches(&WorkloadFacts {
            cgroup: Some("/system.slice-other/x.service"),
            ..nginx()
        }));
        assert!(!selector.matches(&WorkloadFacts {
            cgroup: Some("/user.slice/nginx.service"),
            ..nginx()
        }));
    }

    #[test]
    fn a_container_matches_on_its_name_its_whole_id_or_an_id_prefix() {
        let facts = WorkloadFacts {
            container_id: Some("3f2a1b4c5d6e7f8a9b0c"),
            container_name: Some("web"),
            ..nginx()
        };

        for matcher in ["web", "3f2a1b4c5d6e7f8a9b0c", "3f2a1b4c5d6e"] {
            let selector = WorkloadSelector::new(None, None, None, Some(matcher.to_string()))
                .expect("a valid selector");
            assert!(selector.matches(&facts), "{matcher} should match");
        }

        let other = WorkloadSelector::new(None, None, None, Some("abcdef012345".to_string()))
            .expect("a valid selector");
        assert!(!other.matches(&facts));
    }

    #[test]
    fn a_rule_naming_a_workload_and_no_address_means_that_workload_anywhere() {
        let rules = [rule("anywhere", 10, FirewallAction::Deny)];
        let policy = WorkloadPolicy::from_rules(&rules).expect("a valid policy");

        assert_eq!(
            policy.evaluate(&nginx(), &to([8, 8, 8, 8], 53)),
            WorkloadVerdict::Refused {
                rule: RuleId("anywhere".to_string()),
                enforced: false,
            }
        );
        assert_eq!(
            policy.evaluate(&nginx(), &to([10, 0, 0, 1], 443)),
            WorkloadVerdict::Refused {
                rule: RuleId("anywhere".to_string()),
                enforced: false,
            }
        );
    }

    #[test]
    fn a_rule_naming_a_workload_and_an_address_is_the_intersection_of_the_two() {
        let mut narrowed = rule("narrowed", 10, FirewallAction::Deny);
        narrowed.dst_ip = Some(network([10, 0, 0, 0], 8));
        narrowed.dst_port = Some(PortRange {
            start: 443,
            end: 443,
        });
        let policy = WorkloadPolicy::from_rules(&[narrowed]).expect("a valid policy");

        assert!(matches!(
            policy.evaluate(&nginx(), &to([10, 0, 0, 1], 443)),
            WorkloadVerdict::Refused { .. }
        ));
        // Outside the network, outside the port, or another workload: the
        // rule has nothing to say about any of the three.
        assert_eq!(
            policy.evaluate(&nginx(), &to([8, 8, 8, 8], 443)),
            WorkloadVerdict::NoRule
        );
        assert_eq!(
            policy.evaluate(&nginx(), &to([10, 0, 0, 1], 80)),
            WorkloadVerdict::NoRule
        );
        assert_eq!(
            policy.evaluate(
                &WorkloadFacts {
                    exe: Some("/usr/bin/curl"),
                    ..nginx()
                },
                &to([10, 0, 0, 1], 443)
            ),
            WorkloadVerdict::NoRule
        );
    }

    #[test]
    fn the_first_rule_by_priority_decides_and_a_disabled_one_decides_nothing() {
        let mut allow = rule("allow-dns", 10, FirewallAction::Allow);
        allow.dst_port = Some(PortRange { start: 53, end: 53 });
        let deny = rule("deny-rest", 20, FirewallAction::Deny);
        let mut disabled = rule("disabled", 1, FirewallAction::Deny);
        disabled.enabled = false;

        let policy = WorkloadPolicy::from_rules(&[deny, disabled, allow]).expect("a valid policy");

        assert_eq!(
            policy
                .rules()
                .iter()
                .map(|r| r.id.0.as_str())
                .collect::<Vec<_>>(),
            ["disabled", "allow-dns", "deny-rest"]
        );
        assert_eq!(
            policy.evaluate(&nginx(), &to([8, 8, 8, 8], 53)),
            WorkloadVerdict::Allowed {
                rule: RuleId("allow-dns".to_string()),
            }
        );
        assert_eq!(
            policy.evaluate(&nginx(), &to([8, 8, 8, 8], 443)),
            WorkloadVerdict::Refused {
                rule: RuleId("deny-rest".to_string()),
                enforced: false,
            }
        );
    }

    #[test]
    fn a_rule_without_a_selector_is_left_to_the_packet_path() {
        let mut address_only = rule("address-only", 10, FirewallAction::Deny);
        address_only.workload = None;

        let policy = WorkloadPolicy::from_rules(&[address_only]).expect("a valid policy");

        assert!(policy.is_empty());
        assert_eq!(
            policy.evaluate(&nginx(), &to([10, 0, 0, 1], 443)),
            WorkloadVerdict::NoRule
        );
    }

    #[test]
    fn observing_is_the_default_and_only_enforcing_refuses_the_syscall() {
        assert_eq!(WorkloadMode::default(), WorkloadMode::Observe);

        let mut enforcing = rule("enforced", 10, FirewallAction::Deny);
        enforcing.workload = Some(WorkloadMatch::enforcing(selector("/usr/sbin/nginx")));
        let observing = rule("observed", 20, FirewallAction::Deny);

        let policy =
            WorkloadPolicy::from_rules(std::slice::from_ref(&observing)).expect("a valid policy");
        assert!(!policy.enforces());

        let policy = WorkloadPolicy::from_rules(&[enforcing, observing]).expect("a valid policy");
        assert!(policy.enforces());
        assert_eq!(
            policy.evaluate(&nginx(), &to([8, 8, 8, 8], 53)),
            WorkloadVerdict::Refused {
                rule: RuleId("enforced".to_string()),
                enforced: true,
            }
        );
    }

    #[test]
    fn an_enforcing_rule_that_allows_enforces_nothing() {
        // Enforcement is the kernel refusing a syscall, and an allow has none
        // to refuse. Reading it the other way would make an allow rule able to
        // stop a deployment.
        let mut allowing = rule("allow", 10, FirewallAction::Allow);
        allowing.workload = Some(WorkloadMatch::enforcing(selector("/usr/sbin/nginx")));

        let policy = WorkloadPolicy::from_rules(&[allowing]).expect("a valid policy");

        assert!(!policy.enforces());
    }

    /// One matcher that may not sit beside a workload, and how to set it.
    type Unsupported = (&'static str, fn(&mut FirewallRule));

    #[test]
    fn a_matcher_the_socket_hooks_cannot_decide_fails_the_rule() {
        let unsupported: [Unsupported; 8] = [
            ("src_ip", |rule| {
                rule.src_ip = Some(network([10, 0, 0, 0], 8));
            }),
            ("src_port", |rule| {
                rule.src_port = Some(PortRange {
                    start: 1024,
                    end: 2048,
                });
            }),
            ("vlan_id", |rule| rule.vlan_id = Some(10)),
            ("state", |rule| {
                rule.ct_states = Some(vec![ConnState::Established]);
            }),
            ("dscp", |rule| rule.dscp_match = Some(46)),
            ("negate", |rule| rule.negate_dst = true),
            ("interfaces", |rule| rule.group_mask = 0b10),
            ("reject", |rule| rule.action = FirewallAction::Reject),
        ];

        for (name, apply) in unsupported {
            let mut rule = rule("rule", 10, FirewallAction::Deny);
            apply(&mut rule);
            assert!(
                matches!(
                    rule.validate_workload(),
                    Err(FirewallError::WorkloadMatcherUnsupported { .. })
                ),
                "{name} should be refused on a workload rule"
            );
        }
    }

    #[test]
    fn a_remote_workload_is_the_only_destination_of_its_rule() {
        let peer = crate::firewall::workload_peer::PeerSelector {
            service_account: Some("db".to_string()),
            ..Default::default()
        };
        let mut named = rule("to-db", 10, FirewallAction::Allow);
        named.protocol = Protocol::Tcp;
        if let Some(workload) = named.workload.as_mut() {
            workload.peer = Some(peer);
        }
        assert!(named.validate_workload().is_ok());

        let mut both = named.clone();
        both.dst_ip = Some(network([10, 0, 0, 0], 8));
        assert!(matches!(
            both.validate_workload(),
            Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "peer",
                ..
            })
        ));

        let mut icmp = named.clone();
        icmp.protocol = Protocol::Icmp;
        assert!(icmp.validate_workload().is_err());

        let mut empty = named;
        if let Some(workload) = empty.workload.as_mut() {
            workload.peer = Some(crate::firewall::workload_peer::PeerSelector::default());
        }
        assert!(empty.validate_workload().is_err());

        let policy = WorkloadPolicy::from_rules(&[{
            let mut r = rule("copied", 10, FirewallAction::Allow);
            if let Some(workload) = r.workload.as_mut() {
                workload.peer = Some(crate::firewall::workload_peer::PeerSelector {
                    guest: Some("vm1".to_string()),
                    ..Default::default()
                });
            }
            r
        }])
        .expect("a valid policy");
        assert!(policy.rules()[0].dst_peer.is_some());
    }

    #[test]
    fn the_same_matchers_are_fine_on_a_rule_naming_no_workload() {
        let mut address_only = rule("address-only", 10, FirewallAction::Reject);
        address_only.workload = None;
        address_only.src_ip = Some(network([10, 0, 0, 0], 8));

        assert!(address_only.validate_workload().is_ok());
    }

    #[test]
    fn two_rules_about_one_workload_share_a_selector() {
        let first = rule("first", 10, FirewallAction::Allow);
        let second = rule("second", 20, FirewallAction::Deny);
        let mut third = rule("third", 30, FirewallAction::Deny);
        third.workload = Some(WorkloadMatch::observing(selector("/usr/bin/curl")));

        let policy = WorkloadPolicy::from_rules(&[first, second, third]).expect("a valid policy");

        assert_eq!(policy.selectors().count(), 2);
    }

    fn exe_policy(exes: &[&str]) -> WorkloadPolicy {
        let rules: Vec<FirewallRule> = exes
            .iter()
            .enumerate()
            .map(|(index, exe)| {
                let mut rule = rule(&format!("rule-{index}"), 10, FirewallAction::Deny);
                rule.priority = u32::try_from(index).expect("a small index");
                rule.workload = Some(WorkloadMatch::observing(selector(exe)));
                rule
            })
            .collect();
        WorkloadPolicy::from_rules(&rules).expect("a valid policy")
    }

    #[test]
    fn a_selector_kept_across_a_reload_keeps_its_bit() {
        let before = exe_policy(&["/usr/bin/a", "/usr/bin/b", "/usr/bin/c"]);
        let after = exe_policy(&["/usr/bin/c", "/usr/bin/a"]).keeping_bits_of(&before);

        assert_eq!(after.bit_of(&selector("/usr/bin/a")), Some(0));
        assert_eq!(after.bit_of(&selector("/usr/bin/c")), Some(2));
        assert_eq!(after.bit_of(&selector("/usr/bin/b")), None);
    }

    #[test]
    fn a_new_selector_takes_a_bit_nobody_held_before_one_just_given_up() {
        let before = exe_policy(&["/usr/bin/a", "/usr/bin/b"]);
        let after = exe_policy(&["/usr/bin/a", "/usr/bin/d"]).keeping_bits_of(&before);

        // Bit 1 still means `b` in every mask written before the reload.
        assert_eq!(after.bit_of(&selector("/usr/bin/d")), Some(2));
        let bits: Vec<usize> = after.selector_bits().iter().map(|(bit, _)| *bit).collect();
        assert_eq!(bits, vec![0, 2]);
    }

    #[test]
    fn a_full_mask_reuses_a_bit_given_up_rather_than_dropping_a_selector() {
        let exes: Vec<String> = (0..WORKLOAD_POLICY_MAX_RULES)
            .map(|index| format!("/usr/bin/app-{index}"))
            .collect();
        let names: Vec<&str> = exes.iter().map(String::as_str).collect();
        let before = exe_policy(&names);
        let mut swapped = names.clone();
        swapped[5] = "/usr/bin/new";
        let after = exe_policy(&swapped).keeping_bits_of(&before);

        assert_eq!(after.bit_of(&selector("/usr/bin/new")), Some(5));
        assert_eq!(after.selector_bits().len(), WORKLOAD_POLICY_MAX_RULES);
    }

    #[test]
    fn without_a_previous_policy_the_bits_are_the_first_seen_order() {
        let policy = exe_policy(&["/usr/bin/a", "/usr/bin/b"]);

        assert_eq!(policy.bit_of(&selector("/usr/bin/b")), Some(1));
        let emptied = WorkloadPolicy::default().keeping_bits_of(&policy);
        assert!(emptied.selector_bits().is_empty());
    }

    #[test]
    fn a_policy_past_what_the_kernel_holds_is_refused_rather_than_cut() {
        let rules: Vec<FirewallRule> = (0..=WORKLOAD_POLICY_MAX_RULES)
            .map(|index| {
                let mut rule = rule(&format!("rule-{index}"), 10, FirewallAction::Deny);
                rule.priority = u32::try_from(index).expect("a small index");
                rule
            })
            .collect();

        let refused = WorkloadPolicy::from_rules(&rules);

        assert!(matches!(
            refused,
            Err(FirewallError::WorkloadPolicyTooLarge { .. })
        ));
    }

    #[test]
    fn a_full_policy_still_fits_the_bitmap_one_workload_per_rule() {
        // The rule ceiling is what bounds the selectors, so the worst case for
        // the mask is a policy at the ceiling where no two rules are about the
        // same workload.
        let rules: Vec<FirewallRule> = (0..WORKLOAD_POLICY_MAX_RULES)
            .map(|index| {
                let mut rule = rule(&format!("rule-{index}"), 10, FirewallAction::Deny);
                rule.workload = Some(WorkloadMatch::observing(selector(&format!(
                    "/usr/bin/app-{index}"
                ))));
                rule
            })
            .collect();

        let policy = WorkloadPolicy::from_rules(&rules).expect("a policy at the ceiling");

        assert_eq!(policy.selectors().count(), WORKLOAD_POLICY_MAX_RULES);
        assert!(policy.selectors().count() <= WORKLOAD_POLICY_MAX_SELECTORS);
    }

    #[test]
    fn what_a_workload_may_reach_is_readable_without_a_destination() {
        let mut dns = rule("dns", 10, FirewallAction::Allow);
        dns.protocol = Protocol::Udp;
        dns.dst_ip = Some(network([10, 0, 0, 53], 32));
        dns.dst_port = Some(PortRange { start: 53, end: 53 });
        let other = {
            let mut other = rule("other", 20, FirewallAction::Deny);
            other.workload = Some(WorkloadMatch::observing(selector("/usr/bin/curl")));
            other
        };

        let policy = WorkloadPolicy::from_rules(&[dns, other]).expect("a valid policy");
        let facts = nginx();
        let listed: Vec<String> = policy
            .rules_for(&facts)
            .map(WorkloadRule::describe_destination)
            .collect();

        assert_eq!(listed, ["proto 17 to 10.0.0.53/32 port 53"]);
    }

    #[test]
    fn a_selector_reads_back_as_the_matchers_it_carries() {
        let selector = WorkloadSelector::new(
            Some("/usr/sbin/nginx".to_string()),
            None,
            None,
            Some("web".to_string()),
        )
        .expect("a valid selector");

        assert_eq!(selector.describe(), "exe=/usr/sbin/nginx container=web");
        assert!(selector.names_executable());
    }

    #[test]
    fn the_mode_is_read_and_written_with_one_word() {
        assert_eq!(WorkloadMode::parse("enforce"), Ok(WorkloadMode::Enforce));
        assert_eq!(WorkloadMode::parse(" observe "), Ok(WorkloadMode::Observe));
        assert_eq!(WorkloadMode::parse("block"), Err("block"));
        assert_eq!(WorkloadMode::Enforce.as_str(), "enforce");
    }

    #[test]
    fn a_destination_is_only_inside_a_network_of_its_own_family() {
        let v6 = DestinationAddr::V6([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        assert!(!v6.inside(&network([10, 0, 0, 0], 8)));
        assert!(v6.inside(&IpNetwork::V6 {
            addr: [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 32,
        }));
    }

    #[test]
    fn a_refusal_names_the_rule_first_then_the_task_and_the_destination() {
        let denial = WorkloadDenial {
            rule: RuleId("no-egress".to_string()),
            hook: WorkloadHook::Connect,
            destination: WorkloadDestination {
                addr: DestinationAddr::V4(0x0a00_0001),
                port: 443,
                protocol: Protocol::Tcp,
            },
            enforced: true,
            tgid: 4242,
            uid: 1000,
            cgroup_id: 77,
            at_ns: 1_000,
        };

        assert_eq!(
            denial.message(),
            "workload rule no-egress refused pid 4242 connecting to 10.0.0.1:443"
        );
    }

    #[test]
    fn an_observing_rule_says_it_would_refuse_rather_than_that_it_did() {
        // The operator reading this is deciding whether to turn the policy
        // on, so the sentence must not claim an outage that did not happen.
        let denial = WorkloadDenial {
            rule: RuleId("no-egress".to_string()),
            hook: WorkloadHook::Sendmsg,
            destination: WorkloadDestination {
                addr: DestinationAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x35,
                ]),
                port: 53,
                protocol: Protocol::Udp,
            },
            enforced: false,
            tgid: 7,
            uid: 0,
            cgroup_id: 0,
            at_ns: 2_000,
        };

        assert_eq!(
            denial.message(),
            "workload rule no-egress would refuse pid 7 sending to [2001:db8:0:0:0:0:0:35]:53"
        );
    }

    #[test]
    fn every_hook_the_kernel_can_report_has_a_name_and_an_unknown_one_has_none() {
        assert_eq!(
            WorkloadHook::from_kernel(WORKLOAD_HOOK_CONNECT),
            Some(WorkloadHook::Connect)
        );
        assert_eq!(
            WorkloadHook::from_kernel(WORKLOAD_HOOK_SENDMSG),
            Some(WorkloadHook::Sendmsg)
        );
        assert_eq!(
            WorkloadHook::from_kernel(WORKLOAD_HOOK_BIND),
            Some(WorkloadHook::Bind)
        );
        assert_eq!(
            WorkloadHook::from_kernel(WORKLOAD_HOOK_INGRESS),
            Some(WorkloadHook::Ingress)
        );
        assert_eq!(WorkloadHook::from_kernel(9), None);
        assert_eq!(WorkloadHook::Bind.as_str(), "bind");
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn kubernetes(json: &str) -> WorkloadSelector {
        let selector: WorkloadSelector = serde_json::from_str(json).expect("selector parses");
        selector.validate().expect("selector is valid");
        selector
    }

    fn pod<'a>(
        pod_labels: &'a BTreeMap<String, String>,
        namespace_labels: &'a BTreeMap<String, String>,
        service_account: &'a str,
    ) -> WorkloadFacts<'a> {
        WorkloadFacts {
            cgroup: Some("/kubepods.slice/kubepods-pod1.slice/cri-containerd-abc.scope"),
            container_id: Some("abcdef0123456789"),
            pod_labels: Some(pod_labels),
            namespace_labels: Some(namespace_labels),
            service_account: Some(service_account),
            ..WorkloadFacts::default()
        }
    }

    #[test]
    fn a_pod_selector_reads_labels_with_the_kubernetes_semantics() {
        let selector = kubernetes(
            r#"{"pods":{"match_labels":{"app":"web"},
                "match_expressions":[{"key":"tier","operator":"In","values":["front","edge"]},
                                     {"key":"legacy","operator":"DoesNotExist"}]}}"#,
        );
        let ns = labels(&[("kubernetes.io/metadata.name", "shop")]);
        let web = labels(&[("app", "web"), ("tier", "front")]);
        let old = labels(&[("app", "web"), ("tier", "front"), ("legacy", "1")]);
        let api = labels(&[("app", "api"), ("tier", "front")]);
        assert!(selector.matches(&pod(&web, &ns, "default")));
        assert!(!selector.matches(&pod(&old, &ns, "default")));
        assert!(!selector.matches(&pod(&api, &ns, "default")));
        assert!(selector.names_kubernetes());
        assert!(!selector.names_executable());
    }

    #[test]
    fn an_empty_pod_selector_names_every_pod_and_no_host_process() {
        let selector = kubernetes(r#"{"pods":{}}"#);
        assert!(!selector.is_empty());
        let none = BTreeMap::new();
        assert!(selector.matches(&pod(&none, &none, "default")));
        assert!(!selector.matches(&nginx()));
        assert_eq!(selector.describe(), "pods=*");
    }

    #[test]
    fn a_namespace_is_named_by_its_name_label_and_an_account_by_its_name() {
        let selector = kubernetes(
            r#"{"namespaces":{"match_labels":{"kubernetes.io/metadata.name":"payments"}},
                "service_account":"api"}"#,
        );
        let app = labels(&[("app", "api")]);
        let payments = labels(&[("kubernetes.io/metadata.name", "payments")]);
        let shop = labels(&[("kubernetes.io/metadata.name", "shop")]);
        assert!(selector.matches(&pod(&app, &payments, "api")));
        assert!(!selector.matches(&pod(&app, &shop, "api")));
        assert!(!selector.matches(&pod(&app, &payments, "default")));
        // A namespace the watcher has not seen yet is not a namespace that
        // matches: the rule holds off until the labels are known.
        let unseen = WorkloadFacts {
            namespace_labels: None,
            ..pod(&app, &payments, "api")
        };
        assert!(!selector.matches(&unseen));
        assert_eq!(
            selector.describe(),
            "service_account=api namespaces={kubernetes.io/metadata.name=payments}"
        );
    }

    #[test]
    fn a_kubernetes_selector_narrows_together_with_the_process_matchers() {
        let selector =
            kubernetes(r#"{"exe":"/usr/sbin/nginx","pods":{"match_labels":{"app":"web"}}}"#);
        let web = labels(&[("app", "web")]);
        let ns = BTreeMap::new();
        let nginx_in_pod = WorkloadFacts {
            exe: Some("/usr/sbin/nginx"),
            ..pod(&web, &ns, "default")
        };
        assert!(selector.matches(&nginx_in_pod));
        assert!(!selector.matches(&pod(&web, &ns, "default")));
        assert!(!selector.matches(&nginx()));
    }

    #[test]
    fn a_selector_the_api_server_would_refuse_is_refused_here() {
        for json in [
            r#"{"pods":{"match_expressions":[{"key":"app","operator":"In"}]}}"#,
            r#"{"namespaces":{"match_expressions":[{"key":"x","operator":"Exists","values":["y"]}]}}"#,
            r#"{"pods":{"match_labels":{" ":"web"}}}"#,
            r#"{"service_account":"Api_Account"}"#,
            r#"{"service_account":"-api"}"#,
        ] {
            let selector: WorkloadSelector = serde_json::from_str(json).expect("parses");
            assert!(
                matches!(
                    selector.validate(),
                    Err(FirewallError::InvalidWorkloadSelector { .. })
                ),
                "{json} should be refused"
            );
        }
        let typo = serde_json::from_str::<WorkloadSelector>(r#"{"pods":{"matchLabels":{}}}"#);
        assert!(
            typo.is_err(),
            "an unknown field is a typo, never an empty selector"
        );
    }

    #[test]
    fn the_builder_carries_the_kubernetes_matchers_through_validation() {
        let built = WorkloadSelector::with_kubernetes(
            None,
            None,
            None,
            None,
            KubernetesMatchers {
                pods: Some(LabelSelector::default()),
                namespaces: None,
                service_account: Some("  api  ".to_string()),
            },
        )
        .expect("valid");
        assert_eq!(built.service_account.as_deref(), Some("api"));
        assert!(built.pods.is_some());
    }
}

#[cfg(test)]
mod cgroup_facts_tests {
    use super::{cgroup_path_of, unit_of};

    #[test]
    fn the_v2_line_is_the_one_read_and_a_v1_only_host_answers_nothing() {
        assert_eq!(
            cgroup_path_of("0::/system.slice/nginx.service\n"),
            Some("/system.slice/nginx.service")
        );
        assert_eq!(
            cgroup_path_of("12:memory:/docker/abc\n5:cpu:/docker/abc\n"),
            None
        );
        assert_eq!(cgroup_path_of("0::\n"), None);
    }

    #[test]
    fn the_innermost_unit_is_the_unit_and_a_slice_alone_is_not_one() {
        assert_eq!(
            unit_of("/system.slice/nginx.service"),
            Some("nginx.service")
        );
        assert_eq!(
            unit_of("/user.slice/user-1000.slice/session-3.scope"),
            Some("session-3.scope")
        );
        assert_eq!(unit_of("/system.slice"), None);
        assert_eq!(unit_of("/"), None);
    }

    #[test]
    fn a_container_scope_reads_as_the_unit_it_is() {
        // Nothing pretends this is a nicer name than the container matcher
        // gives: it is what systemd called the scope, and a rule naming it
        // matches exactly that container.
        assert_eq!(
            unit_of("/system.slice/docker-0123456789ab.scope"),
            Some("docker-0123456789ab.scope")
        );
    }
}
