//! Attaching the workload firewall hooks, and saying so when they cannot be.
//!
//! Six programs on a cgroup: `connect4`/`connect6`, `sendmsg4`/`sendmsg6` and
//! `bind4`/`bind6`. The bind pair is the pre-bind one rather than the
//! post-bind pair the attribution object attaches, because post-bind runs
//! after the kernel has assigned the address and can report it but not refuse
//! it.
//!
//! Two more read the packets of a cgroup, egress and ingress, so the answers
//! a named workload is given reach the agent: a rule naming its destination by
//! DNS name is opened by them. They decide nothing and copy nothing until a
//! policy carrying such a rule is in force, and they are part of the same
//! all-or-nothing attach, because a policy that names a destination it can
//! never learn is a policy refusing what it says it allows.
//!
//! Unlike attribution, this object decides things, so a refused attach is not
//! always survivable. The decision is the caller's rather than this module's:
//! the status says what attached, and the start-up path refuses to come up
//! when a policy that enforces is loaded and nothing is enforcing it. A
//! policy that only observes is allowed to run degraded, because what is lost
//! there is a counter.
//!
//! Each of the six socket hooks is built twice. The `_labelled` build also
//! reads the workload label off the calling task's cgroup with
//! `bpf_cgroup_read_xattr`, through two pointer loads whose offsets the
//! running kernel's BTF gives at load. Those builds are optional: a kernel
//! that does not declare the kfunc, whose BTF lacks a field, or whose
//! verifier refuses the read gets the plain six, and the label is read by
//! the agent off the cgroup directory when it resolves the cgroup instead.

use std::os::fd::{OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use domain::firewall::dns_clients::{DNS_CLIENTS_NOT_COVERED, DNS_PORTS, DnsClients};
use domain::firewall::entity::IpNetwork;
use tracing::{info, warn};

use ebpf_common::workload_policy::{
    WORKLOAD_CSS_SET_DFL_CGRP_SENTINEL, WORKLOAD_TASK_CGROUPS_SENTINEL,
};

use super::kfunc::{vmlinux_func_param_count, vmlinux_struct_member_offsets};
use super::kfunc_attach;
use super::link_handover::{self, AttachedLink, LinkHook};
use super::loader::EbpfLoader;

/// `BPF_CGROUP_INET_INGRESS` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
/// `BPF_CGROUP_INET_EGRESS` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
/// `BPF_CGROUP_INET4_BIND` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET4_BIND: u32 = 8;
/// `BPF_CGROUP_INET6_BIND` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET6_BIND: u32 = 9;
/// `BPF_CGROUP_INET4_CONNECT` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
/// `BPF_CGROUP_INET6_CONNECT` from `enum bpf_attach_type`.
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
/// `BPF_CGROUP_UDP4_SENDMSG` from `enum bpf_attach_type`.
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
/// `BPF_CGROUP_UDP6_SENDMSG` from `enum bpf_attach_type`.
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

/// The programs of the workload firewall, with the attach type each one is
/// loaded for, in the order they are attached.
///
/// All or nothing, with no exception of the kind attribution's join hook is:
/// a policy enforced on `connect()` and not on `sendmsg()` is a policy a
/// datagram walks through, and half an enforcement is the shape of failure
/// that gets written up as a bypass.
pub const WORKLOAD_HOOKS: &[(&str, u32)] = &[
    ("workload_connect4", BPF_CGROUP_INET4_CONNECT),
    ("workload_connect6", BPF_CGROUP_INET6_CONNECT),
    ("workload_sendmsg4", BPF_CGROUP_UDP4_SENDMSG),
    ("workload_sendmsg6", BPF_CGROUP_UDP6_SENDMSG),
    ("workload_bind4", BPF_CGROUP_INET4_BIND),
    ("workload_bind6", BPF_CGROUP_INET6_BIND),
    ("workload_skb_egress", BPF_CGROUP_INET_EGRESS),
    ("workload_skb_ingress", BPF_CGROUP_INET_INGRESS),
];

/// The suffix of the build of a socket hook that reads the cgroup label.
pub const LABELLED_SUFFIX: &str = "_labelled";

/// The builds of the six socket hooks that read the cgroup label in the
/// kernel, loaded as optional programs.
pub const LABELLED_PROGRAMS: &[&str] = &[
    "workload_connect4_labelled",
    "workload_connect6_labelled",
    "workload_sendmsg4_labelled",
    "workload_sendmsg6_labelled",
    "workload_bind4_labelled",
    "workload_bind6_labelled",
];

/// The kfunc the labelled builds call.
pub const LABEL_KFUNC: &str = "bpf_cgroup_read_xattr";

/// The program attached under `hook`: its labelled build when the labelled
/// builds are in use and it has one, else the hook's own program.
#[must_use]
pub fn program_for(hook: &str, labelled: bool) -> String {
    let build = format!("{hook}{LABELLED_SUFFIX}");
    if labelled && LABELLED_PROGRAMS.contains(&build.as_str()) {
        build
    } else {
        hook.to_owned()
    }
}

/// The member offsets the labelled builds read, as the pairs the loader
/// writes over their sentinels, or why the running kernel's BTF did not give
/// them.
///
/// # Errors
///
/// Returns the reason when the BTF cannot be read or lacks either field.
pub fn label_offsets() -> Result<Vec<(i16, i16)>, String> {
    let field = |strukt: &str, member: &str| -> Result<i16, String> {
        let offsets = vmlinux_struct_member_offsets(strukt, &[member])
            .map_err(|e| format!("the kernel BTF did not give {strukt}.{member}: {e}"))?;
        offsets
            .first()
            .copied()
            .flatten()
            .and_then(|off| i16::try_from(off).ok())
            .ok_or_else(|| format!("the kernel BTF carries no {strukt}.{member}"))
    };
    Ok(vec![
        (
            WORKLOAD_TASK_CGROUPS_SENTINEL,
            field("task_struct", "cgroups")?,
        ),
        (
            WORKLOAD_CSS_SET_DFL_CGRP_SENTINEL,
            field("css_set", "dfl_cgrp")?,
        ),
    ])
}

/// Which path reads the workload label a cgroup carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupLabelProbe {
    /// Whether the kernel's BTF declares the kfunc, `None` when it could
    /// not be read.
    pub declared: Option<bool>,
    /// The labelled builds loaded and are the ones attached.
    pub loaded: bool,
    /// Why they are not, in one sentence.
    pub reason: Option<String>,
}

impl CgroupLabelProbe {
    /// What `loader` says of the labelled builds, given what the offsets
    /// lookup answered.
    #[must_use]
    pub fn of(loader: &EbpfLoader, offsets: Result<(), String>) -> Self {
        let declared = vmlinux_func_param_count(LABEL_KFUNC)
            .ok()
            .map(|count| count.is_some());
        let refused = LABELLED_PROGRAMS
            .iter()
            .find_map(|program| loader.refused_program(program).map(|why| (*program, why)));
        let missing = LABELLED_PROGRAMS
            .iter()
            .find(|program| loader.program_fd(program).is_none());
        let reason = match (offsets, refused, missing, declared) {
            (Err(why), _, _, _) => Some(why),
            (Ok(()), _, _, Some(false)) => Some(format!(
                "the kernel does not declare {LABEL_KFUNC}, which is built only with the BPF LSM \
                 configured in"
            )),
            (Ok(()), Some((program, why)), _, _) => {
                Some(format!("the verifier refused {program}: {why}"))
            }
            (Ok(()), None, Some(program), _) => {
                Some(format!("program `{program}` is not in the loaded object"))
            }
            (Ok(()), None, None, _) => None,
        };
        Self {
            declared,
            loaded: reason.is_none(),
            reason,
        }
    }
}

static LABEL_PROBE: OnceLock<Mutex<CgroupLabelProbe>> = OnceLock::new();

fn label_probe_cell() -> &'static Mutex<CgroupLabelProbe> {
    LABEL_PROBE.get_or_init(|| {
        Mutex::new(CgroupLabelProbe {
            declared: None,
            loaded: false,
            reason: Some("the workload firewall has not been loaded".to_string()),
        })
    })
}

/// Publish which path reads the cgroup label.
pub fn publish_label_probe(probe: CgroupLabelProbe) {
    let mut held = label_probe_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *held = probe;
}

/// Which path currently reads the cgroup label.
#[must_use]
pub fn label_probe() -> CgroupLabelProbe {
    label_probe_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// What the agent can say about the workload firewall, for the start-up log
/// and for the kernel-features endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkloadFirewallStatus {
    /// Every hook is attached and the policy is being decided in the kernel.
    pub attached: bool,
    /// The cgroup the hooks sit on, as configured.
    pub cgroup: String,
    /// The hook names that did attach, in attach order.
    pub hooks: Vec<String>,
    /// Why the workload firewall is off, in one sentence. `None` when every
    /// hook attached.
    pub reason: Option<String>,
    /// The attach went through the warden rather than being issued here.
    pub brokered: bool,
}

/// The one status the whole process reports.
static STATUS: OnceLock<Mutex<WorkloadFirewallStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<WorkloadFirewallStatus> {
    STATUS.get_or_init(|| Mutex::new(WorkloadFirewallStatus::default()))
}

/// Publish what the agent can say about the workload firewall.
pub fn publish_status(status: WorkloadFirewallStatus) {
    let mut held = status_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *held = status;
}

/// What the agent can currently say about the workload firewall.
#[must_use]
pub fn status() -> WorkloadFirewallStatus {
    status_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// What the agent says about the rule on the DNS ports, beside the hooks
/// that decide it: what it lets through and, in the same answer, what it
/// does not see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRuleStatus {
    /// `observe` or `enforce`.
    pub mode: String,
    /// The destination ports the rule is decided on.
    pub ports: Vec<u16>,
    /// The resolvers every task may send DNS to, as CIDRs.
    pub resolvers: Vec<String>,
    /// How many workloads may send DNS anywhere, the agent not counted.
    pub clients: usize,
    /// What a rule on these ports does not decide, one sentence each.
    pub not_covered: Vec<String>,
}

impl DnsRuleStatus {
    /// The status of a configured block.
    #[must_use]
    pub fn of(block: &DnsClients) -> Self {
        Self {
            mode: block.mode.as_str().to_string(),
            ports: DNS_PORTS.to_vec(),
            resolvers: block.resolvers.iter().map(cidr).collect(),
            clients: block.clients.len(),
            not_covered: DNS_CLIENTS_NOT_COVERED
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

fn cidr(network: &IpNetwork) -> String {
    match *network {
        IpNetwork::V4 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv4Addr::from(addr))
        }
        IpNetwork::V6 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv6Addr::from(addr))
        }
    }
}

/// The one DNS rule status the whole process reports.
static DNS_RULE: OnceLock<Mutex<Option<DnsRuleStatus>>> = OnceLock::new();

fn dns_rule_cell() -> &'static Mutex<Option<DnsRuleStatus>> {
    DNS_RULE.get_or_init(|| Mutex::new(None))
}

/// Publish the rule on the DNS ports, `None` while the block is off.
pub fn publish_dns_rule(rule: Option<DnsRuleStatus>) {
    let mut held = dns_rule_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *held = rule;
}

/// The rule on the DNS ports currently in force, `None` while the block is
/// off.
#[must_use]
pub fn dns_rule() -> Option<DnsRuleStatus> {
    dns_rule_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The sentence a start-up refusal carries.
///
/// It says what the operator asked for and what the host would have given
/// them, because the alternative - starting, reporting healthy and enforcing
/// nothing - is the failure that is only discovered by the thing the rule was
/// written to stop.
#[must_use]
pub fn enforcement_unavailable(reason: &str) -> String {
    format!(
        "the configuration carries a workload rule that refuses, and the cgroup hooks that would \
         carry out the refusal did not attach, so the agent would run with the rule in the file \
         and nothing enforcing it: {reason}"
    )
}

/// Holds the cgroup links alive. Dropping it detaches every hook.
#[derive(Default)]
pub struct WorkloadFirewallAttacher {
    links: Vec<AttachedLink>,
    /// Set when the privileged `BPF_LINK_CREATE` goes through the warden.
    warden_sock: Option<PathBuf>,
    warden: Option<Mutex<ebpfsentinel_warden_client::ReconnectingClient>>,
    /// Attach the labelled build of each socket hook in place of its own.
    labelled: bool,
}

impl WorkloadFirewallAttacher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Route the privileged `BPF_LINK_CREATE` through the warden at `sock`,
    /// which is what a rootless agent with no hold on the cgroup hierarchy
    /// does.
    #[must_use]
    pub fn with_warden_socket(mut self, sock: impl Into<PathBuf>) -> Self {
        let sock = sock.into();
        self.warden = Some(crate::warden::attribution::client_for(&sock));
        self.warden_sock = Some(sock);
        self
    }

    /// Attach the labelled build of each socket hook in place of its own,
    /// which is what a loader holding all six of them asks for.
    #[must_use]
    pub fn with_labelled_programs(mut self, labelled: bool) -> Self {
        self.labelled = labelled;
        self
    }

    /// Attach every hook of `loader` to `cgroup`, publishing what happened.
    pub fn attach_all(&mut self, loader: &EbpfLoader, cgroup: &str) -> WorkloadFirewallStatus {
        let labelled = self.labelled;
        self.attach_programs(
            |hook| loader.program_fd(&program_for(hook, labelled)),
            cgroup,
        )
    }

    /// Attach every hook whose program `program_fd` names to `cgroup`,
    /// publishing what happened.
    fn attach_programs(
        &mut self,
        program_fd: impl Fn(&str) -> Option<RawFd>,
        cgroup: &str,
    ) -> WorkloadFirewallStatus {
        let mut hooks = Vec::with_capacity(WORKLOAD_HOOKS.len());
        for (program, attach_type) in WORKLOAD_HOOKS {
            let attached = program_fd(program)
                .ok_or_else(|| format!("program `{program}` is not in the loaded object"))
                .and_then(|fd| self.attach_one(fd, cgroup, program, *attach_type));
            match attached {
                Ok(link) => {
                    self.links.push(link);
                    hooks.push((*program).to_string());
                }
                Err(reason) => {
                    // Anything already attached comes off. A policy enforced
                    // on one syscall and not on its neighbour is a policy
                    // with a hole in it, and the hole is not visible from
                    // anything the agent reports.
                    self.links.clear();
                    warn!(
                        program,
                        cgroup, reason, "workload firewall off: the cgroup attach was refused"
                    );
                    let status = WorkloadFirewallStatus {
                        attached: false,
                        cgroup: cgroup.to_owned(),
                        hooks: Vec::new(),
                        reason: Some(reason),
                        brokered: self.warden_sock.is_some(),
                    };
                    publish_status(status.clone());
                    return status;
                }
            }
        }
        info!(
            cgroup,
            hooks = hooks.len(),
            brokered = self.warden_sock.is_some(),
            "workload firewall attached"
        );
        let status = WorkloadFirewallStatus {
            attached: true,
            cgroup: cgroup.to_owned(),
            hooks,
            reason: None,
            brokered: self.warden_sock.is_some(),
        };
        publish_status(status.clone());
        status
    }

    /// Attach one program, through the warden where there is one.
    fn attach_one(
        &self,
        prog_fd: RawFd,
        cgroup: &str,
        program: &str,
        attach_type: u32,
    ) -> Result<AttachedLink, String> {
        let hook = LinkHook::Cgroup(attach_type);
        if let Some(link) = link_handover::take_over(program, cgroup, hook, prog_fd) {
            return Ok(link);
        }
        let fd = match &self.warden {
            Some(client) => crate::warden::attribution::attach_via_warden(
                client,
                prog_fd,
                cgroup,
                attach_type,
                false,
            )
            .map_err(|e| e.to_string()),
            None => kfunc_attach::attach_cgroup(program, prog_fd, cgroup, attach_type, false)
                .map_err(|e| e.to_string()),
        }?;
        Ok(AttachedLink::new(program, cgroup, hook, fd))
    }

    /// How many hooks this attacher currently holds a link for.
    #[must_use]
    pub fn attached(&self) -> usize {
        self.links.len()
    }

    /// Detach every hook, which leaves the policy decided by nothing.
    pub fn detach_all(&mut self) {
        if self.links.is_empty() {
            return;
        }
        self.links.clear();
        info!("workload firewall detached");
        publish_status(WorkloadFirewallStatus::default());
    }
}

/// A loaded object whose hooks wait for the first rule that needs them.
///
/// The programs are held by descriptor rather than through the loader, so
/// the reload path reaches them without the loader, which start-up keeps
/// beside the other programs.
struct Deferred {
    programs: Vec<(&'static str, OwnedFd)>,
    attacher: WorkloadFirewallAttacher,
    cgroup: String,
}

/// The one deferred attach the whole process holds, kept after it attached
/// so the links it holds stay alive.
static DEFERRED: OnceLock<Mutex<Option<Deferred>>> = OnceLock::new();

fn deferred_cell() -> &'static Mutex<Option<Deferred>> {
    DEFERRED.get_or_init(|| Mutex::new(None))
}

/// Keep `loader`'s hooks ready to attach to `cgroup` through `attacher` once
/// a reload brings the first rule they decide, and say so on the status
/// route.
///
/// A configuration with no workload rule loads the object so that a rule
/// added later is enforced without a restart, and attaches nothing, so a
/// host with no rule runs no program on its sockets.
///
/// # Errors
///
/// Returns the reason when a hook's program is missing from the object or
/// its descriptor cannot be duplicated; nothing is kept then, and a rule
/// reloaded later is refused as on a host whose kernel refused the attach.
pub fn defer_attach(
    attacher: WorkloadFirewallAttacher,
    loader: &EbpfLoader,
    cgroup: &str,
) -> Result<(), String> {
    let labelled = attacher.labelled;
    let programs = WORKLOAD_HOOKS
        .iter()
        .map(|(hook, _)| {
            let program = program_for(hook, labelled);
            loader
                .program_fd_owned(&program)
                .map(|fd| (*hook, fd))
                .ok_or_else(|| format!("program `{program}` is not in the loaded object"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let brokered = attacher.warden_sock.is_some();
    *deferred_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Deferred {
        programs,
        attacher,
        cgroup: cgroup.to_owned(),
    });
    publish_status(WorkloadFirewallStatus {
        attached: false,
        cgroup: cgroup.to_owned(),
        hooks: Vec::new(),
        reason: Some(DEFERRED_REASON.to_string()),
        brokered,
    });
    Ok(())
}

/// Why a loaded workload firewall is not attached yet.
pub const DEFERRED_REASON: &str = "the configuration carries no workload rule yet: the object is \
     loaded and the hooks attach with the first rule a reload brings";

/// Whether a loaded object waits for its hooks to be attached.
#[must_use]
pub fn attach_pending() -> bool {
    deferred_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|deferred| deferred.attacher.attached() == 0)
}

/// Attach the hooks [`defer_attach`] kept, publishing what happened.
///
/// `None` when nothing waits: no object was kept, or its hooks are already
/// attached. A refused attach leaves the object kept, so a later reload
/// tries again.
pub fn attach_deferred() -> Option<WorkloadFirewallStatus> {
    let mut held = deferred_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let deferred = held.as_mut()?;
    if deferred.attacher.attached() > 0 {
        return None;
    }
    let programs = &deferred.programs;
    let cgroup = deferred.cgroup.clone();
    Some(deferred.attacher.attach_programs(
        |program| {
            programs
                .iter()
                .find(|(name, _)| *name == program)
                .map(|(_, fd)| std::os::fd::AsRawFd::as_raw_fd(fd))
        },
        &cgroup,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_socket_hook_has_a_labelled_build_and_the_packet_hooks_have_none() {
        for (hook, _) in WORKLOAD_HOOKS {
            let labelled = program_for(hook, true);
            if hook.starts_with("workload_skb_") {
                assert_eq!(&labelled, hook);
            } else {
                assert_eq!(labelled, format!("{hook}{LABELLED_SUFFIX}"));
            }
            assert_eq!(&program_for(hook, false), hook);
        }
        assert_eq!(LABELLED_PROGRAMS.len(), 6);
    }

    #[test]
    fn every_hook_is_named_once_and_carries_its_own_attach_type() {
        let mut names: Vec<&str> = WORKLOAD_HOOKS.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), WORKLOAD_HOOKS.len());

        let mut types: Vec<u32> = WORKLOAD_HOOKS.iter().map(|(_, t)| *t).collect();
        types.sort_unstable();
        types.dedup();
        assert_eq!(types.len(), WORKLOAD_HOOKS.len());
    }

    #[test]
    fn the_bind_hooks_are_the_ones_that_run_before_the_kernel_assigns_the_address() {
        // Post-bind is 12 and 13 and is what attribution attaches, because
        // naming a listener is all it wants. Refusing one needs 8 and 9, and
        // the two pairs are one digit apart in a header nobody reads twice.
        let bind: Vec<u32> = WORKLOAD_HOOKS
            .iter()
            .filter(|(name, _)| name.contains("bind"))
            .map(|(_, attach_type)| *attach_type)
            .collect();
        assert_eq!(bind, vec![BPF_CGROUP_INET4_BIND, BPF_CGROUP_INET6_BIND]);
    }

    #[test]
    fn the_packet_hooks_sit_on_both_directions_of_the_cgroup() {
        let dns: Vec<u32> = WORKLOAD_HOOKS
            .iter()
            .filter(|(name, _)| name.contains("skb"))
            .map(|(_, attach_type)| *attach_type)
            .collect();
        assert_eq!(dns, vec![BPF_CGROUP_INET_EGRESS, BPF_CGROUP_INET_INGRESS]);
    }

    #[test]
    fn the_refusal_to_start_says_what_was_asked_for_and_what_the_host_gave() {
        let sentence = enforcement_unavailable("connect4: Operation not permitted (os error 1)");
        assert!(sentence.contains("nothing enforcing it"));
        assert!(sentence.contains("Operation not permitted"));
    }

    #[test]
    fn the_dns_rule_says_what_it_does_not_see_beside_what_it_allows() {
        use domain::firewall::workload::WorkloadMode;
        let block = DnsClients {
            mode: WorkloadMode::Observe,
            priority: 1,
            resolvers: vec![
                IpNetwork::V4 {
                    addr: u32::from_be_bytes([127, 0, 0, 53]),
                    prefix_len: 32,
                },
                IpNetwork::V6 {
                    addr: std::net::Ipv6Addr::LOCALHOST.octets(),
                    prefix_len: 128,
                },
            ],
            clients: Vec::new(),
        };
        let rule = DnsRuleStatus::of(&block);
        assert_eq!(rule.mode, "observe");
        assert_eq!(rule.ports, vec![53, 853]);
        assert_eq!(rule.resolvers, vec!["127.0.0.53/32", "::1/128"]);
        assert_eq!(rule.clients, 0);
        let said = rule.not_covered.join(" ");
        assert!(said.contains("DNS over HTTPS"));
        assert!(said.contains("proxy"));
    }

    #[test]
    fn nothing_waits_to_attach_until_an_object_is_kept() {
        assert!(!attach_pending());
        assert!(attach_deferred().is_none());
    }

    #[test]
    fn an_attacher_holding_no_link_detaches_without_touching_the_published_status() {
        publish_status(WorkloadFirewallStatus {
            attached: true,
            cgroup: "/sys/fs/cgroup".to_string(),
            hooks: vec!["workload_connect4".to_string()],
            reason: None,
            brokered: false,
        });
        let mut attacher = WorkloadFirewallAttacher::new();
        attacher.detach_all();
        assert!(status().attached);
        publish_status(WorkloadFirewallStatus::default());
    }
}
