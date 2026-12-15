//! Runtime per-program-type BPF helper probe.
//!
//! [`kernel_probe`](super::kernel_probe) answers "which kernel version is
//! this", which is a proxy for capability, not capability itself. Vendors
//! backport helpers into older trees and distributions compile features out,
//! so the version and the truth diverge. This module asks the running kernel
//! directly: for every `(program type, helper)` pair the agent's objects
//! actually reference, it loads a two-instruction program that calls the
//! helper and reads the verifier's answer.
//!
//! Two limits are deliberate and must stay visible to whoever reads the
//! output:
//!
//! - **The probe needs `CAP_BPF`.** It issues a plain `BPF_PROG_LOAD` with no
//!   token, because a token authorises the agent's own objects, not an
//!   arbitrary probe program. The agent's normal path is token-only and holds
//!   no `CAP_BPF`, so on that path the probe cannot run at all. It then
//!   reports [`ProbeStatus::NotProbed`] - never "unsupported", which would be
//!   a false negative that reads as a broken kernel.
//! - **Only helpers are probeable.** kfuncs (`bpf_ct_lookup`, the XDP
//!   metadata family, dynptr) are not `bpf_func_id` values and have no
//!   equivalent probe; their availability still comes from the BTF check and
//!   the documented floor.

use std::fmt;
use std::sync::OnceLock;

use aya::programs::ProgramType;
use aya::sys::{BpfHelper, is_helper_supported, is_program_supported};

/// A helper the agent's objects reference, paired with the name to print.
///
/// The name is carried rather than derived because `BpfHelper` is a generated
/// binding whose `Debug` output is the C enum spelling; operators read
/// `bpf_skb_load_bytes`, not `BPF_FUNC_skb_load_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Helper {
    pub name: &'static str,
    id: BpfHelper,
}

impl Helper {
    const fn new(name: &'static str, id: BpfHelper) -> Self {
        Self { name, id }
    }
}

macro_rules! helpers {
    ($($konst:ident => $name:literal),* $(,)?) => {
        $(
            #[allow(non_upper_case_globals)]
            const $konst: Helper = Helper::new($name, BpfHelper::$konst);
        )*
    };
}

helpers! {
    BPF_FUNC_map_lookup_elem => "bpf_map_lookup_elem",
    BPF_FUNC_ktime_get_boot_ns => "bpf_ktime_get_boot_ns",
    BPF_FUNC_ktime_get_coarse_ns => "bpf_ktime_get_coarse_ns",
    BPF_FUNC_ktime_get_ns => "bpf_ktime_get_ns",
    BPF_FUNC_get_smp_processor_id => "bpf_get_smp_processor_id",
    BPF_FUNC_get_prandom_u32 => "bpf_get_prandom_u32",
    BPF_FUNC_get_current_cgroup_id => "bpf_get_current_cgroup_id",
    BPF_FUNC_get_current_ancestor_cgroup_id => "bpf_get_current_ancestor_cgroup_id",
    BPF_FUNC_get_current_pid_tgid => "bpf_get_current_pid_tgid",
    BPF_FUNC_get_socket_cookie => "bpf_get_socket_cookie",
    BPF_FUNC_probe_read_kernel => "bpf_probe_read_kernel",
    BPF_FUNC_probe_read_user => "bpf_probe_read_user",
    BPF_FUNC_loop => "bpf_loop",
    BPF_FUNC_map_lookup_percpu_elem => "bpf_map_lookup_percpu_elem",
    BPF_FUNC_check_mtu => "bpf_check_mtu",
    BPF_FUNC_fib_lookup => "bpf_fib_lookup",
    BPF_FUNC_csum_diff => "bpf_csum_diff",
    BPF_FUNC_l3_csum_replace => "bpf_l3_csum_replace",
    BPF_FUNC_l4_csum_replace => "bpf_l4_csum_replace",
    BPF_FUNC_clone_redirect => "bpf_clone_redirect",
    BPF_FUNC_skb_load_bytes => "bpf_skb_load_bytes",
    BPF_FUNC_skb_store_bytes => "bpf_skb_store_bytes",
    BPF_FUNC_skb_change_tail => "bpf_skb_change_tail",
    BPF_FUNC_skb_cgroup_id => "bpf_skb_cgroup_id",
    BPF_FUNC_skb_ecn_set_ce => "bpf_skb_ecn_set_ce",
    BPF_FUNC_skb_set_tstamp => "bpf_skb_set_tstamp",
    BPF_FUNC_xdp_adjust_tail => "bpf_xdp_adjust_tail",
    BPF_FUNC_xdp_get_buff_len => "bpf_xdp_get_buff_len",
    BPF_FUNC_xdp_load_bytes => "bpf_xdp_load_bytes",
    BPF_FUNC_xdp_store_bytes => "bpf_xdp_store_bytes",
    BPF_FUNC_tail_call => "bpf_tail_call",
    BPF_FUNC_redirect_map => "bpf_redirect_map",
    BPF_FUNC_redirect_neigh => "bpf_redirect_neigh",
    BPF_FUNC_ringbuf_reserve => "bpf_ringbuf_reserve",
    BPF_FUNC_ringbuf_submit => "bpf_ringbuf_submit",
    BPF_FUNC_ringbuf_discard => "bpf_ringbuf_discard",
    BPF_FUNC_ringbuf_query => "bpf_ringbuf_query",
    BPF_FUNC_ringbuf_reserve_dynptr => "bpf_ringbuf_reserve_dynptr",
    BPF_FUNC_ringbuf_submit_dynptr => "bpf_ringbuf_submit_dynptr",
    BPF_FUNC_ringbuf_discard_dynptr => "bpf_ringbuf_discard_dynptr",
    BPF_FUNC_dynptr_write => "bpf_dynptr_write",
    BPF_FUNC_tcp_raw_gen_syncookie_ipv4 => "bpf_tcp_raw_gen_syncookie_ipv4",
    BPF_FUNC_tcp_raw_gen_syncookie_ipv6 => "bpf_tcp_raw_gen_syncookie_ipv6",
    BPF_FUNC_tcp_raw_check_syncookie_ipv4 => "bpf_tcp_raw_check_syncookie_ipv4",
    BPF_FUNC_tcp_raw_check_syncookie_ipv6 => "bpf_tcp_raw_check_syncookie_ipv6",
}

/// The three program types the agent ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeType {
    Xdp,
    SchedClassifier,
    KProbe,
}

impl ProbeType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xdp => "xdp",
            Self::SchedClassifier => "sched_cls",
            Self::KProbe => "kprobe",
        }
    }

    const fn as_aya(self) -> ProgramType {
        match self {
            Self::Xdp => ProgramType::Xdp,
            Self::SchedClassifier => ProgramType::SchedClassifier,
            Self::KProbe => ProgramType::KProbe,
        }
    }
}

impl fmt::Display for ProbeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Helpers every object needs regardless of what else it calls: a map lookup
/// (all of them read at least one configuration map) and, for the ones that
/// emit events, the ring-buffer helpers - including the backlog query every
/// producer makes before it reserves or when it picks its wakeup flag.
const BASE: &[Helper] = &[BPF_FUNC_map_lookup_elem];
const RINGBUF: &[Helper] = &[
    BPF_FUNC_ringbuf_reserve,
    BPF_FUNC_ringbuf_submit,
    BPF_FUNC_ringbuf_discard,
    BPF_FUNC_ringbuf_query,
];

/// What one compiled object needs from the kernel.
///
/// `helpers` is the object's own call set, taken from its source rather than
/// from the program type: attributing the whole type's union to every object
/// would fail a load that would in fact have succeeded. kfuncs are absent by
/// construction - they are not probeable, see the module docs.
#[derive(Debug, Clone, Copy)]
pub struct ObjectRequirements {
    pub object: &'static str,
    pub program_type: ProbeType,
    pub own: &'static [Helper],
    pub uses_ringbuf: bool,
}

impl ObjectRequirements {
    /// Every helper this object requires, base set included.
    pub fn helpers(&self) -> impl Iterator<Item = Helper> + '_ {
        let ringbuf: &'static [Helper] = if self.uses_ringbuf { RINGBUF } else { &[] };
        BASE.iter()
            .copied()
            .chain(self.own.iter().copied())
            .chain(ringbuf.iter().copied())
    }
}

const fn xdp(
    object: &'static str,
    own: &'static [Helper],
    uses_ringbuf: bool,
) -> ObjectRequirements {
    ObjectRequirements {
        object,
        program_type: ProbeType::Xdp,
        own,
        uses_ringbuf,
    }
}

const fn tc(
    object: &'static str,
    own: &'static [Helper],
    uses_ringbuf: bool,
) -> ObjectRequirements {
    ObjectRequirements {
        object,
        program_type: ProbeType::SchedClassifier,
        own,
        uses_ringbuf,
    }
}

/// Every helper name this module knows how to probe. A `bpf_*` call in a
/// program source that is not here and not a kfunc is an unclassified call,
/// which the `requirements_match_sources` test refuses. That test is its only
/// consumer - at runtime a helper matters only through the object that needs
/// it.
#[cfg(test)]
const HELPER_UNIVERSE: &[Helper] = &[
    BPF_FUNC_map_lookup_elem,
    BPF_FUNC_ktime_get_boot_ns,
    BPF_FUNC_ktime_get_coarse_ns,
    BPF_FUNC_ktime_get_ns,
    BPF_FUNC_get_smp_processor_id,
    BPF_FUNC_get_prandom_u32,
    BPF_FUNC_get_current_cgroup_id,
    BPF_FUNC_get_current_ancestor_cgroup_id,
    BPF_FUNC_get_current_pid_tgid,
    BPF_FUNC_get_socket_cookie,
    BPF_FUNC_probe_read_kernel,
    BPF_FUNC_probe_read_user,
    BPF_FUNC_loop,
    BPF_FUNC_map_lookup_percpu_elem,
    BPF_FUNC_check_mtu,
    BPF_FUNC_fib_lookup,
    BPF_FUNC_csum_diff,
    BPF_FUNC_l3_csum_replace,
    BPF_FUNC_l4_csum_replace,
    BPF_FUNC_clone_redirect,
    BPF_FUNC_skb_load_bytes,
    BPF_FUNC_skb_store_bytes,
    BPF_FUNC_skb_change_tail,
    BPF_FUNC_skb_cgroup_id,
    BPF_FUNC_skb_ecn_set_ce,
    BPF_FUNC_skb_set_tstamp,
    BPF_FUNC_xdp_adjust_tail,
    BPF_FUNC_xdp_get_buff_len,
    BPF_FUNC_xdp_load_bytes,
    BPF_FUNC_xdp_store_bytes,
    BPF_FUNC_tail_call,
    BPF_FUNC_redirect_map,
    BPF_FUNC_redirect_neigh,
    BPF_FUNC_ringbuf_reserve,
    BPF_FUNC_ringbuf_submit,
    BPF_FUNC_ringbuf_discard,
    BPF_FUNC_ringbuf_query,
    BPF_FUNC_ringbuf_reserve_dynptr,
    BPF_FUNC_ringbuf_submit_dynptr,
    BPF_FUNC_ringbuf_discard_dynptr,
    BPF_FUNC_dynptr_write,
    BPF_FUNC_tcp_raw_gen_syncookie_ipv4,
    BPF_FUNC_tcp_raw_gen_syncookie_ipv6,
    BPF_FUNC_tcp_raw_check_syncookie_ipv4,
    BPF_FUNC_tcp_raw_check_syncookie_ipv6,
];

/// The 16 compiled objects and the helpers each one calls.
///
/// Kept in sync with the sources by the `requirements_match_sources` test in
/// this module's test tree, which greps the program crates: adding a helper
/// call without adding it here fails that test rather than surfacing as a
/// verifier rejection on some operator's kernel.
pub const REQUIREMENTS: &[ObjectRequirements] = &[
    xdp(
        "xdp-firewall",
        &[
            BPF_FUNC_check_mtu,
            BPF_FUNC_fib_lookup,
            BPF_FUNC_get_smp_processor_id,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_loop,
            BPF_FUNC_probe_read_kernel,
            BPF_FUNC_tail_call,
            BPF_FUNC_xdp_get_buff_len,
        ],
        true,
    ),
    xdp(
        "xdp-firewall-reject",
        &[
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_xdp_adjust_tail,
            BPF_FUNC_xdp_get_buff_len,
            BPF_FUNC_xdp_load_bytes,
            BPF_FUNC_xdp_store_bytes,
        ],
        false,
    ),
    xdp(
        "xdp-ratelimit",
        &[
            BPF_FUNC_check_mtu,
            BPF_FUNC_get_smp_processor_id,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_ktime_get_coarse_ns,
            BPF_FUNC_loop,
            BPF_FUNC_map_lookup_percpu_elem,
            BPF_FUNC_tail_call,
            BPF_FUNC_tcp_raw_check_syncookie_ipv4,
            BPF_FUNC_tcp_raw_check_syncookie_ipv6,
        ],
        true,
    ),
    xdp(
        "xdp-ratelimit-syncookie",
        &[
            BPF_FUNC_tcp_raw_gen_syncookie_ipv4,
            BPF_FUNC_tcp_raw_gen_syncookie_ipv6,
            BPF_FUNC_xdp_adjust_tail,
            BPF_FUNC_xdp_get_buff_len,
            BPF_FUNC_xdp_load_bytes,
        ],
        false,
    ),
    xdp(
        "xdp-loadbalancer",
        &[
            BPF_FUNC_check_mtu,
            BPF_FUNC_fib_lookup,
            BPF_FUNC_get_prandom_u32,
            BPF_FUNC_get_smp_processor_id,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_loop,
            BPF_FUNC_redirect_map,
            BPF_FUNC_xdp_get_buff_len,
        ],
        true,
    ),
    // The same object's classifier, which forwards after GRO what the XDP
    // program rewrote and left to the host.
    tc(
        "xdp-loadbalancer",
        &[BPF_FUNC_fib_lookup, BPF_FUNC_redirect_neigh],
        false,
    ),
    xdp("xdp-vip-announcer", &[], false),
    xdp("xdp-pass", &[], false),
    tc(
        "tc-ids",
        &[
            BPF_FUNC_clone_redirect,
            BPF_FUNC_csum_diff,
            BPF_FUNC_get_current_cgroup_id,
            BPF_FUNC_get_prandom_u32,
            BPF_FUNC_get_smp_processor_id,
            BPF_FUNC_get_socket_cookie,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_l4_csum_replace,
            BPF_FUNC_loop,
            BPF_FUNC_skb_cgroup_id,
            BPF_FUNC_skb_change_tail,
            BPF_FUNC_skb_load_bytes,
            BPF_FUNC_skb_store_bytes,
        ],
        true,
    ),
    tc(
        "tc-dns",
        &[
            BPF_FUNC_get_current_cgroup_id,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_skb_load_bytes,
        ],
        true,
    ),
    tc("tc-conntrack", &[BPF_FUNC_probe_read_kernel], false),
    tc(
        "tc-threatintel",
        &[
            BPF_FUNC_get_current_cgroup_id,
            BPF_FUNC_get_smp_processor_id,
            BPF_FUNC_get_socket_cookie,
            BPF_FUNC_ktime_get_boot_ns,
        ],
        true,
    ),
    tc(
        "tc-nat-ingress",
        &[
            BPF_FUNC_l3_csum_replace,
            BPF_FUNC_l4_csum_replace,
            BPF_FUNC_loop,
            BPF_FUNC_skb_store_bytes,
        ],
        false,
    ),
    tc(
        "tc-nat-egress",
        &[
            BPF_FUNC_l3_csum_replace,
            BPF_FUNC_l4_csum_replace,
            BPF_FUNC_loop,
            BPF_FUNC_skb_store_bytes,
        ],
        false,
    ),
    // The shaper reports through its metrics map only: a per-packet record
    // from it would share the alert path with the firewall and IDS.
    tc(
        "tc-qos",
        &[
            BPF_FUNC_get_prandom_u32,
            BPF_FUNC_ktime_get_boot_ns,
            BPF_FUNC_ktime_get_ns,
            BPF_FUNC_l3_csum_replace,
            BPF_FUNC_skb_cgroup_id,
            BPF_FUNC_skb_ecn_set_ce,
            BPF_FUNC_skb_set_tstamp,
            BPF_FUNC_skb_store_bytes,
        ],
        false,
    ),
    tc(
        "tc-scrub",
        &[
            BPF_FUNC_csum_diff,
            BPF_FUNC_get_prandom_u32,
            BPF_FUNC_l3_csum_replace,
            BPF_FUNC_l4_csum_replace,
            BPF_FUNC_loop,
            BPF_FUNC_skb_load_bytes,
            BPF_FUNC_skb_store_bytes,
        ],
        false,
    ),
    ObjectRequirements {
        object: "uprobe-dlp",
        program_type: ProbeType::KProbe,
        own: &[
            BPF_FUNC_get_current_cgroup_id,
            // The cgroup scope walks the ancestors of the calling task's
            // cgroup, so naming a pod's slice covers the containers under it
            // without the agent having to enumerate them.
            BPF_FUNC_get_current_ancestor_cgroup_id,
            BPF_FUNC_get_current_pid_tgid,
            BPF_FUNC_ktime_get_boot_ns,
            // Reads the message iterator and, since the event carries a
            // destination, the `struct sock` behind a kernel TLS call. Both
            // walk kernel memory at offsets userspace resolved from BTF, so
            // the call set does not grow with the second reader.
            BPF_FUNC_probe_read_kernel,
            BPF_FUNC_probe_read_user,
            // The whole-record event is reserved at the size the record needs,
            // which only the dynptr reservation takes at run time; the header
            // goes in with a dynptr write and the plaintext with the
            // `bpf_probe_read_user_dynptr` kfunc.
            BPF_FUNC_ringbuf_reserve_dynptr,
            BPF_FUNC_ringbuf_submit_dynptr,
            BPF_FUNC_ringbuf_discard_dynptr,
            BPF_FUNC_dynptr_write,
        ],
        uses_ringbuf: true,
    },
];

/// Whether the probe pass could run at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    /// The kernel answered; the per-helper results are meaningful.
    Probed,
    /// The probe could not run. The results are empty, **not** negative.
    NotProbed { reason: String },
}

impl ProbeStatus {
    #[must_use]
    pub const fn probed(&self) -> bool {
        matches!(self, Self::Probed)
    }
}

/// One `(program type, helper)` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSupport {
    pub program_type: &'static str,
    pub helper: &'static str,
    pub supported: bool,
}

/// A helper an object needs that the kernel does not offer for its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingHelper {
    pub object: &'static str,
    pub program_type: &'static str,
    pub helper: &'static str,
}

impl fmt::Display for MissingHelper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} needs {} but this kernel does not support it for {} programs",
            self.object, self.helper, self.program_type
        )
    }
}

/// The whole pass, cached for the lifetime of the process.
#[derive(Debug, Clone)]
pub struct HelperReport {
    pub status: ProbeStatus,
    /// How the agent loads its objects. Constant today - the agent has one
    /// loading path - but printed alongside the probe so the asymmetry
    /// between "loads through a token" and "probes with `CAP_BPF`" is on the
    /// record rather than inferred.
    pub load_mode: &'static str,
    pub program_types: Vec<(&'static str, bool)>,
    pub helpers: Vec<HelperSupport>,
    pub missing_required: Vec<MissingHelper>,
}

impl HelperReport {
    /// An empty report for the case where the probe never ran.
    #[must_use]
    pub fn not_probed(reason: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::NotProbed {
                reason: reason.into(),
            },
            load_mode: LOAD_MODE,
            program_types: Vec::new(),
            helpers: Vec::new(),
            missing_required: Vec::new(),
        }
    }

    /// Missing helpers for one object, empty when the probe did not run.
    pub fn gaps_for(&self, object: &str) -> impl Iterator<Item = &MissingHelper> {
        self.missing_required
            .iter()
            .filter(move |m| m.object == object)
    }

    /// One line, suitable for a startup log.
    #[must_use]
    pub fn summary(&self) -> String {
        match &self.status {
            ProbeStatus::NotProbed { reason } => format!(
                "kernel helper probe not run (load mode {}): {reason}",
                self.load_mode
            ),
            ProbeStatus::Probed => {
                let total = self.helpers.len();
                let ok = self.helpers.iter().filter(|h| h.supported).count();
                format!(
                    "kernel helper probe (load mode {}): {ok}/{total} helper/program-type pairs \
                     supported across {} program types, {} required helper(s) missing",
                    self.load_mode,
                    self.program_types.len(),
                    self.missing_required.len()
                )
            }
        }
    }
}

/// The agent's single loading path. eBPF objects are loaded through a BPF
/// token, which is why a probe needing `CAP_BPF` can be unavailable on a host
/// where every program nevertheless loads fine.
pub const LOAD_MODE: &str = "bpf-token";

/// Probe outcome for one pair, as the injectable probe function reports it.
type ProbeFn<'a> = &'a mut dyn FnMut(ProbeType, Helper) -> Result<bool, String>;
type TypeProbeFn<'a> = &'a mut dyn FnMut(ProbeType) -> Result<bool, String>;

/// Build a report from an arbitrary probe implementation.
///
/// Split out from [`run`] so the mapping, the deduplication and the
/// cannot-probe path are testable without a kernel: the tests pass closures
/// that answer from a table.
#[must_use]
pub fn evaluate(type_probe: TypeProbeFn<'_>, helper_probe: ProbeFn<'_>) -> HelperReport {
    let mut program_types: Vec<(&'static str, bool)> = Vec::new();
    for ty in [
        ProbeType::Xdp,
        ProbeType::SchedClassifier,
        ProbeType::KProbe,
    ] {
        match type_probe(ty) {
            Ok(supported) => program_types.push((ty.as_str(), supported)),
            // The first failure ends the pass. A probe that cannot run fails
            // for every pair for the same reason, and hammering the kernel
            // with one rejected syscall per pair to learn that costs startup
            // latency for nothing.
            Err(reason) => return HelperReport::not_probed(reason),
        }
    }

    let mut helpers: Vec<HelperSupport> = Vec::new();
    let mut missing_required: Vec<MissingHelper> = Vec::new();

    for req in REQUIREMENTS {
        for helper in req.helpers() {
            let known = helpers
                .iter()
                .find(|h| h.program_type == req.program_type.as_str() && h.helper == helper.name)
                .map(|h| h.supported);

            let supported = match known {
                Some(s) => s,
                None => match helper_probe(req.program_type, helper) {
                    Ok(s) => {
                        helpers.push(HelperSupport {
                            program_type: req.program_type.as_str(),
                            helper: helper.name,
                            supported: s,
                        });
                        s
                    }
                    Err(reason) => return HelperReport::not_probed(reason),
                },
            };

            if !supported {
                missing_required.push(MissingHelper {
                    object: req.object,
                    program_type: req.program_type.as_str(),
                    helper: helper.name,
                });
            }
        }
    }

    HelperReport {
        status: ProbeStatus::Probed,
        load_mode: LOAD_MODE,
        program_types,
        helpers,
        missing_required,
    }
}

static CACHE: OnceLock<HelperReport> = OnceLock::new();

/// Run the probe once per process and keep the answer.
///
/// Probing is a `BPF_PROG_LOAD` per pair. Repeating it per object load would
/// multiply that by sixteen for an answer that cannot change while the
/// process runs.
pub fn init_cached() -> &'static HelperReport {
    CACHE.get_or_init(run)
}

/// The cached report, or `None` when startup has not probed yet.
///
/// Callers outside startup - the readiness probe, the operational endpoint -
/// use this rather than [`init_cached`], so that reading the state never
/// triggers a syscall pass of its own.
#[must_use]
pub fn cached() -> Option<&'static HelperReport> {
    CACHE.get()
}

/// Render an error together with its source chain.
///
/// aya's `SyscallError` displays as "`bpf_prog_load` failed" and keeps the
/// `io::Error` as a source, so `{e}` alone drops the errno - which is the only
/// part an operator can act on. "operation not permitted" says the probe was
/// refused; "invalid argument" would say something quite different.
fn with_sources(err: &dyn std::error::Error) -> String {
    use std::fmt::Write as _;

    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let _ = write!(out, ": {cause}");
        source = cause.source();
    }
    out
}

/// Probe the live kernel. One syscall per distinct `(program type, helper)`
/// pair, and the whole pass stops at the first syscall the kernel refuses.
#[must_use]
pub fn run() -> HelperReport {
    evaluate(
        &mut |ty| {
            is_program_supported(ty.as_aya())
                .map_err(|e| format!("{ty} program type: {}", with_sources(&e)))
        },
        &mut |ty, helper| {
            is_helper_supported(ty.as_aya(), helper.id)
                .map_err(|e| format!("{} for {ty} programs: {}", helper.name, with_sources(&e)))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn all_supported() -> HelperReport {
        evaluate(&mut |_| Ok(true), &mut |_, _| Ok(true))
    }

    #[test]
    fn every_object_has_a_requirement_entry() {
        // The 16 compiled objects, spelled as the build writes them out.
        let expected: HashSet<&str> = [
            "xdp-firewall",
            "xdp-firewall-reject",
            "xdp-ratelimit",
            "xdp-ratelimit-syncookie",
            "xdp-loadbalancer",
            "xdp-vip-announcer",
            "xdp-pass",
            "tc-ids",
            "tc-dns",
            "tc-conntrack",
            "tc-threatintel",
            "tc-nat-ingress",
            "tc-nat-egress",
            "tc-qos",
            "tc-scrub",
            "uprobe-dlp",
        ]
        .into_iter()
        .collect();
        let listed: HashSet<&str> = REQUIREMENTS.iter().map(|r| r.object).collect();
        assert_eq!(listed, expected);
    }

    #[test]
    fn the_dlp_object_declares_the_kernel_read_its_socket_walk_needs() {
        let dlp = REQUIREMENTS
            .iter()
            .find(|r| r.object == "uprobe-dlp")
            .expect("uprobe-dlp entry");
        let names: Vec<&str> = dlp.helpers().map(|h| h.name).collect();
        assert!(names.contains(&"bpf_probe_read_kernel"));
        assert!(names.contains(&"bpf_get_current_pid_tgid"));
        assert!(names.contains(&"bpf_ktime_get_boot_ns"));
    }

    #[test]
    fn base_helpers_apply_to_every_object() {
        for req in REQUIREMENTS {
            assert!(
                req.helpers().any(|h| h.name == "bpf_map_lookup_elem"),
                "{} lost the base helper set",
                req.object
            );
        }
    }

    #[test]
    fn ringbuf_objects_require_the_ringbuf_helpers() {
        let dns = REQUIREMENTS
            .iter()
            .find(|r| r.object == "tc-dns")
            .expect("tc-dns entry");
        let names: Vec<&str> = dns.helpers().map(|h| h.name).collect();
        for expected in [
            "bpf_ringbuf_reserve",
            "bpf_ringbuf_submit",
            "bpf_ringbuf_discard",
            "bpf_ringbuf_query",
        ] {
            assert!(names.contains(&expected), "tc-dns missing {expected}");
        }

        let scrub = REQUIREMENTS
            .iter()
            .find(|r| r.object == "tc-scrub")
            .expect("tc-scrub entry");
        assert!(
            !scrub.helpers().any(|h| h.name == "bpf_ringbuf_reserve"),
            "tc-scrub emits no events and must not require the ring buffer"
        );
    }

    #[test]
    fn the_shaper_emits_no_packet_event() {
        // tc-qos acts on every packet of a shaped link. A record per packet
        // landed on the channel the firewall and IDS alerts travel, and a
        // full channel drops whatever arrives next, so shaping a busy link
        // cost security alerts. Its counters are its only report; the
        // `requirements_match_sources` test holds this flag to the source.
        let qos = REQUIREMENTS
            .iter()
            .find(|r| r.object == "tc-qos")
            .expect("tc-qos entry");
        assert!(!qos.uses_ringbuf);
        assert!(
            !qos.helpers().any(|h| h.name == "bpf_ringbuf_reserve"),
            "tc-qos must not reserve ring-buffer records"
        );
        assert!(
            program_sources("tc-qos")
                .iter()
                .all(|src| !src.contains("emit_packet_event!")),
            "tc-qos must not emit packet events"
        );
    }

    #[test]
    fn all_supported_reports_no_gap() {
        let report = all_supported();
        assert!(report.status.probed());
        assert!(report.missing_required.is_empty());
        assert_eq!(report.program_types.len(), 3);
        assert_eq!(report.load_mode, LOAD_MODE);
    }

    #[test]
    fn each_pair_is_probed_once() {
        let mut calls = 0usize;
        let report = evaluate(&mut |_| Ok(true), &mut |_, _| {
            calls += 1;
            Ok(true)
        });
        assert_eq!(
            calls,
            report.helpers.len(),
            "a repeated (type, helper) pair was probed twice"
        );
        // Cheap sanity bound: the pass must stay far below one syscall per
        // object per helper, which is what a naive loop would cost.
        let naive: usize = REQUIREMENTS.iter().map(|r| r.helpers().count()).sum();
        assert!(calls < naive, "deduplication did not reduce the syscalls");
    }

    #[test]
    fn a_missing_helper_names_object_type_and_helper() {
        let report = evaluate(&mut |_| Ok(true), &mut |ty, helper| {
            Ok(!(ty == ProbeType::Xdp && helper.name == "bpf_fib_lookup"))
        });
        let gaps: Vec<&MissingHelper> = report.gaps_for("xdp-firewall").collect();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].helper, "bpf_fib_lookup");
        assert_eq!(gaps[0].program_type, "xdp");
        assert_eq!(gaps[0].object, "xdp-firewall");
        assert!(gaps[0].to_string().contains("xdp-firewall needs"));
        // Only the object that calls it is blamed.
        assert!(report.gaps_for("tc-ids").next().is_none());
    }

    #[test]
    fn a_refused_type_probe_reports_not_probed_not_unsupported() {
        let report = evaluate(
            &mut |_| Err("Operation not permitted".into()),
            &mut |_, _| panic!("helper probe must not run once the type probe was refused"),
        );
        assert!(!report.status.probed());
        assert!(report.missing_required.is_empty());
        assert!(report.helpers.is_empty());
        assert!(report.summary().contains("not run"));
        assert!(report.summary().contains("Operation not permitted"));
    }

    #[test]
    fn a_refused_helper_probe_discards_partial_results() {
        // A pass that dies halfway must not publish the pairs it did manage:
        // a partial table reads as "these are the only helpers there are".
        let report = evaluate(&mut |_| Ok(true), &mut |_, helper| {
            if helper.name == "bpf_map_lookup_elem" {
                Ok(true)
            } else {
                Err("Operation not permitted".into())
            }
        });
        assert!(!report.status.probed());
        assert!(report.helpers.is_empty());
    }

    #[test]
    fn not_probed_never_blames_an_object() {
        let report = HelperReport::not_probed("no CAP_BPF");
        assert!(report.gaps_for("xdp-firewall").next().is_none());
        assert_eq!(report.load_mode, LOAD_MODE);
    }

    /// `bpf_*` names that are kfuncs, not helpers. They have no `bpf_func_id`
    /// and therefore no probe; the BTF check and the documented kernel floor
    /// cover them. Listed rather than pattern-matched so that a genuinely new
    /// helper cannot slip through as "probably a kfunc".
    const KFUNCS: &[&str] = &[
        "bpf_ct_change_timeout",
        "bpf_ct_opts_layout_is_stable",
        "bpf_ct_release",
        "bpf_dynptr_from_skb",
        "bpf_dynptr_from_xdp",
        "bpf_dynptr_size",
        "bpf_probe_read_user_dynptr",
        "bpf_skb_ct_lookup",
        "bpf_skb_get_xfrm_info",
        "bpf_skb_set_fou_encap",
        "bpf_skb_set_xfrm_info",
        "bpf_xdp_ct_lookup",
        "bpf_xdp_metadata_rx_hash",
        "bpf_xdp_metadata_rx_timestamp",
        "bpf_xdp_metadata_rx_vlan_tag",
    ];

    /// Pull the `bpf_*(` call names out of a source file, ignoring `//`
    /// comments - several programs document alternatives they do not call,
    /// and a documented `bpf_redirect_map` is not a dependency.
    fn calls_in(src: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        for line in src.lines() {
            let code = line.split_once("//").map_or(line, |(c, _)| c);
            let bytes = code.as_bytes();
            let mut i = 0;
            while let Some(rel) = code[i..].find("bpf_") {
                let start = i + rel;
                // Only a call, and only at a token boundary.
                let prev_ok = start == 0 || {
                    let p = bytes[start - 1];
                    !p.is_ascii_alphanumeric() && p != b'_'
                };
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if prev_ok && bytes.get(end) == Some(&b'(') {
                    out.insert(code[start..end].to_string());
                }
                i = end.max(start + 4);
            }
        }
        out
    }

    /// Helpers a source reaches without spelling `bpf_*(`: through the
    /// `ebpf_helpers` entry points, whose bodies call them, and through aya's
    /// map and context methods, which wrap them. Without this the source grep
    /// sees a program that emits events calling no helper at all.
    fn indirect_calls_in(src: &str) -> HashSet<String> {
        let code: String = src
            .lines()
            .map(|line| line.split_once("//").map_or(line, |(c, _)| c))
            .collect::<Vec<_>>()
            .join("\n");
        let mut out = HashSet::new();
        let mut add = |names: &[&str]| out.extend(names.iter().map(|n| (*n).to_string()));

        if code.contains("avail_data(") || code.contains("ringbuf_has_backpressure!") {
            add(&["bpf_ringbuf_query"]);
        }
        if code.contains(".tail_call(") {
            add(&["bpf_tail_call"]);
        }
        if code.contains(".redirect(") {
            add(&["bpf_redirect_map"]);
        }
        if code.contains("ctx.load(") {
            add(&["bpf_skb_load_bytes"]);
        }
        if code.contains("ctx.store(") {
            add(&["bpf_skb_store_bytes"]);
        }
        // `ebpf_helpers::xdp`: the whole frame length, and the pull of the
        // headers past the first buffer, which measures the frame first.
        if code.contains("frame_len(") || code.contains("pull_past_first_buffer(") {
            add(&["bpf_xdp_get_buff_len"]);
        }
        // `ebpf_helpers::reject`: the per-source refusal throttle reads the
        // clock to refill its bucket, the host-wide one to move its window.
        if code.contains("reject_allowed(") || code.contains("reject_global_allowed(") {
            add(&["bpf_ktime_get_boot_ns"]);
        }

        // `emit_packet_event!` has three arms: the bare one stamps time and
        // CPU, `; tc ctx` adds the socket cookie and the task's cgroup, and
        // `; tc ctx, cgroup id` takes the cgroup from the caller instead.
        let mut rest = code.as_str();
        while let Some(at) = rest.find("emit_packet_event!(") {
            let tail = &rest[at..];
            let end = tail.find(");").unwrap_or(tail.len());
            let args = &tail[..end];
            add(&[
                "bpf_ringbuf_query",
                "bpf_ktime_get_boot_ns",
                "bpf_get_smp_processor_id",
            ]);
            if args.contains("; tc") {
                add(&["bpf_get_socket_cookie"]);
                if !args.contains(", cgroup ") {
                    add(&["bpf_get_current_cgroup_id"]);
                }
            }
            rest = &tail[end..];
        }
        out
    }

    fn program_sources(object: &str) -> Vec<String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ebpf-programs")
            .join(object)
            .join("src");
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "rs")
                && let Ok(src) = std::fs::read_to_string(&path)
            {
                out.push(src);
            }
        }
        out
    }

    #[test]
    fn requirements_match_sources() {
        let universe: HashSet<&str> = HELPER_UNIVERSE.iter().map(|h| h.name).collect();
        let kfuncs: HashSet<&str> = KFUNCS.iter().copied().collect();

        for req in REQUIREMENTS {
            let sources = program_sources(req.object);
            assert!(
                !sources.is_empty(),
                "no sources found for {} - the requirement table names an object that does not \
                 exist, or the crate layout moved",
                req.object
            );

            // An object holding several programs (an XDP program and a
            // classifier) has one entry per program type; its sources are
            // shared, so they are checked against the entries together.
            let siblings = || REQUIREMENTS.iter().filter(|r| r.object == req.object);
            let declared: HashSet<&str> = siblings()
                .flat_map(|r| r.helpers().map(|h| h.name))
                .collect();
            let mut called = HashSet::new();
            for src in &sources {
                called.extend(calls_in(src));
                called.extend(indirect_calls_in(src));
            }

            let emits = sources.iter().any(|src| src.contains("RingBuf"));
            assert_eq!(
                siblings().any(|r| r.uses_ringbuf),
                emits,
                "{} ring-buffer flag disagrees with its sources",
                req.object
            );

            for name in &called {
                let name = name.as_str();
                if kfuncs.contains(name) {
                    continue;
                }
                assert!(
                    universe.contains(name),
                    "{} calls {name}, which is neither a known helper nor a listed kfunc - \
                     classify it in HELPER_UNIVERSE or KFUNCS",
                    req.object
                );
                assert!(
                    declared.contains(name),
                    "{} calls {name} but its requirement entry does not list it",
                    req.object
                );
            }

            // The other direction: a helper listed and never called makes the
            // probe fail an object on a kernel that would have loaded it.
            for helper in req.own {
                assert!(
                    called.contains(helper.name),
                    "{} lists {} but none of its sources reaches it",
                    req.object,
                    helper.name
                );
            }
        }
    }

    #[test]
    fn call_extraction_ignores_comments_and_partial_words() {
        let src = "\
// documented alternative: bpf_redirect_map(&MAP, 0, 0)
let t = bpf_ktime_get_boot_ns();
let s = my_bpf_loop(x); // not a helper call
";
        let calls = calls_in(src);
        assert!(calls.contains("bpf_ktime_get_boot_ns"));
        assert!(!calls.contains("bpf_redirect_map"));
        assert!(!calls.contains("bpf_loop"));
    }

    #[test]
    fn indirect_extraction_follows_the_event_macro_arms() {
        let bare = indirect_calls_in("emit_packet_event!(EV, M, D, a, b, c, d, e, f, g, h, i, j);");
        assert!(bare.contains("bpf_ktime_get_boot_ns"));
        assert!(bare.contains("bpf_ringbuf_query"));
        assert!(!bare.contains("bpf_get_socket_cookie"));

        let tc = indirect_calls_in("emit_packet_event!(EV, M, D,\n a, b; tc ctx);");
        assert!(tc.contains("bpf_get_socket_cookie"));
        assert!(tc.contains("bpf_get_current_cgroup_id"));

        let given = indirect_calls_in("emit_packet_event!(EV, M, D, a; tc ctx, cgroup id);");
        assert!(given.contains("bpf_get_socket_cookie"));
        assert!(!given.contains("bpf_get_current_cgroup_id"));

        let commented = indirect_calls_in("// ctx.store(0, &x, 0)\nlet y = 1;");
        assert!(commented.is_empty());
    }

    #[test]
    fn summary_counts_supported_pairs() {
        let report = all_supported();
        let s = report.summary();
        assert!(s.contains(LOAD_MODE));
        assert!(s.contains("0 required helper(s) missing"));
    }

    #[test]
    fn the_reason_carries_the_errno_not_just_the_syscall_name() {
        // aya's syscall error displays only the call name and hides the errno
        // in its source. "`bpf_prog_load` failed" cannot be acted on;
        // "... : operation not permitted" is the whole diagnosis.
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl fmt::Display for Outer {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "`bpf_prog_load` failed")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let err = Outer(std::io::Error::from_raw_os_error(libc::EPERM));
        let rendered = with_sources(&err);
        assert!(rendered.starts_with("`bpf_prog_load` failed"));
        assert!(rendered.contains("Operation not permitted"));
    }
}
