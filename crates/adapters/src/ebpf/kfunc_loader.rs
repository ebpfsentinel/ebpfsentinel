#![allow(unsafe_code)] // Raw bpf() syscalls for kfunc-aware program loading.

//! kfunc-aware eBPF program loader (kernel 5.18+ for module kfuncs).
//!
//! A kfunc call is a `BPF_PSEUDO_KFUNC_CALL` instruction whose `imm` must hold
//! the kfunc's kernel BTF id and whose `off` indexes a program-load `fd_array`
//! of module BTF fds. `aya-obj` 0.6 resolves typed ksyms against vmlinux and
//! always writes `off = 0`, so a module kfunc such as the conntrack family is
//! out of its reach by design. It does not reach our vmlinux kfuncs either:
//! it resolves only externs declared in a `.ksyms` BTF section, and the BTF
//! `bpf-linker` emits for an `extern "C"` item carries none, so its relocation
//! pass stops on the first call site with `ExternNotFound`. That is asserted
//! against the built objects by `tests/kfunc_upstream_resolution.rs`, which
//! fails the day upstream starts answering, and until then every kfunc,
//! vmlinux or module, is resolved by [`super::kfunc::KfuncResolver`] and
//! relocated here. The token path needs this loader regardless, the same way
//! [`super::bpf_token`] adds what aya lacks via raw syscalls.
//! `CONTRIBUTING.md` records the full upstream surface this loader depends on
//! and what a future aya bump costs.
//!
//! The loader is deliberately surgical so the rest of the agent is untouched:
//!
//! 1. [`prepatch_kfunc_calls`] rewrites every kfunc call site in the raw ELF
//!    to `src_reg = BPF_PSEUDO_KFUNC_CALL` and stashes a sentinel name-index in
//!    `imm`, so the later relocation pass cannot mistake a kfunc call for a
//!    BPF-to-BPF call to an unknown function.
//! 2. [`load_object_token`] parses the prepatched ELF with `aya_obj`, loads the
//!    program BTF, creates every map itself through the token, then hands the
//!    map fds to [`load_kfunc_programs`], which relocates the programs against
//!    those exact kernel maps, rewrites each sentinel back to its real
//!    `(btf_id, fd_array index)`, and issues a raw `BPF_PROG_LOAD` with the
//!    module BTF `fd_array`.
//! 3. Each created map fd is wrapped back into the matching `aya::maps::Map`
//!    variant (`wrap_map_data`) and handed to [`super::map_store::TokenMaps`],
//!    so every existing map manager and event reader keeps working against
//!    aya's typed wrappers without knowing who created the map.
//!
//! Maps are keyed by full ELF name, never by kernel name: the kernel truncates
//! map names to 15 bytes, which collides distinct maps like
//! `FIREWALL_RULE_COUNT` and `FIREWALL_RULE_COUNT_V6`.
//!
//! aya loads nothing here - not the maps, not the programs. The caller attaches
//! the returned program fds directly (see the raw-attach helpers).

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::hash::BuildHasher;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};

use aya::maps::{Map as AyaMap, MapData};
use aya_obj::generated::{bpf_attach_type, bpf_prog_type};
use aya_obj::{Object, ProgramSection};
use domain::prog_measure::LoadReport;
use object::{Object as _, ObjectSection, ObjectSymbol, RelocationTarget};

use super::kfunc::{KfuncError, KfuncResolver, KfuncTarget};

pub mod signed;

/// `bpf(2)` commands. Numbers from `enum bpf_cmd`.
const BPF_PROG_LOAD: u32 = 5;
const BPF_BTF_LOAD: u32 = 18;

/// Program loads the kernel verifier has refused, for the life of the process.
///
/// A rejection is counted where the verifier actually spoke: a load that failed
/// with an empty log failed for a reason of its own (no permission, a kernel
/// that does not know the program type) and is not the verifier saying no.
static VERIFIER_REJECTIONS: AtomicU64 = AtomicU64::new(0);

/// How many program loads the verifier has refused since the agent started.
///
/// Zero is a measurement here, which is the whole point of counting it: a
/// build that never looked reports nothing at all rather than a zero that
/// reads as a clean verifier.
#[must_use]
pub fn verifier_rejections() -> u64 {
    VERIFIER_REJECTIONS.load(Ordering::Relaxed)
}

/// The process-global BPF token fd (set by the agent after `BPF_TOKEN_CREATE`),
/// or `None` when loading via capabilities - so every raw BTF/program load this
/// module issues is token-authorized.
fn global_token_fd() -> Option<i32> {
    super::bpf_token::global_token_fd()
}

/// `BPF_PSEUDO_KFUNC_CALL` source-register marker on a call instruction.
const BPF_PSEUDO_KFUNC_CALL: u8 = 2;
/// `BPF_JMP | BPF_CALL` opcode.
const INSN_CALL: u8 = 0x85;

/// `enum bpf_prog_type` values we emit. Taken from the kernel bindings rather
/// than written out, because a wrong number here is not a compile error and
/// not a load error either: the kernel loads the program as whatever type the
/// number names and then refuses a helper the real type is allowed, which
/// reads like a kernel that lacks the feature. `BPF_PROG_TYPE_SOCK_OPS` was
/// written as 15 (`BPF_PROG_TYPE_CGROUP_DEVICE`) and cost the socket-to-flow
/// join exactly that way.
const BPF_PROG_TYPE_KPROBE: u32 = bpf_prog_type::BPF_PROG_TYPE_KPROBE as u32;
const BPF_PROG_TYPE_SCHED_CLS: u32 = bpf_prog_type::BPF_PROG_TYPE_SCHED_CLS as u32;
const BPF_PROG_TYPE_XDP: u32 = bpf_prog_type::BPF_PROG_TYPE_XDP as u32;
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = bpf_prog_type::BPF_PROG_TYPE_CGROUP_SOCK as u32;
const BPF_PROG_TYPE_SOCK_OPS: u32 = bpf_prog_type::BPF_PROG_TYPE_SOCK_OPS as u32;
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = bpf_prog_type::BPF_PROG_TYPE_RAW_TRACEPOINT as u32;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = bpf_prog_type::BPF_PROG_TYPE_CGROUP_SOCK_ADDR as u32;
const BPF_PROG_TYPE_CGROUP_SKB: u32 = bpf_prog_type::BPF_PROG_TYPE_CGROUP_SKB as u32;
const BPF_PROG_TYPE_LSM: u32 = bpf_prog_type::BPF_PROG_TYPE_LSM as u32;

/// `BPF_LSM_MAC`, the attach type an LSM program is loaded with. The kernel
/// takes the hook from `attach_btf_id` rather than from this number, which
/// only says that the program is an LSM one.
const BPF_LSM_MAC: u32 = bpf_attach_type::BPF_LSM_MAC as u32;

/// The prefix the kernel gives the function behind each LSM hook, which is
/// the function `attach_btf_id` names: `bpf_lsm_socket_connect` for the
/// `socket_connect` hook.
const BPF_LSM_FUNC_PREFIX: &str = "bpf_lsm_";

/// `BPF_TRACE_UPROBE_MULTI` (`enum bpf_attach_type`). A KPROBE-type program
/// must be loaded with this `expected_attach_type` to be attachable via a
/// `uprobe_multi` `BPF_LINK_CREATE` - the token-friendly uprobe attach path.
const BPF_TRACE_UPROBE_MULTI: u32 = 48;

/// `BPF_TRACE_KPROBE_MULTI` (`enum bpf_attach_type`). The kernel refuses a
/// `kprobe_multi` link whose program was not loaded with this
/// `expected_attach_type`, so a `#[kprobe]` section cannot share the uprobe
/// arm above even though both load as `BPF_PROG_TYPE_KPROBE`.
const BPF_TRACE_KPROBE_MULTI: u32 = 42;

/// `BPF_F_*` prog-load flags.
const BPF_F_SLEEPABLE: u32 = 1 << 4;
const BPF_F_XDP_HAS_FRAGS: u32 = 1 << 5;
/// Bind the program to one netdev at load so the verifier resolves
/// `bpf_xdp_metadata_rx_*` against that device's `xdp_metadata_ops` (no HW
/// offload - the program still runs on the CPU). Kernel 6.3+.
const BPF_F_XDP_DEV_BOUND_ONLY: u32 = 1 << 6;

/// `BPF_ALU64 | BPF_MOV | BPF_K` - `dst = imm`. Used to neutralize a
/// device-bound metadata kfunc call into `r0 = imm` when the program is not
/// loaded device-bound.
const BPF_MOV64_IMM: u8 = 0xb7;
/// `-EOPNOTSUPP` written into `r0` when neutralizing a metadata kfunc, so the
/// program's wrapper sees a non-zero return and falls back (mirrors a driver
/// without `xdp_metadata_ops` answering the real kfunc).
const NEG_EOPNOTSUPP: i32 = -95;

/// Device-bound-only XDP receive-metadata kfuncs. The verifier rejects these
/// unless the program is loaded device-bound, so an object calling any of them
/// is loaded with `prog_ifindex` set, or with the calls neutralized.
const DEV_BOUND_METADATA_KFUNCS: &[&str] = &[
    "bpf_xdp_metadata_rx_hash",
    "bpf_xdp_metadata_rx_timestamp",
    "bpf_xdp_metadata_rx_vlan_tag",
];

/// Whether `name` is a device-bound-only XDP receive-metadata kfunc.
fn is_dev_bound_metadata_kfunc(name: &str) -> bool {
    DEV_BOUND_METADATA_KFUNCS.contains(&name)
}

/// Kfuncs a program is built to do without. A call to one the running kernel
/// does not declare, or that the verifier refuses in the program's context, is
/// rewritten to `r0 = -EOPNOTSUPP` and the program loaded again: the program
/// reads the non-zero return as "not here" and takes the path it had before
/// the kfunc existed. Every other kfunc stays a hard requirement.
///
/// The three tunnel kfuncs are registered by `xfrm_interface` and `fou`, two
/// modules a stock image loads only when a tunnel of that kind is made. The
/// translation itself needs neither: without them a rule naming an `xfrmi`
/// device or a FOU header is the one thing that takes no effect, which the
/// agent says at start-up, rather than every NAT rule going with them.
pub const OPTIONAL_KFUNCS: &[&str] = &[
    "bpf_probe_read_user_dynptr",
    "bpf_skb_get_xfrm_info",
    "bpf_skb_set_xfrm_info",
    "bpf_skb_set_fou_encap",
];

/// Whether `name` is one of [`OPTIONAL_KFUNCS`].
fn is_optional_kfunc(name: &str) -> bool {
    OPTIONAL_KFUNCS.contains(&name)
}

/// How the XDP programs of an object load, decided once per load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct XdpLoadMode {
    /// Loaded bound to a netdev, so the receive-metadata kfuncs resolve.
    dev_bound: bool,
    /// The host's verifier accepts `bpf_xdp_pull_data` in an XDP program
    /// declaring multi-buffer frames (see [`super::xdp_pull_probe`]).
    multi_buffer: bool,
}

impl XdpLoadMode {
    /// The mode on this host: bound or not, and multi-buffer where the
    /// pull's probe loaded.
    fn on_this_host(dev_bound: bool) -> Self {
        Self {
            dev_bound,
            multi_buffer: super::xdp_pull_probe::usable(),
        }
    }

    /// Whether a call to `name` is replaced by `r0 = -EOPNOTSUPP` rather than
    /// relocated: a receive-metadata kfunc off a bound device, and the pull
    /// where the host refused it. The program's wrapper reads the non-zero
    /// return as "not available here" and goes on as it did without it.
    fn neutralizes(self, name: &str) -> bool {
        (!self.dev_bound && is_dev_bound_metadata_kfunc(name))
            || (!self.multi_buffer && name == super::xdp_pull_probe::XDP_PULL_KFUNC)
    }

    /// The flags an XDP program loads with. Where the pull is refused the
    /// multi-buffer declaration goes with it, from every XDP program alike:
    /// the kernel refuses a tail call between programs that disagree on it,
    /// and a program declaring it on a host where it cannot pull would see
    /// frames it cannot parse.
    fn prog_flags(self, prog_type: u32, flags: u32) -> u32 {
        if prog_type == BPF_PROG_TYPE_XDP && !self.multi_buffer {
            flags & !BPF_F_XDP_HAS_FRAGS
        } else {
            flags
        }
    }
}

/// Errors surfaced while loading a kfunc-using program.
#[derive(Debug, thiserror::Error)]
pub enum KfuncLoaderError {
    #[error("parse ELF: {0}")]
    ParseElf(String),

    #[error("parse object: {0}")]
    ParseObject(String),

    #[error("sanitize BTF: {0}")]
    SanitizeBtf(String),

    #[error("relocate: {0}")]
    Relocate(String),

    #[error("kfunc resolve: {0}")]
    Resolve(#[from] KfuncError),

    #[error(
        "{programs} call{s} {kfuncs}, registered by kernel module{ms} {names}, which {verb} \
         not loaded on this host (absent from /sys/kernel/btf): load {it} with `modprobe {args}` \
         or list {it} in /etc/modules-load.d, then restart the agent",
        programs = callers(programs),
        s = if programs.len() == 1 { "s" } else { "" },
        kfuncs = quoted_list(kfuncs),
        ms = if modules.len() == 1 { "" } else { "s" },
        names = quoted_list(modules),
        verb = if modules.len() == 1 { "is" } else { "are" },
        it = if modules.len() == 1 { "it" } else { "them" },
        args = modules.join(" "),
    )]
    ModuleNotLoaded {
        modules: Vec<String>,
        programs: Vec<String>,
        kfuncs: Vec<String>,
    },

    #[error("map `{0}` referenced by program but not hosted by aya")]
    MapNotHosted(String),

    #[error("BPF_BTF_LOAD failed: {0}")]
    BtfLoad(String),

    #[error("program `{name}` has an unsupported section kind for kfunc loading")]
    UnsupportedSection { name: String },

    #[error("program `{name}` not found among parsed functions")]
    MissingFunction { name: String },

    #[error("LSM program `{name}` names no hook in its section")]
    MissingLsmHook { name: String },

    #[error(
        "BPF_PROG_LOAD `{name}` (prog_type {prog_type}, expected_attach_type \
         {expected_attach_type}) failed (errno {errno}); verifier log:\n{log}"
    )]
    ProgLoad {
        name: String,
        prog_type: u32,
        expected_attach_type: u32,
        errno: i32,
        log: String,
    },

    #[error("BPF_MAP_CREATE `{name}` failed (errno {errno})")]
    MapCreate { name: String, errno: i32 },

    #[error("pin map at `{path}` failed (errno {errno})")]
    Pin { path: String, errno: i32 },

    #[error("wrap map fd into typed map: {0}")]
    MapWrap(String),

    #[error("refused at start-up: {0}")]
    RefusedAtStartup(String),

    #[error(
        "BPF_PROG_LOAD `{name}` refused by the warden's guard on program loads: the program \
         has no loader signed at build for this object, and through the token only a load \
         signed against the warden's keyring passes"
    )]
    RefusedByLoadGuard { name: String },

    #[error(
        "the object holds programs that read the kernel, which the agent loads only at \
         start-up, before it reads input: restart the agent"
    )]
    NotPreloaded,
}

/// A kfunc call site in the raw object: the section it lives in, the byte
/// offset of the call instruction within that section, and the kfunc name.
#[derive(Debug, Clone)]
pub struct KfuncSite {
    section_index: usize,
    offset: u64,
    name: String,
}

/// A program loaded by this loader. The caller owns `fd` and is responsible
/// for attaching it (XDP / TC / uprobe) since aya never loaded it.
#[derive(Debug)]
pub struct KfuncLoadedProgram {
    /// Program name as keyed in the object (e.g. `xdp_firewall`).
    pub name: String,
    /// Loaded program fd. Dropping it unloads the program.
    pub fd: OwnedFd,
    /// `enum bpf_prog_type` of the loaded program.
    pub prog_type: u32,
}

/// A program the caller declared optional that the kernel refused.
///
/// The object still loads: a hook the kernel will not take is a capability
/// the host does not have, and a caller that named it optional has somewhere
/// to put that sentence. Everything else in the object is loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedProgram {
    /// Program name as keyed in the object.
    pub name: String,
    /// The load error, in one sentence, for the operator who asks why.
    pub reason: String,
}

/// A program loaded with its calls to optional kfuncs neutralized, because
/// the kernel does not declare them or refused the program while it called
/// them. The program runs, on its fallback path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradedProgram {
    /// Program name as keyed in the object.
    pub name: String,
    /// The optional kfuncs whose calls were neutralized, in first-seen order.
    pub kfuncs: Vec<String>,
    /// Whether the kernel BTF declares them: `false` when the calls were
    /// neutralized before any load because a name did not resolve, `true`
    /// when the kernel refused the program while it called them.
    pub declared: bool,
    /// Why, in one sentence: the kernel's refusal, or that its BTF does not
    /// declare the kfunc.
    pub reason: String,
}

/// What an object's programs came to: the ones the kernel took, the optional
/// ones it refused, and the ones it took only without their optional kfuncs.
#[derive(Debug, Default)]
pub struct LoadedPrograms {
    /// Loaded programs, in object order.
    pub programs: Vec<KfuncLoadedProgram>,
    /// Optional programs the kernel refused, in object order.
    pub refused: Vec<RefusedProgram>,
    /// Loaded programs whose optional kfunc calls were neutralized, in object
    /// order. Each also appears in `programs`.
    pub degraded: Vec<DegradedProgram>,
}

/// Find every kfunc call site: relocations targeting an undefined (extern)
/// symbol. Order is deterministic (section then relocation order) so the
/// name-index sentinel assigned here matches [`load_kfunc_programs`].
pub fn find_kfunc_sites(elf: &[u8]) -> Result<Vec<KfuncSite>, KfuncLoaderError> {
    let file = object::File::parse(elf).map_err(|e| KfuncLoaderError::ParseElf(e.to_string()))?;
    let mut sites = Vec::new();
    for section in file.sections() {
        let section_index = section.index().0;
        for (offset, rel) in section.relocations() {
            let RelocationTarget::Symbol(sym_idx) = rel.target() else {
                continue;
            };
            let Ok(sym) = file.symbol_by_index(sym_idx) else {
                continue;
            };
            if !sym.is_undefined() {
                continue;
            }
            if let Ok(name) = sym.name()
                && !name.is_empty()
            {
                sites.push(KfuncSite {
                    section_index,
                    offset,
                    name: name.to_owned(),
                });
            }
        }
    }
    Ok(sites)
}

/// `a`, `a` and `b`, or `a`, `b` and `c`, each in backticks.
fn quoted_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|i| format!("`{i}`")).collect();
    match quoted.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// The programs a refusal names, or the object's when no symbol says which.
fn callers(programs: &[String]) -> String {
    if programs.is_empty() {
        "programs in this object".to_string()
    } else {
        quoted_list(programs)
    }
}

/// Every function symbol of the object, by the section it lives in: the
/// program names a refusal can quote for a call site.
fn programs_by_section(elf: &[u8]) -> Result<HashMap<usize, Vec<String>>, KfuncLoaderError> {
    let file = object::File::parse(elf).map_err(|e| KfuncLoaderError::ParseElf(e.to_string()))?;
    let mut out: HashMap<usize, Vec<String>> = HashMap::new();
    for sym in file.symbols() {
        if sym.kind() != object::SymbolKind::Text || !sym.is_global() {
            continue;
        }
        let (Some(section), Ok(name)) = (sym.section_index(), sym.name()) else {
            continue;
        };
        // Shared subprograms live in `.text` and are no program of their own.
        if file
            .section_by_index(section)
            .is_ok_and(|s| s.name() == Ok(".text"))
        {
            continue;
        }
        if !name.is_empty() {
            out.entry(section.0).or_default().push(name.to_owned());
        }
    }
    Ok(out)
}

/// The refusal naming every module whose kfuncs this object calls and the
/// resolver cannot find, with those kfuncs and the programs calling them, or
/// `None` when every module kfunc resolves.
///
/// Asked before any program is loaded, so a host missing a module learns which
/// one and for which program rather than reading a kernel error that names
/// neither, and learns every missing module at once rather than one restart
/// at a time. A call made from a shared subprogram is attributed to every
/// program of the object, since any of them may reach it.
fn missing_module(
    sites: &[KfuncSite],
    resolves: &dyn Fn(&str) -> bool,
    programs: &HashMap<usize, Vec<String>>,
) -> Option<KfuncLoaderError> {
    let mut every_program: Vec<&String> = programs.values().flatten().collect();
    every_program.sort();
    every_program.dedup();
    let mut modules: Vec<String> = Vec::new();
    let mut kfuncs: Vec<String> = Vec::new();
    let mut callers: Vec<String> = Vec::new();
    for site in sites {
        let Some(module) = super::kfunc::owning_module(&site.name) else {
            continue;
        };
        // A program does without an optional kfunc, so its module missing
        // degrades the program rather than refusing the object.
        if is_optional_kfunc(&site.name) || resolves(&site.name) {
            continue;
        }
        push_unique(&mut modules, module);
        push_unique(&mut kfuncs, &site.name);
        let calling: Vec<&String> = match programs.get(&site.section_index) {
            Some(names) => names.iter().collect(),
            None => every_program.clone(),
        };
        for program in calling {
            push_unique(&mut callers, program);
        }
    }
    if modules.is_empty() {
        return None;
    }
    Some(KfuncLoaderError::ModuleNotLoaded {
        modules,
        programs: callers,
        kfuncs,
    })
}

/// Refuse the object before anything loads when a module it needs is absent.
fn refuse_missing_modules(
    elf: &[u8],
    sites: &[KfuncSite],
    resolver: &KfuncResolver,
) -> Result<(), KfuncLoaderError> {
    let programs = programs_by_section(elf)?;
    missing_module(sites, &|name| resolver.resolve(name).is_ok(), &programs).map_or(Ok(()), Err)
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|i| i == item) {
        list.push(item.to_owned());
    }
}

/// Distinct kfunc names the object calls, in first-seen order. Every one of
/// them is resolved by [`KfuncResolver`] and relocated by this loader, vmlinux
/// and module alike: `aya-obj` finds no extern to resolve in an object
/// `bpf-linker` produced, because that BTF carries no `.ksyms` section.
pub fn called_kfuncs(elf: &[u8]) -> Result<Vec<String>, KfuncLoaderError> {
    Ok(unique_names(&find_kfunc_sites(elf)?))
}

/// Distinct kfunc names in first-seen order. The index of a name here is the
/// sentinel written into `insn.imm` by [`prepatch_kfunc_calls`].
fn unique_names(sites: &[KfuncSite]) -> Vec<String> {
    let mut names = Vec::new();
    for s in sites {
        if !names.contains(&s.name) {
            names.push(s.name.clone());
        }
    }
    names
}

/// Whether the object calls any device-bound-only XDP metadata kfunc, which
/// is loaded device-bound first and neutralized when the device refuses.
pub fn uses_dev_bound_metadata_kfuncs(elf: &[u8]) -> bool {
    find_kfunc_sites(elf)
        .is_ok_and(|sites| sites.iter().any(|s| is_dev_bound_metadata_kfunc(&s.name)))
}

/// Rewrite every kfunc call site in `elf`, deriving each instruction's `imm`
/// (and `off`) from `imm_for`. Sets `src_reg = BPF_PSEUDO_KFUNC_CALL` so aya's
/// `relocate_calls` skips the site. Returns the modified ELF; an object that
/// calls no kfuncs is returned unchanged.
fn patch_sites(
    elf: &[u8],
    mut imm_for: impl FnMut(&str) -> Result<(i32, i16), KfuncLoaderError>,
) -> Result<Vec<u8>, KfuncLoaderError> {
    let sites = find_kfunc_sites(elf)?;
    if sites.is_empty() {
        return Ok(elf.to_vec());
    }

    // Map section index -> file offset of the section's bytes.
    let file = object::File::parse(elf).map_err(|e| KfuncLoaderError::ParseElf(e.to_string()))?;
    let mut section_file_off: HashMap<usize, u64> = HashMap::new();
    for section in file.sections() {
        if let Some((off, _size)) = section.file_range() {
            section_file_off.insert(section.index().0, off);
        }
    }

    let mut out = elf.to_vec();
    for site in &sites {
        let Some(&sec_off) = section_file_off.get(&site.section_index) else {
            return Err(KfuncLoaderError::ParseElf(format!(
                "kfunc site in section {} has no file range",
                site.section_index
            )));
        };
        let insn_off = (sec_off + site.offset) as usize;
        if insn_off + 8 > out.len() {
            return Err(KfuncLoaderError::ParseElf(
                "kfunc call instruction out of bounds".to_owned(),
            ));
        }
        let (imm, off) = imm_for(&site.name)?;
        // bpf_insn byte 1 = (src_reg << 4) | dst_reg: set src_reg nibble.
        out[insn_off + 1] = (out[insn_off + 1] & 0x0f) | (BPF_PSEUDO_KFUNC_CALL << 4);
        // bpf_insn off (bytes 2..4) and imm (bytes 4..8).
        out[insn_off + 2..insn_off + 4].copy_from_slice(&off.to_le_bytes());
        out[insn_off + 4..insn_off + 8].copy_from_slice(&imm.to_le_bytes());
    }
    Ok(out)
}

/// Rewrite every kfunc call in `elf` to a sentinel name-index (in `imm`) so
/// `aya-obj`'s call relocation skips these calls, while
/// [`load_kfunc_programs`] later rewrites each sentinel to its real
/// `(btf_id, fd_array index)`.
pub fn prepatch_kfunc_calls(elf: &[u8]) -> Result<Vec<u8>, KfuncLoaderError> {
    let names = called_kfuncs(elf)?;
    patch_sites(elf, |name| {
        let idx = names
            .iter()
            .position(|n| n == name)
            .expect("site name is in names");
        Ok((i32::try_from(idx).expect("site index fits i32"), 0))
    })
}

/// `BPF_LDX | BPF_MEM | BPF_DW`: an eight-byte load at `src + off`.
const BPF_LDX_MEM_DW: u8 = 0x79;

/// Write kernel struct member offsets over the sentinels a program built
/// without CO-RE carries in their place.
///
/// Every eight-byte load in an executable section whose offset is the first
/// value of a pair gets the second instead. A program reading a trusted
/// kernel pointer field directly, for a kfunc that takes only a pointer the
/// verifier vouches for, cannot read the offset from a map at run time: the
/// verifier types the loaded pointer from the instruction itself. A sentinel
/// no pair names is left in place, and the verifier refuses the load as a
/// read past the end of the struct, which is how a kernel whose BTF did not
/// give the offset ends up on the program's fallback.
///
/// # Errors
///
/// Returns an error when `elf` does not parse.
pub fn patch_field_offsets(elf: &[u8], pairs: &[(i16, i16)]) -> Result<Vec<u8>, KfuncLoaderError> {
    let file =
        object::File::parse(elf).map_err(|e| KfuncLoaderError::ParseObject(e.to_string()))?;
    let mut out = elf.to_vec();
    for section in file.sections() {
        if section.kind() != object::SectionKind::Text {
            continue;
        }
        let Some((start, size)) = section.file_range() else {
            continue;
        };
        let (Ok(start), Ok(size)) = (usize::try_from(start), usize::try_from(size)) else {
            continue;
        };
        let Some(code) = out.get_mut(start..start.saturating_add(size)) else {
            continue;
        };
        for insn in code.as_chunks_mut::<8>().0 {
            if insn[0] != BPF_LDX_MEM_DW {
                continue;
            }
            let off = i16::from_le_bytes([insn[2], insn[3]]);
            if let Some(&(_, value)) = pairs.iter().find(|(sentinel, _)| *sentinel == off) {
                insn[2..4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
    super::load_measure::derived(elf, &out);
    Ok(out)
}

/// One program as the load loop needs it.
struct ProgramMeta {
    name: String,
    key: (usize, u64),
    prog_type: u32,
    expected_attach_type: u32,
    prog_flags: u32,
    /// The kernel function the program attaches to, for a program whose hook
    /// is fixed at load rather than at attach. Zero for every other kind.
    attach_btf_id: u32,
}

/// The module-BTF `fd_array` plus the bookkeeping to address it: a slot index
/// per owning module, and the owned fds that must outlive `BPF_PROG_LOAD`.
struct FdArray {
    /// `fd_array` passed to the kernel (index 0 reserved for vmlinux).
    fds: Vec<i32>,
    /// module name -> `fd_array` slot index.
    module_slot: HashMap<String, i16>,
    /// Owned module BTF fds kept alive through the load. Pre-passed fds (token
    /// mode) are owned elsewhere and are intentionally absent here.
    _owned: Vec<OwnedFd>,
}

/// The load attributes of every program in `obj`, with the BTF id an LSM
/// program attaches to resolved against the running kernel.
fn program_meta(
    elf: &[u8],
    obj: &Object,
    resolver: &KfuncResolver,
) -> Result<Vec<ProgramMeta>, KfuncLoaderError> {
    let hooks = lsm_hooks(elf)?;
    let mut program_meta: Vec<ProgramMeta> = Vec::with_capacity(obj.programs.len());
    for (name, p) in &obj.programs {
        let (prog_type, expected_attach_type, prog_flags) = prog_attrs(&p.section);
        let attach_btf_id = if prog_type == BPF_PROG_TYPE_LSM {
            let hook = hooks
                .get(&p.section_index)
                .ok_or_else(|| KfuncLoaderError::MissingLsmHook { name: name.clone() })?;
            lsm_attach_btf_id(resolver, hook)?
        } else {
            0
        };
        program_meta.push(ProgramMeta {
            name: name.clone(),
            key: p.function_key(),
            prog_type,
            expected_attach_type,
            prog_flags,
            attach_btf_id,
        });
    }
    Ok(program_meta)
}

/// Load every program in a kfunc-using object against the maps aya `hosted`
/// when it loaded the same prepatched `elf`, keyed by full ELF name. The loaded
/// programs share the exact kernel map objects the managers and event readers
/// write to (the caller keeps the `hosted` fds it owns).
///
/// When `dev_bound_ifindex` is `Some`, XDP programs are loaded device-bound to
/// that netdev (`prog_ifindex` + `BPF_F_XDP_DEV_BOUND_ONLY`) so the verifier
/// resolves `bpf_xdp_metadata_rx_*` against the device's `xdp_metadata_ops`.
/// When `None`, those metadata kfunc calls are neutralized to `r0 = -EOPNOTSUPP`
/// so the object loads on any NIC and the program's wrapper falls back.
// One pass per program: relocate, try the signed loader, fall back to the raw
// load. Splitting it would hand a dozen borrowed locals between functions.
#[allow(clippy::too_many_lines)]
pub fn load_kfunc_programs<S: BuildHasher>(
    elf: &[u8],
    resolver: &KfuncResolver,
    hosted: &HashMap<String, OwnedFd, S>,
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<LoadedPrograms, KfuncLoaderError> {
    let sites = find_kfunc_sites(elf)?;
    refuse_missing_modules(elf, &sites, resolver)?;
    let names = unique_names(&sites);

    let obj = relocated_object(elf, hosted)?;

    // The program BTF is shared by every program in the object.
    let btf_bytes = obj.btf.as_ref().map(aya_obj::btf::Btf::to_bytes);
    let prog_btf_fd = match btf_bytes {
        Some(ref b) if !b.is_empty() => Some(load_btf(b)?),
        _ => None,
    };

    let mode = XdpLoadMode::on_this_host(dev_bound_ifindex.is_some());
    let (targets, undeclared) = resolve_targets(resolver, &names, mode)?;
    let fd_array = build_fd_array(resolver, &targets)?;

    let program_meta = program_meta(elf, &obj, resolver)?;
    let signed = signed::for_object(elf, hosted);
    let identity = super::load_measure::identity_of(elf);

    let mut loaded = LoadedPrograms::default();
    for ProgramMeta {
        name,
        key,
        prog_type,
        expected_attach_type: eat,
        prog_flags: flags,
        attach_btf_id,
    } in program_meta
    {
        if prog_type == 0 {
            return Err(KfuncLoaderError::UnsupportedSection { name });
        }
        let func = obj
            .functions
            .get(&key)
            .ok_or_else(|| KfuncLoaderError::MissingFunction { name: name.clone() })?;
        let fi_bytes = func.func_info.func_info_bytes();
        let fi_rec = u32::try_from(func.func_info_rec_size).unwrap_or(0);
        let li_rec = u32::try_from(func.line_info_rec_size).unwrap_or(0);
        let li_bytes = sanitize_line_info(&func.line_info.line_info_bytes(), li_rec);

        let optional_calls = optional_kfunc_calls(&func.instructions, &names);
        let neutral: Vec<String> = optional_calls
            .iter()
            .filter(|k| undeclared.contains(k))
            .cloned()
            .collect();
        let rewritten = |neutral: &[String]| {
            let mut insns = func.instructions.clone();
            rewrite_kfunc_calls(
                &mut insns,
                &names,
                &targets,
                &fd_array.module_slot,
                mode,
                neutral,
            );
            insns
        };
        let insns = rewritten(&neutral);

        // Only XDP programs carry the device-bound metadata kfuncs; binding a
        // TC/uprobe program to a netdev would be meaningless (and rejected).
        let prog_ifindex = dev_bound_ifindex.filter(|_| prog_type == BPF_PROG_TYPE_XDP);

        let request = RawProgLoad {
            name: &name,
            prog_type,
            expected_attach_type: eat,
            prog_flags: mode.prog_flags(prog_type, flags),
            insns: &insns,
            license: obj.license.as_bytes_with_nul(),
            prog_btf_fd: prog_btf_fd.as_ref().map(AsRawFd::as_raw_fd),
            func_info: &fi_bytes,
            func_info_rec_size: fi_rec,
            line_info: &li_bytes,
            line_info_rec_size: li_rec,
            fd_array: &fd_array.fds,
            has_modules: !fd_array.module_slot.is_empty(),
            dev_bound_ifindex: prog_ifindex,
            attach_btf_id,
        };
        let goes_signed = signed.as_ref().is_some_and(|s| s.goes_signed(&name));
        let mut seq = super::load_measure::before(identity.as_ref(), &name, goes_signed);
        let signed_attempt = signed.as_ref().and_then(|signed| {
            signed.load(&signed::Request {
                name: &name,
                prog_btf_fd: request.prog_btf_fd,
                prog_ifindex,
                prog_flags: request.prog_flags
                    | if prog_ifindex.is_some() {
                        BPF_F_XDP_DEV_BOUND_ONLY
                    } else {
                        0
                    },
                neutral: &neutral,
                optional_calls: &optional_calls,
                mode_neutralizes: &|k: &str| mode.neutralizes(k),
            })
        });
        let (first, degraded) = signed_attempt.unwrap_or_else(|| {
            if goes_signed {
                // The signed loader gave the program up: that attempt is
                // closed, and the unsigned one is measured as its own load.
                super::load_measure::after(seq, LoadReport::refused_unsigned());
                seq = super::load_measure::before(identity.as_ref(), &name, false);
            }
            let (result, degraded) = load_degrading(&request, &neutral, &optional_calls, || {
                rewritten(&optional_calls)
            });
            (signed::unsigned_outcome(signed.as_ref(), result), degraded)
        });
        super::load_measure::after(seq, measured_report(&first));
        let fd = match first {
            Ok(fd) => fd,
            // A program the caller named optional is one whose absence it
            // knows how to report. The kernel refusing it is a fact about the
            // host - a helper this program type may not call under the load
            // mode in use, a hook the kernel was built without - and failing
            // the whole object over it would take the programs that did load
            // down with it.
            Err(e) if optional.contains(&name.as_str()) => {
                loaded.refused.push(RefusedProgram {
                    name,
                    reason: e.to_string(),
                });
                continue;
            }
            Err(e) => return Err(e),
        };

        if let Some(degraded) = degraded {
            loaded.degraded.push(degraded);
        }
        loaded.programs.push(KfuncLoadedProgram {
            name,
            fd,
            prog_type,
        });
    }

    // fd_array fds and prog_btf_fd stay alive until here; the kernel took its
    // own references during BPF_PROG_LOAD, so dropping them now is safe.
    drop(fd_array);
    drop(prog_btf_fd);
    if let Some(signed) = signed {
        signed.commit();
    }
    Ok(loaded)
}

/// How a measured load ended, as the measurement log records it.
fn measured_report<T>(result: &Result<T, KfuncLoaderError>) -> LoadReport {
    match result {
        Ok(_) => LoadReport::loaded(),
        Err(KfuncLoaderError::RefusedByLoadGuard { .. }) => LoadReport::refused(libc::EPERM),
        Err(KfuncLoaderError::ProgLoad { errno, .. }) => LoadReport::failed(Some(*errno)),
        Err(_) => LoadReport::failed(None),
    }
}

/// Parse `elf` and relocate it against aya's hosted maps, matched by full ELF
/// name, and against its own calls.
fn relocated_object<S: BuildHasher>(
    elf: &[u8],
    hosted: &HashMap<String, OwnedFd, S>,
) -> Result<Object, KfuncLoaderError> {
    let mut obj = Object::parse(elf).map_err(|e| KfuncLoaderError::ParseObject(e.to_string()))?;
    // Every BTF feature is answered as supported: the kernel floor carries all
    // eight `BtfFeature` kinds, so nothing in the program BTF is rewritten
    // into an older form. A kind added upstream is answered the same way until
    // somebody reads the enum and decides otherwise.
    obj.fixup_and_sanitize_btf(|| Some(|_| true))
        .map_err(|e| KfuncLoaderError::SanitizeBtf(e.to_string()))?;

    // `bridged` borrows the hosted fds for the call.
    let bridged = bridge_maps(&mut obj, hosted)?;
    let text_sections: HashSet<usize> = obj.functions.keys().map(|(s, _)| *s).collect();
    obj.relocate_maps(
        bridged.iter().map(|(n, fd, m)| (n.as_str(), *fd, m)),
        &text_sections,
    )
    .map_err(|e| KfuncLoaderError::Relocate(format!("{e:?}")))?;
    obj.relocate_calls(&text_sections)
        .map_err(|e| KfuncLoaderError::Relocate(format!("{e:?}")))?;
    Ok(obj)
}

/// Resolve every kfunc the object calls. An optional kfunc the kernel BTF does
/// not declare is returned apart, for its calls to be neutralized; any other
/// unresolved name fails the load. A pull `mode` neutralizes is never
/// relocated, so it is not resolved either: the kernel it was refused on may
/// not declare it at all.
fn resolve_targets(
    resolver: &KfuncResolver,
    names: &[String],
    mode: XdpLoadMode,
) -> Result<(HashMap<String, KfuncTarget>, Vec<String>), KfuncLoaderError> {
    let mut targets: HashMap<String, KfuncTarget> = HashMap::new();
    let mut undeclared: Vec<String> = Vec::new();
    for name in names {
        if !mode.multi_buffer && name == super::xdp_pull_probe::XDP_PULL_KFUNC {
            continue;
        }
        match resolver.resolve(name) {
            Ok(target) => {
                targets.insert(name.clone(), target);
            }
            Err(_) if is_optional_kfunc(name) => undeclared.push(name.clone()),
            Err(e) => return Err(KfuncLoaderError::Resolve(e)),
        }
    }
    Ok((targets, undeclared))
}

/// Load one program, and say what of its optional kfuncs it lost.
///
/// `request` carries the instructions with the `neutral` calls (undeclared
/// optional kfuncs) already neutralized. A refusal while the program still
/// calls an optional kfunc is read as the kernel refusing that kfunc in this
/// context - a sleepable one from a probe that may not sleep, a program type
/// outside its set - and the program is offered again with every optional
/// call neutralized, from `all_neutral`. A refusal that survives the retry is
/// the program's own, and the first error is the one returned.
fn load_degrading(
    request: &RawProgLoad<'_>,
    neutral: &[String],
    optional_calls: &[String],
    all_neutral: impl FnOnce() -> Vec<aya_obj::generated::bpf_insn>,
) -> (Result<OwnedFd, KfuncLoaderError>, Option<DegradedProgram>) {
    match raw_prog_load(request) {
        Err(e) if neutral.len() < optional_calls.len() => {
            let retry_insns = all_neutral();
            let retry = raw_prog_load(&RawProgLoad {
                insns: &retry_insns,
                ..*request
            });
            match retry {
                Ok(fd) => (
                    Ok(fd),
                    Some(DegradedProgram {
                        name: request.name.to_owned(),
                        kfuncs: optional_calls.to_vec(),
                        declared: true,
                        reason: e.to_string(),
                    }),
                ),
                Err(_) => (Err(e), None),
            }
        }
        Ok(fd) if !neutral.is_empty() => (
            Ok(fd),
            Some(DegradedProgram {
                name: request.name.to_owned(),
                kfuncs: neutral.to_vec(),
                declared: false,
                reason: format!("the kernel BTF does not declare {}", quoted_list(neutral)),
            }),
        ),
        other => (other, None),
    }
}

/// Pair every map the object declares with its hosted fd, draining `obj.maps`
/// and returning `(name, borrowed raw fd, definition)` tuples. The raw fds are
/// borrowed from `hosted`, which must outlive the relocation.
fn bridge_maps<S: BuildHasher>(
    obj: &mut Object,
    hosted: &HashMap<String, OwnedFd, S>,
) -> Result<Vec<(String, RawFd, aya_obj::Map)>, KfuncLoaderError> {
    let mut bridged = Vec::new();
    for (name, map) in std::mem::take(&mut obj.maps) {
        let fd = hosted
            .get(&name)
            .ok_or_else(|| KfuncLoaderError::MapNotHosted(name.clone()))?
            .as_raw_fd();
        bridged.push((name, fd, map));
    }
    Ok(bridged)
}

/// Build the module-BTF `fd_array` from the resolved kfunc targets. vmlinux
/// kfuncs (`off == 0`) need no slot; each distinct owning module gets one at
/// index >= 1.
fn build_fd_array(
    resolver: &KfuncResolver,
    targets: &HashMap<String, KfuncTarget>,
) -> Result<FdArray, KfuncLoaderError> {
    use std::collections::hash_map::Entry;

    let mut module_slot: HashMap<String, i16> = HashMap::new();
    let mut owned: Vec<OwnedFd> = Vec::new();
    let mut fds: Vec<i32> = vec![0];
    for target in targets.values() {
        if let Some(module) = &target.module_name
            && let Entry::Vacant(slot) = module_slot.entry(module.clone())
        {
            let (raw, owned_fd) = resolver.module_btf_fd_by_name(module)?;
            slot.insert(i16::try_from(fds.len()).expect("fd_array slot fits i16"));
            fds.push(raw);
            if let Some(fd) = owned_fd {
                owned.push(fd);
            }
        }
    }
    Ok(FdArray {
        fds,
        module_slot,
        _owned: owned,
    })
}

/// The optional kfuncs (see [`OPTIONAL_KFUNCS`]) a program's still-sentinel
/// instructions call, in first-seen order.
fn optional_kfunc_calls(insns: &[aya_obj::generated::bpf_insn], names: &[String]) -> Vec<String> {
    let mut calls = Vec::new();
    for ins in insns {
        if ins.code == INSN_CALL
            && ins.src_reg() == BPF_PSEUDO_KFUNC_CALL
            && let Some(name) = usize::try_from(ins.imm).ok().and_then(|i| names.get(i))
            && is_optional_kfunc(name)
        {
            push_unique(&mut calls, name);
        }
    }
    calls
}

/// Rewrite each kfunc-call sentinel in `insns` to its resolved `(btf_id,
/// fd_array index)`. A site [`XdpLoadMode::neutralizes`] is instead rewritten
/// to `r0 = -EOPNOTSUPP`: off a bound device, the device-bound-only metadata
/// kfuncs, so the program loads on a NIC without `xdp_metadata_ops` (the
/// program's wrapper treats the non-zero return as "metadata unavailable");
/// on a host that refused it, the pull, so the program never pulls. A call
/// to a kfunc named in `neutral` is neutralized the same way, whatever the
/// device.
fn rewrite_kfunc_calls(
    insns: &mut [aya_obj::generated::bpf_insn],
    names: &[String],
    targets: &HashMap<String, KfuncTarget>,
    module_slot: &HashMap<String, i16>,
    mode: XdpLoadMode,
    neutral: &[String],
) {
    for ins in insns {
        if ins.code == INSN_CALL && ins.src_reg() == BPF_PSEUDO_KFUNC_CALL {
            let idx = usize::try_from(ins.imm).expect("kfunc sentinel index is non-negative");
            let name = &names[idx];
            if mode.neutralizes(name) || neutral.contains(name) {
                // Replace `call <kfunc>` with `r0 = -EOPNOTSUPP`.
                ins.code = BPF_MOV64_IMM;
                ins.set_dst_reg(0);
                ins.set_src_reg(0);
                ins.off = 0;
                ins.imm = NEG_EOPNOTSUPP;
                continue;
            }
            let target = &targets[name];
            ins.imm = i32::try_from(target.btf_id).expect("btf id fits i32");
            ins.off = target
                .module_name
                .as_ref()
                .map_or(0, |module| module_slot[module]);
        }
    }
}

/// `(prog_type, expected_attach_type, prog_flags)` for a program section, or
/// `(0, …)` if the section kind is not one this loader supports.
fn prog_attrs(section: &ProgramSection) -> (u32, u32, u32) {
    match section {
        ProgramSection::Xdp { frags, .. } => {
            let flags = if *frags { BPF_F_XDP_HAS_FRAGS } else { 0 };
            (BPF_PROG_TYPE_XDP, 0, flags)
        }
        ProgramSection::SchedClassifier => (BPF_PROG_TYPE_SCHED_CLS, 0, 0),
        // u(ret)probe both load as KPROBE with the `uprobe_multi` attach type
        // (required for the token-friendly `BPF_LINK_CREATE` attach); entry-vs-
        // return is selected at attach time via the link's RETURN flag.
        ProgramSection::UProbe { sleepable, .. } | ProgramSection::URetProbe { sleepable, .. } => {
            let flags = if *sleepable { BPF_F_SLEEPABLE } else { 0 };
            (BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, flags)
        }
        // k(ret)probe the same way, against the kernel's own symbols: one
        // program type, a different attach type, entry-vs-return selected by
        // the link's RETURN flag.
        ProgramSection::KProbe | ProgramSection::KRetProbe => {
            (BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, 0)
        }
        // The socket-attribution hooks. Their `expected_attach_type` is not
        // optional the way an XDP program's is: the kernel decides which
        // context layout and which helper set the program gets from it, and
        // refuses the load outright when it is absent. It comes from the
        // section name, which is the only place `connect4` and `sendmsg6`
        // differ.
        ProgramSection::CgroupSockAddr { attach_type, .. } => (
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            attach_type_number(bpf_attach_type::from(*attach_type)),
            0,
        ),
        ProgramSection::CgroupSock { attach_type, .. } => (
            BPF_PROG_TYPE_CGROUP_SOCK,
            attach_type_number(bpf_attach_type::from(*attach_type)),
            0,
        ),
        // The packet hooks of a cgroup. The kernel would load one without an
        // attach type, but the direction is what `BPF_LINK_CREATE` checks it
        // against later, so it goes out with the load as libbpf sends it.
        ProgramSection::CgroupSkb { attach_type } => (
            BPF_PROG_TYPE_CGROUP_SKB,
            attach_type.map_or(0, |kind| attach_type_number(bpf_attach_type::from(kind))),
            0,
        ),
        // A `sock_ops` program loads with no `expected_attach_type`, unlike
        // the cgroup socket hooks right above it: libbpf passes none either,
        // and `BPF_CGROUP_SOCK_OPS` is what `BPF_LINK_CREATE` is given at
        // attach time rather than what the load is issued with.
        ProgramSection::SockOps => (BPF_PROG_TYPE_SOCK_OPS, 0, 0),
        // The process lifecycle tracepoints. A raw tracepoint carries no
        // attach type at all: the kernel binds it to a tracepoint by name at
        // attach time, and the name lives in the section rather than in the
        // load. `tp_btf` would have needed an `attach_btf_id` resolved at
        // load, which this loader does not carry, and buys nothing here: both
        // programs read the current task through helpers and never walk a
        // kernel structure.
        ProgramSection::RawTracePoint => (BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0),
        // An LSM hook. Unlike the raw tracepoint above, the hook is fixed at
        // load: the kernel reads it from `attach_btf_id`, which the load loop
        // resolves from the section name, and attaching later names nothing.
        ProgramSection::Lsm { sleepable } => {
            let flags = if *sleepable { BPF_F_SLEEPABLE } else { 0 };
            (BPF_PROG_TYPE_LSM, BPF_LSM_MAC, flags)
        }
        _ => (0, 0, 0),
    }
}

/// The hook each LSM section names, keyed by section index.
///
/// aya-obj reads `lsm/socket_connect` as an LSM program and keeps nothing of
/// what follows the slash, so the hook is taken from the ELF section name
/// itself.
fn lsm_hooks(elf: &[u8]) -> Result<HashMap<usize, String>, KfuncLoaderError> {
    let file = object::File::parse(elf).map_err(|e| KfuncLoaderError::ParseElf(e.to_string()))?;
    Ok(file
        .sections()
        .filter_map(|section| {
            let hook = lsm_hook_of(section.name().ok()?)?;
            Some((section.index().0, hook.to_owned()))
        })
        .collect())
}

/// The hook an LSM section name carries, `None` for any other section.
fn lsm_hook_of(section: &str) -> Option<&str> {
    section
        .strip_prefix("lsm.s/")
        .or_else(|| section.strip_prefix("lsm/"))
        .filter(|hook| !hook.is_empty())
}

/// The vmlinux BTF id of the function behind an LSM hook.
///
/// The BPF LSM hooks are vmlinux functions by construction, so a hook that
/// resolves into a module is a name collision rather than a hook, and is
/// refused rather than loaded against the wrong object.
fn lsm_attach_btf_id(resolver: &KfuncResolver, hook: &str) -> Result<u32, KfuncLoaderError> {
    let function = format!("{BPF_LSM_FUNC_PREFIX}{hook}");
    let target = resolver.resolve(&function)?;
    if target.module_name.is_some() {
        return Err(KfuncLoaderError::Relocate(format!(
            "LSM hook `{function}` resolved into a module rather than vmlinux"
        )));
    }
    Ok(target.btf_id)
}

/// The number the kernel reads for an `enum bpf_attach_type`.
///
/// aya models the enum as a Rust enum and the kernel reads a `u32` out of
/// `bpf_attr`, so the conversion is here once rather than at each call site.
fn attach_type_number(attach_type: bpf_attach_type) -> u32 {
    attach_type as u32
}

#[repr(C)]
#[derive(Default)]
struct BtfLoadAttr {
    btf: u64,
    btf_log_buf: u64,
    btf_size: u32,
    btf_log_size: u32,
    btf_log_level: u32,
    btf_log_true_size: u32,
    btf_flags: u32,
    btf_token_fd: i32,
}

/// `BPF_BTF_LOAD`: load a BTF blob and return its fd.
fn load_btf(bytes: &[u8]) -> Result<OwnedFd, KfuncLoaderError> {
    let mut log = vec![0u8; 1 << 16];
    let mut attr = BtfLoadAttr {
        btf: bytes.as_ptr() as u64,
        btf_size: u32::try_from(bytes.len()).expect("btf size fits u32"),
        btf_log_buf: log.as_mut_ptr() as u64,
        btf_log_size: u32::try_from(log.len()).expect("log size fits u32"),
        btf_log_level: 1,
        ..Default::default()
    };
    // Authorize the BTF load through the process-global BPF token when set,
    // matching the (patched) aya loader so a NET_RAW-only process can load.
    if let Some(token) = global_token_fd() {
        attr.btf_flags |= super::bpf_token::BPF_F_TOKEN_FD;
        attr.btf_token_fd = token;
    }
    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
    // union member the kernel reads for this command; every pointer it carries names a buffer
    // that outlives the call.
    let rc = unsafe {
        bpf(
            BPF_BTF_LOAD,
            (&raw mut attr).cast(),
            std::mem::size_of::<BtfLoadAttr>(),
        )
    };
    if rc < 0 {
        let msg = String::from_utf8_lossy(&log);
        return Err(KfuncLoaderError::BtfLoad(
            msg.trim_end_matches('\0').to_owned(),
        ));
    }
    #[allow(clippy::cast_possible_truncation)]
    let raw = rc as RawFd;
    // SAFETY: rc >= 0 is a valid fd owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    core_relo_cnt: u32,
    fd_array: u64,
    core_relos: u64,
    core_relo_rec_size: u32,
    log_true_size: u32,
    prog_token_fd: i32,
    // The kernel (>= 6.18) reads `fd_array_cnt` at this offset. It MUST be a
    // real, zero-initialised field: were it left as struct tail padding, Rust
    // leaves those bytes uninitialised, the kernel interprets the garbage as a
    // non-zero count, and then walks `fd_array` (which is NULL here) for that
    // many entries - faulting every `BPF_PROG_LOAD` with `EFAULT`, 0 insns
    // processed. `BPF_MAP_CREATE`/`BPF_BTF_LOAD` have no such trailing field,
    // which is why only program loads were affected.
    fd_array_cnt: u32,
}

/// Inputs for a single raw `BPF_PROG_LOAD`.
struct RawProgLoad<'a> {
    name: &'a str,
    prog_type: u32,
    expected_attach_type: u32,
    prog_flags: u32,
    insns: &'a [aya_obj::generated::bpf_insn],
    license: &'a [u8],
    prog_btf_fd: Option<RawFd>,
    func_info: &'a [u8],
    func_info_rec_size: u32,
    line_info: &'a [u8],
    line_info_rec_size: u32,
    fd_array: &'a [i32],
    has_modules: bool,
    /// When `Some`, load the program device-bound to this netdev ifindex
    /// (`prog_ifindex` + `BPF_F_XDP_DEV_BOUND_ONLY`).
    dev_bound_ifindex: Option<u32>,
    /// The vmlinux function an LSM program attaches to, zero otherwise.
    attach_btf_id: u32,
}

/// The kernel requires `line_info` records to have strictly-increasing
/// `insn_off` (the first `u32` of each record) and rejects the program with
/// `EINVAL` (`"Invalid line_info[N].insn_off"`) otherwise. Some codegen maps two
/// source spans to a single instruction - most notably a zero-width inline-asm
/// barrier - producing two records at the same offset. Drop any record that
/// does not advance the offset; `line_info` is debug metadata used only to
/// annotate the verifier log, so dropping a duplicate keeps the program
/// loadable without affecting its behaviour.
fn sanitize_line_info(bytes: &[u8], rec_size: u32) -> Vec<u8> {
    let rec = rec_size as usize;
    // Each record begins with a `u32` `insn_off`; anything smaller is malformed.
    if rec < 4 || bytes.len() < rec {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut prev: Option<u32> = None;
    for chunk in bytes.chunks_exact(rec) {
        let off = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if prev.is_some_and(|p| off <= p) {
            continue;
        }
        prev = Some(off);
        out.extend_from_slice(chunk);
    }
    out
}

/// Verifier-log flag asking the kernel for its complexity accounting and
/// nothing else: `print_verification_stats` is gated on this bit alone, while
/// the instruction-by-instruction trace needs `BPF_LOG_LEVEL1`.
const BPF_LOG_STATS: u32 = 4;

/// Instruction budget the verifier allows one program (`BPF_COMPLEXITY_LIMIT_INSNS`).
/// Used only when the kernel's stats line omits the limit it enforced.
const BPF_COMPLEXITY_LIMIT_INSNS: u64 = 1_000_000;

/// Set to a non-empty, non-`0` value to have every successful program load
/// report how much of the verifier's instruction budget it consumed.
const VERIFIER_STATS_ENV: &str = "EBPFSENTINEL_BPF_VERIFIER_STATS";

/// Percentage of the budget above which a program is reported as a warning
/// rather than as information: past this point the next feature added to it is
/// the one that gets rejected.
const VERIFIER_BUDGET_WARN_PCT: u64 = 80;

fn verifier_stats_enabled() -> bool {
    std::env::var_os(VERIFIER_STATS_ENV).is_some_and(|v| !v.is_empty() && v != "0")
}

/// Pull `(processed, limit)` out of the verifier's accounting line, which reads
/// `processed 214301 insns (limit 1000000) max_states_per_insn 4 ...`.
fn parse_processed_insns(log: &str) -> Option<(u64, u64)> {
    let after = log.split("processed ").nth(1)?;
    let (count, rest) = after.split_once(" insns")?;
    let processed = count.trim().parse().ok()?;
    // Older kernels print the count without the parenthesised limit; fall back
    // to the compiled-in constant rather than dropping the measurement.
    let limit = rest
        .split_once("(limit ")
        .and_then(|(_, tail)| tail.split_once(')'))
        .and_then(|(value, _)| value.trim().parse().ok())
        .unwrap_or(BPF_COMPLEXITY_LIMIT_INSNS);
    Some((processed, limit))
}

/// Log what the verifier charged this program. Reported as integer percent so
/// the number is comparable across runs without float formatting noise.
fn report_verifier_stats(name: &str, log: &[u8]) {
    let text = String::from_utf8_lossy(log);
    let Some((processed, limit)) = parse_processed_insns(text.trim_end_matches('\0')) else {
        tracing::debug!(program = name, "verifier emitted no complexity accounting");
        return;
    };
    let used_pct = processed.saturating_mul(100) / limit.max(1);
    if used_pct >= VERIFIER_BUDGET_WARN_PCT {
        tracing::warn!(
            program = name,
            processed,
            limit,
            used_pct,
            "eBPF program is near the verifier complexity limit"
        );
    } else {
        tracing::info!(
            program = name,
            processed,
            limit,
            used_pct,
            "eBPF verifier budget"
        );
    }
}

/// Issue a raw `BPF_PROG_LOAD`, returning the loaded program fd or a verifier
/// log on rejection.
fn raw_prog_load(req: &RawProgLoad<'_>) -> Result<OwnedFd, KfuncLoaderError> {
    // func_info/line_info are passed straight through. They are not merely
    // debug metadata: a kfunc called from a BPF-to-BPF *subprogram* needs its
    // owning subprogram's BTF, which the kernel locates via func_info - without
    // it the load fails (`EINVAL`, with no verifier-log line). `relocate_calls`
    // already produced the correct *combined* multi-subprogram table (each
    // subprogram's records appended with `insn_off` rebased and `num_info`
    // updated, mirroring aya), so `func_info_cnt == subprog_cnt` holds. Each
    // block is gated on a program BTF fd plus non-empty bytes; a non-empty
    // `rec_size` with an empty slice would hand the kernel a dangling pointer
    // (the empty slice's `as_ptr`) and fault.
    let has_btf = req.prog_btf_fd.is_some();
    let (fi_ptr, fi_rec, fi_cnt) =
        if has_btf && req.func_info_rec_size > 0 && !req.func_info.is_empty() {
            (
                req.func_info.as_ptr() as u64,
                req.func_info_rec_size,
                u32::try_from(req.func_info.len()).unwrap_or(0) / req.func_info_rec_size,
            )
        } else {
            (0, 0, 0)
        };
    let (li_ptr, li_rec, li_cnt) =
        if has_btf && req.line_info_rec_size > 0 && !req.line_info.is_empty() {
            (
                req.line_info.as_ptr() as u64,
                req.line_info_rec_size,
                u32::try_from(req.line_info.len()).unwrap_or(0) / req.line_info_rec_size,
            )
        } else {
            (0, 0, 0)
        };

    let dev_bound_flags = if req.dev_bound_ifindex.is_some() {
        BPF_F_XDP_DEV_BOUND_ONLY
    } else {
        0
    };

    let mut attr = ProgLoadAttr {
        prog_type: req.prog_type,
        insn_cnt: u32::try_from(req.insns.len()).expect("insn count fits u32"),
        insns: req.insns.as_ptr() as u64,
        license: req.license.as_ptr() as u64,
        prog_flags: req.prog_flags | dev_bound_flags,
        prog_ifindex: req.dev_bound_ifindex.unwrap_or(0),
        expected_attach_type: req.expected_attach_type,
        prog_btf_fd: req
            .prog_btf_fd
            .map_or(0, |fd| u32::try_from(fd).unwrap_or(0)),
        func_info_rec_size: fi_rec,
        func_info: fi_ptr,
        func_info_cnt: fi_cnt,
        line_info_rec_size: li_rec,
        line_info: li_ptr,
        line_info_cnt: li_cnt,
        attach_btf_id: req.attach_btf_id,
        // A null fd_array is correct for vmlinux-only programs (every kfunc
        // off == 0); module programs need the real array.
        fd_array: if req.has_modules {
            req.fd_array.as_ptr() as u64
        } else {
            0
        },
        ..Default::default()
    };
    let name_bytes = req.name.as_bytes();
    let n = name_bytes.len().min(15);
    attr.prog_name[..n].copy_from_slice(&name_bytes[..n]);

    // Authorize the program load through the process-global BPF token when set,
    // so a NET_RAW-only process loads without CAP_BPF (matches patched aya).
    if let Some(token) = global_token_fd() {
        attr.prog_flags |= super::bpf_token::BPF_F_TOKEN_FD;
        attr.prog_token_fd = token;
    }

    // Phase 1: load with no verifier log. A verbose log for a large program
    // (the load balancer's fully-unrolled paths emit hundreds of thousands of
    // lines) overruns any fixed buffer, and the kernel then fails the load with
    // ENOSPC even though verification itself passed. Requesting no log sidesteps
    // that on the happy path and is faster.
    //
    // Unless budget reporting is asked for: `BPF_LOG_STATS` alone emits the
    // verifier's one-line accounting and nothing else, so the buffer stays
    // small and the happy path stays fast. Without it, how close a program sits
    // to the complexity limit is only ever learnt by crossing it.
    if verifier_stats_enabled() {
        let mut stats = vec![0u8; 4096];
        match issue_prog_load(&mut attr, BPF_LOG_STATS, &mut stats) {
            Ok(fd) => {
                report_verifier_stats(req.name, &stats);
                return Ok(fd);
            }
            // A stats-only load can fail for reasons of its own (a kernel that
            // rejects the flag, a buffer the stats line outgrows), so fall
            // through to the plain load rather than reporting a rejection the
            // program did not earn.
            Err(_) => {
                if let Ok(fd) = issue_prog_load(&mut attr, 0, &mut []) {
                    return Ok(fd);
                }
            }
        }
    } else if let Ok(fd) = issue_prog_load(&mut attr, 0, &mut []) {
        return Ok(fd);
    }
    // Phase 2: the load genuinely failed. Retry with a large log buffer so the
    // verifier's rejection reason is captured for diagnostics. The buffer is
    // sized generously because a rejection deep in an unrolled program can
    // itself produce a multi-megabyte log.
    let mut log = vec![0u8; 16 << 20];
    issue_prog_load(&mut attr, 1, &mut log).map_err(|(errno, raw_log)| {
        // The kernel's rotating verifier log can carry embedded NULs at the
        // wrap point; flatten them and keep the full text so the rejection
        // reason is never lost to a tail-window slice.
        let cleaned: String = raw_log.chars().filter(|&c| c != '\0').collect();
        KfuncLoaderError::ProgLoad {
            name: req.name.to_owned(),
            prog_type: req.prog_type,
            expected_attach_type: req.expected_attach_type,
            errno,
            log: cleaned.trim().to_owned(),
        }
    })
}

/// Issue one `BPF_PROG_LOAD` with the given verifier-log settings. On rejection
/// returns the raw errno and the (lossy-decoded) log buffer so the caller can
/// decide whether to retry or surface the failure.
fn issue_prog_load(
    attr: &mut ProgLoadAttr,
    log_level: u32,
    log: &mut [u8],
) -> Result<OwnedFd, (i32, String)> {
    attr.log_level = log_level;
    if log_level == 0 || log.is_empty() {
        attr.log_buf = 0;
        attr.log_size = 0;
    } else {
        attr.log_buf = log.as_mut_ptr() as u64;
        attr.log_size = u32::try_from(log.len()).unwrap_or(u32::MAX);
    }

    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
    // union member the kernel reads for this command; every pointer it carries names a buffer
    // that outlives the call.
    let rc = unsafe {
        bpf(
            BPF_PROG_LOAD,
            (&raw mut *attr).cast(),
            std::mem::size_of::<ProgLoadAttr>(),
        )
    };
    if rc < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let raw_log = String::from_utf8_lossy(log).into_owned();
        return Err((errno, raw_log));
    }
    #[allow(clippy::cast_possible_truncation)]
    let raw = rc as RawFd;
    // SAFETY: rc >= 0 is a valid fd owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// A program a probe loads to ask the verifier one question, then closes.
pub(crate) struct ProbeProgram {
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub prog_flags: u32,
    /// The vmlinux function an LSM program attaches to, zero otherwise.
    pub attach_btf_id: u32,
    /// Raw instructions in the little-endian layout the bpfel target and
    /// every host this agent runs on share.
    pub insns: Vec<u64>,
}

/// `BPF_PROG_TYPE_LSM`, for the probes that build their own programs.
pub(crate) const PROBE_PROG_TYPE_LSM: u32 = BPF_PROG_TYPE_LSM;
/// `BPF_LSM_MAC`, for the probes that build their own programs.
pub(crate) const PROBE_LSM_MAC: u32 = BPF_LSM_MAC;
/// `BPF_PROG_TYPE_SYSCALL`: a program nothing attaches, run on demand.
pub(crate) const PROBE_PROG_TYPE_SYSCALL: u32 = bpf_prog_type::BPF_PROG_TYPE_SYSCALL as u32;
/// `BPF_F_SLEEPABLE`, for the probes that build their own programs.
pub(crate) const PROBE_F_SLEEPABLE: u32 = BPF_F_SLEEPABLE;
/// `BPF_PROG_TYPE_XDP`, for the probes that build their own programs.
pub(crate) const PROBE_PROG_TYPE_XDP: u32 = BPF_PROG_TYPE_XDP;
/// `BPF_F_XDP_HAS_FRAGS`, for the probes that build their own programs.
pub(crate) const PROBE_F_XDP_HAS_FRAGS: u32 = BPF_F_XDP_HAS_FRAGS;

/// Load a probe program and close it at once.
///
/// The load goes through the process-wide token when one is set, exactly as
/// the agent's own objects do, so a probe is refused only where they would
/// be. Every kfunc a probe calls is a vmlinux one, so no `fd_array` is
/// passed. Returns the errno and the verifier's log on refusal.
pub(crate) fn load_probe_program(probe: &ProbeProgram) -> Result<(), (i32, String)> {
    load_raw_program(probe, b"kernel_probe").map(drop)
}

/// Load a hand-assembled program and keep it, under `name` (at most fifteen
/// bytes). The load goes through the process-wide token like every other,
/// and the descriptor returned is the only reference to the program.
pub(crate) fn load_raw_program(
    probe: &ProbeProgram,
    name: &[u8],
) -> Result<OwnedFd, (i32, String)> {
    let license = b"GPL\0";
    let mut attr = ProgLoadAttr {
        prog_type: probe.prog_type,
        insn_cnt: u32::try_from(probe.insns.len()).unwrap_or(u32::MAX),
        insns: probe.insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        prog_flags: probe.prog_flags,
        expected_attach_type: probe.expected_attach_type,
        attach_btf_id: probe.attach_btf_id,
        ..Default::default()
    };
    let len = name.len().min(attr.prog_name.len() - 1);
    attr.prog_name[..len].copy_from_slice(&name[..len]);
    if let Some(token) = global_token_fd() {
        attr.prog_flags |= super::bpf_token::BPF_F_TOKEN_FD;
        attr.prog_token_fd = token;
    }
    let mut log = vec![0u8; 64 << 10];
    issue_prog_load(&mut attr, 1, &mut log)
        .map_err(|(errno, raw)| (errno, raw.chars().filter(|&c| c != '\0').collect()))
}

/// `BPF_PROG_TYPE_SCHED_CLS`, for the probes that build their own programs.
pub(crate) const PROBE_PROG_TYPE_SCHED_CLS: u32 = BPF_PROG_TYPE_SCHED_CLS;

/// The `BPF_PROG_LOAD` member of `union bpf_attr` carrying the three fields a
/// kernel that verifies program signatures reads after `fd_array_cnt`:
/// `signature`, `signature_size` and `keyring_id`.
#[repr(C)]
#[derive(Default)]
struct SignedProgLoadAttr {
    load: ProgLoadAttr,
    signature: u64,
    signature_size: u32,
    keyring_id: i32,
}

// The layout the kernel reads: the three fields at the offsets the uapi gives
// them, and nothing past `keyring_id`.
const _: () = {
    assert!(std::mem::size_of::<ProgLoadAttr>() == 152);
    assert!(std::mem::offset_of!(SignedProgLoadAttr, signature) == 152);
    assert!(std::mem::offset_of!(SignedProgLoadAttr, signature_size) == 160);
    assert!(std::mem::offset_of!(SignedProgLoadAttr, keyring_id) == 164);
    assert!(std::mem::size_of::<SignedProgLoadAttr>() == 168);
};

/// Load a probe program with a signature and a keyring named in its attr,
/// and close whatever the kernel returns.
///
/// A kernel without the signature fields refuses the non-zero tail before it
/// reads anything else, so the errno alone answers whether the fields exist.
/// The load goes through the process-wide token when one is set, like every
/// other. Returns the errno on refusal; no verifier log is asked for, since
/// the question is answered before the verifier runs.
pub(crate) fn load_signed_probe(
    probe: &ProbeProgram,
    signature: &[u8],
    keyring_id: i32,
) -> Result<(), i32> {
    let license = b"GPL\0";
    let mut attr = SignedProgLoadAttr {
        load: ProgLoadAttr {
            prog_type: probe.prog_type,
            insn_cnt: u32::try_from(probe.insns.len()).unwrap_or(u32::MAX),
            insns: probe.insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            prog_flags: probe.prog_flags,
            expected_attach_type: probe.expected_attach_type,
            attach_btf_id: probe.attach_btf_id,
            ..Default::default()
        },
        signature: signature.as_ptr() as u64,
        signature_size: u32::try_from(signature.len()).unwrap_or(u32::MAX),
        keyring_id,
    };
    let name = b"sign_probe";
    attr.load.prog_name[..name.len()].copy_from_slice(name);
    if let Some(token) = global_token_fd() {
        attr.load.prog_flags |= super::bpf_token::BPF_F_TOKEN_FD;
        attr.load.prog_token_fd = token;
    }
    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed,
    // laid out as the kernel's `BPF_PROG_LOAD` member up to `keyring_id` (held
    // by the assertions above); the instructions, the licence and the
    // signature it points at all outlive the call.
    let rc = unsafe {
        bpf(
            BPF_PROG_LOAD,
            (&raw mut attr).cast(),
            std::mem::size_of::<SignedProgLoadAttr>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    #[allow(clippy::cast_possible_truncation)]
    let raw = rc as RawFd;
    // SAFETY: rc >= 0 is a valid fd owned by this process; wrapping it closes
    // it when dropped at the end of this statement.
    drop(unsafe { OwnedFd::from_raw_fd(raw) });
    Ok(())
}

/// SAFETY wrapper: invoke `bpf(cmd, attr, size)`.
unsafe fn bpf(cmd: u32, attr: *mut core::ffi::c_void, size: usize) -> i64 {
    // SAFETY: caller passes a valid attr region of `size` bytes matching the
    // union member the kernel reads for `cmd`.
    unsafe {
        libc::syscall(
            libc::SYS_bpf,
            #[allow(clippy::cast_possible_wrap)]
            (cmd as libc::c_int),
            attr as usize,
            size,
        )
    }
}

// ── Full token-mode object loader ───────────────────────────────────────
//
// When the agent holds a BPF token (no CAP_BPF), aya cannot load
// anything - every map_create / btf_load / prog_load needs the token fd in its
// attr, which stock aya does not pass. This loader does the whole object via
// raw syscalls (token-authorized), reusing `load_kfunc_programs` for the BTF
// load + relocation + program load (already token-aware), and adds the one
// thing aya owned: raw `BPF_MAP_CREATE`. Maps are returned wrapped as
// `aya::maps::Map` so the existing map managers consume them unchanged.

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
const BPF_OBJ_PIN: u32 = 6;
const BPF_OBJ_GET: u32 = 7;

/// `union bpf_attr` member for `BPF_MAP_UPDATE_ELEM`.
#[repr(C)]
#[derive(Default)]
struct MapUpdateAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// Kernel-matching `union bpf_attr` `map_create` member, ending in
/// `map_token_fd`. Mirrors `aya_obj::generated::bpf_attr__bindgen_ty_1` up to
/// that field; what later kernels append after it is never set here.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    map_ifindex: u32,
    btf_fd: u32,
    btf_key_type_id: u32,
    btf_value_type_id: u32,
    btf_vmlinux_value_type_id: u32,
    map_extra: u64,
    value_type_btf_obj_fd: i32,
    map_token_fd: i32,
}

/// `union bpf_attr` member for `BPF_OBJ_PIN` / `BPF_OBJ_GET`.
#[repr(C)]
#[derive(Default)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
}

/// One loaded eBPF object: every map (wrapped for the managers) and every
/// program fd, all created/loaded through the BPF token.
pub struct TokenLoadedObject {
    /// Map name → typed aya map (built from the raw, token-created fd).
    pub maps: HashMap<String, AyaMap>,
    /// Program name → (fd, `bpf_prog_type`).
    pub programs: Vec<KfuncLoadedProgram>,
    /// The optional programs the kernel refused, with the reason each one
    /// carried. Empty when the caller named none or the kernel took them all.
    pub refused: Vec<RefusedProgram>,
    /// The programs loaded without their optional kfuncs, with the reason.
    pub degraded: Vec<DegradedProgram>,
    /// Map name → a borrowed (dup'd) raw fd of the same kernel map, kept so the
    /// loader can issue raw `BPF_MAP_UPDATE_ELEM` (e.g. tail-call `ProgramArray`
    /// wiring) against a map whose typed form lives in `maps`.
    pub hosted: HashMap<String, OwnedFd>,
    /// Map name → `enum bpf_map_type`, kept so the maps can be wrapped again
    /// from a duplicate of their descriptor.
    pub map_types: HashMap<String, u32>,
}

/// What a prog-id probe answered, an error read as unsupported - the reading
/// the typed `DevMap` and `CpuMap` wrappers give their own cached probe.
fn prog_id_supported(probe: fn() -> std::io::Result<bool>) -> bool {
    probe().unwrap_or(false)
}

/// The `value_size` this loader forces for a map type, or `None` to keep the
/// size the object declares.
///
/// `DEVMAP` / `DEVMAP_HASH` / `CPUMAP`: the kernel-side program declares an 8-byte
/// `bpf_devmap_val` / `bpf_cpumap_val` value, but the value layout aya's
/// userspace typed `DevMap` / `CpuMap` wrapper binds is gated on the kernel's
/// prog-id feature - 8 bytes when supported, a 4-byte index when not. Map and
/// wrapper must agree or `try_from` rejects the map ("invalid value size ...")
/// and the redirect target is left unpopulated (DSR silently falls back to
/// `XDP_TX`). aya's own loader resolves this by overriding `value_size` from the
/// same feature probe (`bpf.rs`: `value_size_override`); mirror it against the
/// identical probe the wrapper reads so the two never disagree -
/// notably under token loading, where the probe cannot run without `CAP_BPF`
/// and reports the legacy 4-byte layout. The BTF definition does not change
/// this: `bpf_devmap_val` is 8 bytes on every kernel, so on a kernel without
/// prog-id support the declared size and the wrapper still disagree, and the
/// override is what reconciles them.
///
/// A ring buffer is sized by `max_entries` alone and the kernel rejects a
/// non-zero `value_size`; both map forms already report 0, so that arm only
/// pins the invariant.
fn value_size_override(map_type: u32) -> Option<u32> {
    use aya_obj::generated::bpf_map_type;

    match map_type.try_into() {
        Ok(bpf_map_type::BPF_MAP_TYPE_DEVMAP | bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH) => Some(
            if prog_id_supported(aya::sys::is_devmap_prog_id_supported) {
                8
            } else {
                4
            },
        ),
        Ok(bpf_map_type::BPF_MAP_TYPE_CPUMAP) => Some(
            if prog_id_supported(aya::sys::is_cpumap_prog_id_supported) {
                8
            } else {
                4
            },
        ),
        Ok(bpf_map_type::BPF_MAP_TYPE_RINGBUF) => Some(0),
        _ => None,
    }
}

/// The BTF fields of `BPF_MAP_CREATE` for one BTF-defined map.
#[derive(Debug, PartialEq, Eq)]
struct BtfMapIds {
    key_type_id: u32,
    value_type_id: u32,
    btf_fd: u32,
}

/// Decide which BTF ids a BTF-defined map may pass to `BPF_MAP_CREATE`.
///
/// Re-derived from `aya::sys::bpf::bpf_create_map` in aya 0.16.0, which
/// carries the same fourteen-type deny-list as 0.13.1 and the bloom-filter
/// carve-out added in 0.14.0: a bloom filter is keyless, so the kernel demands
/// `key_size` 0 and rejects a key BTF type id, while still accepting and
/// validating the value type. Sending both ids fails `BPF_MAP_CREATE`
/// outright, which under BTF-defined maps would leave the threat-intel filters
/// uncreated and drop every lookup through to the LRU hash.
fn btf_type_ids(map_type: u32, key_type_id: u32, value_type_id: u32, btf_fd: u32) -> BtfMapIds {
    use aya_obj::generated::bpf_map_type;

    match map_type.try_into() {
        Ok(
            bpf_map_type::BPF_MAP_TYPE_PERF_EVENT_ARRAY
            | bpf_map_type::BPF_MAP_TYPE_CGROUP_ARRAY
            | bpf_map_type::BPF_MAP_TYPE_STACK_TRACE
            | bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS
            | bpf_map_type::BPF_MAP_TYPE_HASH_OF_MAPS
            | bpf_map_type::BPF_MAP_TYPE_DEVMAP
            | bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH
            | bpf_map_type::BPF_MAP_TYPE_CPUMAP
            | bpf_map_type::BPF_MAP_TYPE_XSKMAP
            | bpf_map_type::BPF_MAP_TYPE_SOCKMAP
            | bpf_map_type::BPF_MAP_TYPE_SOCKHASH
            | bpf_map_type::BPF_MAP_TYPE_QUEUE
            | bpf_map_type::BPF_MAP_TYPE_STACK
            | bpf_map_type::BPF_MAP_TYPE_RINGBUF,
        ) => BtfMapIds {
            key_type_id: 0,
            value_type_id: 0,
            btf_fd: 0,
        },
        Ok(bpf_map_type::BPF_MAP_TYPE_BLOOM_FILTER) => BtfMapIds {
            key_type_id: 0,
            value_type_id,
            btf_fd,
        },
        _ => BtfMapIds {
            key_type_id,
            value_type_id,
            btf_fd,
        },
    }
}

/// `BPF_MAP_CREATE` (token-authorized), replicating aya's BTF-map handling.
/// Build the `BPF_MAP_CREATE` request for a parsed map definition.
///
/// Split out from [`raw_map_create`] so the layout the kernel is asked for -
/// `key_size`, `value_size`, `max_entries`, `map_extra` and the BTF type ids -
/// is derived in one place from the object alone, with no dependence on whether
/// this process holds a BPF token. [`apply_bpf_token`] is the only thing a token
/// changes, and it only ever adds to the request.
fn map_create_attr(name: &str, def: &aya_obj::Map, btf_fd: Option<RawFd>) -> MapCreateAttr {
    let mut attr = MapCreateAttr {
        map_type: def.map_type(),
        key_size: def.key_size(),
        value_size: def.value_size(),
        max_entries: def.max_entries(),
        map_flags: def.map_flags(),
        // BTF map definitions can carry per-type extra state the legacy
        // `bpf_map_def` had no room for - for a bloom filter this is the
        // hash-function count. Legacy definitions report 0, which is what the
        // kernel reads as "use the default".
        map_extra: def.map_extra(),
        ..Default::default()
    };

    if let Some(size) = value_size_override(attr.map_type) {
        attr.value_size = size;
    }

    // A kernel-filled table takes its capacity from the configuration rather
    // than from the object (see `map_sizing`); everything else keeps what the
    // object declared.
    if let Some(n) = super::map_sizing::override_for(name, attr.map_type) {
        attr.max_entries = n;
    }

    // BTF-defined maps carry key/value BTF type ids - except a set of map types
    // the kernel rejects BTF for (mirrors libbpf issue #355 / aya).
    //
    // Every program this repo ships now defines its maps in `.maps`, so `def` is
    // always the `Btf` variant here. The legacy variant is still tolerated
    // rather than rejected because `aya_obj` keeps parsing the old `maps`
    // section and this loader is handed whatever object it is pointed at
    // (`/usr/local/lib/ebpfsentinel` is a deploy-time directory). A legacy
    // definition carries no BTF ids at all, which is exactly what falling
    // through leaves in `attr`.
    if let aya_obj::Map::Btf(m) = def {
        let fd = u32::try_from(btf_fd.unwrap_or_default()).unwrap_or_default();
        let ids = btf_type_ids(
            attr.map_type,
            m.def.btf_key_type_id,
            m.def.btf_value_type_id,
            fd,
        );
        attr.btf_key_type_id = ids.key_type_id;
        attr.btf_value_type_id = ids.value_type_id;
        attr.btf_fd = ids.btf_fd;
    }

    let n = name.as_bytes();
    let len = n.len().min(15);
    attr.map_name[..len].copy_from_slice(&n[..len]);

    attr
}

/// Attach the process-global BPF token to a map-create request, if there is one.
///
/// Every map goes through `raw_map_create` with the same layout; the token is
/// the only addition: a flag plus an fd the kernel checks the request against.
fn apply_bpf_token(attr: &mut MapCreateAttr, token: Option<i32>) {
    if let Some(token) = token {
        attr.map_flags |= super::bpf_token::BPF_F_TOKEN_FD;
        attr.map_token_fd = token;
    }
}

fn raw_map_create(
    name: &str,
    def: &aya_obj::Map,
    btf_fd: Option<RawFd>,
) -> Result<OwnedFd, KfuncLoaderError> {
    let mut attr = map_create_attr(name, def, btf_fd);
    apply_bpf_token(&mut attr, global_token_fd());

    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
    // union member the kernel reads for this command; every pointer it carries names a buffer
    // that outlives the call.
    let rc = unsafe {
        bpf(
            BPF_MAP_CREATE,
            (&raw mut attr).cast(),
            std::mem::size_of::<MapCreateAttr>(),
        )
    };
    if rc < 0 {
        return Err(KfuncLoaderError::MapCreate {
            name: name.to_owned(),
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    #[allow(clippy::cast_possible_truncation)]
    let raw = rc as RawFd;
    // SAFETY: rc >= 0 is a valid fd owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Pin a map fd into the bpffs at `path` (`BPF_OBJ_PIN`). Best-effort: an
/// already-pinned name (`EEXIST`) is tolerated by the caller.
fn obj_pin(fd: RawFd, path: &str) -> Result<(), KfuncLoaderError> {
    let c = CString::new(path).map_err(|_| KfuncLoaderError::Pin {
        path: path.to_owned(),
        errno: libc::EINVAL,
    })?;
    let mut attr = ObjAttr {
        pathname: c.as_ptr() as u64,
        bpf_fd: u32::try_from(fd).unwrap_or_default(),
        ..Default::default()
    };
    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
    // union member the kernel reads for this command; every pointer it carries names a buffer
    // that outlives the call.
    let rc = unsafe {
        bpf(
            BPF_OBJ_PIN,
            (&raw mut attr).cast(),
            std::mem::size_of::<ObjAttr>(),
        )
    };
    if rc < 0 {
        return Err(KfuncLoaderError::Pin {
            path: path.to_owned(),
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    Ok(())
}

/// Open an already-pinned map (`BPF_OBJ_GET`); `None` if it does not exist.
fn obj_get(path: &str) -> Option<OwnedFd> {
    let c = CString::new(path).ok()?;
    let mut attr = ObjAttr {
        pathname: c.as_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
    // union member the kernel reads for this command; every pointer it carries names a buffer
    // that outlives the call.
    let rc = unsafe {
        bpf(
            BPF_OBJ_GET,
            (&raw mut attr).cast(),
            std::mem::size_of::<ObjAttr>(),
        )
    };
    if rc < 0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    // SAFETY: rc >= 0 is a valid fd.
    Some(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
}

/// `union bpf_attr` member for the map element commands. Only
/// `BPF_MAP_GET_NEXT_KEY` is issued here, which reads `key` and writes
/// `next_key`.
#[repr(C)]
#[derive(Default)]
struct MapElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    next_key: u64,
    flags: u64,
}

/// Count the entries a map holds by walking it with `BPF_MAP_GET_NEXT_KEY`.
///
/// `None` is the only honest answer when the walk could not be completed, and
/// it is deliberately different from `Some(0)`: an empty map and a map nobody
/// could read are not the same fact.
///
/// The walk stops at `max_entries` rather than running to exhaustion. A map the
/// datapath is writing while it is read can hand back a key already seen, and a
/// count that never terminates would cost more than the figure is worth; a map
/// that really is full reaches the ceiling and reports it.
pub fn count_map_entries(fd: BorrowedFd<'_>, key_size: u32, max_entries: u32) -> Option<u64> {
    let map_fd = u32::try_from(fd.as_raw_fd()).ok()?;
    let key_len = usize::try_from(key_size).ok()?;
    if key_len == 0 {
        return None;
    }
    let mut current = vec![0u8; key_len];
    let mut next = vec![0u8; key_len];
    let mut walked = false;
    let mut seen = 0u64;
    let ceiling = u64::from(max_entries);

    while seen < ceiling {
        let mut attr = MapElemAttr {
            map_fd,
            key: if walked {
                current.as_mut_ptr() as u64
            } else {
                0
            },
            next_key: next.as_mut_ptr() as u64,
            ..Default::default()
        };
        // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as
        // the union member the kernel reads for this command; every pointer it carries names a
        // buffer that outlives the call.
        let rc = unsafe {
            bpf(
                BPF_MAP_GET_NEXT_KEY,
                (&raw mut attr).cast(),
                std::mem::size_of::<MapElemAttr>(),
            )
        };
        if rc < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // `ENOENT` is how the kernel says the walk reached the end.
            return if errno == libc::ENOENT {
                Some(seen)
            } else {
                None
            };
        }
        current.copy_from_slice(&next);
        walked = true;
        seen += 1;
    }
    Some(seen)
}

/// Wrap a raw map fd into the `aya::maps::Map` variant matching its kernel map
/// type, so the typed map managers (`Array::try_from`, `HashMap::try_from`, …)
/// accept it. Mirrors aya's own `map_type → Map` table (`bpf.rs`).
#[allow(clippy::enum_glob_use)]
pub(crate) fn wrap_map_data(fd: OwnedFd, map_type: u32) -> Result<AyaMap, KfuncLoaderError> {
    use aya_obj::generated::bpf_map_type::*;
    let data = MapData::from_fd(fd).map_err(|e| KfuncLoaderError::MapWrap(e.to_string()))?;
    let m = match map_type {
        x if x == BPF_MAP_TYPE_ARRAY as u32 => AyaMap::Array(data),
        x if x == BPF_MAP_TYPE_PERCPU_ARRAY as u32 => AyaMap::PerCpuArray(data),
        x if x == BPF_MAP_TYPE_PROG_ARRAY as u32 => AyaMap::ProgramArray(data),
        x if x == BPF_MAP_TYPE_HASH as u32 => AyaMap::HashMap(data),
        x if x == BPF_MAP_TYPE_LRU_HASH as u32 => AyaMap::LruHashMap(data),
        x if x == BPF_MAP_TYPE_PERCPU_HASH as u32 => AyaMap::PerCpuHashMap(data),
        x if x == BPF_MAP_TYPE_LRU_PERCPU_HASH as u32 => AyaMap::PerCpuLruHashMap(data),
        x if x == BPF_MAP_TYPE_PERF_EVENT_ARRAY as u32 => AyaMap::PerfEventArray(data),
        x if x == BPF_MAP_TYPE_RINGBUF as u32 => AyaMap::RingBuf(data),
        x if x == BPF_MAP_TYPE_SOCKHASH as u32 => AyaMap::SockHash(data),
        x if x == BPF_MAP_TYPE_SOCKMAP as u32 => AyaMap::SockMap(data),
        x if x == BPF_MAP_TYPE_BLOOM_FILTER as u32 => AyaMap::BloomFilter(data),
        x if x == BPF_MAP_TYPE_LPM_TRIE as u32 => AyaMap::LpmTrie(data),
        x if x == BPF_MAP_TYPE_STACK as u32 => AyaMap::Stack(data),
        x if x == BPF_MAP_TYPE_STACK_TRACE as u32 => AyaMap::StackTraceMap(data),
        x if x == BPF_MAP_TYPE_QUEUE as u32 => AyaMap::Queue(data),
        x if x == BPF_MAP_TYPE_CPUMAP as u32 => AyaMap::CpuMap(data),
        x if x == BPF_MAP_TYPE_DEVMAP as u32 => AyaMap::DevMap(data),
        x if x == BPF_MAP_TYPE_DEVMAP_HASH as u32 => AyaMap::DevMapHash(data),
        x if x == BPF_MAP_TYPE_XSKMAP as u32 => AyaMap::XskMap(data),
        _ => AyaMap::Unsupported(data),
    };
    Ok(m)
}

/// Whether two objects declaring a map of this type under the same name may be
/// given one kernel object.
///
/// Everything a program looks *up* - policy tables, config arrays, counters -
/// is shared on purpose: userspace writes once and every object reads it. A
/// ring buffer is the opposite, a stream with an owner, so it is created per
/// object instead. See [`create_object_maps`] for what sharing one broke.
///
/// XDP redirect targets (`DEVMAP` / `DEVMAP_HASH` / `CPUMAP`) are also never
/// shared: each is private to the one program that redirects through it, so
/// sharing buys nothing. Worse, sharing pins them, and a reused pin keeps the
/// `value_size` the *first* creator chose - which aya's typed `DevMap` /
/// `CpuMap` wrappers gate on the running kernel's prog-id feature (4-byte index
/// without it, 8-byte `bpf_*map_val` with it). A pin left over from a build or
/// kernel that picked the other layout would then be rejected. Creating them
/// fresh per object keeps the size matched to this kernel every load.
fn is_shareable_map(map_type: u32) -> bool {
    use aya_obj::generated::bpf_map_type::{
        BPF_MAP_TYPE_CPUMAP, BPF_MAP_TYPE_DEVMAP, BPF_MAP_TYPE_DEVMAP_HASH, BPF_MAP_TYPE_RINGBUF,
    };
    map_type != BPF_MAP_TYPE_RINGBUF as u32
        && map_type != BPF_MAP_TYPE_DEVMAP as u32
        && map_type != BPF_MAP_TYPE_DEVMAP_HASH as u32
        && map_type != BPF_MAP_TYPE_CPUMAP as u32
}

/// Create (or reuse, when already pinned) every map an object declares, through
/// the token, returning `name → (owned fd, map_type)`. Shared maps
/// (`INTERFACE_GROUPS`, `CT_CONFIG`, …) reuse the existing pin so they stay a
/// single kernel object across the objects that reference them.
///
/// Ring buffers are the exception and are never shared. Seven programs declare
/// a ring named `EVENTS`, each with its own record layout and byte size, and
/// each loaded program gets its own reader task. Collapsing them onto one
/// kernel object made every reader drain the same ring, so a single kernel
/// record was decoded once per loaded program - the duplicate alerts that made
/// the dedup window look broken - and let a `uprobe-dlp` record land in a
/// packet-event reader. A private ring per object is also what the aya path
/// produces, since none of these maps ask for pinning in their definition.
///
/// With no `pin_path` nothing is pinned and nothing is reused: every map is
/// the object's own and goes when its last fd closes.
fn create_object_maps(
    elf: &[u8],
    pin_path: Option<&str>,
    btf_fd: Option<RawFd>,
) -> Result<HashMap<String, (OwnedFd, u32)>, KfuncLoaderError> {
    let obj = Object::parse(elf).map_err(|e| KfuncLoaderError::ParseObject(e.to_string()))?;
    let mut out = HashMap::new();
    for (name, def) in &obj.maps {
        let map_type = def.map_type();
        if is_data_section(def) {
            out.insert(
                name.clone(),
                (data_section_map(name, def, btf_fd)?, map_type),
            );
            continue;
        }
        let Some(pin_path) = pin_path.filter(|_| is_shareable_map(map_type)) else {
            out.insert(name.clone(), (raw_map_create(name, def, btf_fd)?, map_type));
            continue;
        };
        // The kernel truncates map names to 15 bytes; pin under the full ELF
        // name so distinct maps never collide on the pinned path.
        let pin = format!("{}/{}", pin_path.trim_end_matches('/'), name);
        if let Some(fd) = obj_get(&pin) {
            report_pinned_capacity_drift(name, map_type, &fd);
            out.insert(name.clone(), (fd, map_type));
            continue;
        }
        let fd = raw_map_create(name, def, btf_fd)?;
        // Best-effort pin so sibling objects reuse the same map. A racing
        // EEXIST is fine - re-fetch the existing pin instead.
        match obj_pin(fd.as_raw_fd(), &pin) {
            Ok(()) => out.insert(name.clone(), (fd, map_type)),
            Err(_) => match obj_get(&pin) {
                Some(existing) => out.insert(name.clone(), (existing, map_type)),
                None => out.insert(name.clone(), (fd, map_type)),
            },
        };
    }
    Ok(out)
}

/// Pin again, under `pin_path`, the shareable maps of an object answered
/// from what an earlier load kept.
///
/// A reload wipes the pin directory and the kept object is not created anew,
/// so without this its maps would be pinned nowhere and the next object
/// sharing one (cgroup-attribution writing `DLP_TASK_SOCKET` for uprobe-dlp)
/// would create a copy of its own that nobody reads. A pin some other object
/// made first is left alone and reported, since the kept program cannot be
/// pointed at another map.
pub(super) fn repin_kept_maps<'a>(
    pin_path: &str,
    maps: impl IntoIterator<Item = (&'a str, &'a OwnedFd, u32)>,
) {
    if std::fs::create_dir_all(pin_path).is_err() {
        return;
    }
    for (name, fd, map_type) in maps {
        if name.starts_with('.') || !is_shareable_map(map_type) {
            continue;
        }
        let pin = format!("{}/{}", pin_path.trim_end_matches('/'), name);
        if let Some(existing) = obj_get(&pin) {
            if map_id(&existing) != map_id(fd) {
                tracing::warn!(
                    map = name,
                    pin = %pin,
                    "a kept map is shadowed by another object's pin: the objects sharing it \
                     read different copies until the agent restarts"
                );
            }
            continue;
        }
        if let Err(e) = obj_pin(fd.as_raw_fd(), &pin) {
            tracing::warn!(map = name, error = %e, "kept map could not be pinned again");
        }
    }
}

fn map_id(fd: &OwnedFd) -> Option<u32> {
    let dup = fd.try_clone().ok()?;
    MapData::from_fd(dup)
        .ok()?
        .info()
        .ok()
        .map(|info| info.id())
}

/// True for the maps `aya_obj` makes of an object's `.rodata`, `.data` and
/// `.bss` sections.
fn is_data_section(def: &aya_obj::Map) -> bool {
    use aya_obj::EbpfSectionKind;
    matches!(
        def.section_kind(),
        EbpfSectionKind::Rodata | EbpfSectionKind::Data | EbpfSectionKind::Bss
    )
}

/// Create the map behind one of an object's data sections, holding what the
/// section holds, and freeze it when the section is read-only.
///
/// Never pinned and never shared: two objects both carry a `.rodata`, each
/// with its own content, and a reused pin would hand one the other's bytes.
/// The freeze is what lets the verifier treat the section as constant, which
/// a kfunc taking a constant string asks for; a kernel refusing it leaves the
/// map writable, the verifier then refuses the program reading such a
/// string, and the caller's fallback for that program applies.
fn data_section_map(
    name: &str,
    def: &aya_obj::Map,
    btf_fd: Option<RawFd>,
) -> Result<OwnedFd, KfuncLoaderError> {
    let fd = raw_map_create(name, def, btf_fd)?;
    let data = def.data();
    if !data.is_empty() {
        let key = 0u32;
        let mut attr = MapUpdateAttr {
            map_fd: u32::try_from(fd.as_raw_fd()).unwrap_or_default(),
            key: (&raw const key) as u64,
            value: data.as_ptr() as u64,
            ..Default::default()
        };
        // SAFETY: `attr` is a live `#[repr(C)]` local of exactly the size passed, laid out as the
        // union member the kernel reads for this command; `key` and `data` outlive the call and
        // `data` is exactly the value size the map was created with.
        let rc = unsafe {
            bpf(
                BPF_MAP_UPDATE_ELEM,
                (&raw mut attr).cast(),
                std::mem::size_of::<MapUpdateAttr>(),
            )
        };
        if rc < 0 {
            return Err(KfuncLoaderError::MapCreate {
                name: name.to_owned(),
                errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
            });
        }
    }
    if def.section_kind() == aya_obj::EbpfSectionKind::Rodata
        && let Err(err) = super::map_freeze::freeze_fd(name, fd.as_fd())
    {
        tracing::warn!(map = name, error = %err, "a read-only section was left writable");
    }
    Ok(fd)
}

/// Say when a pinned map is reused at a capacity the plan no longer asks for.
///
/// A pin outlives the process that created it, and `BPF_MAP_CREATE` is the
/// only moment a capacity is chosen, so a table sized by a configuration
/// that has since changed keeps its old size until the agent restarts with
/// the pin directory cleared. That is reported here rather than silently
/// accepted, because the operator who raised `threatintel.max_entries` and
/// saw the same eviction count would otherwise have nothing to go on.
fn report_pinned_capacity_drift(name: &str, map_type: u32, fd: &OwnedFd) {
    let Some(wanted) = super::map_sizing::override_for(name, map_type) else {
        return;
    };
    let Ok(dup) = fd.try_clone() else {
        return;
    };
    let Ok(data) = MapData::from_fd(dup) else {
        return;
    };
    let Ok(info) = data.info() else {
        return;
    };
    let actual = info.max_entries();
    if actual != wanted {
        tracing::warn!(
            map = name,
            pinned_max_entries = actual,
            configured_max_entries = wanted,
            "pinned map keeps the capacity it was created with; the configured \
             size applies at the next agent start"
        );
    }
}

/// Load every program in an object, falling back to a neutralized load when the
/// device-bound attempt fails, and count the rejection the object finally
/// earned.
///
/// Only the final answer is counted. The device-bound attempt is a question
/// this loader asks on purpose - `bpf_xdp_metadata_rx_*` resolve only for a
/// program bound to a netdev - so a verifier refusing it has answered the
/// question rather than found a fault, and counting it would report every
/// driver without metadata support as a broken build.
fn load_programs_counting_rejections<S: BuildHasher>(
    elf: &[u8],
    resolver: &KfuncResolver,
    hosted: &HashMap<String, OwnedFd, S>,
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<LoadedPrograms, KfuncLoaderError> {
    // Device-bound metadata fallback: try device bound first (so
    // `bpf_xdp_metadata_rx_*` resolve), then retry neutralized.
    let result = if dev_bound_ifindex.is_some() && uses_dev_bound_metadata_kfuncs(elf) {
        match load_kfunc_programs(elf, resolver, hosted, dev_bound_ifindex, optional) {
            Ok(programs) => Ok(programs),
            Err(_) => load_kfunc_programs(elf, resolver, hosted, None, optional),
        }
    } else {
        load_kfunc_programs(elf, resolver, hosted, None, optional)
    };
    if let Err(KfuncLoaderError::ProgLoad { log, .. }) = &result
        && !log.is_empty()
    {
        VERIFIER_REJECTIONS.fetch_add(1, Ordering::Relaxed);
    }
    result
}

/// Load a complete eBPF object through the BPF token: create all maps, load
/// BTF, relocate, and load every program - all token-authorized, no aya, no
/// `CAP_BPF`. Returns the maps (wrapped for the managers) and program fds.
pub fn load_object_token(
    elf: &[u8],
    pin_path: &str,
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<TokenLoadedObject, KfuncLoaderError> {
    std::fs::create_dir_all(pin_path).map_err(|e| KfuncLoaderError::Pin {
        path: pin_path.to_owned(),
        errno: e.raw_os_error().unwrap_or(0),
    })?;
    load_object_token_maps(elf, Some(pin_path), dev_bound_ifindex, optional)
        .inspect(|_| super::bpf_guard::object_loaded())
}

/// Like [`load_object_token`], but no map is pinned and none is reused: the
/// object shares nothing with any other, and once the agent closes its fds
/// no map of it is left in the kernel or on bpffs. `dev_bound_ifindex` binds
/// the XDP programs to that device the way [`load_object_token`] does.
pub fn load_object_token_unpinned(
    elf: &[u8],
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<TokenLoadedObject, KfuncLoaderError> {
    load_object_token_maps(elf, None, dev_bound_ifindex, optional)
        .inspect(|_| super::bpf_guard::object_loaded())
}

fn load_object_token_maps(
    elf: &[u8],
    pin_path: Option<&str>,
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<TokenLoadedObject, KfuncLoaderError> {
    super::preload::load(elf, pin_path, dev_bound_ifindex, optional, || {
        load_object_token_fresh(elf, pin_path, dev_bound_ifindex, optional)
    })
}

fn load_object_token_fresh(
    elf: &[u8],
    pin_path: Option<&str>,
    dev_bound_ifindex: Option<u32>,
    optional: &[&str],
) -> Result<TokenLoadedObject, KfuncLoaderError> {
    // Pre-patch every kfunc call to a sentinel (no-op when the object has no
    // kfuncs) so `relocate_calls` does not mistake a kfunc call for a BPF-to-BPF
    // call to an unknown function. `load_kfunc_programs` restores the real
    // `(btf_id, fd_array idx)` afterward.
    let patched = prepatch_kfunc_calls(elf)?;
    super::load_measure::derived(elf, &patched);

    // The program BTF must exist before map creation so BTF-typed maps can
    // reference it. `load_kfunc_programs` reloads it for the programs; the
    // kernel dedups identical BTF, and both fds are dropped after load.
    let mut probe =
        Object::parse(&patched).map_err(|e| KfuncLoaderError::ParseObject(e.to_string()))?;
    probe
        .fixup_and_sanitize_btf(|| Some(|_| true))
        .map_err(|e| KfuncLoaderError::SanitizeBtf(e.to_string()))?;
    let btf_bytes = probe.btf.as_ref().map(aya_obj::btf::Btf::to_bytes);
    let btf_fd = match btf_bytes {
        Some(ref b) if !b.is_empty() => Some(load_btf(b)?),
        _ => None,
    };

    let created = create_object_maps(&patched, pin_path, btf_fd.as_ref().map(AsRawFd::as_raw_fd))?;

    // Hand the created map fds to the shared program loader as "hosted" maps;
    // it relocates against them and loads every program with the token.
    let hosted: HashMap<String, OwnedFd> = created
        .iter()
        .map(|(name, (fd, _))| Ok((name.clone(), fd.try_clone()?)))
        .collect::<io::Result<_>>()
        .map_err(|e| KfuncLoaderError::MapWrap(e.to_string()))?;

    let resolver = KfuncResolver::new()?;
    let loaded_programs = load_programs_counting_rejections(
        &patched,
        &resolver,
        &hosted,
        dev_bound_ifindex,
        optional,
    )?;
    drop(btf_fd);

    let mut maps = HashMap::new();
    let mut map_types = HashMap::new();
    for (name, (fd, map_type)) in created {
        map_types.insert(name.clone(), map_type);
        maps.insert(name, wrap_map_data(fd, map_type)?);
    }

    // `hosted` (dup'd raw fds, one per map) outlived the program load; hand it
    // on so tail-call wiring can update `ProgramArray`s by raw fd.
    Ok(TokenLoadedObject {
        maps,
        programs: loaded_programs.programs,
        refused: loaded_programs.refused,
        degraded: loaded_programs.degraded,
        hosted,
        map_types,
    })
}

#[cfg(test)]
mod tests {
    /// A relocatable eBPF object holding `code` in `.text` and nothing else.
    fn object_with_text(code: &[u8]) -> Vec<u8> {
        let names = b"\0.text\0.shstrtab\0";
        let text_off = 64usize;
        let names_off = text_off + code.len();
        let headers_off = (names_off + names.len()).next_multiple_of(8);
        let mut elf = Vec::new();
        elf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        elf.extend_from_slice(&[0; 8]);
        elf.extend_from_slice(&1u16.to_le_bytes());
        elf.extend_from_slice(&247u16.to_le_bytes());
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&(headers_off as u64).to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
        for half in [64u16, 0, 0, 64, 3, 2] {
            elf.extend_from_slice(&half.to_le_bytes());
        }
        elf.extend_from_slice(code);
        elf.extend_from_slice(names);
        elf.resize(headers_off, 0);
        let header =
            |elf: &mut Vec<u8>, name: u32, kind: u32, flags: u64, off: usize, size: usize| {
                elf.extend_from_slice(&name.to_le_bytes());
                elf.extend_from_slice(&kind.to_le_bytes());
                elf.extend_from_slice(&flags.to_le_bytes());
                elf.extend_from_slice(&0u64.to_le_bytes());
                elf.extend_from_slice(&(off as u64).to_le_bytes());
                elf.extend_from_slice(&(size as u64).to_le_bytes());
                elf.extend_from_slice(&0u32.to_le_bytes());
                elf.extend_from_slice(&0u32.to_le_bytes());
                elf.extend_from_slice(&8u64.to_le_bytes());
                elf.extend_from_slice(&0u64.to_le_bytes());
            };
        header(&mut elf, 0, 0, 0, 0, 0);
        header(&mut elf, 1, 1, 0x6, text_off, code.len());
        header(&mut elf, 7, 3, 0, names_off, names.len());
        elf
    }

    fn insn(code: u8, off: i16) -> [u8; 8] {
        let off = off.to_le_bytes();
        [code, 0x21, off[0], off[1], 0, 0, 0, 0]
    }

    #[test]
    fn a_sentinel_load_takes_the_offset_given_and_nothing_else_moves() {
        let code: Vec<u8> = [
            insn(super::BPF_LDX_MEM_DW, 0x7f00),
            insn(super::BPF_LDX_MEM_DW, 0x7f08),
            insn(super::BPF_LDX_MEM_DW, 16),
            insn(0x61, 0x7f00),
        ]
        .concat();
        let elf = object_with_text(&code);
        let patched =
            super::patch_field_offsets(&elf, &[(0x7f00, 2_456), (0x7f08, 128)]).expect("parses");
        let text = &patched[64..64 + code.len()];
        let offsets: Vec<i16> = text
            .as_chunks::<8>()
            .0
            .iter()
            .map(|i| i16::from_le_bytes([i[2], i[3]]))
            .collect();
        assert_eq!(offsets, vec![2_456, 128, 16, 0x7f00]);
        assert_eq!(patched.len(), elf.len());
        assert_eq!(&patched[64 + code.len()..], &elf[64 + code.len()..]);
    }

    #[test]
    fn a_sentinel_no_pair_names_is_left_for_the_verifier_to_refuse() {
        let code = insn(super::BPF_LDX_MEM_DW, 0x7f08);
        let elf = object_with_text(&code);
        let patched = super::patch_field_offsets(&elf, &[(0x7f00, 2_456)]).expect("parses");
        assert_eq!(patched, elf);
        assert!(super::patch_field_offsets(b"not an object", &[]).is_err());
    }

    #[test]
    fn a_missing_module_is_named_with_its_kfuncs_and_the_programs_calling_them() {
        let site = |section_index, name: &str| super::KfuncSite {
            section_index,
            offset: 0,
            name: name.to_string(),
        };
        let sites = vec![
            site(3, "bpf_dynptr_from_skb"),
            site(3, "bpf_skb_ct_lookup"),
            site(3, "bpf_ct_release"),
            site(5, "bpf_skb_ct_lookup"),
            site(7, "bpf_xdp_ct_lookup"),
        ];
        let programs = std::collections::HashMap::from([
            (3, vec!["tc_conntrack".to_string()]),
            (5, vec!["tc_conntrack_egress".to_string()]),
            (7, vec!["xdp_firewall".to_string()]),
        ]);
        let refusal = super::missing_module(&sites, &|n| n == "bpf_dynptr_from_skb", &programs)
            .expect("a refusal");
        let text = refusal.to_string();
        assert!(
            matches!(&refusal, super::KfuncLoaderError::ModuleNotLoaded { modules, .. }
                if modules == &["nf_conntrack"]),
            "{text}"
        );
        assert!(
            text.starts_with(
                "`tc_conntrack`, `tc_conntrack_egress` and `xdp_firewall` call \
                 `bpf_skb_ct_lookup`, `bpf_ct_release` and `bpf_xdp_ct_lookup`, registered by \
                 kernel module `nf_conntrack`, which is not loaded"
            ),
            "{text}"
        );
        assert!(
            text.contains("load it with `modprobe nf_conntrack`"),
            "{text}"
        );
    }

    #[test]
    fn a_call_from_a_shared_subprogram_names_every_program() {
        let sites = vec![super::KfuncSite {
            section_index: 2,
            offset: 0,
            name: "bpf_ct_release".to_string(),
        }];
        let programs = std::collections::HashMap::from([
            (4, vec!["tc_conntrack".to_string()]),
            (6, vec!["tc_conntrack_egress".to_string()]),
        ]);
        let text = super::missing_module(&sites, &|_| false, &programs)
            .expect("refusal")
            .to_string();
        assert!(
            text.starts_with("`tc_conntrack` and `tc_conntrack_egress` call `bpf_ct_release`"),
            "{text}"
        );
    }

    #[test]
    fn a_missing_tunnel_module_degrades_the_program_rather_than_refusing_it() {
        let site = |name: &str| super::KfuncSite {
            section_index: 2,
            offset: 0,
            name: name.to_string(),
        };
        let sites = vec![
            site("bpf_skb_get_xfrm_info"),
            site("bpf_skb_set_xfrm_info"),
            site("bpf_skb_set_fou_encap"),
        ];
        let programs = std::collections::HashMap::from([(2, vec!["tc_nat_egress".to_string()])]);
        assert!(super::missing_module(&sites, &|_| false, &programs).is_none());
        for kfunc in [
            "bpf_skb_get_xfrm_info",
            "bpf_skb_set_xfrm_info",
            "bpf_skb_set_fou_encap",
        ] {
            assert!(super::is_optional_kfunc(kfunc), "{kfunc}");
            assert!(
                super::super::kfunc::owning_module(kfunc).is_some(),
                "{kfunc}"
            );
        }
    }

    #[test]
    fn a_module_that_resolves_or_a_vmlinux_kfunc_is_no_refusal() {
        let sites = vec![
            super::KfuncSite {
                section_index: 1,
                offset: 0,
                name: "bpf_skb_ct_lookup".to_string(),
            },
            super::KfuncSite {
                section_index: 1,
                offset: 8,
                name: "bpf_dynptr_from_skb".to_string(),
            },
        ];
        let none = std::collections::HashMap::new();
        assert!(super::missing_module(&sites, &|_| true, &none).is_none());
        assert!(
            super::missing_module(&sites[1..], &|_| false, &none).is_none(),
            "an unresolved vmlinux kfunc keeps the resolver's own error"
        );
        let unnamed = super::missing_module(&sites[..1], &|_| false, &none).expect("refusal");
        assert!(
            unnamed
                .to_string()
                .starts_with("programs in this object call ")
        );
    }

    use super::*;

    #[test]
    fn each_load_result_is_measured_as_its_outcome() {
        use domain::prog_measure::MeasuredOutcome;

        assert_eq!(
            measured_report::<()>(&Ok(())).outcome,
            MeasuredOutcome::Loaded
        );
        let guard = measured_report::<()>(&Err(KfuncLoaderError::RefusedByLoadGuard {
            name: "p".to_owned(),
        }));
        assert_eq!(guard, LoadReport::refused(libc::EPERM));
        let verifier = measured_report::<()>(&Err(KfuncLoaderError::ProgLoad {
            name: "p".to_owned(),
            prog_type: 6,
            expected_attach_type: 0,
            errno: 13,
            log: String::new(),
        }));
        assert_eq!(verifier, LoadReport::failed(Some(13)));
        let parse = measured_report::<()>(&Err(KfuncLoaderError::ParseObject("x".to_owned())));
        assert_eq!(parse, LoadReport::failed(None));
    }

    #[test]
    fn the_verifier_accounting_line_yields_processed_and_limit() {
        let log = "processed 214301 insns (limit 1000000) max_states_per_insn 4 \
                   total_states 1421 peak_states 1421 mark_read 12\n";
        assert_eq!(parse_processed_insns(log), Some((214_301, 1_000_000)));
    }

    #[test]
    fn a_stats_line_without_a_limit_falls_back_to_the_kernel_constant() {
        // Losing the measurement because the kernel phrased it differently
        // would defeat the point of asking for it.
        assert_eq!(
            parse_processed_insns("processed 900000 insns total_states 3\n"),
            Some((900_000, BPF_COMPLEXITY_LIMIT_INSNS))
        );
    }

    #[test]
    fn a_log_without_accounting_reports_nothing_rather_than_a_wrong_number() {
        assert_eq!(parse_processed_insns(""), None);
        assert_eq!(parse_processed_insns("processed insns"), None);
    }

    #[test]
    fn prepatch_noop_without_kfuncs() {
        // A minimal non-ELF blob has no relocations; prepatch must be a no-op
        // only when parsing succeeds, so assert the empty-site fast path via
        // unique_names instead (parsing arbitrary bytes would error).
        let sites: Vec<KfuncSite> = Vec::new();
        assert!(unique_names(&sites).is_empty());
    }

    #[test]
    fn a_bpf_token_only_adds_to_the_map_create_request() {
        // The token authorizes the request, it must not shape it. If a token
        // could reach any of the layout fields, a tokened and an untokened
        // create would produce maps the typed userspace wrapper binds
        // differently - the failure being silent in both directions. Nothing
        // but the flag and the fd may differ.
        let layout = MapCreateAttr {
            map_type: 1,
            key_size: 8,
            value_size: 16,
            max_entries: 10240,
            map_flags: 0,
            map_extra: 0,
            btf_key_type_id: 7,
            btf_value_type_id: 9,
            btf_fd: 5,
            ..Default::default()
        };

        let mut untokened = layout;
        apply_bpf_token(&mut untokened, None);

        let mut tokened = layout;
        apply_bpf_token(&mut tokened, Some(42));

        assert_eq!(untokened.key_size, tokened.key_size);
        assert_eq!(untokened.value_size, tokened.value_size);
        assert_eq!(untokened.max_entries, tokened.max_entries);
        assert_eq!(untokened.map_extra, tokened.map_extra);
        assert_eq!(untokened.map_type, tokened.map_type);
        assert_eq!(untokened.btf_key_type_id, tokened.btf_key_type_id);
        assert_eq!(untokened.btf_value_type_id, tokened.btf_value_type_id);
        assert_eq!(untokened.btf_fd, tokened.btf_fd);

        assert_eq!(untokened.map_token_fd, 0);
        assert_eq!(untokened.map_flags, 0);
        assert_eq!(tokened.map_token_fd, 42);
        assert_eq!(tokened.map_flags, crate::ebpf::bpf_token::BPF_F_TOKEN_FD);
    }

    #[test]
    fn bloom_filter_passes_only_the_value_btf_id() {
        use aya_obj::generated::bpf_map_type as t;
        // Keyless map: a key type id makes BPF_MAP_CREATE fail, but the value
        // type is accepted and checked.
        let ids = btf_type_ids(t::BPF_MAP_TYPE_BLOOM_FILTER as u32, 7, 9, 5);
        assert_eq!(
            ids,
            BtfMapIds {
                key_type_id: 0,
                value_type_id: 9,
                btf_fd: 5,
            }
        );
    }

    #[test]
    fn deny_listed_types_pass_no_btf_at_all() {
        use aya_obj::generated::bpf_map_type as t;
        // The exact set aya refuses BTF for (libbpf issue #355).
        for map_type in [
            t::BPF_MAP_TYPE_PERF_EVENT_ARRAY,
            t::BPF_MAP_TYPE_CGROUP_ARRAY,
            t::BPF_MAP_TYPE_STACK_TRACE,
            t::BPF_MAP_TYPE_ARRAY_OF_MAPS,
            t::BPF_MAP_TYPE_HASH_OF_MAPS,
            t::BPF_MAP_TYPE_DEVMAP,
            t::BPF_MAP_TYPE_DEVMAP_HASH,
            t::BPF_MAP_TYPE_CPUMAP,
            t::BPF_MAP_TYPE_XSKMAP,
            t::BPF_MAP_TYPE_SOCKMAP,
            t::BPF_MAP_TYPE_SOCKHASH,
            t::BPF_MAP_TYPE_QUEUE,
            t::BPF_MAP_TYPE_STACK,
            t::BPF_MAP_TYPE_RINGBUF,
        ] {
            let map_type = map_type as u32;
            let ids = btf_type_ids(map_type, 7, 9, 5);
            assert_eq!(
                ids,
                BtfMapIds {
                    key_type_id: 0,
                    value_type_id: 0,
                    btf_fd: 0,
                },
                "map type {map_type} must not carry BTF ids"
            );
        }
    }

    #[test]
    fn keyed_types_pass_both_btf_ids() {
        use aya_obj::generated::bpf_map_type as t;
        for map_type in [
            t::BPF_MAP_TYPE_HASH,
            t::BPF_MAP_TYPE_ARRAY,
            t::BPF_MAP_TYPE_PERCPU_ARRAY,
            t::BPF_MAP_TYPE_PERCPU_HASH,
            t::BPF_MAP_TYPE_LRU_HASH,
            t::BPF_MAP_TYPE_LRU_PERCPU_HASH,
            t::BPF_MAP_TYPE_LPM_TRIE,
            t::BPF_MAP_TYPE_PROG_ARRAY,
            t::BPF_MAP_TYPE_SK_STORAGE,
        ] {
            let map_type = map_type as u32;
            let ids = btf_type_ids(map_type, 7, 9, 5);
            assert_eq!(
                ids,
                BtfMapIds {
                    key_type_id: 7,
                    value_type_id: 9,
                    btf_fd: 5,
                },
                "map type {map_type} must carry both BTF ids"
            );
        }
    }

    #[test]
    fn redirect_maps_take_the_value_size_the_typed_wrapper_expects() {
        use aya_obj::generated::bpf_map_type as t;

        // The typed DevMap / CpuMap wrappers read the same feature probe, so
        // whatever it reports here, map and wrapper must agree on the size.
        let devmap_expected = if prog_id_supported(aya::sys::is_devmap_prog_id_supported) {
            8
        } else {
            4
        };
        let cpumap_expected = if prog_id_supported(aya::sys::is_cpumap_prog_id_supported) {
            8
        } else {
            4
        };
        assert_eq!(
            value_size_override(t::BPF_MAP_TYPE_DEVMAP as u32),
            Some(devmap_expected)
        );
        assert_eq!(
            value_size_override(t::BPF_MAP_TYPE_DEVMAP_HASH as u32),
            Some(devmap_expected)
        );
        assert_eq!(
            value_size_override(t::BPF_MAP_TYPE_CPUMAP as u32),
            Some(cpumap_expected)
        );
        assert_eq!(value_size_override(t::BPF_MAP_TYPE_RINGBUF as u32), Some(0));
        assert_eq!(value_size_override(t::BPF_MAP_TYPE_HASH as u32), None);
    }

    #[test]
    fn unique_names_dedupes_first_seen() {
        let sites = vec![
            KfuncSite {
                section_index: 1,
                offset: 0,
                name: "bpf_ct_release".into(),
            },
            KfuncSite {
                section_index: 1,
                offset: 16,
                name: "bpf_skb_ct_lookup".into(),
            },
            KfuncSite {
                section_index: 1,
                offset: 32,
                name: "bpf_ct_release".into(),
            },
        ];
        let names = unique_names(&sites);
        assert_eq!(names, vec!["bpf_ct_release", "bpf_skb_ct_lookup"]);
    }

    #[test]
    fn ring_buffers_are_never_shared_between_objects() {
        use aya_obj::generated::bpf_map_type::*;
        // Seven programs declare a ring named `EVENTS`; one kernel ring behind
        // them would be drained once per loaded program.
        assert!(!is_shareable_map(BPF_MAP_TYPE_RINGBUF as u32));
        // Lookup tables stay shared - that is what the pinning is for.
        for shared in [
            BPF_MAP_TYPE_ARRAY,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            BPF_MAP_TYPE_HASH,
            BPF_MAP_TYPE_LRU_HASH,
            BPF_MAP_TYPE_LPM_TRIE,
            BPF_MAP_TYPE_PROG_ARRAY,
        ] {
            assert!(is_shareable_map(shared as u32));
        }
    }

    #[test]
    fn an_lsm_section_loads_as_an_lsm_program_and_keeps_its_hook() {
        assert_eq!(BPF_PROG_TYPE_LSM, 29);
        assert_eq!(BPF_LSM_MAC, 27);
        assert_eq!(
            prog_attrs(&ProgramSection::Lsm { sleepable: false }),
            (29, 27, 0)
        );
        assert_eq!(
            prog_attrs(&ProgramSection::Lsm { sleepable: true }),
            (29, 27, BPF_F_SLEEPABLE)
        );
        assert_eq!(lsm_hook_of("lsm/socket_connect"), Some("socket_connect"));
        assert_eq!(lsm_hook_of("lsm.s/file_open"), Some("file_open"));
        assert_eq!(lsm_hook_of("lsm/"), None);
        assert_eq!(lsm_hook_of("raw_tracepoint/sys_enter"), None);
    }

    #[test]
    fn the_built_lsm_object_names_its_six_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-exec-network"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        let mut hooks: Vec<String> = lsm_hooks(&elf).expect("parse").into_values().collect();
        hooks.sort();
        assert_eq!(
            hooks,
            vec![
                "socket_accept",
                "socket_connect",
                "socket_create",
                "socket_recvmsg",
                "socket_sendmsg",
                "task_prctl"
            ]
        );
    }

    #[test]
    fn the_built_exec_digest_object_names_its_three_hooks_one_sleepable() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-exec-digest"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        let hooks = lsm_hooks(&elf).expect("parse");
        let obj = Object::parse(&elf).expect("object");
        let mut by_program: Vec<(String, String)> = obj
            .programs
            .iter()
            .map(|(name, p)| (name.clone(), hooks[&p.section_index].clone()))
            .collect();
        by_program.sort();
        assert_eq!(
            by_program,
            vec![
                (
                    super::super::exec_digest::EXEC_DIGEST_EXEC_PROGRAM.to_string(),
                    "bprm_committed_creds".to_string()
                ),
                (
                    super::super::exec_digest::EXEC_DIGEST_OPEN_PROGRAM.to_string(),
                    "file_open".to_string()
                ),
                (
                    super::super::exec_digest::EXEC_DIGEST_TRUNCATE_PROGRAM.to_string(),
                    "path_truncate".to_string()
                ),
            ]
        );
    }

    #[test]
    fn the_built_write_refusal_object_names_its_three_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-write-refusal"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        let mut hooks: Vec<String> = lsm_hooks(&elf).expect("parse").into_values().collect();
        hooks.sort();
        assert_eq!(hooks, vec!["file_open", "path_truncate", "task_prctl"]);
    }

    #[test]
    fn the_built_host_refuse_object_names_its_fourteen_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-host-refuse"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        let mut hooks: Vec<String> = lsm_hooks(&elf).expect("parse").into_values().collect();
        hooks.sort();
        assert_eq!(
            hooks,
            vec![
                "bprm_check_security",
                "bprm_creds_from_file",
                "kernel_load_data",
                "kernel_read_file",
                "move_mount",
                "path_chroot",
                "ptrace_access_check",
                "sb_mount",
                "socket_accept",
                "socket_bind",
                "socket_connect",
                "socket_sendmsg",
                "task_fix_setuid",
                "task_prctl"
            ]
        );
    }

    #[test]
    fn the_built_guard_object_names_the_bpf_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-bpf-guard"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        // Both arities of the `bpf` hook share its section, so each program
        // is resolved to its hook through the section it sits in.
        let hooks = lsm_hooks(&elf).expect("parse");
        let obj = Object::parse(&elf).expect("object");
        let mut by_program: Vec<(String, String)> = obj
            .programs
            .iter()
            .map(|(name, p)| (name.clone(), hooks[&p.section_index].clone()))
            .collect();
        by_program.sort();
        assert_eq!(
            by_program,
            vec![
                ("bpf_guard_cmd3".to_string(), "bpf".to_string()),
                ("bpf_guard_cmd4".to_string(), "bpf".to_string()),
                ("bpf_guard_map".to_string(), "bpf_map".to_string()),
                ("bpf_guard_pin".to_string(), "inode_permission".to_string()),
            ]
        );
    }

    #[test]
    fn the_built_tamper_guard_object_names_its_five_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/lsm-tamper-guard"
        );
        // The object exists only once the eBPF programs were built.
        let Ok(elf) = std::fs::read(path) else {
            return;
        };
        let hooks = lsm_hooks(&elf).expect("parse");
        let obj = Object::parse(&elf).expect("object");
        let mut by_program: Vec<(String, String)> = obj
            .programs
            .iter()
            .map(|(name, p)| (name.clone(), hooks[&p.section_index].clone()))
            .collect();
        by_program.sort();
        let mut expected: Vec<(String, String)> = super::super::tamper_guard::TAMPER_GUARD_PROGRAMS
            .iter()
            .map(|(program, hook, _)| {
                (
                    (*program).to_string(),
                    hook.trim_start_matches("bpf_lsm_").to_string(),
                )
            })
            .collect();
        expected.sort();
        assert_eq!(by_program, expected);
    }

    #[test]
    fn prog_attrs_maps_sections() {
        assert_eq!(
            prog_attrs(&ProgramSection::SchedClassifier),
            (BPF_PROG_TYPE_SCHED_CLS, 0, 0)
        );
    }

    #[test]
    fn the_program_types_we_emit_are_the_numbers_the_kernel_reads() {
        // Written out rather than compared with the bindings they now come
        // from, which would assert nothing. A wrong number loads: the kernel
        // takes the program as the type the number names, and the refusal
        // arrives later as a helper the real type is allowed. The join hook
        // went out as 15, `BPF_PROG_TYPE_CGROUP_DEVICE`, and the verifier
        // answered that a program of that type cannot use
        // `bpf_get_socket_cookie`.
        assert_eq!(BPF_PROG_TYPE_KPROBE, 2);
        assert_eq!(BPF_PROG_TYPE_SCHED_CLS, 3);
        assert_eq!(BPF_PROG_TYPE_XDP, 6);
        assert_eq!(BPF_PROG_TYPE_CGROUP_SOCK, 9);
        assert_eq!(BPF_PROG_TYPE_SOCK_OPS, 13);
        assert_eq!(BPF_PROG_TYPE_RAW_TRACEPOINT, 17);
        assert_eq!(BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 18);
        assert_eq!(prog_attrs(&ProgramSection::SockOps), (13, 0, 0));
        assert_eq!(BPF_PROG_TYPE_CGROUP_SKB, 8);
    }

    #[test]
    fn a_cgroup_packet_hook_loads_with_its_direction() {
        use aya_obj::programs::CgroupSkbAttachType;
        assert_eq!(
            prog_attrs(&ProgramSection::CgroupSkb {
                attach_type: Some(CgroupSkbAttachType::Ingress)
            }),
            (8, 0, 0)
        );
        assert_eq!(
            prog_attrs(&ProgramSection::CgroupSkb {
                attach_type: Some(CgroupSkbAttachType::Egress)
            }),
            (8, 1, 0)
        );
    }

    #[test]
    fn dev_bound_metadata_kfuncs_recognized() {
        assert!(is_dev_bound_metadata_kfunc("bpf_xdp_metadata_rx_hash"));
        assert!(is_dev_bound_metadata_kfunc("bpf_xdp_metadata_rx_timestamp"));
        assert!(is_dev_bound_metadata_kfunc("bpf_xdp_metadata_rx_vlan_tag"));
        assert!(!is_dev_bound_metadata_kfunc("bpf_xdp_ct_lookup"));
        assert!(!is_dev_bound_metadata_kfunc("bpf_ct_release"));
    }

    /// Build a single `call` instruction marked as a kfunc-call sentinel with
    /// `imm = name_index`, as [`prepatch_kfunc_calls`] would emit.
    fn kfunc_call_sentinel(name_index: i32) -> aya_obj::generated::bpf_insn {
        aya_obj::generated::bpf_insn {
            code: INSN_CALL,
            _bitfield_1: aya_obj::generated::bpf_insn::new_bitfield_1(0, BPF_PSEUDO_KFUNC_CALL),
            off: 0,
            imm: name_index,
        }
    }

    #[test]
    fn metadata_kfunc_neutralized_when_not_dev_bound() {
        let names = vec!["bpf_xdp_metadata_rx_hash".to_owned()];
        let mut targets = HashMap::new();
        targets.insert(
            names[0].clone(),
            KfuncTarget {
                btf_id: 4242,
                module_name: None,
                module_btf_obj_id: None,
            },
        );
        let module_slot = HashMap::new();
        let mut insns = [kfunc_call_sentinel(0)];

        rewrite_kfunc_calls(
            &mut insns,
            &names,
            &targets,
            &module_slot,
            XdpLoadMode {
                dev_bound: false,
                multi_buffer: true,
            },
            &[],
        );

        // The call became `r0 = -EOPNOTSUPP`, so the wrapper falls back.
        assert_eq!(insns[0].code, BPF_MOV64_IMM);
        assert_eq!(insns[0].dst_reg(), 0);
        assert_eq!(insns[0].imm, NEG_EOPNOTSUPP);
    }

    #[test]
    fn metadata_kfunc_kept_as_call_when_dev_bound() {
        let names = vec!["bpf_xdp_metadata_rx_hash".to_owned()];
        let mut targets = HashMap::new();
        targets.insert(
            names[0].clone(),
            KfuncTarget {
                btf_id: 4242,
                module_name: None,
                module_btf_obj_id: None,
            },
        );
        let module_slot = HashMap::new();
        let mut insns = [kfunc_call_sentinel(0)];

        rewrite_kfunc_calls(
            &mut insns,
            &names,
            &targets,
            &module_slot,
            XdpLoadMode {
                dev_bound: true,
                multi_buffer: true,
            },
            &[],
        );

        // Device-bound: stays a kfunc call resolved to the real btf id, off 0.
        assert_eq!(insns[0].code, INSN_CALL);
        assert_eq!(insns[0].imm, 4242);
        assert_eq!(insns[0].off, 0);
    }

    fn pull_call(mode: XdpLoadMode) -> aya_obj::generated::bpf_insn {
        let names = vec![super::super::xdp_pull_probe::XDP_PULL_KFUNC.to_owned()];
        let mut targets = HashMap::new();
        if mode.multi_buffer {
            targets.insert(
                names[0].clone(),
                KfuncTarget {
                    btf_id: 5151,
                    module_name: None,
                    module_btf_obj_id: None,
                },
            );
        }
        let mut insns = [kfunc_call_sentinel(0)];
        rewrite_kfunc_calls(&mut insns, &names, &targets, &HashMap::new(), mode, &[]);
        insns[0]
    }

    #[test]
    fn a_refused_pull_becomes_a_refusal_the_program_reads_as_not_pulled() {
        let insn = pull_call(XdpLoadMode {
            dev_bound: true,
            multi_buffer: false,
        });
        assert_eq!(insn.code, BPF_MOV64_IMM);
        assert_eq!(insn.dst_reg(), 0);
        assert_eq!(insn.imm, NEG_EOPNOTSUPP);
    }

    #[test]
    fn an_accepted_pull_stays_a_call_to_its_btf_id() {
        let insn = pull_call(XdpLoadMode {
            dev_bound: false,
            multi_buffer: true,
        });
        assert_eq!(insn.code, INSN_CALL);
        assert_eq!(insn.imm, 5151);
    }

    #[test]
    fn a_refused_pull_takes_the_multi_buffer_declaration_from_every_xdp_program() {
        let refused = XdpLoadMode {
            dev_bound: false,
            multi_buffer: false,
        };
        let accepted = XdpLoadMode {
            dev_bound: false,
            multi_buffer: true,
        };
        let frags = BPF_F_XDP_HAS_FRAGS;
        assert_eq!(refused.prog_flags(BPF_PROG_TYPE_XDP, frags), 0);
        assert_eq!(accepted.prog_flags(BPF_PROG_TYPE_XDP, frags), frags);
        // Only XDP carries the declaration; another program's flags stay.
        assert_eq!(
            refused.prog_flags(BPF_PROG_TYPE_LSM, BPF_F_SLEEPABLE),
            BPF_F_SLEEPABLE
        );
    }

    #[test]
    fn the_dynptr_user_read_and_the_tunnel_kfuncs_are_the_optional_ones() {
        assert_eq!(
            OPTIONAL_KFUNCS,
            &[
                "bpf_probe_read_user_dynptr",
                "bpf_skb_get_xfrm_info",
                "bpf_skb_set_xfrm_info",
                "bpf_skb_set_fou_encap",
            ]
        );
        assert!(is_optional_kfunc("bpf_probe_read_user_dynptr"));
        assert!(!is_optional_kfunc("bpf_copy_from_user_dynptr"));
        assert!(!is_optional_kfunc("bpf_xdp_ct_lookup"));
    }

    #[test]
    fn optional_calls_are_listed_once_in_first_seen_order() {
        let names = vec![
            "bpf_xdp_ct_lookup".to_owned(),
            "bpf_probe_read_user_dynptr".to_owned(),
        ];
        let plain = aya_obj::generated::bpf_insn {
            code: BPF_MOV64_IMM,
            ..kfunc_call_sentinel(1)
        };
        let insns = [
            kfunc_call_sentinel(0),
            kfunc_call_sentinel(1),
            plain,
            kfunc_call_sentinel(1),
            kfunc_call_sentinel(7),
        ];
        assert_eq!(
            optional_kfunc_calls(&insns, &names),
            vec!["bpf_probe_read_user_dynptr".to_owned()]
        );
        assert!(optional_kfunc_calls(&insns[..1], &names).is_empty());
    }

    #[test]
    fn a_neutral_kfunc_becomes_eopnotsupp_and_needs_no_target() {
        let names = vec![
            "bpf_ct_release".to_owned(),
            "bpf_probe_read_user_dynptr".to_owned(),
        ];
        // Only the hard requirement resolved: the optional one is undeclared
        // and must never be looked up.
        let mut targets = HashMap::new();
        targets.insert(
            names[0].clone(),
            KfuncTarget {
                btf_id: 77,
                module_name: None,
                module_btf_obj_id: None,
            },
        );
        let module_slot = HashMap::new();
        let mut insns = [kfunc_call_sentinel(0), kfunc_call_sentinel(1)];

        rewrite_kfunc_calls(
            &mut insns,
            &names,
            &targets,
            &module_slot,
            XdpLoadMode {
                dev_bound: false,
                multi_buffer: true,
            },
            &["bpf_probe_read_user_dynptr".to_owned()],
        );

        assert_eq!(insns[0].code, INSN_CALL);
        assert_eq!(insns[0].imm, 77);
        assert_eq!(insns[1].code, BPF_MOV64_IMM);
        assert_eq!(insns[1].dst_reg(), 0);
        assert_eq!(insns[1].src_reg(), 0);
        assert_eq!(insns[1].imm, NEG_EOPNOTSUPP);
    }

    #[test]
    fn map_create_attr_matches_kernel_layout() {
        // The raw map_create attr must byte-match the kernel's bpf_attr
        // map_create union member up to and including map_token_fd; a layout
        // drift would corrupt every BPF_MAP_CREATE. Newer kernels append
        // fields after it, which this attr never sets: the kernel reads a
        // shorter attr as zero past its end, and a kernel at the floor would
        // refuse a longer one carrying a field it does not know.
        use aya_obj::generated::bpf_attr__bindgen_ty_1 as Kernel;
        use std::mem::{offset_of, size_of};

        assert_eq!(
            size_of::<MapCreateAttr>(),
            offset_of!(Kernel, map_token_fd) + size_of::<i32>(),
        );
        assert_eq!(
            offset_of!(MapCreateAttr, map_extra),
            offset_of!(Kernel, map_extra)
        );
        assert_eq!(
            offset_of!(MapCreateAttr, value_type_btf_obj_fd),
            offset_of!(Kernel, value_type_btf_obj_fd),
        );
        assert_eq!(
            offset_of!(MapCreateAttr, map_token_fd),
            offset_of!(Kernel, map_token_fd),
        );
    }
}
