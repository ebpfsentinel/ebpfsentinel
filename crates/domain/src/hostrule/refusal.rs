//! What the refusal program is handed: rules compiled to kernel keys.
//!
//! A refusal cannot be decided after the fact, so a rule asking for
//! `refuse` is not evaluated on the events user space hears of: it is
//! compiled here into the keys an LSM program looks up at the hook the
//! intention maps to, and decided there. A rule naming an intention only
//! that program reports, `process.chroots` or `crypto_socket.binds`, is
//! compiled the same way whether it refuses or alerts.
//!
//! The kernel reads little: the caller's executable as a device and inode,
//! its user id, the object of the call (the new executable, a port, an
//! algorithm) and the caller's cgroup. Every other matcher is refused when
//! the rule loads, the refusal naming the fields that can be used and why.
//! The paths here are still names; the adapter resolves each to a device
//! and inode when it writes the map.

use std::collections::BTreeMap;

use crate::firewall::entity::RuleMode;

use super::error::HostRuleError;
use super::event::IntentEvent;
use super::field::FieldValue;
use super::intent::Intent;
use super::rule::{HostRule, IntentBlock, Test};

/// Most keys the refusal map holds; a set needing more is refused with the
/// count.
pub const HOST_REFUSE_MAX_KEYS: usize = 4096;

/// Most algorithm names, prefixes included, the set may refuse on.
pub const HOST_REFUSE_MAX_ALGORITHMS: usize = 1024;

/// Most user ids one entry carries, the kernel comparing each in turn.
pub const HOST_REFUSE_MAX_UIDS: usize = 8;

/// Longest algorithm name the kernel compares, the size of `salg_name`
/// less its terminating zero.
pub const HOST_REFUSE_ALGORITHM_MAX: usize = 63;

/// Longest algorithm type the kernel compares: the first eight bytes of
/// `salg_type` are its key.
pub const HOST_REFUSE_ALGORITHM_TYPE_MAX: usize = 8;

/// Why a refusal carries no sequence.
pub(super) const NO_SEQUENCE: &str = "`refuse` is decided in the kernel on one event, and the \
     kernel holds no sequence: drop `followed_by`, or keep `alert` alone";

/// The kernel hook a refusing intention maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefuseHook {
    /// `bprm_check_security`: a process calling exec.
    Exec,
    /// `socket_connect`, internet families.
    Connect,
    /// `socket_bind`, internet families.
    Bind,
    /// `path_chroot`.
    Chroot,
    /// `socket_bind` on an `AF_ALG` socket.
    AlgBind,
    /// `task_fix_setuid` and `bprm_creds_from_file`: a process becoming
    /// root by a call or by a set-user-id file.
    GainsRoot,
    /// `kernel_read_file` and `kernel_load_data`, for a module.
    ModuleLoad,
    /// `ptrace_access_check`, in attach mode.
    Ptrace,
    /// `sb_mount` and `move_mount`.
    Mount,
}

impl RefuseHook {
    /// Every hook, in a stable order.
    pub const ALL: [RefuseHook; 9] = [
        Self::Exec,
        Self::Connect,
        Self::Bind,
        Self::Chroot,
        Self::AlgBind,
        Self::GainsRoot,
        Self::ModuleLoad,
        Self::Ptrace,
        Self::Mount,
    ];

    /// The hook `intent` refuses at, `None` for an intention that cannot.
    #[must_use]
    pub fn for_intent(intent: Intent) -> Option<Self> {
        match intent {
            Intent::ProcessStarts => Some(Self::Exec),
            Intent::ProcessConnects => Some(Self::Connect),
            Intent::ProcessListens => Some(Self::Bind),
            Intent::ProcessChroots => Some(Self::Chroot),
            Intent::CryptoSocketBinds => Some(Self::AlgBind),
            Intent::ProcessGainsRoot => Some(Self::GainsRoot),
            Intent::KernelModuleLoads => Some(Self::ModuleLoad),
            Intent::ProcessTraces => Some(Self::Ptrace),
            Intent::ProcessMounts => Some(Self::Mount),
            _ => None,
        }
    }

    /// The intention the hook serves.
    #[must_use]
    pub fn intent(self) -> Intent {
        match self {
            Self::Exec => Intent::ProcessStarts,
            Self::Connect => Intent::ProcessConnects,
            Self::Bind => Intent::ProcessListens,
            Self::Chroot => Intent::ProcessChroots,
            Self::AlgBind => Intent::CryptoSocketBinds,
            Self::GainsRoot => Intent::ProcessGainsRoot,
            Self::ModuleLoad => Intent::KernelModuleLoads,
            Self::Ptrace => Intent::ProcessTraces,
            Self::Mount => Intent::ProcessMounts,
        }
    }

    /// Whether the refusal program is the only source of `intent`, so a
    /// rule naming it is compiled for the kernel even when it only alerts.
    #[must_use]
    pub fn only_source_of(intent: Intent) -> bool {
        matches!(
            intent,
            Intent::ProcessChroots
                | Intent::CryptoSocketBinds
                | Intent::ProcessGainsRoot
                | Intent::KernelModuleLoads
                | Intent::ProcessTraces
                | Intent::ProcessMounts
        )
    }

    /// The intentions that can refuse, for a refusal message.
    #[must_use]
    pub fn intents_that_refuse() -> String {
        Self::ALL
            .iter()
            .map(|h| format!("`{}`", h.intent()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The LSM hook, as the kernel names it.
    #[must_use]
    pub fn lsm_hook(self) -> &'static str {
        match self {
            Self::Exec => "bprm_check_security",
            Self::Connect => "socket_connect",
            Self::Bind | Self::AlgBind => "socket_bind",
            Self::Chroot => "path_chroot",
            Self::GainsRoot => "task_fix_setuid",
            Self::ModuleLoad => "kernel_read_file",
            Self::Ptrace => "ptrace_access_check",
            Self::Mount => "sb_mount",
        }
    }

    /// The fields of the intention the kernel reads, as a refusal lists
    /// them.
    fn readable(self) -> &'static str {
        match self {
            Self::Exec => {
                "`exe` (`in`), `parent_exe` (`in`, `not_in`) and `parent_uid` (`in`, `not_in`)"
            }
            Self::Connect => {
                "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`), `remote_port` (`in`) and \
                 `protocol` (`in`)"
            }
            Self::Bind => {
                "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`), `local_port` (`in`) and \
                 `protocol` (`in`)"
            }
            Self::Chroot | Self::GainsRoot => "`exe` (`in`, `not_in`) and `uid` (`in`, `not_in`)",
            Self::AlgBind => {
                "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`), `algorithm_type` (`in`) and \
                 `algorithm` (`in`, or `matches` with one trailing `*`)"
            }
            Self::ModuleLoad => {
                "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`) and `module_file` (`in`)"
            }
            Self::Ptrace => {
                "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`) and `target_exe` (`in`)"
            }
            Self::Mount => "`exe` (`in`, `not_in`), `uid` (`in`, `not_in`) and `fs_type` (`in`)",
        }
    }

    /// The field naming the caller's executable.
    fn subject_field(self) -> &'static str {
        match self {
            Self::Exec => "parent_exe",
            _ => "exe",
        }
    }

    /// The field naming the caller's user.
    fn uid_field(self) -> &'static str {
        match self {
            Self::Exec => "parent_uid",
            _ => "uid",
        }
    }
}

/// What the object of the call must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalObject {
    /// Anything.
    Any,
    /// One of these files, by absolute path: an executable or a module.
    Executables(Vec<String>),
    /// One of these ports, none of them 0.
    Ports(Vec<u16>),
    /// One of these algorithm types.
    AlgorithmTypes(Vec<String>),
    /// One of these file system types.
    FsTypes(Vec<String>),
}

impl RefusalObject {
    fn keys(&self) -> Vec<ObjectKey> {
        match self {
            Self::Any => vec![ObjectKey::Any],
            Self::Executables(paths) => paths.iter().cloned().map(ObjectKey::Path).collect(),
            Self::Ports(ports) => ports.iter().copied().map(ObjectKey::Port).collect(),
            Self::AlgorithmTypes(types) => types.iter().cloned().map(ObjectKey::Type).collect(),
            Self::FsTypes(types) => types.iter().cloned().map(ObjectKey::FsType).collect(),
        }
    }
}

/// The caller's user id test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalUids {
    /// Any user.
    Any,
    /// One of these.
    In(Vec<u32>),
    /// None of these.
    NotIn(Vec<u32>),
}

/// An algorithm name test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalAlgorithm {
    /// This name exactly.
    Exact(String),
    /// Any name starting with this.
    Prefix(String),
}

/// Transport protocols an entry is limited to, as a bit set: 0 is any.
pub const REFUSE_PROTOCOL_TCP: u8 = 1;
/// See [`REFUSE_PROTOCOL_TCP`].
pub const REFUSE_PROTOCOL_UDP: u8 = 2;

/// One block of a rule, as the kernel reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalEntry {
    pub hook: RefuseHook,
    /// The caller's executable, one of these absolute paths; empty is any.
    pub subjects: Vec<String>,
    /// Executables exempted from an entry naming no subject, by absolute
    /// path: each writes a key that ends the kernel's lookup unmatched.
    pub exempt: Vec<String>,
    pub object: RefusalObject,
    pub uids: RefusalUids,
    /// [`REFUSE_PROTOCOL_TCP`] and [`REFUSE_PROTOCOL_UDP`], 0 for any.
    pub protocols: u8,
    /// The algorithm name; empty is any.
    pub algorithms: Vec<RefusalAlgorithm>,
}

/// One key of the map, as names before the adapter resolves them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKey {
    Any,
    Path(String),
    Port(u16),
    Type(String),
    FsType(String),
}

impl RefusalEntry {
    /// The keys the entry writes: one per subject and object.
    #[must_use]
    pub fn keys(&self) -> Vec<(RefuseHook, Option<String>, ObjectKey)> {
        let subjects: Vec<Option<String>> = if self.subjects.is_empty() {
            vec![None]
        } else {
            self.subjects.iter().cloned().map(Some).collect()
        };
        let mut keys = Vec::new();
        for subject in &subjects {
            for object in self.object.keys() {
                keys.push((self.hook, subject.clone(), object));
            }
        }
        keys
    }

    /// The keys exempting an executable: one per exempted executable and
    /// object, looked up before the key naming any executable, so a match
    /// there ends the lookup. It ends it for every rule: a rule naming the
    /// exempted executable at the same hook and object would hold the same
    /// key, and is refused as a collision.
    #[must_use]
    pub fn pass_keys(&self) -> Vec<(RefuseHook, Option<String>, ObjectKey)> {
        let mut keys = Vec::new();
        for subject in &self.exempt {
            for object in self.object.keys() {
                keys.push((self.hook, Some(subject.clone()), object));
            }
        }
        keys
    }
}

/// One rule the refusal program decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRule {
    pub id: String,
    /// Its number in the map values and the events, from 1.
    pub slot: u32,
    /// Whether a match refuses, rather than only being reported.
    pub refuse: bool,
    /// The mode it loaded in; the shadow book holds the one in force.
    pub mode: RuleMode,
    /// Whether a workload selector narrows it, to the cgroups learned for
    /// it.
    pub narrowed: bool,
    pub entries: Vec<RefusalEntry>,
}

/// Every rule decided in the kernel, slots in rule order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRefusalPlan {
    rules: Vec<KernelRule>,
}

impl HostRefusalPlan {
    /// The plan for `rules`, refusing two rules that would write one key and
    /// a set that does not fit the map.
    ///
    /// # Errors
    ///
    /// [`HostRuleError::Rule`] naming the rule that collides or overflows.
    pub fn build(rules: &[HostRule]) -> Result<Self, HostRuleError> {
        let mut plan = Vec::new();
        let mut owners: BTreeMap<(RefuseHook, Option<String>, ObjectKey), String> = BTreeMap::new();
        let mut algorithms = 0usize;
        for rule in rules.iter().filter(|r| r.decided_in_kernel()) {
            let refuse = |reason: String| HostRuleError::Rule {
                id: rule.id().to_string(),
                reason,
            };
            let entries = kernel_entries(rule).map_err(refuse)?;
            for entry in &entries {
                algorithms += entry.algorithms.len();
                for key in entry.keys().into_iter().chain(entry.pass_keys()) {
                    if let Some(owner) = owners.get(&key) {
                        return Err(refuse(format!(
                            "it would be looked up in the kernel under the same key as `{owner}` \
                             ({} on {}{}), and one key holds one rule: merge the two, or narrow \
                             one by `{}` or by its object",
                            key.0.lsm_hook(),
                            key.1.as_deref().unwrap_or("any executable"),
                            describe(&key.2),
                            key.0.subject_field()
                        )));
                    }
                    owners.insert(key, rule.id().to_string());
                }
            }
            if owners.len() > HOST_REFUSE_MAX_KEYS {
                return Err(refuse(format!(
                    "the rules decided in the kernel need {} keys up to this one, more than the \
                     {HOST_REFUSE_MAX_KEYS} the refusal map holds",
                    owners.len()
                )));
            }
            if algorithms > HOST_REFUSE_MAX_ALGORITHMS {
                return Err(refuse(format!(
                    "the rules decided in the kernel name {algorithms} algorithms up to this one, \
                     more than the {HOST_REFUSE_MAX_ALGORITHMS} the refusal program holds"
                )));
            }
            plan.push(KernelRule {
                id: rule.id().to_string(),
                slot: u32::try_from(plan.len() + 1).unwrap_or(u32::MAX),
                refuse: rule.refuses(),
                mode: rule.spec.mode,
                narrowed: rule.spec.workload.is_some(),
                entries,
            });
        }
        Ok(Self { rules: plan })
    }

    /// Every rule, in slot order.
    #[must_use]
    pub fn rules(&self) -> &[KernelRule] {
        &self.rules
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rule in `slot`.
    #[must_use]
    pub fn by_slot(&self, slot: u32) -> Option<&KernelRule> {
        let index = usize::try_from(slot).ok()?.checked_sub(1)?;
        self.rules.get(index)
    }

    /// The rule `id`.
    #[must_use]
    pub fn by_id(&self, id: &str) -> Option<&KernelRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Whether any rule is decided at `hook`.
    #[must_use]
    pub fn uses(&self, hook: RefuseHook) -> bool {
        self.rules
            .iter()
            .any(|r| r.entries.iter().any(|e| e.hook == hook))
    }
}

fn describe(object: &ObjectKey) -> String {
    match object {
        ObjectKey::Any => String::new(),
        ObjectKey::Path(path) => format!(", executable {path}"),
        ObjectKey::Port(port) => format!(", port {port}"),
        ObjectKey::Type(kind) => format!(", algorithm type {kind}"),
        ObjectKey::FsType(kind) => format!(", file system type {kind}"),
    }
}

/// The entries of a rule decided in the kernel, or why it cannot be.
pub(super) fn kernel_entries(rule: &HostRule) -> Result<Vec<RefusalEntry>, String> {
    let why = if rule.refuses() {
        "a refusal is decided in the kernel".to_string()
    } else {
        "an event of this intent is read in the kernel".to_string()
    };
    if rule.followed_by.is_some() {
        return Err(NO_SEQUENCE.to_string());
    }
    if let Some(selector) = &rule.spec.workload {
        let unread = [
            ("exe", selector.exe.is_some()),
            ("exe_hash", selector.exe_hash.is_some()),
            ("parent", selector.parent.is_some()),
            ("ancestor", selector.ancestor.is_some()),
        ];
        if let Some((key, _)) = unread.iter().find(|(_, set)| *set) {
            return Err(format!(
                "{why}, which narrows a workload by its cgroup only: `workload.{key}` cannot be \
                 used here; write the executable as `exe` (or `parent_exe`) in `when`"
            ));
        }
    }
    rule.when
        .blocks()
        .iter()
        .map(|block| entry_of(block, &why))
        .collect()
}

fn entry_of(block: &IntentBlock, why: &str) -> Result<RefusalEntry, String> {
    let Some(hook) = RefuseHook::for_intent(block.intent) else {
        return Err(format!(
            "{why}, and `{}` has no hook there: the intents that can are {}",
            block.intent,
            RefuseHook::intents_that_refuse()
        ));
    };
    if block.count.is_some() {
        return Err(format!(
            "{why} on one event, and the kernel counts nothing: drop `count` from `{}`",
            block.intent
        ));
    }
    let unreadable = |field: &str| {
        format!(
            "{why}, which reads only {} of `{}`: `{field}` as written cannot be used",
            hook.readable(),
            block.intent
        )
    };
    let mut entry = RefusalEntry {
        hook,
        subjects: Vec::new(),
        exempt: Vec::new(),
        object: RefusalObject::Any,
        uids: RefusalUids::Any,
        protocols: 0,
        algorithms: Vec::new(),
    };
    let mut seen: Vec<&str> = Vec::new();
    for matcher in &block.matchers {
        if seen.contains(&matcher.field) {
            return Err(format!(
                "{why}, which holds one test per field: `{}` is tested twice in `{}`",
                matcher.field, block.intent
            ));
        }
        seen.push(matcher.field);
        let field = matcher.field;
        match (&matcher.test, field) {
            (Test::In(values), f) if f == hook.subject_field() => {
                entry.subjects = paths(values, field)?;
            }
            (Test::NotIn(values), f) if f == hook.subject_field() => {
                entry.exempt = paths(values, field)?;
            }
            (Test::In(values), "exe") if hook == RefuseHook::Exec => {
                entry.object = RefusalObject::Executables(paths(values, field)?);
            }
            (Test::In(values), f) if f == hook.uid_field() => {
                entry.uids = RefusalUids::In(uids(values, field)?);
            }
            (Test::NotIn(values), f) if f == hook.uid_field() => {
                entry.uids = RefusalUids::NotIn(uids(values, field)?);
            }
            (Test::In(values), "remote_port") if hook == RefuseHook::Connect => {
                entry.object = RefusalObject::Ports(ports(values, field)?);
            }
            (Test::In(values), "local_port") if hook == RefuseHook::Bind => {
                entry.object = RefusalObject::Ports(ports(values, field)?);
            }
            (Test::In(values), "protocol")
                if matches!(hook, RefuseHook::Connect | RefuseHook::Bind) =>
            {
                entry.protocols = protocols(values)?;
            }
            (Test::In(values), "algorithm_type") if hook == RefuseHook::AlgBind => {
                entry.object = RefusalObject::AlgorithmTypes(algorithm_types(values)?);
            }
            (Test::In(values), "algorithm") if hook == RefuseHook::AlgBind => {
                entry.algorithms = values
                    .iter()
                    .map(|v| algorithm(v, field).map(RefusalAlgorithm::Exact))
                    .collect::<Result<_, _>>()?;
            }
            (Test::In(values), "module_file") if hook == RefuseHook::ModuleLoad => {
                entry.object = RefusalObject::Executables(paths(values, field)?);
            }
            (Test::In(values), "target_exe") if hook == RefuseHook::Ptrace => {
                entry.object = RefusalObject::Executables(paths(values, field)?);
            }
            (Test::In(values), "fs_type") if hook == RefuseHook::Mount => {
                entry.object = RefusalObject::FsTypes(fs_types(values)?);
            }
            (Test::Matches(globs), "algorithm") if hook == RefuseHook::AlgBind => {
                entry.algorithms = globs
                    .iter()
                    .map(|g| prefix(&g.as_pattern()))
                    .collect::<Result<_, _>>()?;
            }
            _ => return Err(unreadable(field)),
        }
    }
    Ok(entry)
}

fn paths(values: &[FieldValue], field: &str) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|v| match v {
            FieldValue::Text(path) if path.starts_with('/') => Ok(path.clone()),
            _ => Err(format!(
                "`{field}`: the kernel compares the file behind an absolute path, by device and \
                 inode, so each value is an absolute path"
            )),
        })
        .collect()
}

fn uids(values: &[FieldValue], field: &str) -> Result<Vec<u32>, String> {
    if values.len() > HOST_REFUSE_MAX_UIDS {
        return Err(format!(
            "`{field}`: the kernel compares at most {HOST_REFUSE_MAX_UIDS} user ids per rule, and \
             {} are listed",
            values.len()
        ));
    }
    values
        .iter()
        .map(|v| match v {
            FieldValue::Integer(n) => u32::try_from(*n)
                .map_err(|_| format!("`{field}`: {n} is not a user id, 0 to 4294967295")),
            _ => Err(format!("`{field}` is a user id")),
        })
        .collect()
}

fn ports(values: &[FieldValue], field: &str) -> Result<Vec<u16>, String> {
    values
        .iter()
        .map(|v| match v {
            FieldValue::Integer(n) => match u16::try_from(*n) {
                Ok(0) => Err(format!(
                    "`{field}`: port 0 asks the kernel to choose one, and the kernel keys a \
                     refusal by the port asked for: leave `{field}` out to match any"
                )),
                Ok(port) => Ok(port),
                Err(_) => Err(format!("`{field}`: {n} is not a port")),
            },
            _ => Err(format!("`{field}` is a port")),
        })
        .collect()
}

fn protocols(values: &[FieldValue]) -> Result<u8, String> {
    values.iter().try_fold(0u8, |bits, v| match v {
        FieldValue::Text(p) if p == "tcp" => Ok(bits | REFUSE_PROTOCOL_TCP),
        FieldValue::Text(p) if p == "udp" => Ok(bits | REFUSE_PROTOCOL_UDP),
        _ => Err("`protocol`: the kernel tells `tcp` from `udp` and nothing else".to_string()),
    })
}

fn algorithm_types(values: &[FieldValue]) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|v| match v {
            FieldValue::Text(t)
                if !t.is_empty() && t.len() <= HOST_REFUSE_ALGORITHM_TYPE_MAX && t.is_ascii() =>
            {
                Ok(t.clone())
            }
            _ => Err(format!(
                "`algorithm_type`: the kernel compares a type of 1 to \
                 {HOST_REFUSE_ALGORITHM_TYPE_MAX} ASCII bytes, such as `aead` or `skcipher`"
            )),
        })
        .collect()
}

/// Longest file system type the kernel compares: its buffer is 32 bytes,
/// the terminating zero included.
pub const HOST_REFUSE_FS_TYPE_MAX: usize = 31;

fn fs_types(values: &[FieldValue]) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|v| match v {
            FieldValue::Text(t)
                if !t.is_empty()
                    && t.len() <= HOST_REFUSE_FS_TYPE_MAX
                    && t.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                Ok(t.clone())
            }
            _ => Err(format!(
                "`fs_type`: the kernel compares a type of 1 to {HOST_REFUSE_FS_TYPE_MAX} \
                 printable ASCII bytes, such as `proc`, `overlay` or `fuse.sshfs`"
            )),
        })
        .collect()
}

fn algorithm(value: &FieldValue, field: &str) -> Result<String, String> {
    match value {
        FieldValue::Text(name)
            if !name.is_empty() && name.len() <= HOST_REFUSE_ALGORITHM_MAX && name.is_ascii() =>
        {
            Ok(name.clone())
        }
        _ => Err(format!(
            "`{field}`: the kernel compares a name of 1 to {HOST_REFUSE_ALGORITHM_MAX} ASCII \
             bytes, the size of `salg_name`"
        )),
    }
}

fn prefix(pattern: &str) -> Result<RefusalAlgorithm, String> {
    let refused = || {
        format!(
            "`algorithm_matches: {pattern}`: the kernel compares a prefix, so a pattern is a name \
             followed by one `*`, such as `authencesn*`, with no other `*` or `?`"
        )
    };
    let Some(stem) = pattern.strip_suffix('*') else {
        return Err(refused());
    };
    if stem.contains(['*', '?']) {
        return Err(refused());
    }
    algorithm(&FieldValue::Text(stem.to_string()), "algorithm_matches")
        .map(|_| RefusalAlgorithm::Prefix(stem.to_string()))
        .map_err(|_| refused())
}

/// What the act a kernel record describes was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalAct {
    /// An exec of the executable at this path, `None` where the file is not
    /// one a rule names by path.
    Exec { exe: Option<String> },
    /// A connect or bind to `port`, the transport where the kernel told it.
    Socket {
        port: u16,
        protocol: Option<&'static str>,
    },
    /// A chroot to a new root, `None` where nothing named it.
    Chroot { target: Option<ChrootTarget> },
    /// An `AF_ALG` bind of `algorithm` in the family `algorithm_type`.
    Algorithm {
        algorithm_type: String,
        algorithm: String,
    },
    /// A process becoming root, `via` `call` or `exec`.
    GainsRoot { via: &'static str },
    /// A module load: from a file, which a rule may name by path and whose
    /// last component the kernel reads, or from memory, which names none.
    ModuleLoad {
        file: Option<String>,
        name: Option<String>,
        from_memory: bool,
    },
    /// An attach to the process `target_pid`, whose executable is named
    /// where a rule names it by path.
    Trace {
        target_exe: Option<String>,
        target_pid: u32,
    },
    /// A mount of `kind`: a new mount or an attached one carries its file
    /// system type, a bind or a move the source the caller named.
    Mount {
        kind: &'static str,
        fs_type: Option<String>,
        source: Option<String>,
    },
}

/// What a chroot record names of the new root. The two sources read
/// different things, and an alert says which one it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChrootTarget {
    /// The path as the caller passed it, read off its argument by the
    /// `sys_enter` fallback: whole, and relative where the caller wrote it so.
    Path(String),
    /// The last component of the new root, all the dentry the LSM hook is
    /// handed names: `root` for a chroot to `/tmp/root`.
    LastComponent(String),
}

/// One record of the refusal program: a rule matched an act, and the
/// kernel refused it or only reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRefusalRecord {
    /// Boot clock nanoseconds of the act.
    pub at_ns: u64,
    /// The slot of the rule that matched.
    pub slot: u32,
    pub hook: RefuseHook,
    /// The kernel refused the act with `EPERM`.
    pub refused: bool,
    /// Read by the fallback tracepoint, which never refuses.
    pub after_the_act: bool,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub cgroup_id: u64,
    /// The caller's executable, where a rule names it by path.
    pub subject: Option<String>,
    pub act: RefusalAct,
}

impl HostRefusalRecord {
    /// The event the record describes, in the fields of the intention the
    /// hook serves, so an alert reads like one heard in user space.
    #[must_use]
    pub fn event(&self) -> IntentEvent {
        let mut fields: Vec<(&str, FieldValue)> = Vec::new();
        let (subject, uid) = (self.hook.subject_field(), self.hook.uid_field());
        if let Some(path) = &self.subject {
            fields.push((subject, FieldValue::Text(path.clone())));
        }
        fields.push((uid, FieldValue::Integer(i64::from(self.uid))));
        match &self.act {
            RefusalAct::Exec { exe } => {
                if let Some(exe) = exe {
                    fields.push(("exe", FieldValue::Text(exe.clone())));
                }
            }
            RefusalAct::Socket { port, protocol } => {
                let name = if self.hook == RefuseHook::Connect {
                    "remote_port"
                } else {
                    "local_port"
                };
                fields.push((name, FieldValue::Integer(i64::from(*port))));
                if let Some(protocol) = protocol {
                    fields.push(("protocol", FieldValue::Text((*protocol).to_string())));
                }
            }
            RefusalAct::Chroot { target } => match target {
                Some(ChrootTarget::Path(path)) => {
                    fields.push(("path", FieldValue::Text(path.clone())));
                }
                Some(ChrootTarget::LastComponent(name)) => {
                    fields.push(("root_name", FieldValue::Text(name.clone())));
                }
                None => {}
            },
            RefusalAct::Algorithm {
                algorithm_type,
                algorithm,
            } => {
                fields.push(("algorithm_type", FieldValue::Text(algorithm_type.clone())));
                fields.push(("algorithm", FieldValue::Text(algorithm.clone())));
            }
            RefusalAct::GainsRoot { via } => {
                fields.push(("via", FieldValue::Text((*via).to_string())));
            }
            RefusalAct::ModuleLoad {
                file,
                name,
                from_memory,
            } => {
                if let Some(file) = file {
                    fields.push(("module_file", FieldValue::Text(file.clone())));
                }
                if let Some(name) = name {
                    fields.push(("module_name", FieldValue::Text(name.clone())));
                }
                let from = if *from_memory { "memory" } else { "file" };
                fields.push(("loaded_from", FieldValue::Text(from.to_string())));
            }
            RefusalAct::Trace {
                target_exe,
                target_pid,
            } => {
                if let Some(exe) = target_exe {
                    fields.push(("target_exe", FieldValue::Text(exe.clone())));
                }
                fields.push(("target_pid", FieldValue::Integer(i64::from(*target_pid))));
            }
            RefusalAct::Mount {
                kind,
                fs_type,
                source,
            } => {
                fields.push(("kind", FieldValue::Text((*kind).to_string())));
                if let Some(fs_type) = fs_type {
                    fields.push(("fs_type", FieldValue::Text(fs_type.clone())));
                }
                if let Some(source) = source {
                    fields.push(("source", FieldValue::Text(source.clone())));
                }
            }
        }
        let mut event = IntentEvent::new(self.hook.intent());
        for (name, value) in fields {
            if let Ok(next) = event.clone().with(name, value) {
                event = next;
            }
        }
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostrule::rule::{HostRuleAction, HostRuleSet, HostRuleSpec};

    fn set(json: &str) -> Result<HostRuleSet, String> {
        let specs: Vec<HostRuleSpec> = serde_json::from_str(json).unwrap();
        HostRuleSet::compile(specs).map_err(|e| e.to_string())
    }

    fn one(rule: &str) -> Result<HostRuleSet, String> {
        set(&format!("[{rule}]"))
    }

    #[test]
    fn refuse_alone_loads_as_alert_then_refuse_in_shadow() {
        let rules = one(r#"{"id":"r","then":["refuse"],
                "when":{"process.chroots":{"exe":"/usr/bin/unshare"}}}"#)
        .unwrap();
        let rule = &rules.rules()[0];
        assert_eq!(
            rule.spec.then,
            vec![HostRuleAction::Alert, HostRuleAction::Refuse]
        );
        assert!(rule.refuses());
        let plan = rules.refusals();
        assert_eq!(plan.rules().len(), 1);
        let kernel = &plan.rules()[0];
        assert_eq!(kernel.slot, 1);
        assert!(kernel.refuse);
        assert_eq!(kernel.mode, RuleMode::Shadow);
        assert_eq!(kernel.entries[0].hook, RefuseHook::Chroot);
        assert_eq!(kernel.entries[0].subjects, vec!["/usr/bin/unshare"]);
    }

    #[test]
    fn the_four_lsm_only_intents_compile_to_their_hooks_even_when_they_only_alert() {
        let rules = set(r#"[
            {"id":"root","then":["alert"],
             "when":{"process.gains_root":{"uid_not_in":[0]}}},
            {"id":"modules","then":["alert"],
             "when":{"kernel_module.loads":{"module_file":"/lib/modules/x.ko"}}},
            {"id":"trace","then":["alert"],
             "when":{"process.traces":{"target_exe":"/usr/sbin/sshd"}}},
            {"id":"mount","then":["alert"],
             "when":{"process.mounts":{"fs_type_in":["proc","sysfs"]}}}]"#)
        .unwrap();
        let plan = rules.refusals();
        let entry = |slot: u32| &plan.by_slot(slot).unwrap().entries[0];
        assert_eq!(entry(1).hook, RefuseHook::GainsRoot);
        assert_eq!(entry(1).uids, RefusalUids::NotIn(vec![0]));
        assert_eq!(entry(2).hook, RefuseHook::ModuleLoad);
        assert_eq!(
            entry(2).object,
            RefusalObject::Executables(vec!["/lib/modules/x.ko".to_string()])
        );
        assert_eq!(entry(3).hook, RefuseHook::Ptrace);
        assert_eq!(
            entry(3).object,
            RefusalObject::Executables(vec!["/usr/sbin/sshd".to_string()])
        );
        assert_eq!(entry(4).hook, RefuseHook::Mount);
        assert_eq!(
            entry(4).object,
            RefusalObject::FsTypes(vec!["proc".to_string(), "sysfs".to_string()])
        );
        assert!(plan.rules().iter().all(|r| !r.refuse));
    }

    #[test]
    fn an_exempted_executable_writes_a_pass_key_per_object() {
        let rules = one(r#"{"id":"m","then":["refuse"],
                "when":{"process.mounts":{
                    "exe_not_in":["/usr/bin/mount","/usr/lib/systemd/systemd"],
                    "fs_type_in":["proc"]}}}"#)
        .unwrap();
        let entry = &rules.refusals().rules()[0].entries[0];
        assert!(entry.subjects.is_empty());
        assert_eq!(
            entry.keys(),
            vec![(
                RefuseHook::Mount,
                None,
                ObjectKey::FsType("proc".to_string())
            )]
        );
        assert_eq!(
            entry.pass_keys(),
            vec![
                (
                    RefuseHook::Mount,
                    Some("/usr/bin/mount".to_string()),
                    ObjectKey::FsType("proc".to_string())
                ),
                (
                    RefuseHook::Mount,
                    Some("/usr/lib/systemd/systemd".to_string()),
                    ObjectKey::FsType("proc".to_string())
                ),
            ]
        );
    }

    #[test]
    fn a_pass_key_colliding_with_another_rule_is_refused() {
        let err = set(r#"[
            {"id":"a","then":["refuse"],
             "when":{"process.traces":{"exe_not_in":["/usr/bin/gdb"]}}},
            {"id":"b","then":["refuse"],
             "when":{"process.traces":{"exe":"/usr/bin/gdb"}}}]"#)
        .unwrap_err();
        assert!(err.contains("same key as `a`"), "{err}");
    }

    #[test]
    fn a_field_the_new_hooks_do_not_read_is_refused_with_what_they_do() {
        let err = one(r#"{"id":"r","then":["refuse"],
                "when":{"process.gains_root":{"via":"exec"}}}"#)
        .unwrap_err();
        assert!(err.contains("`exe` (`in`, `not_in`) and `uid`"), "{err}");
        let err = one(r#"{"id":"r","then":["refuse"],
                "when":{"process.mounts":{"fs_type_in":["a type longer than thirty-one bytes"]}}}"#)
        .unwrap_err();
        assert!(err.contains("1 to 31 printable ASCII bytes"), "{err}");
        let err = one(r#"{"id":"r","then":["refuse"],
                "when":{"kernel_module.loads":{"module_file":"x.ko"}}}"#)
        .unwrap_err();
        assert!(err.contains("absolute path"), "{err}");
    }

    #[test]
    fn a_record_of_each_new_hook_reads_as_its_intent() {
        let record = |hook, act| HostRefusalRecord {
            at_ns: 1,
            slot: 1,
            hook,
            refused: true,
            after_the_act: false,
            pid: 7,
            tgid: 7,
            uid: 1000,
            cgroup_id: 0,
            subject: Some("/usr/bin/x".to_string()),
            act,
        };
        let text = |event: &IntentEvent, name: &str| match event.get(name) {
            Some(FieldValue::Text(t)) => t.clone(),
            other => panic!("{name}: {other:?}"),
        };
        let event = record(RefuseHook::GainsRoot, RefusalAct::GainsRoot { via: "exec" }).event();
        assert_eq!(event.intent(), Intent::ProcessGainsRoot);
        assert_eq!(text(&event, "via"), "exec");
        assert_eq!(text(&event, "exe"), "/usr/bin/x");
        let event = record(
            RefuseHook::ModuleLoad,
            RefusalAct::ModuleLoad {
                file: None,
                name: None,
                from_memory: true,
            },
        )
        .event();
        assert_eq!(text(&event, "loaded_from"), "memory");
        let event = record(
            RefuseHook::Ptrace,
            RefusalAct::Trace {
                target_exe: Some("/usr/sbin/sshd".to_string()),
                target_pid: 42,
            },
        )
        .event();
        assert_eq!(text(&event, "target_exe"), "/usr/sbin/sshd");
        assert_eq!(event.get("target_pid"), Some(&FieldValue::Integer(42)));
        let event = record(
            RefuseHook::Mount,
            RefusalAct::Mount {
                kind: "bind",
                fs_type: None,
                source: Some("/etc".to_string()),
            },
        )
        .event();
        assert_eq!(text(&event, "kind"), "bind");
        assert_eq!(text(&event, "source"), "/etc");
        assert_eq!(event.get("fs_type"), None);
    }

    #[test]
    fn the_enterprise_mitigation_shape_compiles_to_an_algorithm_prefix() {
        let rules = one(
            r#"{"id":"mitigation-copy-fail","mode":"shadow","then":["refuse"],
                "when":{"crypto_socket.binds":{
                    "algorithm_type":{"in":["aead"]},
                    "algorithm":{"matches":["authencesn*"]}}}}"#,
        )
        .unwrap();
        let entry = &rules.refusals().rules()[0].entries[0];
        assert_eq!(entry.hook, RefuseHook::AlgBind);
        assert_eq!(
            entry.object,
            RefusalObject::AlgorithmTypes(vec!["aead".to_string()])
        );
        assert_eq!(
            entry.algorithms,
            vec![RefusalAlgorithm::Prefix("authencesn".to_string())]
        );
    }

    #[test]
    fn each_hook_reads_its_subject_and_object() {
        let rules = set(r#"[{"id":"x","then":["refuse"],"when":{"process.starts":
                    {"exe":"/usr/bin/nc","parent_exe":"/usr/sbin/nginx","parent_uid_not_in":[0]}}},
                {"id":"c","then":["refuse"],"when":{"process.connects":
                    {"exe":"/usr/bin/curl","remote_port":[25,465],"protocol":"tcp","uid":[1000]}}},
                {"id":"b","then":["refuse"],"when":{"process.listens":
                    {"local_port":4444,"protocol":["tcp","udp"]}}}]"#)
        .unwrap();
        let plan = rules.refusals();
        let exec = &plan.by_id("x").unwrap().entries[0];
        assert_eq!(exec.subjects, vec!["/usr/sbin/nginx"]);
        assert_eq!(
            exec.object,
            RefusalObject::Executables(vec!["/usr/bin/nc".to_string()])
        );
        assert_eq!(exec.uids, RefusalUids::NotIn(vec![0]));
        let connect = &plan.by_id("c").unwrap().entries[0];
        assert_eq!(connect.object, RefusalObject::Ports(vec![25, 465]));
        assert_eq!(connect.protocols, REFUSE_PROTOCOL_TCP);
        assert_eq!(connect.uids, RefusalUids::In(vec![1000]));
        assert_eq!(connect.keys().len(), 2);
        let bind = &plan.by_id("b").unwrap().entries[0];
        assert!(bind.subjects.is_empty());
        assert_eq!(bind.protocols, REFUSE_PROTOCOL_TCP | REFUSE_PROTOCOL_UDP);
        assert_eq!(plan.by_slot(3).map(|r| r.id.as_str()), Some("b"));
        assert!(plan.by_slot(0).is_none());
        assert!(plan.uses(RefuseHook::Exec) && !plan.uses(RefuseHook::Chroot));
    }

    #[test]
    fn a_matcher_the_kernel_cannot_read_is_refused_naming_what_it_can() {
        let message = one(r#"{"id":"r","then":["refuse"],
                "when":{"process.connects":{"remote_address":"10.0.0.1"}}}"#)
        .unwrap_err();
        assert!(
            message.contains("a refusal is decided in the kernel, which reads only"),
            "{message}"
        );
        assert!(message.contains("`remote_port` (`in`)"), "{message}");
        assert!(message.contains("`remote_address`"), "{message}");

        for when in [
            r#"{"process.starts":{"exe_matches":"/usr/bin/*"}}"#,
            r#"{"process.starts":{"command_line":"x"}}"#,
            r#"{"process.starts":{"uid":0}}"#,
            r#"{"process.chroots":{"path":"/tmp"}}"#,
            r#"{"process.connects":{"exe":"bin/curl"}}"#,
            r#"{"process.connects":{"remote_port":0}}"#,
            r#"{"process.connects":{"remote_port_gt":1024}}"#,
            r#"{"crypto_socket.binds":{"algorithm":{"matches":["auth*sn*"]}}}"#,
            r#"{"crypto_socket.binds":{"algorithm":{"regex":["^authencesn"]}}}"#,
            r#"{"crypto_socket.binds":{"algorithm_type":"averylongtype"}}"#,
            r#"{"process.listens":{"uid":[1,2,3,4,5,6,7,8,9]}}"#,
            r#"{"file.changes":{"path":"/etc/passwd"}}"#,
        ] {
            let rule = format!(r#"{{"id":"r","then":["refuse"],"when":{when}}}"#);
            assert!(one(&rule).is_err(), "{when} loads");
        }
    }

    #[test]
    fn refuse_holds_no_sequence_no_count_and_no_kill() {
        let sequence = one(
            r#"{"id":"r","then":["refuse"],"when":{"process.starts":{"exe":"/bin/sh"}},
                "followed_by":{"within":"5s","process.connects":{"remote_port":4444}}}"#,
        )
        .unwrap_err();
        assert!(sequence.contains("holds no sequence"), "{sequence}");
        let count = one(r#"{"id":"r","then":["refuse"],"when":{"process.starts":
                {"exe":"/bin/sh","count":{"min":3,"within":"10s"}}}}"#)
        .unwrap_err();
        assert!(count.contains("counts nothing"), "{count}");
        let kill = one(r#"{"id":"r","then":["refuse","kill_process"],
                "when":{"process.starts":{"exe":"/bin/sh"}}}"#)
        .unwrap_err();
        assert!(kill.contains("`kill_process`"), "{kill}");
    }

    #[test]
    fn a_workload_narrows_by_cgroup_and_never_by_executable() {
        let rules = one(
            r#"{"id":"r","then":["refuse"],"workload":{"unit":"nginx.service"},
                "when":{"process.chroots":{}}}"#,
        )
        .unwrap();
        assert!(rules.refusals().rules()[0].narrowed);
        for key in ["exe", "parent", "ancestor"] {
            let rule = format!(
                r#"{{"id":"r","then":["refuse"],"workload":{{"{key}":"/usr/sbin/nginx"}},
                    "when":{{"process.chroots":{{}}}}}}"#
            );
            let message = one(&rule).unwrap_err();
            assert!(message.contains(&format!("`workload.{key}`")), "{message}");
        }
    }

    #[test]
    fn two_rules_on_one_key_are_refused_naming_both() {
        let message = set(
            r#"[{"id":"first","then":["refuse"],"when":{"process.listens":{"local_port":[22,4444]}}},
                {"id":"second","then":["refuse"],"when":{"process.listens":{"local_port":4444}}}]"#,
        )
        .unwrap_err();
        assert!(message.contains("host rule `second`"), "{message}");
        assert!(message.contains("`first`"), "{message}");
        assert!(message.contains("port 4444"), "{message}");
    }

    #[test]
    fn a_set_beyond_the_map_is_refused_with_the_count() {
        let ports: Vec<String> = (1..=256).map(|p| p.to_string()).collect();
        let subjects: Vec<String> = (0..17).map(|i| format!("\"/usr/bin/b{i}\"")).collect();
        let rule = format!(
            r#"{{"id":"wide","then":["refuse"],"when":{{"process.connects":
                {{"exe":[{}],"remote_port":[{}]}}}}}}"#,
            subjects.join(","),
            ports.join(",")
        );
        let message = one(&rule).unwrap_err();
        assert!(message.contains("4352 keys"), "{message}");
        assert!(message.contains("more than the 4096"), "{message}");
    }

    #[test]
    fn an_alert_rule_on_a_kernel_only_intent_is_compiled_for_the_kernel() {
        let rules = one(r#"{"id":"a","when":{"process.chroots":{"uid_not_in":[0]}}}"#).unwrap();
        let kernel = &rules.refusals().rules()[0];
        assert!(!kernel.refuse);
        assert_eq!(kernel.entries[0].uids, RefusalUids::NotIn(vec![0]));
        let message = one(r#"{"id":"a","when":{"process.chroots":{"path":"/tmp"}}}"#).unwrap_err();
        assert!(
            message.contains("an event of this intent is read in the kernel"),
            "{message}"
        );
        let plain = one(r#"{"id":"p","when":{"process.starts":{"exe":"/bin/sh"}}}"#).unwrap();
        assert!(plain.refusals().is_empty(), "a user space rule stays there");
    }

    #[test]
    fn refuse_on_an_intent_with_no_hook_names_those_that_have_one() {
        let message =
            one(r#"{"id":"r","then":["refuse"],"when":{"process.ends":{"exe":"/bin/sh"}}}"#)
                .unwrap_err();
        assert!(message.contains("`process.chroots`"), "{message}");
        assert!(message.contains("`crypto_socket.binds`"), "{message}");
    }

    #[test]
    fn a_record_reads_as_the_event_of_its_intention() {
        let record = HostRefusalRecord {
            at_ns: 1,
            slot: 1,
            hook: RefuseHook::Connect,
            refused: true,
            after_the_act: false,
            pid: 10,
            tgid: 10,
            uid: 1000,
            cgroup_id: 7,
            subject: Some("/usr/bin/curl".to_string()),
            act: RefusalAct::Socket {
                port: 4444,
                protocol: Some("tcp"),
            },
        };
        let event = record.event();
        assert_eq!(event.intent(), Intent::ProcessConnects);
        assert_eq!(event.get("remote_port"), Some(&FieldValue::Integer(4444)));
        assert_eq!(
            event.get("exe"),
            Some(&FieldValue::Text("/usr/bin/curl".into()))
        );
        assert_eq!(event.get("uid"), Some(&FieldValue::Integer(1000)));

        let exec = HostRefusalRecord {
            hook: RefuseHook::Exec,
            act: RefusalAct::Exec {
                exe: Some("/tmp/x".into()),
            },
            ..record.clone()
        };
        let event = exec.event();
        assert_eq!(event.intent(), Intent::ProcessStarts);
        assert_eq!(
            event.get("parent_exe"),
            Some(&FieldValue::Text("/usr/bin/curl".into()))
        );
        assert_eq!(event.get("parent_uid"), Some(&FieldValue::Integer(1000)));
        assert_eq!(event.get("exe"), Some(&FieldValue::Text("/tmp/x".into())));

        let alg = HostRefusalRecord {
            hook: RefuseHook::AlgBind,
            act: RefusalAct::Algorithm {
                algorithm_type: "aead".into(),
                algorithm: "authencesn(hmac(sha256),cbc(aes))".into(),
            },
            ..record
        };
        let event = alg.event();
        assert_eq!(event.intent(), Intent::CryptoSocketBinds);
        assert_eq!(
            event.get("algorithm_type"),
            Some(&FieldValue::Text("aead".into()))
        );
    }

    #[test]
    fn a_chroot_names_a_path_only_where_the_whole_path_was_read() {
        let record = |target| HostRefusalRecord {
            at_ns: 1,
            slot: 1,
            hook: RefuseHook::Chroot,
            refused: false,
            after_the_act: false,
            pid: 10,
            tgid: 10,
            uid: 0,
            cgroup_id: 0,
            subject: None,
            act: RefusalAct::Chroot { target },
        };

        let hook = record(Some(ChrootTarget::LastComponent("root".into()))).event();
        assert_eq!(hook.intent(), Intent::ProcessChroots);
        assert_eq!(
            hook.get("root_name"),
            Some(&FieldValue::Text("root".into()))
        );
        assert_eq!(hook.get("path"), None, "a last component is never a path");

        let fallback = record(Some(ChrootTarget::Path("/tmp/root".into()))).event();
        assert_eq!(
            fallback.get("path"),
            Some(&FieldValue::Text("/tmp/root".into()))
        );
        assert_eq!(fallback.get("root_name"), None);

        let unnamed = record(None).event();
        assert_eq!(unnamed.get("path"), None);
        assert_eq!(unnamed.get("root_name"), None);
    }
}
