//! Container-aware DLP uprobe target discovery, attach, and lifecycle.
//!
//! TLS plaintext only exists inside a userspace `libssl`/`BoringSSL`, so DLP is a
//! uprobe on `SSL_write`/`SSL_read`. A uprobe fires only for processes that map
//! the exact target inode, so to inspect every container's TLS the agent must
//! attach to each container's own SSL library - not a single library on its own
//! rootfs. This module resolves the SSL library every process actually maps
//! (parsing `/proc/<pid>/maps`), deduplicates by `(dev, ino)` so processes that
//! share a file - e.g. pods of the same image over a shared overlayfs lower
//! layer - get a single probe set, and attaches the uprobes per unique inode.
//!
//! Containers come and go, so the attach is not one-shot: [`DlpUprobeAttacher`]
//! holds the link fds keyed by `(dev, ino)` and a [`watch`](DlpUprobeAttacher::watch)
//! loop polls periodically, attaching probes to libraries newly mapped by any
//! process and detaching a library's probes once no process maps it any more.
//! The poll/diff/`CancellationToken` shape mirrors the netkit device watcher.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::kfunc_attach;
use super::loader::EbpfLoader;

/// Poll interval of the DLP target watcher. Container lifecycle events do not
/// need sub-second reaction; this matches the netkit device watcher cadence.
pub const DLP_ATTACH_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// SSL library basename markers whose mappings export `SSL_write`/`SSL_read`.
/// OpenSSL exports them from `libssl`; `BoringSSL` from `libssl`/`libboringssl`.
/// `libcrypto` is intentionally excluded - it carries the primitives, not the
/// `SSL_*` record functions the DLP uprobes hook.
const SSL_LIB_MARKERS: &[&str] = &["libssl.so", "libboringssl.so"];

/// Marker the kernel appends to a mapping whose backing file was unlinked after
/// the process mapped it. The inode stays alive and mapped; only its name is
/// gone, so the mapping is still a valid - and still interesting - uprobe target.
const DELETED_MARKER: &str = " (deleted)";

/// SSL uprobe attach points: (loader program name, exported symbol, `is_uretprobe`).
const SSL_UPROBES: &[(&str, &str, bool)] = &[
    ("ssl_write", "SSL_write", false),
    ("ssl_read_entry", "SSL_read", false),
    ("ssl_read_ret", "SSL_read", true),
];

/// OpenSSL's size-taking calls: (loader program name, exported symbol,
/// `is_uretprobe`).
///
/// `SSL_write_ex` and `SSL_read_ex` return 1 or 0 and give the byte count
/// through a `size_t *`, so both are read at return; in OpenSSL neither goes
/// through `SSL_write` or `SSL_read`, so an application calling them is
/// invisible to [`SSL_UPROBES`]. They are optional, unlike the `int` set: an
/// OpenSSL 1.1.0 or a `BoringSSL` build may not export them, and such a library
/// is still probed on the calls it has. They take the last fd slots, after
/// [`KTLS_PROGRAMS`].
const SSL_EX_UPROBES: [(&str, &str, bool); 4] = [
    ("ssl_write_ex_entry", "SSL_write_ex", false),
    ("ssl_write_ex_ret", "SSL_write_ex", true),
    ("ssl_read_ex_entry", "SSL_read_ex", false),
    ("ssl_read_ex_ret", "SSL_read_ex", true),
];

/// Go `crypto/tls` probe programs: write entry, read entry, and the probe that
/// sits on each return instruction of the read function. They live in the
/// same object as [`SSL_UPROBES`] and take their fd slots right after them.
const GO_TLS_PROGRAMS: [&str; 3] = ["go_tls_write", "go_tls_read_entry", "go_tls_read_ret"];

/// Kernel TLS probe programs: (loader program name, kernel symbol,
/// `is_kretprobe`). They live in the same object as [`SSL_UPROBES`] and take
/// their fd slots after the Go set.
///
/// These are the only probes here that are not uprobes. A socket with kernel
/// TLS enabled does the record framing and the encryption itself, so the
/// plaintext never sits in a userspace library and no uprobe can reach it;
/// `nginx` with `ssl_conf_command Options KTLS` on OpenSSL 3 is the common
/// case. Probing the two software kernel TLS entry points covers every process
/// on the host at once, whatever language it was written in.
const KTLS_PROGRAMS: [(&str, &str, bool); 3] = [
    ("ktls_sendmsg", "tls_sw_sendmsg", false),
    ("ktls_recvmsg_entry", "tls_sw_recvmsg", false),
    ("ktls_recvmsg_ret", "tls_sw_recvmsg", true),
];

/// Dedup key of the kernel TLS attachment.
///
/// Every other attachment is keyed by the `(dev, ino)` of the file it probes,
/// and the kernel is not a file. No real mapping has both halves zero, so this
/// reserves a slot in the same map and keeps the attachment idempotent and
/// droppable on the same terms as the rest.
const KTLS_ATTACH_KEY: (u64, u64) = (0, 0);

/// The `/proc` the **warden** sees. The brokered attach is issued by the
/// warden in the init namespaces, so a `/proc/<pid>/root/...` path handed to it
/// must be spelled from there: the agent's own view may be `/host/proc`, which
/// means nothing on the other side of that socket.
const WARDEN_PROC_ROOT: &str = "/proc";

/// Where a binary a caller names can actually be opened.
///
/// A path resolved by a scanner that walks `/proc` is a path **inside the
/// scanned process's mount namespace**: `/usr/lib/libssl.so.3` in a container
/// is not the agent's `/usr/lib/libssl.so.3`. Stat'ing it as given either fails
/// or, worse, succeeds on a same-named host library, and the uprobe then sits
/// at offsets resolved from a different build - a probe reporting plaintext
/// from the wrong inode, or firing on nothing at all.
///
/// So the caller passes the processes it saw the file through, and the inode
/// identity it recorded, and the attach resolves the name through one of them.
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetScope<'a> {
    /// Processes observed running or mapping the file, in whose namespace the
    /// path is spelled. Empty means the path belongs to this agent's own
    /// namespace and is taken as written.
    pub pids: &'a [u32],
    /// `(dev, ino)` the scanner recorded for the file, when it recorded one. It
    /// is the attach's dedup key and, when a candidate path resolves to a
    /// different inode, the reason to refuse that candidate instead of probing
    /// it.
    pub identity: Option<(u64, u64)>,
}

impl<'a> TargetScope<'a> {
    /// A path in the agent's own namespace, with no process to resolve through.
    #[must_use]
    pub const fn local() -> Self {
        Self {
            pids: &[],
            identity: None,
        }
    }

    /// A path spelled inside the namespace of `pids`, with the inode the
    /// scanner recorded.
    #[must_use]
    pub const fn in_processes(pids: &'a [u32], identity: Option<(u64, u64)>) -> Self {
        Self { pids, identity }
    }
}

/// What the inventory calls the kernel TLS attachment, in place of a library
/// basename and a path. An operator reading the attach set has to be able to
/// tell a probe on the kernel from a probe on a file.
const KTLS_ATTACH_TARGET: &str = "kernel";

/// First fd slot of [`SSL_EX_UPROBES`].
const SSL_EX_BASE: usize = SSL_UPROBES.len() + GO_TLS_PROGRAMS.len() + KTLS_PROGRAMS.len();

/// Every uprobe program the attacher holds an fd for.
const PROGRAM_COUNT: usize = SSL_EX_BASE + SSL_EX_UPROBES.len();

/// Push the message-iterator member offsets resolved from the running kernel's
/// BTF into the `KTLS_ITER_OFFSETS` array the kernel TLS probes read.
///
/// The eBPF target emits no CO-RE relocations, so a probe cannot ask the kernel
/// where `msghdr.msg_iter` or `iov_iter.count` sit; userspace resolves them off
/// `/sys/kernel/btf/vmlinux` and hands them over. Until this has run the probes
/// read nothing and count every call unreadable, which is why it happens before
/// [`DlpUprobeAttacher::attach_ktls`] rather than after.
///
/// The map is frozen behind the write: the offsets are a reading of the
/// running kernel, so nothing has a reason to write them twice, and a pinned
/// map a second object finds already frozen is read back and compared rather
/// than written again.
///
/// # Errors
///
/// Returns an error if the map is absent - the object was built without the
/// kernel TLS probes - if the write fails, or if a frozen map disagrees with
/// the offsets being pushed.
pub fn push_ktls_iter_offsets(
    ebpf: &mut dyn crate::ebpf::map_store::MapStore,
    offsets: ebpf_common::dlp::KtlsIterOffsets,
) -> anyhow::Result<()> {
    crate::ebpf::map_freeze::push_once(ebpf, "KTLS_ITER_OFFSETS", offsets)
}

/// Push the socket member offsets resolved from the running kernel's BTF into
/// the `SOCK_OFFSETS` array the kernel TLS probes read.
///
/// Same reason as [`push_ktls_iter_offsets`]: no CO-RE on this target, so the
/// probe cannot find `sock_common.skc_daddr` by itself. Until this has run the
/// offsets carry `valid: 0` and the probes report no flow at all, which is the
/// intended behaviour on a kernel whose layout could not be read - an alert
/// then names no destination rather than a destination read from the wrong
/// bytes.
///
/// Frozen behind the write for the same reason as the iterator offsets.
///
/// # Errors
///
/// Returns an error if the map is absent - the object was built without the
/// kernel TLS probes - if the write fails, or if a frozen map disagrees with
/// the offsets being pushed.
pub fn push_sock_offsets(
    ebpf: &mut dyn crate::ebpf::map_store::MapStore,
    offsets: ebpf_common::dlp::SockOffsets,
) -> anyhow::Result<()> {
    crate::ebpf::map_freeze::push_once(ebpf, "SOCK_OFFSETS", offsets)
}

/// A unique SSL library to attach the DLP uprobe set to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UprobeTarget {
    /// Path the loader opens to resolve symbols and attach - the library seen
    /// through the owning process's root (`/proc/<pid>/root/<lib>`), so it
    /// resolves inside that process's mount namespace, or the mapping's
    /// `/proc/<pid>/map_files` entry when the file has been unlinked.
    pub attach_path: PathBuf,
    /// Library basename, for logging.
    pub lib: String,
    /// Block device of the resolved file - first half of the dedup key.
    pub dev: u64,
    /// Inode of the resolved file - second half of the dedup key.
    pub ino: u64,
    /// `SSL_write` offset pre-resolved by the warden scan (`0` = resolve locally).
    ssl_write_offset: u64,
    /// `SSL_read` offset pre-resolved by the warden scan (`0` = resolve locally).
    ssl_read_offset: u64,
    /// `SSL_write_ex` and `SSL_read_ex` offsets, as `(write, read)`,
    /// pre-resolved by the warden scan; read only when `preresolved`, where a
    /// `0` means the library does not export that call.
    ssl_ex_offsets: (u64, u64),
    /// When `true` the offsets are authoritative and the agent must NOT read the
    /// ELF (a neighbour container's library it cannot access) - a `0` offset then
    /// means the symbol is absent and its probe is skipped. When `false` (local
    /// scan or system fallback, a library the agent can read) offsets are
    /// resolved on demand.
    preresolved: bool,
    /// Symbol names the offsets belong to, as `(write, read)`, when they are
    /// not OpenSSL's. A library whose write and read entry points take the same
    /// `(handle, buffer, length)` shape is read correctly by the same programs,
    /// but reporting `SSL_write` on a library that exports no such symbol would
    /// make the inventory describe a probe that does not exist. `None` for
    /// OpenSSL and its ABI-compatible dynamic builds, which do export it.
    symbol_names: Option<(String, String)>,
}

impl UprobeTarget {
    /// Build a target from a warden `/proc` scan result - offsets are
    /// authoritative (the agent cannot read the neighbour's ELF itself).
    fn from_warden(t: ebpfsentinel_warden_client::DlpTarget) -> Self {
        let lib = t.path.rsplit('/').next().unwrap_or(&t.path).to_owned();
        Self {
            attach_path: PathBuf::from(t.path),
            lib,
            dev: t.dev,
            ino: t.ino,
            ssl_write_offset: t.ssl_write_offset,
            ssl_read_offset: t.ssl_read_offset,
            ssl_ex_offsets: (t.ssl_write_ex_offset, t.ssl_read_ex_offset),
            preresolved: true,
            symbol_names: None,
        }
    }
}

/// The uprobe links attached to one SSL library inode, held for their lifetime
/// (dropping the fds detaches the probes).
struct Attachment {
    /// Owned uprobe link fds - one per attached [`SSL_UPROBES`] entry.
    links: Vec<OwnedFd>,
    /// What each of those links attached to, as resolved at attach time.
    probes: Vec<AttachedUprobe>,
    /// Sticky attachments survive a reconcile even when no process maps the
    /// inode. The cold-start system-library fallback is sticky so its probe
    /// stays armed before any workload maps the library.
    sticky: bool,
}

/// One uprobe the agent currently holds a link for, described the way it was
/// resolved at attach time.
///
/// A probe is only as good as the offset it landed on, and an offset is a
/// property of one build of one file. Reporting the target path alone would
/// make two runs look identical while probing different code, so the inode
/// identity and the resolved offset travel with the symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedUprobe {
    /// Library basename.
    pub lib: String,
    /// Path the link was created against.
    pub path: String,
    /// Block device of the probed file.
    pub dev: u64,
    /// Inode of the probed file.
    pub ino: u64,
    /// Loader name of the eBPF program behind the probe.
    pub program: &'static str,
    /// Exported symbol the probe sits on.
    pub symbol: String,
    /// File offset the link was created at.
    pub offset: u64,
    /// The probe fires on return rather than on entry.
    pub retprobe: bool,
    /// `BPF_LINK_CREATE` was issued by the warden rather than by the agent.
    pub brokered: bool,
    /// The attachment survives a reconcile that finds nothing mapping the inode.
    pub sticky: bool,
}

/// One probe resolved and ready to attach: everything the link needs, decided
/// before any syscall is issued.
struct PlannedProbe {
    /// Index into the program fd array: [`SSL_UPROBES`], [`GO_TLS_PROGRAMS`],
    /// [`KTLS_PROGRAMS`] then [`SSL_EX_UPROBES`].
    index: usize,
    program: &'static str,
    symbol: String,
    offset: u64,
    /// The link is created as a uretprobe.
    retprobe: bool,
    /// The probe fires when the function returns - through a uretprobe, or
    /// through a plain uprobe sitting on a return instruction.
    on_return: bool,
}

/// Snapshot of every uprobe the process currently holds a link for, per owner.
///
/// Published by each [`DlpUprobeAttacher`] a process runs, so an operator can
/// read the live attach set over HTTP without the attacher having to be
/// reachable from the handler - it is owned by the lifecycle watcher task.
/// A publish replaces that owner's slice wholesale, so an owner's entry can
/// never drift out of step with the links it holds, while an attacher that
/// probes libraries a second attacher found cannot blank the other's set.
fn inventory() -> &'static Mutex<BTreeMap<&'static str, Vec<AttachedUprobe>>> {
    static INVENTORY: OnceLock<Mutex<BTreeMap<&'static str, Vec<AttachedUprobe>>>> =
        OnceLock::new();
    INVENTORY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Owner label of the attacher driven by the OSS `/proc` scan and its
/// lifecycle watcher.
pub const UPROBE_OWNER_SCAN: &str = "dlp-scan";

/// Owner label of the attacher fed by pre-resolved offsets, for TLS libraries
/// the symbol scan cannot name.
pub const UPROBE_OWNER_EXTENDED_TLS: &str = "extended-tls";

/// Every uprobe the DLP attacher currently holds a link for, ordered by inode
/// then symbol so two runs are directly comparable.
///
/// Empty when the DLP uprobe module is not loaded, when nothing resolved, and
/// after a detach - all three of which are the same statement to a caller: no
/// TLS payload is being read right now.
#[must_use]
pub fn attached_uprobes() -> Vec<AttachedUprobe> {
    let Ok(inv) = inventory().lock() else {
        return Vec::new();
    };
    let mut probes: Vec<AttachedUprobe> = inv.values().flatten().cloned().collect();
    probes.sort_by(|a, b| {
        (a.dev, a.ino, &a.symbol, a.retprobe).cmp(&(b.dev, b.ino, &b.symbol, b.retprobe))
    });
    probes
}

/// Drop the published attach set. Called when the datapath is torn down, so a
/// reader never sees probes belonging to a generation that is gone.
pub fn clear_uprobe_inventory() {
    if let Ok(mut i) = inventory().lock() {
        i.clear();
    }
}

/// Outcome of one [`DlpUprobeAttacher::reconcile`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReconcileOutcome {
    /// SSL libraries newly attached this pass.
    pub attached: usize,
    /// SSL libraries detached this pass (no process maps them any more).
    pub detached: usize,
    /// The pass did no work because the warden could not be reached, so the
    /// live set is unknown. Distinct from a pass that found nothing to change:
    /// here the existing attachments were deliberately left in place.
    pub skipped: bool,
}

/// One file-backed library mapping found in a `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LibraryMapping {
    /// Absolute path as seen inside the mapping process's mount namespace, with
    /// the kernel's `(deleted)` marker stripped off.
    pub(super) path: String,
    /// Name of this mapping's `/proc/<pid>/map_files` entry.
    pub(super) map_file: String,
    /// The backing file was unlinked after the process mapped it, so `path` no
    /// longer names this inode - and may since name a different one.
    pub(super) deleted: bool,
}

/// Split a maps line into its five fixed columns and the pathname remainder.
///
/// The pathname is deliberately taken as *the rest of the line* rather than as a
/// sixth whitespace-delimited field: it can legitimately contain spaces, and the
/// kernel appends `" (deleted)"` to it for an unlinked file. Splitting on
/// whitespace truncates both cases at the first space.
fn split_maps_line(line: &str) -> Option<([&str; 5], &str)> {
    let mut cols = [""; 5];
    let mut rest = line.trim_start();
    for col in &mut cols {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            return None; // fewer columns than a maps line has
        }
        *col = &rest[..end];
        rest = rest[end..].trim_start();
    }
    Some((cols, rest))
}

/// Translate a maps address column into the corresponding `map_files` entry name.
///
/// The two are formatted differently: `maps` zero-pads each address to eight hex
/// digits, `map_files` does not, so the mapping printed as `00400000-00401000` is
/// named `400000-401000`. Re-format instead of reusing the column verbatim.
fn map_files_name(range: &str) -> Option<String> {
    let (start, end) = range.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some(format!("{start:x}-{end:x}"))
}

/// Extract the distinct SSL library mappings from the contents of a
/// `/proc/<pid>/maps` file.
fn ssl_mappings_in_maps(maps: &str) -> Vec<LibraryMapping> {
    library_mappings_in_maps(maps, SSL_LIB_MARKERS)
}

/// Extract the distinct mappings of the libraries whose file name starts with
/// one of `markers` from the contents of a `/proc/<pid>/maps` file, one entry
/// per (path, deleted) pair - a process that maps both a replaced library and
/// its replacement holds two live inodes and both are probe targets.
pub(super) fn library_mappings_in_maps(maps: &str, markers: &[&str]) -> Vec<LibraryMapping> {
    let mut out: BTreeMap<(String, bool), LibraryMapping> = BTreeMap::new();
    for line in maps.lines() {
        // maps line: "addr perms offset dev inode pathname".
        let Some(([range, _perms, _offset, _dev, inode], rest)) = split_maps_line(line) else {
            continue;
        };
        // Anonymous mappings and pseudo mappings ("[heap]", "[stack]") are not
        // backed by a file, so they carry inode 0 and can never host a uprobe.
        if inode == "0" {
            continue;
        }
        let (path, deleted) = match rest.strip_suffix(DELETED_MARKER) {
            Some(p) => (p, true),
            None => (rest, false),
        };
        if !path.starts_with('/') {
            continue;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        if !markers.iter().any(|m| base.starts_with(m)) {
            continue;
        }
        let Some(map_file) = map_files_name(range) else {
            continue;
        };
        // A library occupies several consecutive mappings (text, rodata, data);
        // they all name one inode, so the first one carries the whole library.
        out.entry((path.to_owned(), deleted))
            .or_insert_with(|| LibraryMapping {
                path: path.to_owned(),
                map_file,
                deleted,
            });
    }
    out.into_values().collect()
}

/// `(inodes_to_attach, inodes_to_detach)` - the result of one reconcile diff,
/// each inode keyed by `(dev, ino)`.
type ReconcilePlan = (Vec<(u64, u64)>, Vec<(u64, u64)>);

/// Split the live and attached inode sets into the inodes to attach (live, not
/// yet attached) and the inodes to detach (attached, non-sticky, no longer
/// live). Pure set algebra, factored out so the lifecycle diff is unit-testable
/// without issuing any BPF syscall.
fn plan_reconcile(
    live: &BTreeSet<(u64, u64)>,
    attached: &BTreeMap<(u64, u64), bool>,
) -> ReconcilePlan {
    let to_attach = live
        .iter()
        .filter(|k| !attached.contains_key(k))
        .copied()
        .collect();
    let to_detach = attached
        .iter()
        .filter(|&(k, &sticky)| !sticky && !live.contains(k))
        .map(|(k, _)| *k)
        .collect();
    (to_attach, to_detach)
}

/// Discovers SSL libraries mapped across processes and attaches the DLP uprobe
/// set once per unique `(dev, ino)`, then keeps that set in step with the live
/// process population. Holds the link fds so a library's probes can be detached
/// when it is no longer mapped.
pub struct DlpUprobeAttacher {
    /// Proc filesystem root (`/proc`, or `/host/proc` when the host proc is
    /// bind-mounted into the agent container).
    proc_root: PathBuf,
    /// Raw fds of the DLP uprobe programs, aligned with [`SSL_UPROBES`],
    /// [`GO_TLS_PROGRAMS`], [`KTLS_PROGRAMS`] then [`SSL_EX_UPROBES`]. Valid for the life of the owning [`EbpfLoader`];
    /// `-1` for a scan-only attacher.
    fds: [Option<RawFd>; PROGRAM_COUNT],
    /// Warden control socket. When set (rootless posture), the privileged
    /// `BPF_LINK_CREATE` is brokered to the warden; when `None`, the agent
    /// attaches directly (bare-metal / single privileged container).
    warden_sock: Option<PathBuf>,
    /// The connection the brokered calls go over, built once with the socket
    /// and reused by every reconcile pass. One per attacher, not one per call.
    warden: Option<std::sync::Mutex<ebpfsentinel_warden_client::ReconnectingClient>>,
    /// Currently-attached libraries keyed by `(dev, ino)` - dedup, idempotency,
    /// and the owning handle whose drop detaches.
    attached: HashMap<(u64, u64), Attachment>,
    /// This attacher has published an attach set. Only a publisher retracts on
    /// drop, so an attacher that never attached anything cannot blank a set it
    /// does not own.
    published: bool,
    /// Which attach set in the published inventory this attacher owns. Two
    /// attachers run in the same process - the `/proc` scan with its lifecycle
    /// watcher, and the offset-driven set for libraries that scan cannot name -
    /// and neither may publish over the other's probes.
    owner: &'static str,
    /// Whether this attacher also places the kernel TLS probes, and the last
    /// reason they could not be placed. Only the scan attacher asks for them:
    /// they cover every process at once, so one set per agent is the whole
    /// coverage.
    kernel_tls: KernelTls,
}

/// The kernel TLS half of an attacher: not asked for, asked for and not yet
/// placed (with the refusal already reported, so a retry every tick logs
/// once), or placed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KernelTls {
    Off,
    Pending(Option<String>),
    Attached,
}

impl DlpUprobeAttacher {
    /// Build a scan-only attacher over an explicit proc root. The uprobe program
    /// fds are unset, so it can discover targets but not attach - used in tests.
    pub fn new(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            fds: [None; PROGRAM_COUNT],
            warden_sock: None,
            warden: None,
            attached: HashMap::new(),
            published: false,
            owner: UPROBE_OWNER_SCAN,
            kernel_tls: KernelTls::Off,
        }
    }

    /// Build an attacher bound to the DLP uprobe programs of `loader`, resolving
    /// each program's fd up front. Fails if a program was not loaded.
    pub fn with_programs(
        proc_root: impl Into<PathBuf>,
        loader: &EbpfLoader,
    ) -> anyhow::Result<Self> {
        let mut fds: [Option<RawFd>; PROGRAM_COUNT] = [None; PROGRAM_COUNT];
        let programs = SSL_UPROBES
            .iter()
            .map(|(prog, _, _)| *prog)
            .chain(GO_TLS_PROGRAMS)
            .chain(KTLS_PROGRAMS.iter().map(|(prog, _, _)| *prog))
            .chain(SSL_EX_UPROBES.iter().map(|(prog, _, _)| *prog));
        for (i, prog) in programs.enumerate() {
            // A program the warden holds is attached by name and has no
            // descriptor here.
            fds[i] = loader.program_fd(prog);
            // The `_ex` set is optional: without its descriptors the library
            // is probed on the `int` calls alone.
            if fds[i].is_none()
                && i < SSL_EX_BASE
                && ebpfsentinel_warden_proto::held_program(prog).is_none()
            {
                anyhow::bail!("DLP uprobe program '{prog}' was not loaded through the BPF token");
            }
        }
        Ok(Self {
            proc_root: proc_root.into(),
            fds,
            warden_sock: None,
            warden: None,
            attached: HashMap::new(),
            published: false,
            owner: UPROBE_OWNER_SCAN,
            kernel_tls: KernelTls::Off,
        })
    }

    /// Route the privileged `BPF_LINK_CREATE` through the warden at `sock`. Set in
    /// the rootless posture where the agent dropped the tracing capability; the
    /// agent still resolves the symbol offset itself (a plain ELF read).
    #[must_use]
    pub fn with_warden_socket(mut self, sock: impl Into<PathBuf>) -> Self {
        let sock = sock.into();
        self.warden = Some(crate::warden::uprobe::client_for(&sock));
        self.warden_sock = Some(sock);
        self
    }

    /// Publish this attacher's probes under `owner` rather than the scan slot,
    /// so a second attacher in the same process reports alongside the first
    /// instead of replacing it.
    #[must_use]
    pub fn with_owner(mut self, owner: &'static str) -> Self {
        self.owner = owner;
        self
    }

    /// Also place the kernel TLS probes, from the first pass of
    /// [`watch`](Self::watch) on. A host where the `tls` module is not loaded
    /// yet refuses them; the watcher tries again every pass, since the module
    /// loads the first time any process enables kernel TLS on a socket.
    #[must_use]
    pub fn with_kernel_tls(mut self) -> Self {
        self.kernel_tls = KernelTls::Pending(None);
        self
    }

    /// Place the kernel TLS probes if asked for and not placed yet. A refusal
    /// is logged when its reason changes, not on every pass.
    pub fn ensure_kernel_tls(&mut self) {
        let KernelTls::Pending(last) = self.kernel_tls.clone() else {
            return;
        };
        match self.attach_ktls() {
            Ok(_) => {
                info!(
                    symbols = "tls_sw_sendmsg, tls_sw_recvmsg",
                    "kernel TLS probes attached"
                );
                self.kernel_tls = KernelTls::Attached;
            }
            Err(e) => {
                let reason = e.to_string();
                if last.as_deref() != Some(reason.as_str()) {
                    info!(
                        reason = %reason,
                        "kernel TLS probes not attached yet; retried while the tls module is absent"
                    );
                }
                self.kernel_tls = KernelTls::Pending(Some(reason));
            }
        }
    }

    /// Number of distinct SSL libraries currently attached.
    pub fn attached_count(&self) -> usize {
        self.attached.len()
    }

    /// Resolve every distinct SSL library currently mapped by any process under
    /// `proc_root`, deduplicated by `(dev, ino)` within the pass. Returns the
    /// full live set (not just new libraries) so the reconcile can also detach.
    fn scan_live_targets(&self) -> Vec<UprobeTarget> {
        let mut seen: HashSet<(u64, u64)> = HashSet::new();
        let mut targets = Vec::new();

        let Ok(entries) = std::fs::read_dir(&self.proc_root) else {
            warn!(proc_root = %self.proc_root.display(), "DLP attach: cannot read proc root");
            return targets;
        };

        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let maps_path = self.proc_root.join(pid.to_string()).join("maps");
            let Ok(maps) = std::fs::read_to_string(&maps_path) else {
                continue; // process gone or unreadable - skip
            };
            for m in ssl_mappings_in_maps(&maps) {
                let Some((attach_path, meta)) = self.resolve_mapping(pid, &m) else {
                    continue; // not reachable from the agent - skip
                };
                let key = (meta.dev(), meta.ino());
                if !seen.insert(key) {
                    continue; // same inode already collected this pass
                }
                let base = m.path.rsplit('/').next().unwrap_or(&m.path).to_owned();
                targets.push(UprobeTarget {
                    attach_path,
                    lib: base,
                    dev: key.0,
                    ino: key.1,
                    ssl_write_offset: 0,
                    ssl_read_offset: 0,
                    ssl_ex_offsets: (0, 0),
                    preresolved: false,
                    symbol_names: None,
                });
            }
        }
        targets
    }

    /// Resolve one SSL mapping to a path the loader can open, together with that
    /// file's metadata.
    ///
    /// A live mapping is opened through the owning process's root, so the path
    /// resolves inside that process's mount namespace. An unlinked mapping has no
    /// name left there, and worse, the name it used to have may since have been
    /// taken by a *replacement* library - an in-place package upgrade unlinks the
    /// old file and renames the new one over it, while every already-running
    /// process keeps the old inode mapped. Resolving such a mapping by name would
    /// silently probe the wrong file, so it goes through `/proc/<pid>/map_files`
    /// instead: those entries are magic links to the mapped inode itself and stay
    /// openable after the file is gone.
    ///
    /// Looking an entry up under `map_files` requires `CAP_SYS_ADMIN` (readdir
    /// alone does not). Every posture that can scan at all holds it - the warden
    /// carries it for bpffs delegation, and the direct posture is privileged - so
    /// the fallback is available wherever it is reachable. Where it is not, the
    /// mapping is skipped exactly as it was before.
    /// Resolve a path a scanner spelled inside another namespace into a path
    /// this attach can use, plus the `(dev, ino)` the probes are keyed by.
    ///
    /// The order is the order of confidence: the file through the process's own
    /// root, then the process's `exe` magic link - which stays openable after
    /// an in-place upgrade unlinked the name - and nothing else. A plan that
    /// names processes is never satisfied by a same-named file on the host:
    /// that file is a different build at different offsets, so a probe on it
    /// reports the wrong bytes rather than none, and refusing is the only safe
    /// answer. Where the attach is brokered, the warden opens the path, so it
    /// is spelled from the warden's `/proc` and the inode is the scanner's
    /// rather than one this agent re-stats: a rootless agent cannot read
    /// another uid's `/proc` at all, which is why the warden did the scan.
    fn resolve_scope(
        &self,
        path: &str,
        scope: &TargetScope<'_>,
        what: &str,
    ) -> anyhow::Result<(PathBuf, (u64, u64))> {
        if scope.pids.is_empty() {
            let meta = std::fs::metadata(path)
                .map_err(|e| anyhow::anyhow!("stat {what} '{path}': {e}"))?;
            let key = (meta.dev(), meta.ino());
            if let Some(expected) = scope.identity
                && expected != key
            {
                anyhow::bail!(
                    "{what} '{path}' is inode {}:{} now and was {}:{} when it was scanned; refusing to probe a file that was replaced",
                    key.0,
                    key.1,
                    expected.0,
                    expected.1
                );
            }
            return Ok((PathBuf::from(path), key));
        }

        if self.warden_sock.is_some() {
            let Some(key) = scope.identity else {
                anyhow::bail!(
                    "{what} '{path}' is in another namespace and the scan recorded no inode; the brokered attach has nothing to key the probe on"
                );
            };
            let pid = scope.pids[0];
            let candidate = PathBuf::from(WARDEN_PROC_ROOT)
                .join(pid.to_string())
                .join("root")
                .join(path.trim_start_matches('/'));
            return Ok((candidate, key));
        }

        let relative = path.trim_start_matches('/');
        for &pid in scope.pids {
            let pid_dir = self.proc_root.join(pid.to_string());
            for candidate in [pid_dir.join("root").join(relative), pid_dir.join("exe")] {
                let Ok(meta) = std::fs::metadata(&candidate) else {
                    continue;
                };
                let key = (meta.dev(), meta.ino());
                match scope.identity {
                    Some(expected) if expected != key => continue,
                    // With no recorded inode the process's own root is the only
                    // evidence there is, and `exe` is only that process's
                    // executable: accept it as this path only when it is the
                    // same name.
                    None if candidate.ends_with("exe")
                        && std::fs::read_link(&candidate).ok().as_deref()
                            != Some(std::path::Path::new(path)) =>
                    {
                        continue;
                    }
                    _ => {}
                }
                return Ok((candidate, key));
            }
        }

        anyhow::bail!(
            "{what} '{path}' could not be reached through any of the {} process(es) that mapped it; the file may be gone, or its namespace unreadable from here",
            scope.pids.len()
        )
    }

    fn resolve_mapping(
        &self,
        pid: u32,
        m: &LibraryMapping,
    ) -> Option<(PathBuf, std::fs::Metadata)> {
        resolve_mapping_in(&self.proc_root, pid, m)
    }

    /// One lifecycle pass: attach the DLP uprobe set to SSL libraries newly
    /// mapped by any process, and detach a library's probes once no process maps
    /// it any more (sticky fallback attachments excluded). Per-library attach
    /// failures are logged and skipped so one bad library never blocks the rest.
    pub fn reconcile(&mut self) -> ReconcileOutcome {
        // Rootless posture: the agent cannot read other processes' `/proc`
        // (`CAP_SYS_PTRACE`), so it delegates discovery to the warden, which
        // returns deduped targets with offsets pre-resolved. Direct posture (the
        // agent is privileged) scans `/proc` itself.
        let live: Vec<UprobeTarget> = match &self.warden {
            Some(client) => match crate::warden::uprobe::scan_via_warden(client) {
                Ok(targets) => targets.into_iter().map(UprobeTarget::from_warden).collect(),
                Err(e) => {
                    // The broker is down, which says nothing about what is
                    // mapped. Treating it as "nothing is live" would detach
                    // every probe now and re-create them on the next tick, so
                    // a warden restart would churn the whole link set for no
                    // reason. Hold what we have and try again next tick.
                    warn!(
                        error = %e,
                        held = self.attached.len(),
                        "warden unreachable; holding the current DLP uprobe set"
                    );
                    return ReconcileOutcome {
                        attached: 0,
                        detached: 0,
                        skipped: true,
                    };
                }
            },
            None => self.scan_live_targets(),
        };
        let live_map: BTreeMap<(u64, u64), UprobeTarget> =
            live.into_iter().map(|t| ((t.dev, t.ino), t)).collect();
        let live_keys: BTreeSet<(u64, u64)> = live_map.keys().copied().collect();
        let attached_sticky: BTreeMap<(u64, u64), bool> =
            self.attached.iter().map(|(k, a)| (*k, a.sticky)).collect();

        let (to_attach, to_detach) = plan_reconcile(&live_keys, &attached_sticky);

        for k in &to_detach {
            if let Some(att) = self.attached.remove(k) {
                debug!(
                    dev = k.0,
                    ino = k.1,
                    links = att.links.len(),
                    "DLP uprobe detached (SSL library no longer mapped)"
                );
            }
        }

        let mut attached = 0usize;
        for k in to_attach {
            let Some(t) = live_map.get(&k) else {
                continue;
            };
            match self.attach_target_links(t, false) {
                Ok((links, probes)) => {
                    self.attached.insert(
                        k,
                        Attachment {
                            links,
                            probes,
                            sticky: false,
                        },
                    );
                    attached += 1;
                    debug!(
                        lib = %t.lib,
                        path = %t.attach_path.display(),
                        dev = k.0,
                        ino = k.1,
                        "DLP uprobe attached to SSL library"
                    );
                }
                Err(e) => warn!(
                    lib = %t.lib,
                    path = %t.attach_path.display(),
                    error = %e,
                    "DLP uprobe attach failed; skipping library"
                ),
            }
        }

        if attached > 0 || !to_detach.is_empty() {
            self.publish_inventory();
        }

        ReconcileOutcome {
            attached,
            detached: to_detach.len(),
            skipped: false,
        }
    }

    /// Attach the DLP uprobe set to one explicit library path as a **sticky**
    /// attachment. Used for the cold-start fallback when no process maps an SSL
    /// library yet; the inode-wide probe arms and fires once a process maps the
    /// library, and the sticky flag keeps a later reconcile from tearing it down.
    pub fn attach_fallback_path(&mut self, path: &str) -> anyhow::Result<()> {
        let meta = std::fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("stat fallback SSL library '{path}': {e}"))?;
        let key = (meta.dev(), meta.ino());
        let base = path.rsplit('/').next().unwrap_or(path).to_owned();
        let target = UprobeTarget {
            attach_path: PathBuf::from(path),
            lib: base,
            dev: key.0,
            ino: key.1,
            // A system library the agent can read itself - resolve offsets on
            // demand (works in both postures).
            ssl_write_offset: 0,
            ssl_read_offset: 0,
            ssl_ex_offsets: (0, 0),
            preresolved: false,
            symbol_names: None,
        };
        let (links, probes) = self.attach_target_links(&target, true)?;
        self.attached.insert(
            key,
            Attachment {
                links,
                probes,
                sticky: true,
            },
        );
        self.publish_inventory();
        Ok(())
    }

    /// Attach the DLP uprobe set to one library at offsets resolved elsewhere,
    /// as a **sticky** attachment.
    ///
    /// The OSS scan finds a library by looking for `SSL_write` and `SSL_read`.
    /// A TLS library that exports neither is invisible to it even when its
    /// write and read entry points take the same `(handle, buffer, length)`
    /// shape, which is all the uprobe programs depend on - `gnutls_record_send`
    /// and a statically linked `SSL_write` are read correctly by exactly the
    /// same code. This is the seam for a caller that resolved those offsets by
    /// other means: it supplies the symbol names so the inventory reports what
    /// the probe actually sits on, and the offsets are taken as authoritative.
    ///
    /// A zero offset means the caller did not find that symbol, and its probes
    /// are skipped rather than attached at the start of the file.
    ///
    /// `ex` carries the `SSL_write_ex` and `SSL_read_ex` offsets, as
    /// `(write, read)`, of an OpenSSL linked into the binary: an application
    /// written against OpenSSL 3 may call only those, and a probe on
    /// `SSL_write` alone would see none of its traffic. `(0, 0)` for a library
    /// that has no such calls.
    ///
    /// Returns whether this call created the attachment. A caller that runs on
    /// a timer counts attaches, and an inode already probed must not be counted
    /// again on every cycle.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be stat'ed or if any link fails to
    /// attach; a partial set is dropped rather than left half-attached.
    pub fn attach_at_offsets(
        &mut self,
        path: &str,
        write: (&str, u64),
        read: (&str, u64),
        ex: (u64, u64),
        scope: &TargetScope<'_>,
    ) -> anyhow::Result<bool> {
        let (attach_path, key) = self.resolve_scope(path, scope, "TLS library")?;
        if self.attached.contains_key(&key) {
            // Already probed through the OSS scan or an earlier plan; a second
            // set on the same inode would double every captured buffer.
            return Ok(false);
        }
        let base = path.rsplit('/').next().unwrap_or(path).to_owned();
        let target = UprobeTarget {
            attach_path,
            lib: base,
            dev: key.0,
            ino: key.1,
            ssl_write_offset: write.1,
            ssl_read_offset: read.1,
            ssl_ex_offsets: ex,
            preresolved: true,
            symbol_names: Some((write.0.to_owned(), read.0.to_owned())),
        };
        let (links, probes) = self.attach_target_links(&target, true)?;
        self.attached.insert(
            key,
            Attachment {
                links,
                probes,
                sticky: true,
            },
        );
        self.publish_inventory();
        Ok(true)
    }

    /// Resolve every probe of the SSL uprobe set against one target, without
    /// attaching anything.
    ///
    /// Resolution and attachment are separated so the offset the link is created
    /// at is a value this module holds, not a side effect buried in the attach
    /// call: it is what the inventory reports, and what a post-upgrade run is
    /// compared against.
    fn plan_probes(t: &UprobeTarget, path: &str) -> anyhow::Result<Vec<PlannedProbe>> {
        let mut planned = Vec::with_capacity(SSL_UPROBES.len());
        for (index, (program, symbol, retprobe)) in SSL_UPROBES.iter().enumerate() {
            let offset = if t.preresolved {
                // Authoritative: the agent cannot read this neighbour's ELF, so
                // the warden's offsets stand. A `0` offset means the symbol is
                // absent from that build - skip its probe rather than attach at
                // the start of the file.
                let preset = if *symbol == "SSL_write" {
                    t.ssl_write_offset
                } else {
                    t.ssl_read_offset
                };
                if preset == 0 {
                    continue;
                }
                preset
            } else {
                // A library the agent itself can read (local scan or the system
                // fallback), in either posture.
                kfunc_attach::resolve_symbol_offset(path, symbol)?
            };
            // A GnuTLS or BoringSSL target carries its own symbol names; the
            // static entry stays the selector for which offset applies.
            let reported = match &t.symbol_names {
                Some((write, read)) => {
                    if *symbol == "SSL_write" {
                        write.clone()
                    } else {
                        read.clone()
                    }
                }
                None => (*symbol).to_owned(),
            };
            planned.push(PlannedProbe {
                index,
                program,
                symbol: reported,
                offset,
                retprobe: *retprobe,
                on_return: *retprobe,
            });
        }
        // The `_ex` calls are OpenSSL's: a library with its own symbol names
        // has no such call, unless the caller resolved them in an OpenSSL
        // linked into a binary. The agent resolves them on a library it reads
        // itself; on a neighbour's library the warden's offsets stand, a `0`
        // meaning the call is not exported. A library without them keeps the
        // rest.
        if t.symbol_names.is_none() || (t.preresolved && t.ssl_ex_offsets != (0, 0)) {
            // Entry and return sit on one symbol: it is resolved once.
            let mut last: Option<(&str, Option<u64>)> = None;
            for (i, (program, symbol, retprobe)) in SSL_EX_UPROBES.iter().enumerate() {
                let offset = match last {
                    Some((name, offset)) if name == *symbol => offset,
                    _ if t.preresolved => {
                        let preset = if *symbol == "SSL_write_ex" {
                            t.ssl_ex_offsets.0
                        } else {
                            t.ssl_ex_offsets.1
                        };
                        let offset = (preset != 0).then_some(preset);
                        last = Some((*symbol, offset));
                        offset
                    }
                    _ => {
                        let offset = kfunc_attach::resolve_symbol_offset(path, symbol)
                            .map_err(|e| {
                                debug!(
                                    target = path,
                                    symbol,
                                    error = %e,
                                    "DLP: the library does not export this call, it is not probed"
                                );
                            })
                            .ok();
                        last = Some((*symbol, offset));
                        offset
                    }
                };
                let Some(offset) = offset else {
                    continue;
                };
                planned.push(PlannedProbe {
                    index: SSL_EX_BASE + i,
                    program,
                    symbol: (*symbol).to_owned(),
                    offset,
                    retprobe: *retprobe,
                    on_return: *retprobe,
                });
            }
        }
        Ok(planned)
    }

    /// Attach the Go `crypto/tls` probe set to one binary, as a **sticky**
    /// attachment.
    ///
    /// Go cannot take the SSL set: its register ABI hands `(*Conn).Write` and
    /// `(*Conn).Read` a slice header in registers the C calling convention does
    /// not use, and a uretprobe rewrites a return address on a goroutine stack
    /// the runtime moves when it grows, which crashes the process. The read
    /// result is taken instead by a plain uprobe on every return instruction of
    /// `Read`, so the caller supplies those offsets alongside the two entries,
    /// all of them file offsets and all of them authoritative.
    ///
    /// Returns whether this call created the attachment, on the same terms as
    /// [`attach_at_offsets`](Self::attach_at_offsets).
    ///
    /// # Errors
    ///
    /// Returns an error if an entry offset is zero, if no return offset is
    /// given - a read entry with nothing to consume what it saves would capture
    /// nothing - if the path cannot be stat'ed, or if any link fails to attach;
    /// a partial set is dropped rather than left half-attached.
    pub fn attach_go_tls(
        &mut self,
        path: &str,
        write: (&str, u64),
        read: (&str, u64),
        read_returns: &[u64],
        scope: &TargetScope<'_>,
    ) -> anyhow::Result<bool> {
        if write.1 == 0 || read.1 == 0 {
            anyhow::bail!("Go TLS binary '{path}': an entry offset is unresolved");
        }
        if read_returns.is_empty() {
            anyhow::bail!(
                "Go TLS binary '{path}': no return instruction found in '{}'",
                read.0
            );
        }
        let (attach_path, key) = self.resolve_scope(path, scope, "Go binary")?;
        if self.attached.contains_key(&key) {
            return Ok(false);
        }
        let target = UprobeTarget {
            attach_path,
            lib: path.rsplit('/').next().unwrap_or(path).to_owned(),
            dev: key.0,
            ino: key.1,
            ssl_write_offset: write.1,
            ssl_read_offset: read.1,
            ssl_ex_offsets: (0, 0),
            preresolved: true,
            symbol_names: Some((write.0.to_owned(), read.0.to_owned())),
        };
        let base = SSL_UPROBES.len();
        let entry = |index: usize, symbol: &str, offset: u64| PlannedProbe {
            index: base + index,
            program: GO_TLS_PROGRAMS[index],
            symbol: symbol.to_owned(),
            offset,
            retprobe: false,
            on_return: false,
        };
        let mut planned = vec![entry(0, write.0, write.1), entry(1, read.0, read.1)];
        planned.extend(read_returns.iter().map(|&offset| PlannedProbe {
            on_return: true,
            ..entry(2, read.0, offset)
        }));
        let (links, probes) = self.create_links(&target, planned, true)?;
        self.attached.insert(
            key,
            Attachment {
                links,
                probes,
                sticky: true,
            },
        );
        self.publish_inventory();
        Ok(true)
    }

    /// Attach the kernel TLS probe set, as a **sticky** attachment.
    ///
    /// Takes no path and resolves no offset: a `kprobe_multi` link names a
    /// kernel symbol and the kernel resolves it from its own ftrace tables.
    /// It is also the one attachment the warden never brokers, because
    /// `BPF_LINK_CREATE` is a `bpf(2)` command covered by the delegated
    /// token's `delegate_attachs`, so the rootless agent issues it itself.
    ///
    /// The programs read the plaintext behind the message iterator through
    /// offsets userspace resolved from the running kernel's BTF, so those must
    /// already have been pushed into `KTLS_ITER_OFFSETS`; without them the
    /// probes fire and read nothing, counting every call as unreadable.
    ///
    /// Returns whether this call created the attachment, on the same terms as
    /// [`attach_at_offsets`](Self::attach_at_offsets).
    ///
    /// # Errors
    ///
    /// Returns an error if any link fails to attach; a partial set is dropped
    /// rather than left half-attached. The expected failure is a host where
    /// the `tls` module has never been used, so neither symbol exists - which
    /// is not a fault, and is why the caller reports it rather than retrying.
    pub fn attach_ktls(&mut self) -> anyhow::Result<bool> {
        if self.attached.contains_key(&KTLS_ATTACH_KEY) {
            return Ok(false);
        }
        let base = SSL_UPROBES.len() + GO_TLS_PROGRAMS.len();
        let mut links = Vec::with_capacity(KTLS_PROGRAMS.len());
        let mut probes = Vec::with_capacity(KTLS_PROGRAMS.len());
        for (i, (program, symbol, is_ret)) in KTLS_PROGRAMS.iter().enumerate() {
            let link = match self.fds[base + i] {
                Some(prog_fd) => {
                    kfunc_attach::attach_kprobe_by_symbol(program, prog_fd, symbol, *is_ret)?
                }
                // The warden holds the program and attaches it to the symbol
                // listed for it, which is this one.
                None => super::preload::attach_held(program).map_err(anyhow::Error::msg)?,
            };
            links.push(link);
            probes.push(AttachedUprobe {
                lib: KTLS_ATTACH_TARGET.to_owned(),
                path: KTLS_ATTACH_TARGET.to_owned(),
                dev: KTLS_ATTACH_KEY.0,
                ino: KTLS_ATTACH_KEY.1,
                program,
                symbol: (*symbol).to_owned(),
                offset: 0,
                retprobe: *is_ret,
                brokered: false,
                sticky: true,
            });
        }
        self.attached.insert(
            KTLS_ATTACH_KEY,
            Attachment {
                links,
                probes,
                sticky: true,
            },
        );
        self.publish_inventory();
        Ok(true)
    }

    /// Attach the full SSL uprobe set (`SSL_write`, `SSL_read` entry + ret) to one
    /// resolved target, returning the owned link fds alongside a description of
    /// what each one attached to. A partial failure drops the links already
    /// created, detaching them, so no half-attached set lingers.
    fn attach_target_links(
        &self,
        t: &UprobeTarget,
        sticky: bool,
    ) -> anyhow::Result<(Vec<OwnedFd>, Vec<AttachedUprobe>)> {
        let path = t
            .attach_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 library path"))?;
        let planned = Self::plan_probes(t, path)?
            .into_iter()
            .filter(|p| p.index < SSL_EX_BASE || self.attaches_ex(p))
            .collect();
        self.create_links(t, planned, sticky)
    }

    /// Whether this attacher can create the link of an [`SSL_EX_UPROBES`]
    /// probe itself.
    ///
    /// The warden attaches only the programs it holds, by name; directly, the
    /// program needs its descriptor. Without either the library is probed on
    /// the `int` calls alone, and the log says so once per library.
    fn attaches_ex(&self, probe: &PlannedProbe) -> bool {
        let attachable = if self.warden.is_some() {
            ebpfsentinel_warden_proto::held_program(probe.program).is_some()
        } else {
            self.fds[probe.index].is_some()
        };
        if !attachable && probe.program == SSL_EX_UPROBES[0].0 {
            debug!(
                symbol = probe.symbol,
                "DLP: SSL_write_ex and SSL_read_ex are not probed in this posture"
            );
        }
        attachable
    }

    /// Create one link per planned probe against `t`, through the warden when
    /// one brokers the attach. A partial failure drops the links already
    /// created, detaching them.
    fn create_links(
        &self,
        t: &UprobeTarget,
        planned: Vec<PlannedProbe>,
        sticky: bool,
    ) -> anyhow::Result<(Vec<OwnedFd>, Vec<AttachedUprobe>)> {
        let path = t
            .attach_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 library path"))?;
        let mut links = Vec::with_capacity(planned.len());
        let mut probes = Vec::with_capacity(planned.len());
        for p in planned {
            let link = if let Some(client) = &self.warden {
                // Rootless: the warden - which holds the tracing capability and
                // can read the target - creates the link and passes back its fd.
                let link =
                    crate::warden::uprobe::attach_via_warden(client, p.program, path, p.offset)?;
                // The warden created the link, so the direct path's log line
                // never fires here. Say the same thing anyway: an operator
                // debugging a rootless deployment needs the same evidence
                // that a probe attached, whoever issued BPF_LINK_CREATE.
                let probe = if p.retprobe { "uretprobe" } else { "uprobe" };
                tracing::info!(
                    program = p.program,
                    target = path,
                    symbol = p.symbol,
                    offset = p.offset,
                    probe,
                    "uprobe kfunc program attached (uprobe_multi link) via warden"
                );
                link
            } else {
                // Direct: the agent creates the link itself (bare-metal / single
                // privileged container).
                let prog_fd = self.fds[p.index].ok_or_else(|| {
                    anyhow::anyhow!(
                        "program '{}' is held by a warden this attacher was not given",
                        p.program
                    )
                })?;
                kfunc_attach::attach_uprobe_at_offset(
                    p.program, prog_fd, path, &p.symbol, p.offset, p.retprobe,
                )?
            };
            links.push(link);
            probes.push(AttachedUprobe {
                lib: t.lib.clone(),
                path: path.to_owned(),
                dev: t.dev,
                ino: t.ino,
                program: p.program,
                symbol: p.symbol,
                offset: p.offset,
                retprobe: p.on_return,
                brokered: self.warden_sock.is_some(),
                sticky,
            });
        }
        Ok((links, probes))
    }

    /// Every probe this attacher holds, ordered by inode then symbol so two runs
    /// are directly comparable.
    fn inventory_snapshot(&self) -> Vec<AttachedUprobe> {
        let mut probes: Vec<AttachedUprobe> = self
            .attached
            .values()
            .flat_map(|a| a.probes.iter().cloned())
            .collect();
        probes.sort_by(|a, b| {
            (a.dev, a.ino, &a.symbol, a.retprobe, a.offset)
                .cmp(&(b.dev, b.ino, &b.symbol, b.retprobe, b.offset))
        });
        probes
    }

    /// Republish the attach set after any change to it.
    fn publish_inventory(&mut self) {
        let snapshot = self.inventory_snapshot();
        if let Ok(mut i) = inventory().lock() {
            i.insert(self.owner, snapshot);
            self.published = true;
        }
    }

    /// Long-running watcher: reconcile the attached SSL library set every
    /// `poll_interval` until `cancel` fires. Attaches probes to libraries newly
    /// mapped by appearing containers and detaches them on teardown. Consumes the
    /// attacher; on cancellation the held link fds drop and every probe detaches.
    pub async fn watch(mut self, poll_interval: Duration, cancel: CancellationToken) {
        info!(
            initial_targets = self.attached_count(),
            poll_secs = poll_interval.as_secs(),
            "DLP uprobe target watcher started"
        );
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    debug!("DLP uprobe target watcher cancelled");
                    break;
                }
                _ = ticker.tick() => {
                    self.ensure_kernel_tls();
                    let outcome = self.reconcile();
                    if outcome.attached > 0 || outcome.detached > 0 {
                        info!(
                            attached = outcome.attached,
                            detached = outcome.detached,
                            total = self.attached_count(),
                            "DLP uprobe targets reconciled"
                        );
                    }
                }
            }
        }
    }
}

/// Resolve one library mapping of `pid`, as listed under `proc_root`, to a
/// path that can be opened and the metadata of the file behind it: by name
/// through the process's own root, then through `map_files` when the name is
/// gone or names something else.
pub(super) fn resolve_mapping_in(
    proc_root: &std::path::Path,
    pid: u32,
    m: &LibraryMapping,
) -> Option<(PathBuf, std::fs::Metadata)> {
    let pid_dir = proc_root.join(pid.to_string());
    if !m.deleted {
        let by_name = pid_dir.join("root").join(m.path.trim_start_matches('/'));
        if let Ok(meta) = std::fs::metadata(&by_name) {
            return Some((by_name, meta));
        }
    }
    let by_map_file = pid_dir.join("map_files").join(&m.map_file);
    let meta = std::fs::metadata(&by_map_file).ok()?;
    Some((by_map_file, meta))
}

impl Drop for DlpUprobeAttacher {
    /// Dropping the attacher drops every link fd, which detaches every probe.
    /// The published inventory has to go with them: a reader that still saw the
    /// old set would be told TLS payload is being inspected when nothing is
    /// attached any more - the same silent lie a stale map handle tells.
    fn drop(&mut self) {
        if self.published
            && let Ok(mut i) = inventory().lock()
        {
            i.remove(self.owner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS_FIXTURE: &str = "\
55a0c0000000-55a0c0021000 r-xp 00000000 fd:01 100 /usr/bin/curl
7f1000000000-7f1000100000 r-xp 00000000 fd:01 200 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1000100000-7f1000200000 r--p 00100000 fd:01 200 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1000200000-7f1000300000 r-xp 00000000 fd:01 201 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
7f1000300000-7f1000400000 rw-p 00000000 00:00 0 \n\
7f1000400000-7f1000500000 r-xp 00000000 fd:01 202 [heap]
7f1000500000-7f1000600000 r-xp 00000000 fd:01 203 /lib/libboringssl.so";

    /// Paths of the SSL mappings parsed out of a maps fixture.
    fn ssl_paths(maps: &str) -> Vec<String> {
        ssl_mappings_in_maps(maps)
            .into_iter()
            .map(|m| m.path)
            .collect()
    }

    #[test]
    fn parses_libssl_and_boringssl_only() {
        let paths = ssl_paths(MAPS_FIXTURE);
        assert!(
            paths
                .iter()
                .any(|p| p == "/usr/lib/x86_64-linux-gnu/libssl.so.3")
        );
        assert!(paths.iter().any(|p| p == "/lib/libboringssl.so"));
        // libcrypto, the binary, anonymous + pseudo mappings excluded.
        assert!(!paths.iter().any(|p| p.contains("libcrypto")));
        assert!(!paths.iter().any(|p| p.contains("curl")));
        assert_eq!(paths.len(), 2);
    }

    #[test]
    fn dedups_same_library_mapped_twice() {
        // libssl.so.3 appears in two mappings (r-xp + r--p) but resolves once.
        let paths = ssl_paths(MAPS_FIXTURE);
        let ssl = paths.iter().filter(|p| p.contains("libssl.so.3")).count();
        assert_eq!(ssl, 1);
    }

    #[test]
    fn versioned_and_unversioned_names_match() {
        let maps = "\
0-1 r-xp 0 fd:01 1 /a/libssl.so
0-1 r-xp 0 fd:01 2 /b/libssl.so.1.1
0-1 r-xp 0 fd:01 3 /c/libboringssl.so.0";
        assert_eq!(ssl_paths(maps).len(), 3);
    }

    #[test]
    fn empty_and_anonymous_maps_yield_nothing() {
        assert!(ssl_mappings_in_maps("").is_empty());
        assert!(ssl_mappings_in_maps("0-1 rw-p 0 00:00 0 \n0-1 r-xp 0 fd:01 9 [stack]").is_empty());
    }

    #[test]
    fn strips_the_deleted_marker_and_flags_the_mapping() {
        let maps = "7f10-7f20 r-xp 0 fd:01 7 /usr/lib/libssl.so.3 (deleted)\n";
        let mappings = ssl_mappings_in_maps(maps);
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].path, "/usr/lib/libssl.so.3");
        assert!(mappings[0].deleted);
        assert_eq!(mappings[0].map_file, "7f10-7f20");
    }

    #[test]
    fn a_replaced_library_and_its_replacement_are_two_targets() {
        // An in-place upgrade: the running process still maps the old inode
        // (marked deleted) while a freshly dlopen'd copy occupies the same path.
        let maps = "\
7f10-7f20 r-xp 0 fd:01 7 /usr/lib/libssl.so.3 (deleted)
7f30-7f40 r-xp 0 fd:01 9 /usr/lib/libssl.so.3";
        let mappings = ssl_mappings_in_maps(maps);
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings.iter().filter(|m| m.deleted).count(), 1);
    }

    #[test]
    fn a_path_containing_spaces_survives_parsing() {
        // Splitting on whitespace would truncate this to "/opt/my", which then
        // fails the SSL basename match and the library goes unprobed.
        let maps = "7f10-7f20 r-xp 0 fd:01 7 /opt/my app/libssl.so.3\n";
        assert_eq!(ssl_paths(maps), vec!["/opt/my app/libssl.so.3".to_owned()]);
    }

    #[test]
    fn map_files_names_drop_the_zero_padding_maps_adds() {
        // maps pads to eight hex digits, map_files does not.
        assert_eq!(
            map_files_name("00400000-00401000").unwrap(),
            "400000-401000"
        );
        assert_eq!(
            map_files_name("7f1000000000-7f1000100000").unwrap(),
            "7f1000000000-7f1000100000"
        );
        assert!(map_files_name("not-hex").is_none());
        assert!(map_files_name("0").is_none());
    }

    #[test]
    fn missing_lib_proc_root_scans_nothing() {
        // Pointing at a proc root with no SSL-mapping processes returns no targets.
        let dir = tempfile::tempdir().unwrap();
        let attacher = DlpUprobeAttacher::new(dir.path());
        assert!(attacher.scan_live_targets().is_empty());
        assert_eq!(attacher.attached_count(), 0);
    }

    #[test]
    fn scans_target_from_synthetic_proc() {
        use std::fs;
        // Build a fake proc: /<tmp>/1234/{maps,root/lib/libssl.so.3}
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        let lib_dir = pid_dir.join("root").join("lib");
        fs::create_dir_all(&lib_dir).unwrap();
        let lib = lib_dir.join("libssl.so.3");
        fs::write(&lib, b"\x7fELF").unwrap();
        fs::write(
            pid_dir.join("maps"),
            "0-1 r-xp 0 fd:01 7 /lib/libssl.so.3\n",
        )
        .unwrap();

        let attacher = DlpUprobeAttacher::new(dir.path());
        let targets = attacher.scan_live_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].lib, "libssl.so.3");
        assert_eq!(targets[0].attach_path, lib);
    }

    #[test]
    fn dedups_targets_by_inode_across_pids() {
        use std::fs;
        // Two pids whose root/lib/libssl.so.3 is the SAME underlying file (hard
        // link → same inode) resolves to a single target.
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared-libssl.so.3");
        fs::write(&shared, b"\x7fELF").unwrap();
        for pid in ["100", "200"] {
            let lib_dir = dir.path().join(pid).join("root").join("lib");
            fs::create_dir_all(&lib_dir).unwrap();
            fs::hard_link(&shared, lib_dir.join("libssl.so.3")).unwrap();
            fs::write(
                dir.path().join(pid).join("maps"),
                "0-1 r-xp 0 fd:01 7 /lib/libssl.so.3\n",
            )
            .unwrap();
        }
        let attacher = DlpUprobeAttacher::new(dir.path());
        assert_eq!(attacher.scan_live_targets().len(), 1);
    }

    #[test]
    fn deleted_mapping_resolves_to_the_mapped_inode_not_its_replacement() {
        use std::fs;
        // A library unlinked out from under a running process, whose old path has
        // since been taken by a replacement. Resolving by name would probe the
        // replacement - a different inode the process does not map - so the scan
        // must go through map_files and land on the inode still mapped.
        let dir = tempfile::tempdir().unwrap();
        let mapped = dir.path().join("mapped-libssl.so.3");
        fs::write(&mapped, b"\x7fELF").unwrap();
        let mapped_ino = fs::metadata(&mapped).unwrap().ino();

        let pid_dir = dir.path().join("1234");
        let lib_dir = pid_dir.join("root").join("lib");
        fs::create_dir_all(&lib_dir).unwrap();
        let replacement = lib_dir.join("libssl.so.3");
        fs::write(&replacement, b"\x7fELF-new").unwrap();
        let replacement_ino = fs::metadata(&replacement).unwrap().ino();
        assert_ne!(mapped_ino, replacement_ino);

        let map_files = pid_dir.join("map_files");
        fs::create_dir_all(&map_files).unwrap();
        // Stands in for the kernel's magic link, which stays resolvable after the
        // file it points at is unlinked. A unit test cannot hold an unlinked file
        // reachable by path; the genuinely-unlinked case is covered on the VM.
        std::os::unix::fs::symlink(&mapped, map_files.join("7f1000000000-7f1000100000")).unwrap();
        fs::write(
            pid_dir.join("maps"),
            "7f1000000000-7f1000100000 r-xp 0 fd:01 7 /lib/libssl.so.3 (deleted)\n",
        )
        .unwrap();

        let attacher = DlpUprobeAttacher::new(dir.path());
        let targets = attacher.scan_live_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].lib, "libssl.so.3");
        assert_eq!(targets[0].ino, mapped_ino);
        assert_ne!(targets[0].ino, replacement_ino);
        assert_eq!(
            targets[0].attach_path,
            map_files.join("7f1000000000-7f1000100000")
        );
    }

    #[test]
    fn live_mapping_falls_back_to_map_files_when_the_root_path_is_unreachable() {
        use std::fs;
        // No `root/` at all - the agent cannot traverse into this process's mount
        // namespace - but the mapping is still discoverable through map_files.
        let dir = tempfile::tempdir().unwrap();
        let mapped = dir.path().join("mapped-libssl.so.3");
        fs::write(&mapped, b"\x7fELF").unwrap();

        let map_files = dir.path().join("1234").join("map_files");
        fs::create_dir_all(&map_files).unwrap();
        std::os::unix::fs::symlink(&mapped, map_files.join("400000-401000")).unwrap();
        fs::write(
            dir.path().join("1234").join("maps"),
            "00400000-00401000 r-xp 0 fd:01 7 /lib/libssl.so.3\n",
        )
        .unwrap();

        let attacher = DlpUprobeAttacher::new(dir.path());
        let targets = attacher.scan_live_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].attach_path, map_files.join("400000-401000"));
    }

    /// A warden-scanned target: offsets are authoritative and the ELF is not
    /// readable by the agent.
    fn warden_target(write: u64, read: u64) -> UprobeTarget {
        UprobeTarget::from_warden(ebpfsentinel_warden_client::DlpTarget {
            path: "/proc/9/root/lib/libssl.so.3".to_owned(),
            dev: 3,
            ino: 77,
            ssl_write_offset: write,
            ssl_read_offset: read,
            ssl_write_ex_offset: 0,
            ssl_read_ex_offset: 0,
        })
    }

    #[test]
    fn a_preresolved_target_attaches_at_the_offsets_the_warden_resolved() {
        // The agent cannot read a neighbour container's library, so it must take
        // the warden's offsets verbatim rather than re-resolving against some
        // same-named file on its own rootfs.
        let t = warden_target(0x1_1000, 0x2_2000);

        let planned = DlpUprobeAttacher::plan_probes(&t, "/proc/9/root/lib/libssl.so.3").unwrap();

        assert_eq!(planned.len(), SSL_UPROBES.len());
        let write = planned.iter().find(|p| p.symbol == "SSL_write").unwrap();
        assert_eq!(write.offset, 0x1_1000);
        assert!(!write.retprobe);
        // Both SSL_read probes - entry and return - sit on the same offset.
        let reads: Vec<_> = planned.iter().filter(|p| p.symbol == "SSL_read").collect();
        assert_eq!(reads.len(), 2);
        assert!(reads.iter().all(|p| p.offset == 0x2_2000));
        assert_eq!(reads.iter().filter(|p| p.retprobe).count(), 1);
    }

    #[test]
    fn a_warden_target_takes_the_ex_calls_at_the_offsets_the_warden_resolved() {
        // A neighbour's library is never read by the agent: the `_ex` probes
        // stand on the warden's offsets, and a call it did not find is skipped.
        let mut t = warden_target(0x1_1000, 0x2_2000);
        t.ssl_ex_offsets = (0x3_3000, 0);

        let planned = DlpUprobeAttacher::plan_probes(&t, "/proc/9/root/lib/libssl.so.3").unwrap();

        let ex: Vec<_> = planned.iter().filter(|p| p.index >= SSL_EX_BASE).collect();
        assert_eq!(ex.len(), 2);
        assert!(
            ex.iter()
                .all(|p| p.symbol == "SSL_write_ex" && p.offset == 0x3_3000)
        );
        assert_eq!(ex.iter().filter(|p| p.retprobe).count(), 1);
    }

    #[test]
    fn a_symbol_the_warden_could_not_resolve_is_skipped_not_attached_at_zero() {
        // `0` from an authoritative scan means "absent from this build". Attaching
        // there would probe the ELF header: a probe that never fires, reported as
        // if DLP were watching that library's reads.
        let t = warden_target(0x1_1000, 0);

        let planned = DlpUprobeAttacher::plan_probes(&t, "/proc/9/root/lib/libssl.so.3").unwrap();

        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].symbol, "SSL_write");
    }

    #[test]
    fn an_openssl_linked_into_a_binary_is_probed_on_its_ex_calls_too() {
        // An application written against OpenSSL 3 may call only the `_ex`
        // pair; the caller that read the binary hands their offsets in.
        let t = UprobeTarget {
            attach_path: PathBuf::from("/proc/9/root/app/server"),
            lib: "server".to_owned(),
            dev: 4,
            ino: 89,
            ssl_write_offset: 0x3000,
            ssl_read_offset: 0x4000,
            ssl_ex_offsets: (0x5000, 0x6000),
            preresolved: true,
            symbol_names: Some(("SSL_write".to_owned(), "SSL_read".to_owned())),
        };

        let planned = DlpUprobeAttacher::plan_probes(&t, "/proc/9/root/app/server").unwrap();

        assert_eq!(planned.len(), SSL_UPROBES.len() + SSL_EX_UPROBES.len());
        assert!(
            planned
                .iter()
                .filter(|p| p.symbol == "SSL_write_ex")
                .all(|p| p.offset == 0x5000)
        );
        assert!(
            planned
                .iter()
                .filter(|p| p.symbol == "SSL_read_ex")
                .all(|p| p.offset == 0x6000)
        );
    }

    #[test]
    fn a_plan_with_its_own_symbol_names_reports_them_instead_of_the_openssl_ones() {
        // A GnuTLS probe sits on `gnutls_record_send`. Reporting `SSL_write`
        // would describe a probe on a symbol that library does not export, and
        // the inventory is what a post-upgrade run is compared against.
        let t = UprobeTarget {
            attach_path: PathBuf::from("/lib/libgnutls.so.30"),
            lib: "libgnutls.so.30".to_owned(),
            dev: 4,
            ino: 88,
            ssl_write_offset: 0x3000,
            ssl_read_offset: 0x4000,
            ssl_ex_offsets: (0, 0),
            preresolved: true,
            symbol_names: Some((
                "gnutls_record_send".to_owned(),
                "gnutls_record_recv".to_owned(),
            )),
        };

        let planned = DlpUprobeAttacher::plan_probes(&t, "/lib/libgnutls.so.30").unwrap();

        assert_eq!(planned.len(), SSL_UPROBES.len());
        let write = planned
            .iter()
            .find(|p| p.symbol == "gnutls_record_send")
            .unwrap();
        assert_eq!(write.offset, 0x3000);
        // The programs behind the probes are unchanged - only the reported
        // symbol differs, since the calling convention is what they depend on.
        assert_eq!(write.program, "ssl_write");
        let reads: Vec<_> = planned
            .iter()
            .filter(|p| p.symbol == "gnutls_record_recv")
            .collect();
        assert_eq!(reads.len(), 2);
        assert!(reads.iter().all(|p| p.offset == 0x4000));
        assert_eq!(reads.iter().filter(|p| p.retprobe).count(), 1);
    }

    #[test]
    fn attaching_at_offsets_for_a_path_that_does_not_exist_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        let missing = dir.path().join("libgnutls.so.30");

        let err = attacher
            .attach_at_offsets(
                missing.to_str().unwrap(),
                ("gnutls_record_send", 0x10),
                ("gnutls_record_recv", 0x20),
                (0, 0),
                &TargetScope::local(),
            )
            .unwrap_err();

        assert!(err.to_string().contains("stat TLS library"));
    }

    #[test]
    fn a_container_path_is_resolved_through_the_process_that_mapped_it() {
        // The scanner spelled the library the way the container sees it. The
        // same name on the host is a different file, and probing it is the
        // defect this resolves: what must be reached is the one under the
        // process's own root.
        let proc_root = tempfile::tempdir().unwrap();
        let container = proc_root.path().join("1234").join("root").join("usr/lib");
        std::fs::create_dir_all(&container).unwrap();
        let lib = container.join("libssl.so.3");
        std::fs::write(&lib, b"\x7fELF").unwrap();
        let ino = std::fs::metadata(&lib).unwrap().ino();
        let dev = std::fs::metadata(&lib).unwrap().dev();

        let attacher = DlpUprobeAttacher::new(proc_root.path());
        let pids = [1234u32];
        let (resolved, key) = attacher
            .resolve_scope(
                "/usr/lib/libssl.so.3",
                &TargetScope::in_processes(&pids, Some((dev, ino))),
                "TLS library",
            )
            .expect("the container's own library resolves");

        assert_eq!(resolved, lib);
        assert_eq!(key, (dev, ino));
    }

    #[test]
    fn a_host_homonym_is_refused_rather_than_probed() {
        // Nothing resolves under the process, and the path does exist on this
        // host - the old behaviour attached there, at offsets read from another
        // build. The attach must say no instead.
        let proc_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proc_root.path().join("1234")).unwrap();
        let attacher = DlpUprobeAttacher::new(proc_root.path());
        let pids = [1234u32];

        let err = attacher
            .resolve_scope(
                "/bin/sh",
                &TargetScope::in_processes(&pids, None),
                "TLS library",
            )
            .unwrap_err();

        assert!(err.to_string().contains("could not be reached"));
    }

    #[test]
    fn a_path_whose_inode_changed_since_the_scan_is_refused() {
        // An in-place package upgrade leaves the name pointing at a new build.
        // Its offsets are not the ones the plan carries.
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("libssl.so.3");
        std::fs::write(&lib, b"\x7fELF").unwrap();
        let attacher = DlpUprobeAttacher::new(dir.path());

        let err = attacher
            .resolve_scope(
                lib.to_str().unwrap(),
                &TargetScope {
                    pids: &[],
                    identity: Some((0xdead, 0xbeef)),
                },
                "TLS library",
            )
            .unwrap_err();

        assert!(err.to_string().contains("was replaced"));
    }

    #[test]
    fn the_warden_admits_every_symbol_probed() {
        let probed = SSL_UPROBES
            .iter()
            .map(|(_, symbol, _)| *symbol)
            .chain([GO_WRITE, GO_READ]);
        for symbol in probed {
            assert!(
                ebpfsentinel_warden::uprobe_admission::PROBED_FUNCTIONS.contains(&symbol),
                "{symbol} would be refused by the warden"
            );
        }
    }

    const GO_WRITE: &str = "crypto/tls.(*Conn).Write";
    const GO_READ: &str = "crypto/tls.(*Conn).Read";

    #[test]
    fn a_go_binary_without_return_sites_is_refused_before_any_attach() {
        // The read entry saves the slice for a return-site probe; with none to
        // consume it, every read would be lost and the map would fill.
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        let err = attacher
            .attach_go_tls(
                "/bin/true",
                (GO_WRITE, 0x10),
                (GO_READ, 0x20),
                &[],
                &TargetScope::local(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("no return instruction"));
        assert_eq!(attacher.attached_count(), 0);
    }

    #[test]
    fn a_go_binary_with_an_unresolved_entry_is_refused() {
        // A zero offset would put the probe on the first byte of the file.
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        let err = attacher
            .attach_go_tls(
                "/bin/true",
                (GO_WRITE, 0),
                (GO_READ, 0x20),
                &[0x40],
                &TargetScope::local(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("unresolved"));
    }

    #[test]
    fn a_go_binary_that_does_not_exist_fails_on_stat() {
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        let missing = dir.path().join("server");
        let err = attacher
            .attach_go_tls(
                missing.to_str().unwrap(),
                (GO_WRITE, 0x10),
                (GO_READ, 0x20),
                &[0x40],
                &TargetScope::local(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("stat Go binary"));
    }

    #[test]
    fn a_local_target_whose_elf_cannot_be_read_fails_the_plan() {
        // Not preresolved means the agent resolves the symbol itself. A path it
        // cannot parse must fail the attach rather than yield offset 0.
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("libssl.so.3");
        std::fs::write(&bogus, b"not-an-elf").unwrap();
        let t = UprobeTarget {
            attach_path: bogus.clone(),
            lib: "libssl.so.3".to_owned(),
            dev: 1,
            ino: 2,
            ssl_write_offset: 0,
            ssl_read_offset: 0,
            ssl_ex_offsets: (0, 0),
            preresolved: false,
            symbol_names: None,
        };

        assert!(DlpUprobeAttacher::plan_probes(&t, bogus.to_str().unwrap()).is_err());
    }

    #[test]
    fn the_inventory_reports_every_probe_ordered_by_inode_then_symbol() {
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        let probe = |ino: u64, symbol: &'static str, retprobe: bool, offset: u64| AttachedUprobe {
            lib: "libssl.so.3".to_owned(),
            path: "/lib/libssl.so.3".to_owned(),
            dev: 1,
            ino,
            program: "ssl_write",
            symbol: symbol.to_owned(),
            offset,
            retprobe,
            brokered: false,
            sticky: false,
        };
        attacher.attached.insert(
            (1, 20),
            Attachment {
                links: Vec::new(),
                probes: vec![probe(20, "SSL_write", false, 0x30)],
                sticky: false,
            },
        );
        attacher.attached.insert(
            (1, 10),
            Attachment {
                links: Vec::new(),
                probes: vec![
                    probe(10, "SSL_read", true, 0x20),
                    probe(10, "SSL_read", false, 0x20),
                    probe(10, "SSL_write", false, 0x10),
                ],
                sticky: false,
            },
        );

        let snapshot = attacher.inventory_snapshot();

        // A HashMap iterates in no particular order; the inventory must not,
        // or two runs of the same host would diff against each other.
        let order: Vec<(u64, &str, bool)> = snapshot
            .iter()
            .map(|p| (p.ino, p.symbol.as_str(), p.retprobe))
            .collect();
        assert_eq!(
            order,
            vec![
                (10, "SSL_read", false),
                (10, "SSL_read", true),
                (10, "SSL_write", false),
                (20, "SSL_write", false),
            ]
        );
    }

    #[test]
    fn dropping_the_attacher_retracts_the_published_inventory() {
        // The links die with the attacher. A published set that outlived them
        // would report TLS inspection that is not running - the same silent lie
        // a stale map handle tells.
        let dir = tempfile::tempdir().unwrap();
        let mut attacher = DlpUprobeAttacher::new(dir.path());
        attacher.attached.insert(
            (1, 10),
            Attachment {
                links: Vec::new(),
                probes: vec![AttachedUprobe {
                    lib: "libssl.so.3".to_owned(),
                    path: "/lib/libssl.so.3".to_owned(),
                    dev: 1,
                    ino: 10,
                    program: "ssl_write",
                    symbol: "SSL_write".to_owned(),
                    offset: 0x10,
                    retprobe: false,
                    brokered: false,
                    sticky: false,
                }],
                sticky: false,
            },
        );
        attacher.publish_inventory();
        assert_eq!(attached_uprobes().len(), 1);

        drop(attacher);

        assert!(attached_uprobes().is_empty());
    }

    #[test]
    fn plan_reconcile_attaches_new_and_detaches_vanished() {
        let live: BTreeSet<(u64, u64)> = [(1, 10), (1, 20)].into_iter().collect();
        // (1,30) was attached but is no longer live → detach; (1,10) stays;
        // (1,20) is new → attach.
        let attached: BTreeMap<(u64, u64), bool> =
            [((1, 10), false), ((1, 30), false)].into_iter().collect();
        let (to_attach, to_detach) = plan_reconcile(&live, &attached);
        assert_eq!(to_attach, vec![(1, 20)]);
        assert_eq!(to_detach, vec![(1, 30)]);
    }

    #[test]
    fn plan_reconcile_keeps_sticky_when_not_live() {
        // A sticky fallback inode no process maps must NOT be detached.
        let live: BTreeSet<(u64, u64)> = BTreeSet::new();
        let attached: BTreeMap<(u64, u64), bool> = [((1, 99), true)].into_iter().collect();
        let (to_attach, to_detach) = plan_reconcile(&live, &attached);
        assert!(to_attach.is_empty());
        assert!(to_detach.is_empty());
    }

    #[test]
    fn plan_reconcile_stable_set_is_noop() {
        let live: BTreeSet<(u64, u64)> = [(1, 10), (1, 20)].into_iter().collect();
        let attached: BTreeMap<(u64, u64), bool> =
            [((1, 10), false), ((1, 20), false)].into_iter().collect();
        let (to_attach, to_detach) = plan_reconcile(&live, &attached);
        assert!(to_attach.is_empty());
        assert!(to_detach.is_empty());
    }

    #[test]
    fn an_unreachable_warden_holds_the_link_set_instead_of_rebuilding_it() {
        // A warden bounce must not look like "no library is mapped any more".
        // If it did, the pass would detach every probe and the next pass would
        // attach them again - a full teardown and rebuild of the link set,
        // triggered by the broker restarting rather than by anything on the
        // host changing.
        let dir = tempfile::tempdir().unwrap();
        let mut attacher =
            DlpUprobeAttacher::new(dir.path()).with_warden_socket(dir.path().join("absent.sock"));
        attacher.attached.insert(
            (1, 10),
            Attachment {
                links: Vec::new(),
                probes: Vec::new(),
                sticky: false,
            },
        );

        let outcome = attacher.reconcile();

        assert!(outcome.skipped, "the pass must declare itself skipped");
        assert_eq!(outcome.attached, 0);
        assert_eq!(outcome.detached, 0);
        assert_eq!(
            attacher.attached_count(),
            1,
            "the existing attachment survives the broker being down"
        );

        // Repeating the pass is equally inert: no second link for the same
        // inode, which is the duplicate this guards against.
        let again = attacher.reconcile();
        assert!(again.skipped);
        assert_eq!(attacher.attached_count(), 1);
    }

    #[test]
    fn every_program_set_has_an_fd_slot_of_its_own() {
        // The three sets index one flat fd array by position, so a set added
        // without extending PROGRAM_COUNT would silently read a neighbour's fd
        // and attach the wrong program.
        let ssl: Vec<&str> = SSL_UPROBES.iter().map(|(p, _, _)| *p).collect();
        let ktls: Vec<&str> = KTLS_PROGRAMS.iter().map(|(p, _, _)| *p).collect();
        let ex: Vec<&str> = SSL_EX_UPROBES.iter().map(|(p, _, _)| *p).collect();
        let all: Vec<&str> = ssl
            .iter()
            .chain(GO_TLS_PROGRAMS.iter())
            .chain(ktls.iter())
            .chain(ex.iter())
            .copied()
            .collect();
        assert_eq!(all.len(), PROGRAM_COUNT);
        let distinct: HashSet<&str> = all.iter().copied().collect();
        assert_eq!(distinct.len(), PROGRAM_COUNT, "two sets name one program");
        assert_eq!(
            SSL_UPROBES.len() + GO_TLS_PROGRAMS.len() + ktls.len() + ex.len(),
            PROGRAM_COUNT
        );
        // The `_ex` set comes last, so the bases the other sets index from
        // do not move.
        assert_eq!(all[SSL_EX_BASE], SSL_EX_UPROBES[0].0);
    }

    #[test]
    fn each_ex_call_is_probed_at_entry_and_at_return() {
        // The count is only known once the call returns, and the buffer and
        // the count's address only at entry: one without the other reads
        // nothing.
        for symbol in ["SSL_write_ex", "SSL_read_ex"] {
            let probes: Vec<bool> = SSL_EX_UPROBES
                .iter()
                .filter(|(_, s, _)| *s == symbol)
                .map(|(_, _, ret)| *ret)
                .collect();
            assert_eq!(probes, vec![false, true], "{symbol}");
        }
    }

    #[test]
    fn an_authoritative_plan_never_carries_the_ex_calls() {
        // The warden's scan resolves `SSL_write` and `SSL_read` only; probing
        // `_ex` there would mean reading an ELF the agent cannot read.
        let t = warden_target(0x1_1000, 0x2_2000);

        let planned = DlpUprobeAttacher::plan_probes(&t, "/proc/9/root/lib/libssl.so.3").unwrap();

        assert!(planned.iter().all(|p| p.index < SSL_EX_BASE));
        assert!(!planned.iter().any(|p| p.symbol.ends_with("_ex")));
    }

    #[test]
    fn an_attacher_without_the_ex_programs_drops_their_probes() {
        // A scan-only attacher, like a posture that loaded the object without
        // them, holds no descriptor for the `_ex` programs: the probes are
        // left out rather than failing the whole library.
        let dir = tempfile::tempdir().unwrap();
        let attacher = DlpUprobeAttacher::new(dir.path());
        for (i, (program, symbol, retprobe)) in SSL_EX_UPROBES.iter().enumerate() {
            let probe = PlannedProbe {
                index: SSL_EX_BASE + i,
                program,
                symbol: (*symbol).to_owned(),
                offset: 0x10,
                retprobe: *retprobe,
                on_return: *retprobe,
            };
            assert!(!attacher.attaches_ex(&probe), "{program}");
        }
    }

    #[test]
    fn only_an_attacher_asked_for_kernel_tls_tries_to_place_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut plain = DlpUprobeAttacher::new(dir.path());
        plain.ensure_kernel_tls();
        assert_eq!(plain.kernel_tls, KernelTls::Off);

        // No descriptor and no warden: refused, the reason kept so the next
        // pass retries without logging it again, and nothing half-attached.
        let mut asked = DlpUprobeAttacher::new(dir.path()).with_kernel_tls();
        asked.ensure_kernel_tls();
        assert!(matches!(asked.kernel_tls, KernelTls::Pending(Some(_))));
        assert_eq!(asked.attached_count(), 0);
    }

    #[test]
    fn the_kernel_tls_set_probes_the_software_kernel_tls_path() {
        // Hardware crypto offload hands the record to the NIC and never calls
        // these, which is a documented limit rather than something to work
        // around here; what must not drift is the pair of symbols themselves.
        let symbols: Vec<&str> = KTLS_PROGRAMS.iter().map(|(_, s, _)| *s).collect();
        assert_eq!(
            symbols,
            vec!["tls_sw_sendmsg", "tls_sw_recvmsg", "tls_sw_recvmsg"]
        );
        // Exactly one return probe: the read length is only known on the way out.
        let returns = KTLS_PROGRAMS.iter().filter(|(_, _, r)| *r).count();
        assert_eq!(returns, 1);
    }

    #[test]
    fn the_kernel_tls_key_can_never_collide_with_a_file() {
        // A real mapping always has a device, so reserving (0, 0) for the
        // kernel cannot evict a library's attachment.
        assert_eq!(KTLS_ATTACH_KEY, (0, 0));
    }
}
