//! The guard on the agent's own eBPF objects: the sets of map and link ids
//! the kernel refuses to anybody else, the thread groups allowed past it, and
//! the three LSM links that decide it.
//!
//! The ids are the agent's own descriptors as `/proc/self/fdinfo` lists them,
//! re-read on a timer and as soon as an object is loaded after the guard: a
//! map or a link the agent opens later is protected once its loader settles,
//! and one it closed stops being protected rather than leaving a stale id that
//! a later object could be handed by the kernel.
//!
//! The allowed tasks are the agent and, where it runs rootless, the warden,
//! whose inventory opens the agent's links by id to read where they sit. Each
//! is named by its thread group in its own pid namespace, so a task in a
//! container is compared the way the container numbers it.

use std::collections::{HashMap, HashSet};
use std::os::fd::{OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use aya::maps::{Array, HashMap as AyaHashMap, MapData};
pub use ebpf_common::bpf_guard::{
    BPF_GUARD_CMD_PROGRAM_3, BPF_GUARD_CMD_PROGRAM_4, BPF_GUARD_PIN_PROGRAM,
};
use ebpf_common::bpf_guard::{
    BPF_GUARD_CONFIG_SLOT, BPF_GUARD_TCX_EGRESS, BpfGuardConfig, BpfGuardTask, tcx_hook_key,
};
use ebpf_common::exec_network::kernel_dev;
use ebpfsentinel_warden_client::{ReconnectingClient, TaskIdentity};
use tracing::{debug, info, warn};

use super::kfunc;
use super::kfunc_attach;
use super::loader::EbpfLoader;
use super::map_store::MapStore;

/// The object the guard is loaded from.
pub const BPF_GUARD_OBJECT: &str = "lsm-bpf-guard";
/// The program deciding map descriptors.
pub const BPF_GUARD_MAP_PROGRAM: &str = "bpf_guard_map";

/// What the agent can say about the guard, for the start-up log and the
/// kernel-features endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BpfGuardStatus {
    /// The three hooks are attached and the sets are written.
    pub protected: bool,
    /// How many of the agent's maps the kernel refuses to open for writing
    /// to anybody else.
    pub maps: usize,
    /// How many of the agent's links the kernel refuses to hand out.
    pub links: usize,
    /// How many thread groups are allowed past the guard.
    pub tasks: usize,
    /// Why the node is unprotected, in one sentence. `None` when it is
    /// protected, and before the agent has tried.
    pub reason: Option<String>,
}

static STATUS: OnceLock<Mutex<BpfGuardStatus>> = OnceLock::new();

/// Raised by every object load, so the guard reads the agent's descriptors
/// again without waiting for its timer.
static OBJECT_LOADED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Say that an object was loaded: its maps, and the links attached from it
/// right after, are the agent's to protect.
pub fn object_loaded() {
    OBJECT_LOADED.notify_one();
}

/// Resolves once an object was loaded since the last time it resolved.
pub async fn next_object_loaded() {
    OBJECT_LOADED.notified().await;
}

fn status_cell() -> &'static Mutex<BpfGuardStatus> {
    STATUS.get_or_init(|| Mutex::new(BpfGuardStatus::default()))
}

/// Publish what the agent can say about the guard.
pub fn publish_status(status: BpfGuardStatus) {
    let mut held = status_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *held = status;
}

/// What the agent can currently say about the guard.
#[must_use]
pub fn status() -> BpfGuardStatus {
    status_cell()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// What the guard needs off the running kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardLayout {
    /// The configuration slot, not yet armed.
    pub config: BpfGuardConfig,
    /// The `bpf` program written for this kernel's arity of the hook.
    pub cmd_program: &'static str,
}

/// Read off the running kernel's BTF where a map keeps its id and how many
/// parameters the `bpf` hook takes.
///
/// # Errors
///
/// Returns what the kernel's BTF does not describe.
pub fn resolve_layout() -> Result<GuardLayout, String> {
    let params = kfunc::vmlinux_func_param_count("bpf_lsm_bpf")
        .map_err(|e| format!("the kernel BTF is unreadable: {e}"))?
        .ok_or_else(|| "the kernel BTF has no `bpf_lsm_bpf` hook".to_string())?;
    let cmd_program = cmd_program_for(params).ok_or_else(|| {
        format!("the kernel's `bpf` hook takes {params} arguments, where 3 or 4 are understood")
    })?;
    let map_id = kfunc::vmlinux_struct_member_offsets("bpf_map", &["id"])
        .map_err(|e| format!("the kernel BTF does not describe `bpf_map`: {e}"))?
        .first()
        .copied()
        .flatten()
        .ok_or_else(|| "the kernel BTF has no `bpf_map.id`".to_string())?;
    let mut config = BpfGuardConfig {
        map_id,
        ..BpfGuardConfig::default()
    };
    match fd_walk_offsets() {
        Ok(
            [
                task_files,
                files_fdt,
                fdt_max_fds,
                fdt_fd,
                file_private_data,
                link_id,
            ],
        ) => {
            config.task_files = task_files;
            config.files_fdt = files_fdt;
            config.fdt_max_fds = fdt_max_fds;
            config.fdt_fd = fdt_fd;
            config.file_private_data = file_private_data;
            config.link_id = link_id;
            config.fd_walk = 1;
        }
        Err(reason) => warn!(
            reason,
            "a detach through a descriptor taken from a pinned link is left to the kernel's \
             own permission checks"
        ),
    }
    match pin_walk_offsets() {
        Ok([inode_sb, sb_magic, inode_private, link_type]) if config.fd_walk != 0 => {
            config.inode_sb = inode_sb;
            config.sb_magic = sb_magic;
            config.inode_private = inode_private;
            config.link_type = link_type;
            config.pin_walk = 1;
        }
        Ok(_) => {}
        Err(reason) => warn!(
            reason,
            "a pinned link of the agent's opens under the kernel's own permission checks"
        ),
    }
    match start_walk_offsets() {
        Ok([task_group_leader, task_start_boottime]) => {
            config.task_group_leader = task_group_leader;
            config.task_start_boottime = task_start_boottime;
        }
        Err(reason) => warn!(
            reason,
            "the guard knows the agent by its number alone, which the next process \
             numbered the same would share once the agent is gone"
        ),
    }
    Ok(GuardLayout {
        config,
        cmd_program,
    })
}

/// The offsets a descriptor is followed through to the link behind it:
/// `task_struct.files`, `files_struct.fdt`, `fdtable.max_fds`, `fdtable.fd`,
/// `file.private_data` and `bpf_link.id`.
///
/// # Errors
///
/// Returns the struct or member the kernel's BTF does not describe.
pub fn fd_walk_offsets() -> Result<[u32; 6], String> {
    let one = |structure: &str, member: &str| -> Result<u32, String> {
        kfunc::vmlinux_struct_member_offsets(structure, &[member])
            .map_err(|e| format!("the kernel BTF does not describe `{structure}`: {e}"))?
            .first()
            .copied()
            .flatten()
            .ok_or_else(|| format!("the kernel BTF has no `{structure}.{member}`"))
    };
    Ok([
        one("task_struct", "files")?,
        one("files_struct", "fdt")?,
        one("fdtable", "max_fds")?,
        one("fdtable", "fd")?,
        one("file", "private_data")?,
        one("bpf_link", "id")?,
    ])
}

/// The offsets the pin of a link is recognised through: `inode.i_sb`,
/// `super_block.s_magic`, `inode.i_private` and `bpf_link.type`. The
/// link's id is read at the offset the descriptor walk already resolved.
///
/// # Errors
///
/// Returns the struct or member the kernel's BTF does not describe.
pub fn pin_walk_offsets() -> Result<[u32; 4], String> {
    let one = |structure: &str, member: &str| -> Result<u32, String> {
        kfunc::vmlinux_struct_member_offsets(structure, &[member])
            .map_err(|e| format!("the kernel BTF does not describe `{structure}`: {e}"))?
            .first()
            .copied()
            .flatten()
            .ok_or_else(|| format!("the kernel BTF has no `{structure}.{member}`"))
    };
    Ok([
        one("inode", "i_sb")?,
        one("super_block", "s_magic")?,
        one("inode", "i_private")?,
        one("bpf_link", "type")?,
    ])
}

/// The `bpf` program for a hook taking `params` parameters.
#[must_use]
pub fn cmd_program_for(params: u32) -> Option<&'static str> {
    match params {
        3 => Some(BPF_GUARD_CMD_PROGRAM_3),
        4 => Some(BPF_GUARD_CMD_PROGRAM_4),
        _ => None,
    }
}

/// The entry the kernel compares for `identity`. A start that was not read
/// leaves the entry to its number alone.
#[must_use]
pub fn task_entry(identity: &TaskIdentity) -> BpfGuardTask {
    let tick = clock_tick_ns();
    let (tick_ns, start_ticks) = if identity.start_ticks == 0 || tick == 0 {
        (0, 0)
    } else {
        // `/proc` added the time namespace's offset to the kernel's count;
        // take it off again, to the nearest tick the comparison allows.
        let offset = identity.timens_boottime_ns / i64::from(tick);
        let start = i128::from(identity.start_ticks) - i128::from(offset);
        (tick, u64::try_from(start).unwrap_or(0))
    };
    BpfGuardTask {
        // `stat(2)` encodes a device one way and the kernel compares it in
        // its own encoding.
        ns_dev: u64::from(kernel_dev(
            libc::major(identity.pid_ns_dev),
            libc::minor(identity.pid_ns_dev),
        )),
        ns_ino: identity.pid_ns_ino,
        tgid: identity.tgid,
        tick_ns,
        start_ticks,
    }
}

/// The agent itself as the kernel compares it, its number alone when its
/// start or its pid namespace cannot be read.
#[must_use]
pub fn own_task() -> BpfGuardTask {
    TaskIdentity::of_self().map_or_else(
        |_| BpfGuardTask {
            tgid: std::process::id(),
            ..BpfGuardTask::default()
        },
        |me| task_entry(&me),
    )
}

/// The tick a slot holding `agent` and `others` compares starts in: zero,
/// which leaves every start unchecked, when one of them was not read.
#[must_use]
pub fn common_tick(agent: &BpfGuardTask, others: &[BpfGuardTask]) -> u32 {
    let unread = |task: &BpfGuardTask| task.tgid != 0 && task.tick_ns != agent.tick_ns;
    if agent.tick_ns == 0 || others.iter().any(unread) {
        0
    } else {
        agent.tick_ns
    }
}

/// The length of one `/proc` clock tick, in nanoseconds.
#[allow(unsafe_code)] // `sysconf` is the only way the tick length is told.
fn clock_tick_ns() -> u32 {
    // SAFETY: `sysconf` reads a constant and touches no memory of ours.
    let per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    match u32::try_from(per_second) {
        Ok(hz) if hz > 0 => 1_000_000_000 / hz,
        _ => 0,
    }
}

/// The offset of the task's start time, the field and the start of
/// `task_struct` its leader is reached through: `task_struct.group_leader`
/// and `task_struct.start_boottime`.
///
/// # Errors
///
/// Returns the member the kernel's BTF does not describe.
pub fn start_walk_offsets() -> Result<[u32; 2], String> {
    let found =
        kfunc::vmlinux_struct_member_offsets("task_struct", &["group_leader", "start_boottime"])
            .map_err(|e| format!("the kernel BTF does not describe `task_struct`: {e}"))?;
    match found.as_slice() {
        [Some(leader), Some(start)] => Ok([*leader, *start]),
        _ => Err("the kernel BTF has no `task_struct.group_leader` or `start_boottime`".into()),
    }
}

/// Set to the warden's control socket when the agent runs rootless.
pub(crate) const WARDEN_SOCK_ENV: &str = "EBPFSENTINEL_WARDEN_SOCK";

/// The thread groups allowed past the guard: the agent, and the warden when
/// the agent runs beside one.
pub struct GuardTasks {
    warden: Option<ReconnectingClient>,
}

impl GuardTasks {
    /// The warden when the environment names one.
    #[must_use]
    pub fn from_env() -> Self {
        let warden = std::env::var_os(WARDEN_SOCK_ENV)
            .filter(|p| !p.is_empty())
            .map(|sock| ReconnectingClient::new(PathBuf::from(sock)));
        Self { warden }
    }

    /// The entries to write, read now: a warden that restarted is another
    /// thread group. Blocks on the warden's socket.
    ///
    /// # Errors
    ///
    /// Returns why the agent cannot name itself, which leaves nothing to
    /// allow. A warden that does not answer is left out and logged instead:
    /// its reads of the agent's links are refused until it answers again.
    pub fn read(&mut self) -> Result<Vec<BpfGuardTask>, String> {
        let me = TaskIdentity::of_self()
            .map_err(|e| format!("the agent's own pid namespace is unreadable: {e}"))?;
        let mut tasks = vec![task_entry(&me)];
        if let Some(client) = self.warden.as_mut() {
            match client.identity() {
                Ok(identity) => tasks.push(task_entry(&identity)),
                Err(e) => warn!("the warden did not name itself, so the guard refuses it too: {e}"),
            }
        }
        Ok(tasks)
    }
}

/// The map and link ids a process holds a descriptor on, read off its
/// `fdinfo` directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnIds {
    pub maps: HashSet<u32>,
    /// Each link's id, and its `enum bpf_link_type`: the opening of a pin is
    /// matched on both, so the word a program pin carries where a link keeps
    /// its id is never taken for one. Zero when the kernel named a type this
    /// table does not know, which matches the id alone.
    pub links: HashMap<u32, u32>,
    /// The TCX hooks those links sit on, keyed by [`tcx_hook_key`]: a
    /// foreign program joins them at the tail only.
    pub tcx_hooks: HashSet<u32>,
}

/// `enum bpf_link_type` for the names `fdinfo` prints, in the kernel's
/// order. A type the kernel has no name for is printed as `<n>`.
fn link_type_number(name: &str) -> u32 {
    const NAMES: [&str; 14] = [
        "raw_tracepoint",
        "tracing",
        "cgroup",
        "iter",
        "netns",
        "xdp",
        "perf_event",
        "kprobe_multi",
        "struct_ops",
        "netfilter",
        "tcx",
        "uprobe_multi",
        "netkit",
        "sockmap",
    ];
    if let Some(n) = name.strip_prefix('<').and_then(|n| n.strip_suffix('>')) {
        return n.parse().unwrap_or(0);
    }
    NAMES
        .iter()
        .position(|known| *known == name)
        .and_then(|i| u32::try_from(i + 1).ok())
        .unwrap_or(0)
}

/// `link_type` of a TCX link in `fdinfo`.
const TCX_LINK_TYPE: u32 = 11;

/// The ids named by one `fdinfo` entry.
fn ids_in(text: &str, ids: &mut OwnIds) {
    let mut link_type = 0;
    let mut ifindex = None;
    let mut attach_type = None;
    for line in text.lines() {
        let mut parts = line.splitn(2, ':');
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        let key = key.trim();
        if key == "link_type" {
            link_type = link_type_number(value.trim());
            continue;
        }
        // `attach_type` of a TCX link reads `47 (egress)`.
        let Some(Ok(id)) = value.split_whitespace().next().map(str::parse::<u32>) else {
            continue;
        };
        match key {
            "map_id" => {
                ids.maps.insert(id);
            }
            "link_id" => {
                ids.links.insert(id, link_type);
            }
            "ifindex" => ifindex = Some(id),
            "attach_type" => attach_type = Some(id),
            _ => {}
        }
    }
    if link_type == TCX_LINK_TYPE
        && let (Some(ifindex), Some(attach_type)) = (ifindex, attach_type)
    {
        ids.tcx_hooks
            .insert(tcx_hook_key(ifindex, attach_type == BPF_GUARD_TCX_EGRESS));
    }
}

/// The map and link ids held through the descriptors under `fdinfo_dir`.
///
/// A descriptor closed between the listing and the read is skipped: it is
/// no longer held, which is what the answer is about.
#[must_use]
pub fn own_ids_in(fdinfo_dir: &Path) -> OwnIds {
    let mut ids = OwnIds::default();
    let Ok(entries) = std::fs::read_dir(fdinfo_dir) else {
        return ids;
    };
    for entry in entries.flatten() {
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            ids_in(&text, &mut ids);
        }
    }
    ids
}

/// The map and link ids the agent holds.
#[must_use]
pub fn own_ids() -> OwnIds {
    own_ids_in(Path::new("/proc/self/fdinfo"))
}

/// The configuration slot, the allowed tasks and the two protected sets.
pub struct BpfGuardMaps {
    config: Array<MapData, BpfGuardConfig>,
    tasks: Array<MapData, BpfGuardTask>,
    maps: AyaHashMap<MapData, u32, u8>,
    links: AyaHashMap<MapData, u32, u32>,
    tcx_hooks: AyaHashMap<MapData, u32, u8>,
    held: OwnIds,
    task_count: usize,
}

impl BpfGuardMaps {
    /// Take the five maps out of a loaded guard object.
    ///
    /// # Errors
    ///
    /// Returns an error when a map is missing or carries another shape.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let mut take = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))
        };
        Ok(Self {
            config: Array::try_from(take("BPF_GUARD_CONFIG")?)?,
            tasks: Array::try_from(take("BPF_GUARD_TASKS")?)?,
            maps: AyaHashMap::try_from(take("BPF_GUARD_MAPS")?)?,
            links: AyaHashMap::try_from(take("BPF_GUARD_LINKS")?)?,
            tcx_hooks: AyaHashMap::try_from(take("BPF_GUARD_TCX_HOOKS")?)?,
            held: OwnIds::default(),
            task_count: 0,
        })
    }

    /// Write the allowed tasks, every slot, so a task no longer named leaves
    /// none of its entry behind.
    ///
    /// # Errors
    ///
    /// Returns the first write the kernel refused.
    pub fn set_tasks(&mut self, tasks: &[BpfGuardTask]) -> Result<(), anyhow::Error> {
        let capacity = self.tasks.len();
        if u32::try_from(tasks.len()).map_or(true, |n| n > capacity) {
            anyhow::bail!("{} allowed tasks, where {capacity} fit", tasks.len());
        }
        let empty = BpfGuardTask::default();
        for slot in 0..capacity {
            let task = usize::try_from(slot)
                .ok()
                .and_then(|i| tasks.get(i))
                .unwrap_or(&empty);
            self.tasks
                .set(slot, task, 0)
                .map_err(|e| anyhow::anyhow!("BPF_GUARD_TASKS write failed: {e}"))?;
        }
        self.task_count = tasks.len();
        Ok(())
    }

    /// Make the kernel's protected sets exactly `ids`.
    ///
    /// New ids go in before stale ones come out, so an object is never
    /// unprotected while the agent still holds it.
    ///
    /// # Errors
    ///
    /// Returns the first write the kernel refused.
    pub fn replace(&mut self, ids: &OwnIds) -> Result<(), anyhow::Error> {
        let maps: HashMap<u32, u8> = ids.maps.iter().map(|id| (*id, 1)).collect();
        let held_maps: HashMap<u32, u8> = self.held.maps.iter().map(|id| (*id, 1)).collect();
        sync(&mut self.maps, &held_maps, &maps, "BPF_GUARD_MAPS")?;
        let hooks: HashMap<u32, u8> = ids.tcx_hooks.iter().map(|k| (*k, 1)).collect();
        let held_hooks: HashMap<u32, u8> = self.held.tcx_hooks.iter().map(|k| (*k, 1)).collect();
        sync(
            &mut self.tcx_hooks,
            &held_hooks,
            &hooks,
            "BPF_GUARD_TCX_HOOKS",
        )?;
        sync(
            &mut self.links,
            &self.held.links,
            &ids.links,
            "BPF_GUARD_LINKS",
        )?;
        self.held.clone_from(ids);
        Ok(())
    }

    /// Write the configuration as valid, which is what turns the guard on.
    ///
    /// # Errors
    ///
    /// Returns the kernel's refusal of the write.
    pub fn arm(&mut self, config: BpfGuardConfig) -> Result<(), anyhow::Error> {
        let slot = BpfGuardConfig { valid: 1, ..config };
        self.config
            .set(BPF_GUARD_CONFIG_SLOT, &slot, 0)
            .map_err(|e| anyhow::anyhow!("BPF_GUARD_CONFIG write failed: {e}"))
    }

    /// How many maps, links and tasks the kernel holds.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.held.maps.len(), self.held.links.len(), self.task_count)
    }
}

fn sync<V: aya::Pod + PartialEq>(
    map: &mut AyaHashMap<MapData, u32, V>,
    held: &HashMap<u32, V>,
    wanted: &HashMap<u32, V>,
    name: &str,
) -> Result<(), anyhow::Error> {
    for (id, value) in wanted {
        if held.get(id) != Some(value) {
            map.insert(id, value, 0)
                .map_err(|e| anyhow::anyhow!("{name} write failed: {e}"))?;
        }
    }
    for id in held.keys().filter(|id| !wanted.contains_key(id)) {
        if let Err(e) = map.remove(id) {
            debug!("{name} entry already gone: {e}");
        }
    }
    Ok(())
}

/// Holds the three LSM links. Dropping it detaches them.
#[derive(Default)]
pub struct BpfGuardAttacher {
    links: Vec<OwnedFd>,
}

impl BpfGuardAttacher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the map hook, `cmd_program` and the pin hook of `loader`, or
    /// none of them.
    ///
    /// # Errors
    ///
    /// Returns the reason the kernel gave for the program it refused to load
    /// or the hook it refused to attach.
    pub fn attach(&mut self, loader: &EbpfLoader, cmd_program: &str) -> Result<(), String> {
        let mut links = Vec::with_capacity(3);
        for program in [BPF_GUARD_MAP_PROGRAM, cmd_program, BPF_GUARD_PIN_PROGRAM] {
            if let Some(refusal) = loader.refused_program(program) {
                return Err(format!("the kernel refused `{program}`: {refusal}"));
            }
            let prog_fd: RawFd = loader
                .program_fd(program)
                .ok_or_else(|| format!("program `{program}` is not in the loaded object"))?;
            links.push(kfunc_attach::attach_lsm(program, prog_fd).map_err(|e| e.to_string())?);
        }
        self.links = links;
        info!(
            "the agent's maps and links are guarded on the bpf, bpf_map and inode_permission hooks"
        );
        Ok(())
    }

    /// Whether the three links are held.
    #[must_use]
    pub fn attached(&self) -> bool {
        self.links.len() == 3
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_slot_compares_starts_only_when_every_task_in_it_was_read() {
        let agent = BpfGuardTask {
            tgid: 10,
            tick_ns: 10_000_000,
            start_ticks: 5,
            ..BpfGuardTask::default()
        };
        assert_eq!(common_tick(&agent, &[]), 10_000_000);
        assert_eq!(common_tick(&agent, &[BpfGuardTask::default()]), 10_000_000);
        assert_eq!(common_tick(&agent, &[agent]), 10_000_000);
        let unread = BpfGuardTask {
            tgid: 11,
            ..BpfGuardTask::default()
        };
        assert_eq!(common_tick(&agent, &[unread]), 0);
        assert_eq!(common_tick(&unread, &[]), 0);
    }
    use super::*;

    #[tokio::test]
    async fn a_load_before_anybody_waits_is_still_heard() {
        object_loaded();
        tokio::time::timeout(std::time::Duration::from_secs(1), next_object_loaded())
            .await
            .expect("a load signalled before the wait is kept for it");
    }

    #[test]
    fn fdinfo_names_map_and_link_ids_and_nothing_else() {
        let mut ids = OwnIds::default();
        ids_in(
            "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nmap_type:\t1\nmap_id:\t42\n",
            &mut ids,
        );
        ids_in(
            "pos:\t0\nlink_type:\ttcx\nlink_id:\t7\nprog_tag:\t00\nprog_id:\t99\n",
            &mut ids,
        );
        ids_in("pos:\t0\nflags:\t0100000\n", &mut ids);
        assert_eq!(ids.maps, HashSet::from([42]));
        assert_eq!(ids.links, HashMap::from([(7, 11)]));
        assert!(
            ids.tcx_hooks.is_empty(),
            "a link without its hook names none"
        );
    }

    #[test]
    fn a_tcx_link_names_its_interface_and_direction() {
        let mut ids = OwnIds::default();
        ids_in(
            "link_type:\ttcx\nlink_id:\t7\nprog_id:\t99\nifindex:\t3\nattach_type:\t47 (egress)\n",
            &mut ids,
        );
        ids_in(
            "link_type:\ttcx\nlink_id:\t8\nprog_id:\t98\nifindex:\t3\nattach_type:\t46 (ingress)\n",
            &mut ids,
        );
        ids_in(
            "link_type:\txdp\nlink_id:\t9\nprog_id:\t97\nifindex:\t4\n",
            &mut ids,
        );
        assert_eq!(
            ids.tcx_hooks,
            HashSet::from([tcx_hook_key(3, true), tcx_hook_key(3, false)])
        );
    }

    #[test]
    fn a_link_type_is_numbered_as_the_kernel_numbers_it() {
        assert_eq!(link_type_number("raw_tracepoint"), 1);
        assert_eq!(link_type_number("xdp"), 6);
        assert_eq!(link_type_number("tcx"), 11);
        assert_eq!(link_type_number("sockmap"), 14);
        assert_eq!(link_type_number("<15>"), 15);
        assert_eq!(link_type_number("future_kind"), 0);
    }

    #[test]
    fn a_missing_fdinfo_directory_holds_nothing() {
        assert_eq!(
            own_ids_in(Path::new("/nonexistent/fdinfo")),
            OwnIds::default()
        );
    }

    #[test]
    fn the_task_entry_carries_the_kernel_device_encoding() {
        // nsfs is device 0:4 everywhere, which both encodings agree on; a
        // major above 0 is where they part.
        let dev = libc::makedev(8, 1);
        let entry = task_entry(&TaskIdentity {
            tgid: 7,
            pid_ns_dev: dev,
            pid_ns_ino: 4_026_531_836,
            start_ticks: 0,
            timens_boottime_ns: 0,
        });
        assert_eq!(entry.ns_dev, u64::from(kernel_dev(8, 1)));
        assert_eq!(entry.ns_ino, 4_026_531_836);
        assert_eq!(entry.tgid, 7);
    }

    #[test]
    fn the_task_entry_takes_the_time_namespace_off_its_start() {
        let tick = clock_tick_ns();
        assert!(tick > 0);
        let entry = task_entry(&TaskIdentity {
            tgid: 7,
            pid_ns_dev: 4,
            pid_ns_ino: 4_026_531_836,
            start_ticks: 1_000,
            timens_boottime_ns: 100 * i64::from(tick),
        });
        assert_eq!(entry.tick_ns, tick);
        assert_eq!(entry.start_ticks, 900);
        // The kernel's own count of that start is accepted, a later one not.
        assert!(ebpf_common::bpf_guard::started_as(
            &entry,
            900 * u64::from(tick)
        ));
        assert!(!ebpf_common::bpf_guard::started_as(
            &entry,
            1_000 * u64::from(tick)
        ));
        // An identity whose start was not read is left to its number.
        let unread = task_entry(&TaskIdentity {
            tgid: 7,
            pid_ns_dev: 4,
            pid_ns_ino: 1,
            start_ticks: 0,
            timens_boottime_ns: 0,
        });
        assert_eq!(unread.tick_ns, 0);
    }

    #[test]
    fn the_running_kernel_names_the_start_of_a_task() {
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            return;
        }
        let [leader, start] = start_walk_offsets().expect("task_struct describes its start");
        assert!(leader > 0 && start > 0);
    }

    #[test]
    fn the_running_kernel_describes_what_the_guard_reads() {
        // A host without BTF has nothing to say.
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            return;
        }
        let layout = resolve_layout().expect("the kernel describes the bpf hook and bpf_map");
        assert!([BPF_GUARD_CMD_PROGRAM_3, BPF_GUARD_CMD_PROGRAM_4].contains(&layout.cmd_program));
        assert_eq!(layout.config.valid, 0);
        assert_eq!(layout.config.fd_walk, 1, "the descriptor walk resolves");
        assert!(
            layout.config.link_id > 0,
            "a link's id sits after its counter"
        );
        assert_eq!(layout.config.pin_walk, 1, "the pin of a link is recognised");
        assert!(
            layout.config.link_type > layout.config.link_id,
            "a link's type sits after its id"
        );
    }

    #[test]
    fn each_arity_of_the_bpf_hook_has_its_program() {
        assert_eq!(cmd_program_for(3), Some("bpf_guard_cmd3"));
        assert_eq!(cmd_program_for(4), Some("bpf_guard_cmd4"));
        assert_eq!(cmd_program_for(5), None);
    }

    #[test]
    fn status_publishes_and_reads_back() {
        let s = BpfGuardStatus {
            protected: false,
            reason: Some("no lsm=bpf".to_string()),
            ..BpfGuardStatus::default()
        };
        publish_status(s.clone());
        assert_eq!(status(), s);
    }
}
