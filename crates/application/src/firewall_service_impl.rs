use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use domain::common::entity::Protocol;
use domain::common::entity::{DomainMode, RuleId};
use domain::common::error::DomainError;
use domain::firewall::engine::FirewallEngine;
use domain::firewall::entity::{FirewallAction, FirewallRule, PortRange, RuleMode, Scope};
use domain::firewall::error::FirewallError;
use domain::firewall::origin::{RuleOrigin, merge_on_reload};
use domain::firewall::shadow::{
    ShadowCounters, ShadowFlow, ShadowReading, ShadowReport, ShadowVerdict,
};
use domain::response::enforcement::Enforcement;

use domain::firewall::entity::IpNetwork;
use ebpf_common::firewall::{
    DEFAULT_POLICY_DROP, DEFAULT_POLICY_PASS, FirewallRuleEntry, FirewallRuleEntryV6,
    MAX_SHADOW_RULES, SHADOW_VERDICT_ALLOW, ShadowFlowKey, ShadowRuleStats,
};
use ebpf_common::interface_group::group_matches;

use crate::firewall_aliases::AliasBindings;
use domain::trace::FirewallTraceIndex;
use ports::secondary::conntrack_kill_port::ConnTrackKillPort;
use ports::secondary::ebpf_map_port::{FirewallArrayMapPort, RuleHit, RuleHitCounts, ShadowCounts};
use ports::secondary::metrics_port::MetricsPort;

/// The rule identifiers the deny-all posture installs.
///
/// They are `system` rules, so the API cannot delete them while the posture is
/// in force, and they are named rather than generated so an operator reading
/// `firewall list` on a closed node sees why nothing is getting through.
pub const DENY_ALL_RULE_ID_V4: &str = "fail-closed-deny-all-v4";
pub const DENY_ALL_RULE_ID_V6: &str = "fail-closed-deny-all-v6";

/// What the service puts back when the deny-all posture is lifted.
///
/// The posture changes three things and each of them has to be restored, not
/// recomputed: the rules an operator loaded, the mode the deployment chose, and
/// whether anti-lockout was on. Recomputing any of them from configuration
/// would lose every change made through the API since boot.
///
/// It is also where every change made while the posture is in force lands: a
/// configuration reload, a mode change or a rule added through the API is
/// written here and takes effect when the posture is lifted, because applying
/// it to the datapath would reopen a node the cluster believes is closed.
struct DenyAllSnapshot {
    rules: Vec<FirewallRule>,
    mode: DomainMode,
    anti_lockout_enabled: bool,
    /// The peer rules installed above the catch-all denies for as long as
    /// the posture lasts, so they survive a reload made during it.
    peer_rules: Vec<FirewallRule>,
}

/// Anti-lockout configuration (mirrors infrastructure config).
#[derive(Debug, Clone)]
pub struct AntiLockoutSettings {
    pub enabled: bool,
    pub interfaces: Vec<String>,
    pub ports: Vec<u16>,
}

impl Default for AntiLockoutSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            interfaces: Vec::new(),
            ports: vec![22],
        }
    }
}

/// Where each monitored interface sits in the kernel's interface groups.
///
/// The datapath learns a packet's interface only through the group bits that
/// interface carries, so a rule scoped to one interface reaches the kernel as a
/// rule scoped to a group holding that interface and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceScopeBits {
    /// The bit standing for each interface alone.
    pub bits: HashMap<String, u32>,
    /// Every group bit each interface carries in the kernel, its own included.
    pub membership: HashMap<String, u32>,
}

/// What an interface scope becomes in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelScope {
    /// Install the rule with this group mask.
    Mask(u32),
    /// The rule's own interface groups exclude the interface it is scoped to,
    /// so it can match nothing and is left out of the arrays.
    Never,
    /// The interface has no group bit, so the kernel cannot be told to narrow
    /// the rule to it.
    Unplaceable,
}

impl InterfaceScopeBits {
    /// The group mask the kernel should match a rule with.
    ///
    /// A global or namespace rule keeps the groups it was written with. A rule
    /// scoped to an interface is narrowed to that interface's own bit, once the
    /// groups it was written with are known to admit the interface: both limits
    /// hold at once, and the interface bit is the narrower of the two.
    fn kernel_scope(&self, rule: &FirewallRule) -> KernelScope {
        let Scope::Interface(name) = &rule.scope else {
            return KernelScope::Mask(rule.group_mask);
        };
        let Some(&bit) = self.bits.get(name) else {
            return KernelScope::Unplaceable;
        };
        let membership = self.membership.get(name).copied().unwrap_or(bit);
        if group_matches(rule.group_mask, membership) {
            KernelScope::Mask(bit)
        } else {
            KernelScope::Never
        }
    }

    /// Refuse a rule scoped to an interface the kernel cannot narrow it to.
    ///
    /// Installing it anyway would put it on every interface, which for a deny
    /// is an outage and for an allow is a hole.
    pub fn check(&self, rule: &FirewallRule) -> Result<(), FirewallError> {
        if self.kernel_scope(rule) == KernelScope::Unplaceable
            && let Scope::Interface(name) = &rule.scope
        {
            return Err(FirewallError::InvalidScope {
                reason: format!(
                    "interface '{name}' is not one the agent attaches to, or every interface \
                     group bit is already taken; list it in agent.interfaces and keep \
                     interface_groups plus interfaces within 31"
                ),
            });
        }
        Ok(())
    }
}

/// One entry the kernel holds for a rule.
enum KernelEntry {
    V4(FirewallRuleEntry),
    V6(FirewallRuleEntryV6),
}

/// Entries bound for one set of arrays, with the rule behind each.
#[derive(Default)]
struct KernelRules {
    v4: Vec<FirewallRuleEntry>,
    v6: Vec<FirewallRuleEntryV6>,
    v4_ids: Vec<RuleId>,
    v6_ids: Vec<RuleId>,
}

impl KernelRules {
    fn push(&mut self, id: &RuleId, entry: &KernelEntry) {
        match *entry {
            KernelEntry::V4(entry) => {
                self.v4.push(entry);
                self.v4_ids.push(id.clone());
            }
            KernelEntry::V6(entry) => {
                self.v6.push(entry);
                self.v6_ids.push(id.clone());
            }
        }
    }

    /// Add a shadow rule's entries if they all fit, so a rule is either read
    /// whole or not at all: half of an alias counted would be a reading of a
    /// rule nobody wrote. Returns whether it was added.
    fn push_bounded(&mut self, rule: &FirewallRule, entries: &[KernelEntry]) -> bool {
        let limit = MAX_SHADOW_RULES as usize;
        let v6 = entries
            .iter()
            .filter(|e| matches!(e, KernelEntry::V6(_)))
            .count();
        let v4 = entries.len() - v6;
        if self.v4.len() + v4 > limit || self.v6.len() + v6 > limit {
            tracing::warn!(
                component = "firewall",
                rule = %rule.id.0,
                "shadow rule not installed: the datapath holds {limit} shadow entries per address family"
            );
            return false;
        }
        for entry in entries {
            self.push(&rule.id, entry);
        }
        true
    }
}

/// What each rule has decided since the agent started. The kernel counts per
/// loaded entry and starts a new set at zero, so before a set is replaced its
/// counts are added here under the rule they belonged to; a rule's total is
/// what was carried plus what its entries in force have counted since.
#[derive(Default)]
struct HitLedger {
    /// The rule behind each IPv4 entry in force, in load order.
    v4: Vec<RuleId>,
    /// The rule behind each IPv6 entry in force, in load order.
    v6: Vec<RuleId>,
    carried: HashMap<RuleId, RuleHit>,
}

fn add_hit(into: &mut RuleHit, hit: RuleHit) {
    into.packets = into.packets.saturating_add(hit.packets);
    into.last_ns = into.last_ns.max(hit.last_ns);
}

impl HitLedger {
    /// Add what the entries of one family counted to what is carried, then
    /// name the rules of the set that replaced them.
    fn replace(
        carried: &mut HashMap<RuleId, RuleHit>,
        ids: &mut Vec<RuleId>,
        live: &[Option<RuleHit>],
        next: Vec<RuleId>,
    ) {
        for (id, hit) in ids.iter().zip(live) {
            if let Some(hit) = hit {
                add_hit(carried.entry(id.clone()).or_default(), *hit);
            }
        }
        *ids = next;
    }

    /// Forget the rules that no longer exist, so a rule written again under
    /// the same name starts from nothing.
    fn keep_only(&mut self, exists: &HashSet<&RuleId>) {
        self.carried.retain(|id, _| exists.contains(id));
    }

    fn totals(&self, live: &RuleHitCounts) -> HashMap<RuleId, RuleHit> {
        let mut totals = self.carried.clone();
        for (ids, hits) in [(&self.v4, &live.v4), (&self.v6, &live.v6)] {
            for (id, hit) in ids.iter().zip(hits) {
                if let Some(hit) = hit {
                    add_hit(totals.entry(id.clone()).or_default(), *hit);
                }
            }
        }
        totals
    }
}

/// Turn a rule in shadow mode into one in force, refusing any other.
fn enforce_shadow_rule(rule: &mut FirewallRule) -> Result<(), FirewallError> {
    if rule.mode != RuleMode::Shadow {
        return Err(FirewallError::RuleNotInShadow {
            id: rule.id.to_string(),
        });
    }
    rule.mode = RuleMode::Enforce;
    Ok(())
}

/// Which rule each shadow slot holds, and every shadow rule in priority order.
#[derive(Debug, Default)]
struct ShadowIndex {
    counting_since_ns: u64,
    slots_v4: Vec<RuleId>,
    slots_v6: Vec<RuleId>,
    /// Every enabled shadow rule, whether the kernel holds it or not.
    rules: Vec<(RuleId, FirewallAction, bool)>,
}

impl ShadowIndex {
    /// The rule behind a counter slot, v4 slots first.
    fn rule_at(&self, slot: u32) -> Option<&RuleId> {
        let slot = slot as usize;
        let v4 = MAX_SHADOW_RULES as usize;
        if slot < v4 {
            self.slots_v4.get(slot)
        } else {
            self.slots_v6.get(slot - v4)
        }
    }

    fn report(&self, counts: &ShadowCounts) -> ShadowReport {
        let mut counters: HashMap<&RuleId, ShadowCounters> = HashMap::new();
        let slots = self
            .slots_v4
            .iter()
            .zip(&counts.v4)
            .chain(self.slots_v6.iter().zip(&counts.v6));
        for (id, stats) in slots {
            counters.entry(id).or_default().add(&counters_of(stats));
        }
        let mut samples: HashMap<&RuleId, Vec<ShadowFlow>> = HashMap::new();
        for (key, flow) in &counts.sample {
            if let Some(id) = self.rule_at(u32::from(key.slot)) {
                samples.entry(id).or_default().push(ShadowFlow {
                    src_ip: flow_addr(key, true),
                    dst_ip: flow_addr(key, false),
                    src_port: key.src_port,
                    dst_port: key.dst_port,
                    protocol: key.protocol,
                    verdict: if flow.live_verdict == SHADOW_VERDICT_ALLOW {
                        ShadowVerdict::Allow
                    } else {
                        ShadowVerdict::Deny
                    },
                    packets: flow.packets,
                    first_seen_ns: flow.first_seen_ns,
                    last_seen_ns: flow.last_seen_ns,
                });
            }
        }
        let rules = self
            .rules
            .iter()
            .map(|(id, action, installed)| {
                let mut sample = samples.remove(id).unwrap_or_default();
                sample.sort_by_key(|s| std::cmp::Reverse(s.last_seen_ns));
                ShadowReading {
                    rule_id: id.clone(),
                    action: *action,
                    would: ShadowVerdict::of(*action),
                    installed: *installed,
                    counters: counters.get(id).copied().unwrap_or_default(),
                    sample,
                }
            })
            .collect();
        ShadowReport {
            counting_since_ns: self.counting_since_ns,
            rules,
        }
    }
}

fn counters_of(stats: &ShadowRuleStats) -> ShadowCounters {
    ShadowCounters {
        packets: stats.packets,
        flows: stats.flows,
        changed_packets: stats.changed_packets,
        changed_flows: stats.changed_flows,
    }
}

/// One end of a sampled flow. The slot says the family: the v6 slots follow
/// the v4 ones.
fn flow_addr(key: &ShadowFlowKey, src: bool) -> IpAddr {
    let words = if src { key.src_addr } else { key.dst_addr };
    if u32::from(key.slot) < MAX_SHADOW_RULES {
        IpAddr::V4(std::net::Ipv4Addr::from(words[0]))
    } else {
        let mut bytes = [0u8; 16];
        let (chunks, _) = bytes.as_chunks_mut::<4>();
        for (chunk, word) in chunks.iter_mut().zip(words) {
            *chunk = word.to_be_bytes();
        }
        IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    }
}

fn now_epoch_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Application-level firewall service.
///
/// Orchestrates the domain engine, optional eBPF map sync, and metrics updates.
/// Designed to be wrapped in `RwLock` for shared access from HTTP handlers.
pub struct FirewallAppService {
    engine: FirewallEngine,
    map_port: Option<Box<dyn FirewallArrayMapPort + Send>>,
    /// Optional kernel-conntrack kill port. When a deny/reject rule is added
    /// while enforcing, matching ESTABLISHED flows are torn down here - the
    /// XDP drop alone cannot evict an existing conntrack entry.
    kill_port: Option<Box<dyn ConnTrackKillPort + Send>>,
    metrics: Arc<dyn MetricsPort>,
    mode: DomainMode,
    enabled: bool,
    anti_lockout: AntiLockoutSettings,
    /// What the aliases named by rules resolve to. Refreshed by whoever owns
    /// the alias service; the rules themselves keep their alias references.
    alias_bindings: AliasBindings,
    /// How an interface scope is written into the kernel.
    interface_scope: InterfaceScopeBits,
    /// The catch-all byte the datapath falls back to for a packet no rule
    /// matched. Held here as well as in the map because the deny-all posture
    /// overwrites it and has to put the configured one back.
    default_policy: u8,
    /// `Some` while the deny-all posture is in force, carrying what to restore.
    deny_all: Option<DenyAllSnapshot>,
    /// Which rule each kernel slot and fast-path key holds, as of the last
    /// sync, so a trace and a firewall event name the rule behind what the
    /// datapath reports. Shared with the event dispatcher, which reads it on
    /// every firewall record.
    trace_index: Arc<ArcSwap<FirewallTraceIndex>>,
    /// Which rule each shadow slot holds, as of the last sync.
    shadow: ShadowIndex,
    /// What each rule has decided, across reloads.
    hits: HitLedger,
    /// The rules written through the API, which a configuration reload keeps
    /// and a restart, reading the file alone, does not. Every other rule came
    /// from the file.
    api_rule_ids: HashSet<RuleId>,
}

impl FirewallAppService {
    pub fn new(
        engine: FirewallEngine,
        map_port: Option<Box<dyn FirewallArrayMapPort + Send>>,
        metrics: Arc<dyn MetricsPort>,
    ) -> Self {
        Self {
            engine,
            map_port,
            kill_port: None,
            metrics,
            mode: DomainMode::default(),
            enabled: true,
            anti_lockout: AntiLockoutSettings::default(),
            alias_bindings: AliasBindings::default(),
            interface_scope: InterfaceScopeBits::default(),
            default_policy: DEFAULT_POLICY_PASS,
            deny_all: None,
            trace_index: Arc::new(ArcSwap::from_pointee(FirewallTraceIndex::default())),
            shadow: ShadowIndex::default(),
            hits: HitLedger::default(),
            api_rule_ids: HashSet::new(),
        }
    }

    /// Which rule each kernel slot and fast-path key holds.
    pub fn trace_index(&self) -> Arc<FirewallTraceIndex> {
        self.trace_index.load_full()
    }

    /// The index itself, for a reader that keeps it across syncs: every
    /// sync publishes its new contents there.
    pub fn trace_index_handle(&self) -> Arc<ArcSwap<FirewallTraceIndex>> {
        Arc::clone(&self.trace_index)
    }

    /// Publish what the aliases resolve to and re-project the rules onto the
    /// kernel maps, so a rule naming an alias starts matching as soon as the
    /// alias has content.
    pub fn set_alias_bindings(&mut self, bindings: AliasBindings) {
        let count = bindings.len();
        self.alias_bindings = bindings;
        self.sync_or_log("alias bindings");
        tracing::debug!(aliases = count, "firewall alias bindings refreshed");
    }

    /// Publish the group bit each monitored interface carries and re-project
    /// the rules, so a rule scoped to one interface matches on that interface
    /// only.
    pub fn set_interface_scope(&mut self, scope: InterfaceScopeBits) {
        if self.interface_scope == scope {
            return;
        }
        self.interface_scope = scope;
        self.sync_or_log("interface scope");
    }

    /// Return the current operating mode.
    pub fn mode(&self) -> DomainMode {
        self.mode
    }

    /// Set the operating mode. Call `reload_rules` after changing the mode
    /// to re-apply rules with the new mode semantics.
    ///
    /// While the deny-all posture is in force the node stays in block mode,
    /// and the mode is recorded as the one to restore when it is lifted.
    pub fn set_mode(&mut self, mode: DomainMode) {
        match self.deny_all.as_mut() {
            Some(snapshot) => snapshot.mode = mode,
            None => self.mode = mode,
        }
    }

    /// Return whether the firewall is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Set the enabled state.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        tracing::info!(enabled, "firewall service toggled");
    }

    /// Whether a deny rule written now is enforced by the datapath.
    ///
    /// With the firewall off or no program loaded there is no array for the
    /// rule to go into, and in alert mode a deny is installed as a log. The
    /// reason names the setting that would make it enforce.
    pub fn enforcement(&self) -> Enforcement {
        if !self.enabled {
            return Enforcement::inert(
                "firewall.enabled is false: a deny rule has no datapath to go into; set firewall.enabled: true",
            );
        }
        if self.mode == DomainMode::Alert {
            return Enforcement::inert(
                "firewall.mode is alert: a deny rule only logs what it matches; set firewall.mode: block",
            );
        }
        if self.map_port.is_none() {
            return Enforcement::inert(
                "the xdp-firewall program is not loaded on this host, so a deny rule reaches no datapath",
            );
        }
        Enforcement::Enforces
    }

    /// Set the eBPF map port for kernel map synchronisation.
    ///
    /// Called after eBPF programs are loaded to wire the map manager
    /// into the service so that dynamic rule changes are synced.
    pub fn set_map_port(&mut self, port: Box<dyn FirewallArrayMapPort + Send>) {
        self.map_port = Some(port);
        // The arrays are empty when a program is loaded, and this service is
        // the only writer that knows what each rule becomes in the kernel.
        self.sync_or_log("program load");
    }

    /// Tell the loaded program whether a per-source connection ceiling is in
    /// force, so it keeps reading the conntrack state the ceiling counts by.
    /// A reload that adds or removes the ceiling calls this; with no program
    /// loaded there is nothing to tell, and the next load reads the
    /// configuration itself.
    pub fn set_source_limits(&mut self, enforced: bool) {
        if let Some(port) = self.map_port.as_mut() {
            port.set_source_limits(enforced);
        }
    }

    /// Clear the eBPF map port (program unloaded).
    pub fn clear_map_port(&mut self) {
        self.map_port = None;
        self.trace_index
            .store(Arc::new(FirewallTraceIndex::default()));
        self.shadow = ShadowIndex::default();
        self.hits = HitLedger::default();
    }

    /// Set the kernel-conntrack kill port.
    ///
    /// Wired after the netfilter conntrack adapter is built so that adding a
    /// deny/reject rule mid-flow tears down already-established connections
    /// instead of leaving their conntrack entries alive (the XDP datapath
    /// drop runs before netfilter and cannot evict them).
    pub fn set_kill_port(&mut self, port: Box<dyn ConnTrackKillPort + Send>) {
        self.kill_port = Some(port);
    }

    /// Destroy kernel conntrack entries that a newly enforced deny/reject rule
    /// now blocks, so an already-ESTABLISHED flow is actually torn down.
    ///
    /// No-op unless a kill port is wired, the firewall is enforcing (not in
    /// alert mode), the rule is enabled and denies, and it targets a single
    /// concrete protocol + destination port (the shape the kernel conntrack
    /// CLI can match precisely).
    fn enforce_flow_kill(&self, rule: &FirewallRule) {
        let Some(ref kill_port) = self.kill_port else {
            return;
        };
        // A workload rule refuses one task's connect(), and the conntrack
        // table cannot tell that task's flows from anybody else's.
        if self.mode == DomainMode::Alert || !rule.enabled || rule.workload.is_some() {
            return;
        }
        if !matches!(rule.action, FirewallAction::Deny | FirewallAction::Reject) {
            return;
        }
        let protocol = rule.protocol.to_u8();
        // Only proto-specific, single-port rules can be targeted without risk
        // of deleting unrelated flows.
        if protocol == Protocol::Any.to_u8() {
            return;
        }
        let Some(ref dst_port) = rule.dst_port else {
            return;
        };
        if dst_port.start != dst_port.end {
            return;
        }
        match kill_port.delete_matching(protocol, dst_port.start) {
            Ok(n) if n > 0 => {
                tracing::info!(
                    rule = rule.id.0,
                    protocol,
                    dst_port = dst_port.start,
                    deleted = n,
                    "tore down established flows for new firewall deny rule"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    rule = rule.id.0,
                    "conntrack flow teardown for deny rule failed: {e}"
                );
            }
        }
    }

    /// Add a firewall rule. Syncs to eBPF maps and updates metrics.
    ///
    /// While the deny-all posture is in force the rule is checked as it would
    /// be now and kept for when the posture is lifted, rather than installed.
    pub fn add_rule(&mut self, rule: FirewallRule) -> Result<(), DomainError> {
        if self.deny_all.is_some() {
            self.interface_scope.check(&rule)?;
            let mut staged = self.staged_rules().to_vec();
            staged.push(rule);
            return self.stage_rules(staged);
        }

        let rule_id = rule.id.0.clone();
        // Snapshot the fields the conntrack teardown needs before the rule is
        // moved into the engine, so we don't have to look it back up afterwards.
        let kill_snapshot = rule.clone();
        self.interface_scope.check(&rule)?;
        let previous = self.engine.rules().to_vec();
        self.engine.add_rule(rule)?;
        self.sync_or_restore(previous)?;
        // Tear down any already-established flow the new rule now denies.
        self.enforce_flow_kill(&kill_snapshot);
        self.update_metrics();
        tracing::info!(
            id = rule_id,
            total = self.engine.rules().len(),
            "firewall rule added"
        );
        Ok(())
    }

    /// Add a rule written through the API. It is installed as [`Self::add_rule`]
    /// installs one, and remembered as the API's, so a configuration reload
    /// keeps it beside the file's rules.
    pub fn add_api_rule(&mut self, rule: FirewallRule) -> Result<(), DomainError> {
        let id = rule.id.clone();
        self.add_rule(rule)?;
        self.api_rule_ids.insert(id);
        Ok(())
    }

    /// Who gave the service the rule carrying `id`.
    pub fn origin_of(&self, id: &RuleId) -> RuleOrigin {
        if self.api_rule_ids.contains(id) {
            RuleOrigin::Api
        } else {
            RuleOrigin::Config
        }
    }

    /// Remove a firewall rule by ID. System rules (anti-lockout) cannot be removed.
    ///
    /// A rule the API wrote is gone for good; a rule the file gave comes back
    /// at the next reload, because the file still names it.
    pub fn remove_rule(&mut self, id: &RuleId) -> Result<(), DomainError> {
        // Check if the rule is a system rule (anti-lockout).
        if let Some(rule) = self.engine.rules().iter().find(|r| r.id == *id)
            && rule.system
        {
            return Err(DomainError::from(FirewallError::SystemRuleProtected {
                id: id.0.clone(),
            }));
        }
        if let Some(snapshot) = self.deny_all.as_mut() {
            let pos = snapshot
                .rules
                .iter()
                .position(|r| r.id == *id)
                .ok_or_else(|| FirewallError::RuleNotFound { id: id.to_string() })?;
            snapshot.rules.remove(pos);
            self.api_rule_ids.remove(id);
            tracing::info!(
                id = id.0,
                "firewall rule removed, effective when the deny-all posture is lifted"
            );
            return Ok(());
        }
        let previous = self.engine.rules().to_vec();
        self.engine.remove_rule(id)?;
        self.sync_or_restore(previous)?;
        self.api_rule_ids.remove(id);
        self.update_metrics();
        tracing::info!(
            id = id.0,
            total = self.engine.rules().len(),
            "firewall rule removed"
        );
        Ok(())
    }

    /// Put a rule that was only counting in force: from now on it decides the
    /// traffic it matches.
    ///
    /// The rule keeps its identity, priority and matchers, so what it decides
    /// is what its reading counted. The set of shadow rules changes with it,
    /// so every remaining shadow rule starts counting afresh, and a caller
    /// that wants the reading the decision was taken on reads it first. While
    /// the deny-all posture is in force the rule is promoted in the set kept
    /// for when the posture is lifted.
    ///
    /// # Errors
    ///
    /// Returns an error when no rule carries `id`, or when it is not in
    /// shadow mode.
    pub fn promote_rule(&mut self, id: &RuleId) -> Result<(), DomainError> {
        if let Some(snapshot) = self.deny_all.as_mut() {
            let rule = snapshot
                .rules
                .iter_mut()
                .find(|r| r.id == *id)
                .ok_or_else(|| FirewallError::RuleNotFound { id: id.to_string() })?;
            enforce_shadow_rule(rule)?;
            tracing::info!(
                id = id.0,
                "shadow rule promoted, in force when the deny-all posture is lifted"
            );
            return Ok(());
        }
        let previous = self.engine.rules().to_vec();
        let rule = self
            .engine
            .rules_mut()
            .iter_mut()
            .find(|r| r.id == *id)
            .ok_or_else(|| FirewallError::RuleNotFound { id: id.to_string() })?;
        enforce_shadow_rule(rule)?;
        let promoted = rule.clone();
        self.sync_or_restore(previous)?;
        self.enforce_flow_kill(&promoted);
        tracing::info!(id = id.0, "shadow rule promoted to enforce");
        Ok(())
    }

    /// Set anti-lockout configuration. The rules it produces are installed
    /// by the next [`Self::reload_rules`].
    ///
    /// While the deny-all posture is in force anti-lockout stays on, and the
    /// configured switch is recorded as the one to restore when it is lifted.
    pub fn set_anti_lockout(&mut self, mut settings: AntiLockoutSettings) {
        if let Some(snapshot) = self.deny_all.as_mut() {
            snapshot.anti_lockout_enabled = settings.enabled;
            settings.enabled = true;
        }
        self.anti_lockout = settings;
    }

    /// Reload all rules atomically. Injects anti-lockout rules if enabled.
    ///
    /// While the deny-all posture is in force the rules are checked and kept
    /// for when it is lifted, and the posture is installed again so that any
    /// anti-lockout change made alongside them still reaches the datapath.
    ///
    /// The set replaces every rule, whoever wrote it: a rule the API wrote
    /// that the set no longer holds is forgotten, so it does not come back
    /// at the next configuration reload.
    pub fn reload_rules(&mut self, rules: Vec<FirewallRule>) -> Result<(), DomainError> {
        if self.deny_all.is_some() {
            self.stage_rules(rules)?;
            let posture = self.posture_rules();
            self.install_rules(posture)?;
        } else {
            self.install_rules(rules)?;
        }
        if !self.api_rule_ids.is_empty() {
            let present: HashSet<RuleId> =
                self.configured_rules().into_iter().map(|r| r.id).collect();
            self.api_rule_ids.retain(|id| present.contains(id));
        }
        Ok(())
    }

    /// Install the rules a configuration reload read from the file, keeping
    /// the rules the API wrote beside them.
    ///
    /// The file's rules replace the ones the file gave before. A rule the API
    /// wrote stays, unless the file now names a rule with the same identifier:
    /// the file's rule is installed and the API's is forgotten, because the
    /// file is what the next restart runs. With the firewall turned off the
    /// caller passes `keep_api: false` and nothing stays.
    ///
    /// Under the deny-all posture the merged set is what the posture puts back.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine refuses the merged set, in which case
    /// the rules in force and their origins are unchanged.
    pub fn reload_config_rules(
        &mut self,
        rules: Vec<FirewallRule>,
        keep_api: bool,
    ) -> Result<(), DomainError> {
        let api: Vec<FirewallRule> = if keep_api {
            self.configured_rules()
                .into_iter()
                .filter(|r| self.api_rule_ids.contains(&r.id))
                .collect()
        } else {
            Vec::new()
        };
        let merged = merge_on_reload(rules, api);
        self.reload_rules(merged.rules)?;
        for id in &merged.superseded {
            tracing::warn!(
                id = id.0,
                "firewall rule written through the API replaced by the configuration rule with the same id"
            );
        }
        if !keep_api && !self.api_rule_ids.is_empty() {
            tracing::info!(
                rules = self.api_rule_ids.len(),
                "firewall disabled, rules written through the API dropped"
            );
        }
        self.api_rule_ids = merged.kept.into_iter().collect();
        Ok(())
    }

    /// Install a whole rule set copied from another node, with the origin each
    /// rule had there: the rules named in `api` are remembered as the API's,
    /// so a configuration reload on this node keeps them as it keeps its own,
    /// and every other rule is the configuration's.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine refuses the set, in which case the
    /// rules in force and their origins are unchanged.
    pub fn reload_rules_with_api_origins(
        &mut self,
        rules: Vec<FirewallRule>,
        api: impl IntoIterator<Item = RuleId>,
    ) -> Result<(), DomainError> {
        let present: HashSet<RuleId> = rules.iter().map(|r| r.id.clone()).collect();
        self.reload_rules(rules)?;
        self.api_rule_ids = api.into_iter().filter(|id| present.contains(id)).collect();
        Ok(())
    }

    /// The rules the deny-all posture will put back, or none outside it.
    fn staged_rules(&self) -> &[FirewallRule] {
        self.deny_all.as_ref().map_or(&[], |s| s.rules.as_slice())
    }

    /// Check `rules` exactly as an install would and record them as the set
    /// the deny-all posture restores. A set the engine would refuse is
    /// refused now rather than when the posture is lifted, where nobody is
    /// waiting for the error.
    fn stage_rules(&mut self, rules: Vec<FirewallRule>) -> Result<(), DomainError> {
        let mut candidate = self.generate_anti_lockout_rules();
        candidate.extend(rules.iter().cloned());
        FirewallEngine::new().reload(candidate)?;
        if let Some(snapshot) = self.deny_all.as_mut() {
            tracing::info!(
                rules = rules.len(),
                "firewall rules kept for when the deny-all posture is lifted"
            );
            snapshot.rules = rules;
        }
        Ok(())
    }

    /// Install `rules` behind the anti-lockout rules, whatever the posture.
    fn install_rules(&mut self, rules: Vec<FirewallRule>) -> Result<(), DomainError> {
        let mut all_rules = self.generate_anti_lockout_rules();
        let user_count = rules.len();
        all_rules.extend(rules);
        let previous = self.engine.rules().to_vec();
        self.engine.reload(all_rules)?;
        self.sync_or_restore(previous)?;
        self.update_metrics();
        tracing::info!(
            rules = user_count,
            total = self.engine.rules().len(),
            "firewall rules reloaded"
        );
        Ok(())
    }

    /// Apply a schedule: enable rules in the active set, disable scheduled rules not in the set.
    /// Unscheduled rules (no `schedule` field) are never touched.
    pub fn apply_schedule(&mut self, active_ids: &std::collections::HashSet<String>) {
        let mut changed = false;
        for rule in self.engine.rules_mut() {
            if rule.schedule.is_some() {
                let should_enable = active_ids.contains(&rule.id.0);
                if rule.enabled != should_enable {
                    rule.enabled = should_enable;
                    changed = true;
                }
            }
        }
        if changed {
            self.sync_or_log("schedule");
            self.update_metrics();
        }
    }

    /// Return a slice of all loaded rules (sorted by priority).
    pub fn list_rules(&self) -> &[FirewallRule] {
        self.engine.rules()
    }

    /// The rules the configuration and the API gave the service, without the
    /// ones it adds itself (anti-lockout, deny-all posture): under the
    /// deny-all posture, the set it will put back when the posture lifts.
    pub fn configured_rules(&self) -> Vec<FirewallRule> {
        if self.deny_all.is_some() {
            return self.staged_rules().to_vec();
        }
        self.engine
            .rules()
            .iter()
            .filter(|r| !r.system)
            .cloned()
            .collect()
    }

    /// Record the configured catch-all policy and push it to the datapath.
    ///
    /// Called once the map port is wired, because until then the byte the
    /// loader wrote is known to the map manager and to nobody else, and the
    /// deny-all posture needs something to restore.
    pub fn set_default_policy(&mut self, policy: u8) {
        self.default_policy = policy;
        // While the posture is in force the datapath byte is the posture's, and
        // the configured one is what gets restored when it is lifted.
        if self.deny_all.is_none() {
            self.push_default_policy(policy);
        }
    }

    /// Return the configured catch-all policy byte.
    pub fn default_policy(&self) -> u8 {
        self.default_policy
    }

    /// Whether the deny-all posture is currently in force.
    pub fn is_deny_all(&self) -> bool {
        self.deny_all.is_some()
    }

    /// What the packet firewall decides right now, as a listener's reach is
    /// read against it: the rules in evaluation order, whether it enforces,
    /// and whether a packet no rule matched is dropped.
    #[must_use]
    pub fn posture(&self) -> domain::exposure::reach::FirewallPosture {
        domain::exposure::reach::FirewallPosture {
            rules: self.list_rules().to_vec(),
            enabled: self.enabled(),
            mode: self.mode(),
            default_drop: self.is_deny_all() || self.default_policy() == DEFAULT_POLICY_DROP,
        }
    }

    /// Install the deny-all posture: nothing crosses this node except the
    /// anti-lockout ports.
    ///
    /// Three things make this more than flipping the catch-all byte to drop.
    ///
    /// The datapath passes an ESTABLISHED or RELATED flow before it ever
    /// consults the catch-all, so a node that only flipped the byte would keep
    /// carrying every connection that was already open, which is exactly the
    /// traffic a closed node is closed against. What actually stops them is a
    /// catch-all deny rule with no connection-state match on it, because a rule
    /// that names no state is evaluated against every state.
    ///
    /// A rule carrying no address at all is installed into the v4 array only,
    /// since the array a rule lands in is decided by whether it names a v6
    /// address. So the posture is two rules, `0.0.0.0/0` and `::/0`.
    ///
    /// And a deny is rewritten into a log line in alert mode, so the posture
    /// forces block mode for its duration. An alert-mode node that entered
    /// fail-closed and dropped nothing would be the worst outcome available:
    /// the cluster believes the node is closed and the node is wide open.
    ///
    /// Anti-lockout is forced on for the duration, and that is deliberate.
    /// This posture is entered by the cluster rather than by an operator
    /// command, so a node that closed its own management port would need
    /// somebody physically present to reopen it, and a safety measure with
    /// that cost is a safety measure that gets configured off.
    ///
    /// Repeating the call while the posture is already in force is a no-op, so
    /// a cluster that reports the same degradation twice does not overwrite the
    /// snapshot with the deny-all rules themselves.
    pub fn enter_deny_all(&mut self) -> Result<(), DomainError> {
        self.enter_deny_all_keeping(&[], 0)
    }

    /// Install the deny-all posture while keeping this node reachable from, and
    /// able to reach, the `peers` it has to hear from to lift it again.
    ///
    /// A node closed by a cluster decides to reopen from what its peers tell
    /// it, and the catch-all deny matches every connection state, so without
    /// an exemption it drops the answers to its own calls and every call a
    /// peer makes to it: it never hears that the cluster came back and stays
    /// closed until somebody restarts it. Each peer therefore keeps two TCP
    /// paths and no third: what it sends from the address and port this node
    /// dials, which is the answer to this node's calls, and what it sends from
    /// its address to `listen_port`, which is its own calls. `listen_port` 0
    /// keeps only the first.
    ///
    /// The peers are addresses rather than names because nothing is resolved
    /// once the posture is in force.
    pub fn enter_deny_all_keeping(
        &mut self,
        peers: &[SocketAddr],
        listen_port: u16,
    ) -> Result<(), DomainError> {
        if self.deny_all.is_some() {
            return Ok(());
        }

        self.deny_all = Some(DenyAllSnapshot {
            rules: self
                .engine
                .rules()
                .iter()
                .filter(|r| !r.system)
                .cloned()
                .collect(),
            mode: self.mode,
            anti_lockout_enabled: self.anti_lockout.enabled,
            peer_rules: Self::peer_rules(peers, listen_port),
        });

        self.mode = DomainMode::Block;
        self.anti_lockout.enabled = true;

        let posture = self.posture_rules();
        let result = self.install_rules(posture);
        if let Err(ref e) = result {
            tracing::error!(error = %e, "failed to install the deny-all posture");
        }
        self.push_default_policy(DEFAULT_POLICY_DROP);

        tracing::warn!(
            anti_lockout_ports = ?self.anti_lockout.ports,
            peers = ?peers,
            "firewall deny-all posture installed: only the anti-lockout ports and the peers remain reachable"
        );
        result
    }

    /// Lift the deny-all posture, putting back the rules, the mode, the
    /// anti-lockout setting and the catch-all byte that were in force when it
    /// was installed.
    ///
    /// A no-op when the posture is not installed, so a cluster that reports
    /// recovery without ever having reported degradation does not wipe the
    /// rules an operator loaded in the meantime.
    pub fn exit_deny_all(&mut self) -> Result<(), DomainError> {
        let Some(snapshot) = self.deny_all.take() else {
            return Ok(());
        };

        self.mode = snapshot.mode;
        self.anti_lockout.enabled = snapshot.anti_lockout_enabled;
        let result = self.install_rules(snapshot.rules);
        if let Err(ref e) = result {
            tracing::error!(error = %e, "failed to lift the deny-all posture");
        }
        self.push_default_policy(self.default_policy);

        tracing::info!("firewall deny-all posture lifted");
        result
    }

    /// What the posture puts in the datapath: the peer rules it was entered
    /// with, then the two catch-all denies below them.
    fn posture_rules(&self) -> Vec<FirewallRule> {
        let mut rules = self
            .deny_all
            .as_ref()
            .map_or_default(|s| s.peer_rules.clone());
        rules.extend(Self::deny_all_rules());
        rules
    }

    /// The allow rules keeping `peers` reachable through the posture.
    ///
    /// Priority 0 and `system`, like the anti-lockout rules, so they sit above
    /// the catch-all denies and the API cannot delete them. A rule naming an
    /// address lands in the array of that address family, so a v6 peer is
    /// exempted in the v6 array where the v6 deny sits.
    fn peer_rules(peers: &[SocketAddr], listen_port: u16) -> Vec<FirewallRule> {
        let mut rules = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for peer in peers {
            let host = Self::host_network(peer.ip());
            let label = peer.ip().to_string().replace(['.', ':'], "-");
            let answers = format!("fail-closed-peer-{label}-{}", peer.port());
            if ids.insert(answers.clone()) {
                rules.push(Self::peer_rule(answers, host, Some(peer.port()), None));
            }
            let calls = format!("fail-closed-peer-{label}-in");
            if listen_port != 0 && ids.insert(calls.clone()) {
                rules.push(Self::peer_rule(calls, host, None, Some(listen_port)));
            }
        }
        rules
    }

    fn host_network(ip: IpAddr) -> IpNetwork {
        match ip {
            IpAddr::V4(v4) => IpNetwork::V4 {
                addr: u32::from(v4),
                prefix_len: 32,
            },
            IpAddr::V6(v6) => IpNetwork::V6 {
                addr: v6.octets(),
                prefix_len: 128,
            },
        }
    }

    fn peer_rule(
        id: String,
        src_ip: IpNetwork,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> FirewallRule {
        let port = |p: u16| PortRange { start: p, end: p };
        FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId(id),
            enabled: true,
            priority: 0,
            action: FirewallAction::Allow,
            protocol: Protocol::Tcp,
            src_ip: Some(src_ip),
            dst_ip: None,
            src_port: src_port.map(port),
            src_port_alias: None,
            dst_port: dst_port.map(port),
            dst_port_alias: None,
            src_mac_alias: None,
            dst_mac_alias: None,
            vlan_id: None,
            scope: Scope::Global,
            ct_states: None,
            src_alias: None,
            dst_alias: None,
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
            system: true,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            description: None,
        }
    }

    /// The two catch-all denies the posture installs.
    ///
    /// Priority 1 rather than 0: the anti-lockout rules own 0 and are what
    /// keeps the node reachable, so the deny has to sit below them.
    fn deny_all_rules() -> Vec<FirewallRule> {
        [
            (
                DENY_ALL_RULE_ID_V4,
                IpNetwork::V4 {
                    addr: 0,
                    prefix_len: 0,
                },
            ),
            (
                DENY_ALL_RULE_ID_V6,
                IpNetwork::V6 {
                    addr: [0u8; 16],
                    prefix_len: 0,
                },
            ),
        ]
        .into_iter()
        .map(|(id, dst_ip)| FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId(id.to_string()),
            enabled: true,
            priority: 1,
            action: FirewallAction::Deny,
            protocol: Protocol::Any,
            src_ip: None,
            dst_ip: Some(dst_ip),
            src_port: None,
            src_port_alias: None,
            dst_port: None,
            dst_port_alias: None,
            src_mac_alias: None,
            dst_mac_alias: None,
            vlan_id: None,
            scope: Scope::Global,
            // No connection-state match, so the rule is evaluated against
            // every state. This is what closes flows that were already open.
            ct_states: None,
            src_alias: None,
            dst_alias: None,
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
            system: true,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            description: None,
        })
        .collect()
    }

    /// Write a catch-all policy byte to the datapath without recording it as
    /// the configured one.
    fn push_default_policy(&mut self, policy: u8) {
        if let Some(ref mut map) = self.map_port
            && let Err(e) = map.set_default_policy(policy)
        {
            tracing::warn!("failed to set firewall default policy: {e}");
        }
    }

    /// Return the number of active rules.
    pub fn rule_count(&self) -> usize {
        self.engine.rules().len()
    }

    /// Generate anti-lockout rules based on current config.
    ///
    /// Creates two PASS rules per (port, interface) tuple at priority 0
    /// (highest), one per address family: a rule naming no address is loaded
    /// into the v4 array only, so without a twin naming `::/0` the port would
    /// stay open over IPv4 and close over IPv6 behind any v6 deny, the
    /// deny-all posture's included.
    /// These rules are marked with `system: true` so they cannot be deleted via API.
    fn generate_anti_lockout_rules(&self) -> Vec<FirewallRule> {
        if !self.anti_lockout.enabled {
            return Vec::new();
        }

        let interfaces = if self.anti_lockout.interfaces.is_empty() {
            // No specific interfaces → apply on all interfaces (Scope::Global)
            vec![None]
        } else {
            self.anti_lockout
                .interfaces
                .iter()
                .map(|i| Some(i.clone()))
                .collect()
        };

        let mut rules = Vec::new();
        for port in &self.anti_lockout.ports {
            for iface in &interfaces {
                let scope = match iface {
                    Some(name) => Scope::Interface(name.clone()),
                    None => Scope::Global,
                };
                let id_suffix = match iface {
                    Some(name) => format!("anti-lockout-{name}-{port}"),
                    None => format!("anti-lockout-{port}"),
                };
                let v4 = FirewallRule {
                    mode: RuleMode::Enforce,
                    id: RuleId(id_suffix),
                    enabled: true,
                    priority: 0,
                    action: FirewallAction::Allow,
                    protocol: Protocol::Tcp,
                    src_ip: None,
                    // Named, so that this copy is the IPv4 one and the copy
                    // below the IPv6 one, each listed under its own id.
                    dst_ip: Some(IpNetwork::V4 {
                        addr: 0,
                        prefix_len: 0,
                    }),
                    src_port: None,
                    src_port_alias: None,
                    dst_port: Some(PortRange {
                        start: *port,
                        end: *port,
                    }),
                    dst_port_alias: None,
                    src_mac_alias: None,
                    dst_mac_alias: None,
                    vlan_id: None,
                    scope,
                    ct_states: None,
                    src_alias: None,
                    dst_alias: None,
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
                    system: true,
                    group_mask: 0,
                    tenant_id: 0,
                    workload: None,
                    description: None,
                };
                let v6 = FirewallRule {
                    id: RuleId(format!("{}-v6", v4.id.0)),
                    dst_ip: Some(IpNetwork::V6 {
                        addr: [0u8; 16],
                        prefix_len: 0,
                    }),
                    ..v4.clone()
                };
                rules.push(v4);
                rules.push(v6);
            }
        }
        rules
    }

    /// Project one rule onto what the kernel holds: the alert-mode override,
    /// the interface scope as a group mask, and alias references resolved
    /// into set ids or literal criteria. `None` when the kernel cannot hold
    /// the rule at all.
    fn kernel_entries(&self, rule: &FirewallRule) -> Option<Vec<KernelEntry>> {
        // In alert mode: override deny/reject -> log (observe without
        // blocking). A shadow rule blocks nothing in any mode, and keeping its
        // action is what lets it say what it would have done.
        let mut effective_rule = if self.mode == DomainMode::Alert
            && rule.mode == RuleMode::Enforce
            && (rule.action == FirewallAction::Deny || rule.action == FirewallAction::Reject)
        {
            let mut alert_rule = rule.clone();
            alert_rule.action = FirewallAction::Log;
            alert_rule
        } else {
            rule.clone()
        };

        // The kernel narrows by group bit, never by interface name.
        match self.interface_scope.kernel_scope(&effective_rule) {
            KernelScope::Mask(mask) => effective_rule.group_mask = mask,
            KernelScope::Never => {
                tracing::debug!(
                    component = "firewall",
                    rule = %effective_rule.id.0,
                    "rule not installed: its interface groups exclude the interface it is scoped to"
                );
                return None;
            }
            // An anti-lockout rule keeps the node reachable, so one that
            // cannot be narrowed is installed wider rather than dropped.
            KernelScope::Unplaceable if effective_rule.system => {
                tracing::warn!(
                    component = "firewall",
                    rule = %effective_rule.id.0,
                    "system rule scoped to an interface with no group bit, installed on every interface"
                );
            }
            KernelScope::Unplaceable => {
                tracing::warn!(
                    component = "firewall",
                    rule = %effective_rule.id.0,
                    "rule not installed: its interface has no group bit, so the kernel cannot narrow it"
                );
                return None;
            }
        }

        // Alias references name something the kernel cannot look up, so
        // they are resolved into set ids or literal criteria here.
        let kernel_rules =
            match crate::firewall_aliases::expand_for_kernel(&effective_rule, &self.alias_bindings)
            {
                Ok(kernel_rules) => kernel_rules,
                Err(reason) => {
                    tracing::warn!(
                        component = "firewall",
                        rule = %effective_rule.id.0,
                        "rule not installed: {reason}"
                    );
                    return None;
                }
            };
        // A rule naming no address matches both families, as the engine and
        // the exposure reading take it, and each family's packets are matched
        // against their own array only, so it is held in both. A set holds
        // prefixes of both families, so a rule naming only sets is too.
        let mut entries = Vec::with_capacity(kernel_rules.len());
        for kernel_rule in kernel_rules {
            let rule = &kernel_rule.rule;
            let (src_set, dst_set) = (kernel_rule.src_set_id, kernel_rule.dst_set_id);
            if rule.is_v6() {
                entries.push(KernelEntry::V6(
                    rule.to_ebpf_entry_v6_with_sets(src_set, dst_set),
                ));
                continue;
            }
            entries.push(KernelEntry::V4(
                rule.to_ebpf_entry_with_sets(src_set, dst_set),
            ));
            if rule.src_ip.is_none() && rule.dst_ip.is_none() {
                entries.push(KernelEntry::V6(
                    rule.to_ebpf_entry_v6_with_sets(src_set, dst_set),
                ));
            }
        }
        Some(entries)
    }

    /// Full-reload sync: partition rules into V4/V6, apply mode overrides,
    /// and bulk-load into eBPF array maps.
    ///
    /// In `Alert` mode, deny actions are overridden to log (observation only).
    /// A disabled rule is left out, which is what a schedule switching a rule
    /// off relies on. Rules in shadow mode go to arrays of their own that no
    /// verdict reads.
    /// Project the rules onto the kernel and, when the kernel refused them,
    /// put `previous` back in the engine and in the kernel, so what the API
    /// lists is what the datapath enforces. The refusal is the caller's error.
    fn sync_or_restore(&mut self, previous: Vec<FirewallRule>) -> Result<(), DomainError> {
        let Err(e) = self.sync_ebpf_maps() else {
            return Ok(());
        };
        if let Err(restore) = self.engine.reload(previous) {
            tracing::error!(error = %restore, "the previous firewall rules could not be restored");
        } else if let Err(resync) = self.sync_ebpf_maps() {
            tracing::error!(error = %resync, "the previous firewall rules could not be written back");
        }
        Err(e)
    }

    /// Project the rules where nobody waits for the answer: the previous set
    /// stays enforced in the kernel and the refusal is logged.
    fn sync_or_log(&mut self, cause: &str) {
        if let Err(e) = self.sync_ebpf_maps() {
            tracing::error!(error = %e, cause, "firewall rules not written, the previous set stays enforced");
        }
    }

    /// Write the rules into the kernel maps. Each family is swapped whole or
    /// not at all, so on an error the kernel enforces the family's previous
    /// set; the trace index is only replaced when both families took.
    fn sync_ebpf_maps(&mut self) -> Result<(), DomainError> {
        if self.map_port.is_none() {
            return Ok(());
        }

        let mut enforce = KernelRules::default();
        let mut shadow = KernelRules::default();
        let mut shadow_rules = Vec::new();
        for rule in self.engine.rules() {
            // A workload rule is decided in the socket hooks. The packet path
            // cannot tell which task a frame belongs to, so installing it
            // there would apply it to every task on the node.
            if !rule.enabled || rule.workload.is_some() {
                continue;
            }
            let entries = self.kernel_entries(rule);
            if rule.mode == RuleMode::Shadow {
                let installed = entries.is_some_and(|entries| shadow.push_bounded(rule, &entries));
                shadow_rules.push((rule.id.clone(), rule.action, installed));
            } else if let Some(entries) = entries {
                for entry in &entries {
                    enforce.push(&rule.id, entry);
                }
            }
        }

        let Some(ref mut map) = self.map_port else {
            return Ok(());
        };
        let mut index = FirewallTraceIndex::default();
        let mut refused = None;
        // What the set about to be replaced has counted. Packets decided
        // between this read and the swap are not counted; none is counted
        // against another rule.
        let live = map.read_rule_hits().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "firewall rule hits not read before the reload");
            RuleHitCounts::default()
        });
        let ledger = &mut self.hits;

        // Bulk-load V4
        match map.load_v4_rules(&enforce.v4) {
            Ok(placements) => {
                HitLedger::replace(
                    &mut ledger.carried,
                    &mut ledger.v4,
                    &live.v4,
                    enforce.v4_ids.clone(),
                );
                for ((id, entry), placement) in
                    enforce.v4_ids.into_iter().zip(&enforce.v4).zip(placements)
                {
                    index.record_v4(id, entry, placement);
                }
            }
            Err(e) => refused = Some(e),
        }

        // Bulk-load V6
        match map.load_v6_rules(&enforce.v6) {
            Ok(placements) => {
                HitLedger::replace(
                    &mut ledger.carried,
                    &mut ledger.v6,
                    &live.v6,
                    enforce.v6_ids.clone(),
                );
                for ((id, entry), placement) in
                    enforce.v6_ids.into_iter().zip(&enforce.v6).zip(placements)
                {
                    index.record_v6(id, (entry.dst_port_start, entry.protocol), placement);
                }
            }
            Err(e) => refused = refused.or(Some(e)),
        }
        let exists: HashSet<&RuleId> = self.engine.rules().iter().map(|r| &r.id).collect();
        ledger.keep_only(&exists);
        if refused.is_none() {
            self.trace_index.store(Arc::new(index));
        }

        match map.load_shadow_rules(&shadow.v4, &shadow.v6) {
            Ok(changed) => {
                if changed {
                    self.shadow.counting_since_ns = now_epoch_ns();
                }
                self.shadow.slots_v4 = shadow.v4_ids;
                self.shadow.slots_v6 = shadow.v6_ids;
                self.shadow.rules = shadow_rules;
            }
            Err(e) => {
                tracing::warn!("failed to load shadow rules into eBPF map: {e}");
                self.shadow = ShadowIndex {
                    rules: shadow_rules
                        .into_iter()
                        .map(|(id, action, _)| (id, action, false))
                        .collect(),
                    ..ShadowIndex::default()
                };
            }
        }
        refused.map_or(Ok(()), Err)
    }

    /// What every rule in shadow mode has counted since the set of shadow
    /// rules last changed.
    ///
    /// # Errors
    ///
    /// Returns an error when the kernel maps cannot be read.
    pub fn shadow_report(&self) -> Result<ShadowReport, DomainError> {
        let counts = match self.map_port.as_ref() {
            Some(map) if !self.shadow.rules.is_empty() => map.read_shadow()?,
            _ => ShadowCounts::default(),
        };
        Ok(self.shadow.report(&counts))
    }

    /// How many packets each rule in force has decided since the agent
    /// started, and when it last decided one. `None` when the rules are not
    /// in the kernel, where nothing counts them; a rule absent from the
    /// answer has decided nothing.
    ///
    /// # Errors
    ///
    /// Returns an error when the kernel maps cannot be read.
    pub fn rule_hits(&self) -> Result<Option<HashMap<RuleId, RuleHit>>, DomainError> {
        let Some(map) = self.map_port.as_ref() else {
            return Ok(None);
        };
        Ok(Some(self.hits.totals(&map.read_rule_hits()?)))
    }

    fn update_metrics(&self) {
        self.metrics
            .set_rules_loaded("firewall", self.engine.rules().len() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::common::entity::Protocol;
    use domain::firewall::entity::{FirewallAction, Scope};
    use domain::trace::RulePlacement;
    use ports::test_utils::NoopMetrics;

    fn make_rule(id: &str, priority: u32) -> FirewallRule {
        FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId(id.to_string()),
            priority,
            action: FirewallAction::Deny,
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
            workload: None,
            description: None,
        }
    }

    /// Map port that keeps the last bulk load, so tests can inspect what the
    /// kernel would have been given.
    #[derive(Clone, Default)]
    struct RecordingMap {
        v4: Arc<std::sync::Mutex<Vec<ebpf_common::firewall::FirewallRuleEntry>>>,
        v6: Arc<std::sync::Mutex<Vec<ebpf_common::firewall::FirewallRuleEntryV6>>>,
        policy: Arc<std::sync::Mutex<Option<u8>>>,
        shadow_v4: Arc<std::sync::Mutex<Vec<ebpf_common::firewall::FirewallRuleEntry>>>,
        shadow_v6: Arc<std::sync::Mutex<Vec<ebpf_common::firewall::FirewallRuleEntryV6>>>,
        shadow_counts: Arc<std::sync::Mutex<ShadowCounts>>,
        /// Stands in for a kernel refusing an IPv4 write: the load fails and
        /// the previous set stays, as the map manager leaves it.
        refuse_v4: Arc<std::sync::atomic::AtomicBool>,
        /// The last word on whether a per-source ceiling is in force.
        source_limits: Arc<std::sync::Mutex<Option<bool>>>,
        /// What the kernel would answer for the hit counters; a load that
        /// takes starts its family at zero, as the map manager does.
        hits: Arc<std::sync::Mutex<RuleHitCounts>>,
    }

    impl FirewallArrayMapPort for RecordingMap {
        fn load_v4_rules(
            &mut self,
            rules: &[ebpf_common::firewall::FirewallRuleEntry],
        ) -> Result<Vec<RulePlacement>, DomainError> {
            if self.refuse_v4.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(DomainError::EngineError("map write refused".into()));
            }
            *self.v4.lock().unwrap() = rules.to_vec();
            self.hits.lock().unwrap().v4 = vec![Some(RuleHit::default()); rules.len()];
            Ok((0..rules.len())
                .map(|i| RulePlacement::Array(u32::try_from(i).unwrap()))
                .collect())
        }

        fn load_v6_rules(
            &mut self,
            rules: &[ebpf_common::firewall::FirewallRuleEntryV6],
        ) -> Result<Vec<RulePlacement>, DomainError> {
            *self.v6.lock().unwrap() = rules.to_vec();
            self.hits.lock().unwrap().v6 = vec![Some(RuleHit::default()); rules.len()];
            Ok((0..rules.len())
                .map(|i| RulePlacement::Array(u32::try_from(i).unwrap()))
                .collect())
        }

        fn set_default_policy(&mut self, policy: u8) -> Result<(), DomainError> {
            *self.policy.lock().unwrap() = Some(policy);
            Ok(())
        }

        fn rule_count(&self) -> Result<usize, DomainError> {
            Ok(self.v4.lock().unwrap().len() + self.v6.lock().unwrap().len())
        }

        fn load_shadow_rules(
            &mut self,
            v4: &[ebpf_common::firewall::FirewallRuleEntry],
            v6: &[ebpf_common::firewall::FirewallRuleEntryV6],
        ) -> Result<bool, DomainError> {
            let mut held_v4 = self.shadow_v4.lock().unwrap();
            let mut held_v6 = self.shadow_v6.lock().unwrap();
            if held_v4.as_slice() == v4 && held_v6.as_slice() == v6 {
                return Ok(false);
            }
            *held_v4 = v4.to_vec();
            *held_v6 = v6.to_vec();
            Ok(true)
        }

        fn read_shadow(&self) -> Result<ShadowCounts, DomainError> {
            Ok(self.shadow_counts.lock().unwrap().clone())
        }

        fn read_rule_hits(&self) -> Result<RuleHitCounts, DomainError> {
            Ok(self.hits.lock().unwrap().clone())
        }

        fn set_source_limits(&mut self, enforced: bool) {
            *self.source_limits.lock().unwrap() = Some(enforced);
        }
    }

    #[test]
    fn a_deny_enforces_only_enabled_in_block_mode_with_a_program_loaded() {
        let mut svc = make_service();
        svc.set_mode(DomainMode::Block);
        let inert = svc.enforcement();
        assert!(inert.reason().is_some_and(|r| r.contains("xdp-firewall")));

        svc.set_map_port(Box::new(RecordingMap::default()));
        assert_eq!(svc.enforcement(), Enforcement::Enforces);

        svc.set_mode(DomainMode::Alert);
        let inert = svc.enforcement();
        assert!(inert.reason().is_some_and(|r| r.contains("firewall.mode")));

        svc.set_mode(DomainMode::Block);
        svc.set_enabled(false);
        let inert = svc.enforcement();
        assert!(
            inert
                .reason()
                .is_some_and(|r| r.contains("firewall.enabled"))
        );
    }

    #[test]
    fn a_rule_keeps_its_hits_across_a_reload_and_loses_them_when_removed() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        assert_eq!(svc.rule_hits().unwrap(), None, "no kernel, no count");
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("web", 10)).unwrap();
        svc.add_rule(make_rule("ssh", 20)).unwrap();
        let live = |hits: &[(u64, u64)]| {
            map.hits.lock().unwrap().v4 = hits
                .iter()
                .map(|&(packets, last_ns)| Some(RuleHit { packets, last_ns }))
                .collect();
        };
        live(&[(5, 100), (2, 50)]);
        let hits = svc.rule_hits().unwrap().unwrap();
        assert_eq!(hits[&RuleId("web".into())].packets, 5);

        // A third rule reloads the set: the kernel starts over, the ledger
        // keeps what each rule had counted and adds what follows.
        svc.add_rule(make_rule("dns", 30)).unwrap();
        live(&[(1, 300), (0, 0), (0, 0)]);
        let hits = svc.rule_hits().unwrap().unwrap();
        assert_eq!(
            hits[&RuleId("web".into())],
            RuleHit {
                packets: 6,
                last_ns: 300
            }
        );
        assert_eq!(hits[&RuleId("ssh".into())].packets, 2);

        svc.remove_rule(&RuleId("ssh".into())).unwrap();
        let hits = svc.rule_hits().unwrap().unwrap();
        assert!(!hits.contains_key(&RuleId("ssh".into())), "{hits:?}");
    }

    #[test]
    fn a_source_ceiling_added_by_reload_reaches_the_loaded_program() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_source_limits(true);
        assert_eq!(*map.source_limits.lock().unwrap(), None);

        svc.set_map_port(Box::new(map.clone()));
        svc.set_source_limits(true);
        assert_eq!(*map.source_limits.lock().unwrap(), Some(true));
        svc.set_source_limits(false);
        assert_eq!(*map.source_limits.lock().unwrap(), Some(false));
    }

    #[test]
    fn a_rule_the_kernel_refuses_is_not_listed_as_loaded() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("kept", 10)).unwrap();

        map.refuse_v4
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(svc.add_rule(make_rule("refused", 20)).is_err());
        assert!(
            svc.reload_rules(vec![make_rule("other", 30)]).is_err(),
            "a refused reload is the caller's error"
        );
        let listed: Vec<_> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(listed, ["kept"], "the API lists what the kernel enforces");
        assert_eq!(map.v4.lock().unwrap().len(), 1);

        map.refuse_v4
            .store(false, std::sync::atomic::Ordering::SeqCst);
        svc.add_rule(make_rule("refused", 20)).unwrap();
        assert_eq!(map.v4.lock().unwrap().len(), 2);
    }

    fn shadow(id: &str, priority: u32, action: FirewallAction) -> FirewallRule {
        let mut rule = make_rule(id, priority);
        rule.action = action;
        rule.mode = RuleMode::Shadow;
        rule
    }

    #[test]
    fn a_promoted_shadow_rule_moves_from_the_count_to_the_verdict() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("live", 10)).unwrap();
        svc.add_rule(shadow("watched", 5, FirewallAction::Deny))
            .unwrap();
        assert_eq!(map.v4.lock().unwrap().len(), 1);

        svc.promote_rule(&RuleId("watched".to_string())).unwrap();

        assert_eq!(map.v4.lock().unwrap().len(), 2);
        assert!(map.shadow_v4.lock().unwrap().is_empty());
        let promoted = svc
            .list_rules()
            .iter()
            .find(|r| r.id.0 == "watched")
            .unwrap();
        assert_eq!(promoted.mode, RuleMode::Enforce);
    }

    #[test]
    fn only_a_rule_in_shadow_mode_can_be_promoted() {
        let mut svc = make_service();
        svc.add_rule(make_rule("live", 10)).unwrap();
        assert!(matches!(
            svc.promote_rule(&RuleId("live".to_string())),
            Err(DomainError::InvalidRule(_))
        ));
        assert!(matches!(
            svc.promote_rule(&RuleId("absent".to_string())),
            Err(DomainError::RuleNotFound(_))
        ));
    }

    #[test]
    fn a_shadow_rule_goes_to_its_own_arrays_and_never_to_the_verdict() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("live", 10)).unwrap();
        svc.add_rule(shadow("watched", 5, FirewallAction::Deny))
            .unwrap();

        assert_eq!(map.v4.lock().unwrap().len(), 1);
        assert_eq!(map.shadow_v4.lock().unwrap().len(), 1);
        assert_eq!(
            map.shadow_v4.lock().unwrap()[0].action,
            ebpf_common::firewall::ACTION_DROP
        );
    }

    #[test]
    fn a_shadow_deny_keeps_its_action_in_alert_mode() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_mode(DomainMode::Alert);
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(shadow("watched", 5, FirewallAction::Deny))
            .unwrap();
        assert_eq!(
            map.shadow_v4.lock().unwrap()[0].action,
            ebpf_common::firewall::ACTION_DROP
        );
    }

    #[test]
    fn a_disabled_rule_reaches_no_array() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        let mut off = make_rule("off", 10);
        off.enabled = false;
        let mut shadow_off = shadow("shadow-off", 11, FirewallAction::Deny);
        shadow_off.enabled = false;
        svc.add_rule(off).unwrap();
        svc.add_rule(shadow_off).unwrap();
        assert_eq!(
            map.v4.lock().unwrap().len() + map.shadow_v4.lock().unwrap().len(),
            0
        );
        assert!(svc.shadow_report().unwrap().rules.is_empty());
    }

    #[test]
    fn the_reading_names_the_rule_behind_each_slot_and_each_sampled_flow() {
        use ebpf_common::firewall::{ShadowFlowKey, ShadowRuleStats, ShadowSample};
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        // An IPv4 rule and an IPv6 one, so each holds slot 0 of its family.
        let mut v4 = shadow("block-a", 5, FirewallAction::Deny);
        v4.src_ip = Some(IpNetwork::V4 {
            addr: 0x0a00_0001,
            prefix_len: 32,
        });
        svc.add_rule(v4).unwrap();
        let mut v6 = shadow("block-b", 6, FirewallAction::Allow);
        v6.src_ip = Some(IpNetwork::V6 {
            addr: [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]
                .map(u16::to_be_bytes)
                .concat()
                .try_into()
                .unwrap(),
            prefix_len: 128,
        });
        svc.add_rule(v6).unwrap();
        let since = svc.shadow_report().unwrap().counting_since_ns;
        assert!(since > 0);

        let stats = ShadowRuleStats {
            packets: 9,
            flows: 2,
            changed_packets: 4,
            changed_flows: 1,
        };
        let key = ShadowFlowKey {
            slot: u16::try_from(MAX_SHADOW_RULES).unwrap(),
            protocol: 6,
            _pad: 0,
            src_port: 40000,
            dst_port: 443,
            src_addr: [0x2001_0db8, 0, 0, 1],
            dst_addr: [0x2001_0db8, 0, 0, 2],
        };
        let flow = ShadowSample {
            first_seen_ns: 1,
            last_seen_ns: 2,
            packets: 4,
            live_verdict: ebpf_common::firewall::SHADOW_VERDICT_DENY,
            _pad: [0; 7],
        };
        *map.shadow_counts.lock().unwrap() = ShadowCounts {
            v4: vec![ShadowRuleStats::default()],
            v6: vec![stats],
            sample: vec![(key, flow)],
        };

        let report = svc.shadow_report().unwrap();
        let ids: Vec<&str> = report.rules.iter().map(|r| r.rule_id.0.as_str()).collect();
        assert_eq!(ids, ["block-a", "block-b"]);
        let b = &report.rules[1];
        assert_eq!(b.would, ShadowVerdict::Allow);
        assert_eq!(b.counters.changed_packets, 4);
        assert_eq!(b.sample.len(), 1);
        assert_eq!(b.sample[0].src_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(b.sample[0].verdict, ShadowVerdict::Deny);
        assert!(report.rules[0].sample.is_empty());

        // Reloading the same shadow rules keeps what they counted.
        svc.add_rule(make_rule("live", 20)).unwrap();
        assert_eq!(svc.shadow_report().unwrap().counting_since_ns, since);
    }

    #[test]
    fn a_shadow_rule_past_the_datapath_capacity_is_reported_as_not_installed() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        let rules: Vec<FirewallRule> = (0..=MAX_SHADOW_RULES)
            .map(|i| shadow(&format!("s{i}"), 10 + i, FirewallAction::Deny))
            .collect();
        svc.reload_rules(rules).unwrap();
        let report = svc.shadow_report().unwrap();
        assert_eq!(
            map.shadow_v4.lock().unwrap().len(),
            MAX_SHADOW_RULES as usize
        );
        assert!(!report.rules.last().unwrap().installed);
        assert!(report.rules[0].installed);
    }

    fn make_service() -> FirewallAppService {
        let mut svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::new(NoopMetrics));
        // Disable anti-lockout for unit tests to avoid extra synthetic rules.
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: false,
            ..Default::default()
        });
        svc
    }

    /// A service whose anti-lockout list is empty, so the posture's own rules
    /// are the only ones in the arrays and can be counted.
    fn make_service_without_management_ports() -> FirewallAppService {
        let mut svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::new(NoopMetrics));
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: false,
            interfaces: Vec::new(),
            ports: Vec::new(),
        });
        svc
    }

    #[test]
    fn a_synced_rule_is_named_by_the_slot_it_was_loaded_into() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("first", 10)).unwrap();
        svc.add_rule(make_rule("second", 20)).unwrap();
        let src = "10.0.0.1".parse().unwrap();
        let dst = "10.0.0.2".parse().unwrap();
        let index = svc.trace_index();
        assert_eq!(
            index.name(0, src, dst, 1, 2, 6),
            Some(&RuleId("first".to_string()))
        );
        assert_eq!(
            index.name(1, src, dst, 1, 2, 6),
            Some(&RuleId("second".to_string()))
        );
        svc.clear_map_port();
        assert!(svc.trace_index().is_empty());
    }

    #[test]
    fn the_posture_a_listener_is_read_against_follows_the_rules_and_the_catch_all() {
        let mut svc = make_service();
        svc.add_rule(make_rule("first", 10)).unwrap();
        let open = svc.posture();
        assert_eq!(open.rules.len(), 1);
        assert_eq!(open.enabled, svc.enabled());
        assert!(!open.default_drop);
        svc.set_default_policy(DEFAULT_POLICY_DROP);
        assert!(svc.posture().default_drop);
        svc.set_default_policy(DEFAULT_POLICY_PASS);
        svc.enter_deny_all().unwrap();
        assert!(svc.posture().default_drop);
    }

    #[test]
    fn deny_all_posture_closes_both_families_and_drops_the_catch_all() {
        let map = RecordingMap::default();
        let mut svc = make_service_without_management_ports();
        svc.set_map_port(Box::new(map.clone()));
        svc.set_default_policy(DEFAULT_POLICY_PASS);
        svc.add_rule(make_rule("allow-web", 10)).unwrap();

        svc.enter_deny_all().unwrap();

        assert!(svc.is_deny_all());
        // One deny in each array: a rule naming no address would only ever be
        // installed into the v4 one, so the v6 half of the estate would stay
        // open.
        assert_eq!(map.v4.lock().unwrap().len(), 1);
        assert_eq!(map.v6.lock().unwrap().len(), 1);
        assert_eq!(*map.policy.lock().unwrap(), Some(DEFAULT_POLICY_DROP));

        let installed: Vec<&str> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(installed, vec![DENY_ALL_RULE_ID_V4, DENY_ALL_RULE_ID_V6]);
    }

    #[test]
    fn a_rule_naming_no_address_is_held_for_both_families() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        let mut any = make_rule("any-9999", 10);
        any.action = FirewallAction::Deny;
        any.dst_port = Some(PortRange {
            start: 9999,
            end: 9999,
        });
        let mut only_v4 = make_rule("only-v4", 20);
        only_v4.dst_ip = Some(IpNetwork::V4 {
            addr: 0x0a00_0001,
            prefix_len: 32,
        });
        svc.reload_rules(vec![any, only_v4]).unwrap();

        let v4 = map.v4.lock().unwrap();
        let v6 = map.v6.lock().unwrap();
        assert_eq!(v4.len(), 2);
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].dst_port_start, 9999);
        assert_eq!(v6[0].action, v4[0].action);
    }

    #[test]
    fn a_workload_rule_never_reaches_the_packet_path() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        let mut dns = make_rule("dns", 10);
        dns.protocol = Protocol::Udp;
        dns.dst_port = Some(PortRange { start: 53, end: 53 });
        dns.workload = Some(domain::firewall::workload::WorkloadMatch::enforcing(
            domain::firewall::workload::WorkloadSelector::new(
                Some("/usr/bin/curl".to_string()),
                None,
                None,
                None,
            )
            .unwrap(),
        ));
        svc.reload_rules(vec![dns, make_rule("plain", 20)]).unwrap();

        // Both rules are the engine's, and only the one naming no workload is
        // the kernel arrays': the other would refuse port 53 to every task.
        // Naming no address, it is held for both families.
        assert_eq!(svc.list_rules().len(), 2);
        assert_eq!(map.v4.lock().unwrap().len(), 1);
        assert_eq!(map.v6.lock().unwrap().len(), 1);
    }

    #[test]
    fn deny_all_posture_matches_every_connection_state() {
        let mut svc = make_service();
        svc.enter_deny_all().unwrap();

        // The datapath passes an established flow before it consults the
        // catch-all byte, so a posture whose rules named a connection state
        // would leave every open connection running.
        for rule in svc.list_rules() {
            assert!(rule.ct_states.is_none(), "{} names a state", rule.id.0);
        }
    }

    #[test]
    fn deny_all_posture_forces_block_mode_and_restores_the_configured_one() {
        let map = RecordingMap::default();
        let mut svc = make_service_without_management_ports();
        svc.set_map_port(Box::new(map.clone()));
        svc.set_mode(DomainMode::Alert);

        svc.enter_deny_all().unwrap();
        // Alert mode rewrites a deny into a log line, which would make the
        // posture drop nothing at all.
        assert_eq!(svc.mode(), DomainMode::Block);
        assert_eq!(
            map.v4.lock().unwrap()[0].action,
            ebpf_common::firewall::ACTION_DROP,
            "the installed rule was downgraded to a log line"
        );

        svc.exit_deny_all().unwrap();
        assert_eq!(svc.mode(), DomainMode::Alert);
    }

    #[test]
    fn deny_all_posture_keeps_the_management_ports_reachable() {
        let mut svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::new(NoopMetrics));
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: false,
            interfaces: Vec::new(),
            ports: vec![8080],
        });

        svc.enter_deny_all().unwrap();

        // The posture is entered by the cluster rather than by an operator, so
        // a node closing its own management port would need somebody on site.
        let pass = svc
            .list_rules()
            .iter()
            .find(|r| r.action == FirewallAction::Allow)
            .expect("anti-lockout rule missing under the deny-all posture");
        assert_eq!(pass.priority, 0);
        assert_eq!(pass.dst_port.map(|p| p.start), Some(8080));

        svc.exit_deny_all().unwrap();
        // And the deployment's own choice comes back when the posture lifts.
        assert!(
            svc.list_rules()
                .iter()
                .all(|r| r.action != FirewallAction::Allow)
        );
    }

    #[test]
    fn the_configured_rules_leave_out_the_ones_the_service_adds() {
        let mut svc = make_service();
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: true,
            interfaces: Vec::new(),
            ports: vec![2222],
        });
        svc.reload_rules(vec![make_rule("fw-own", 10)]).unwrap();
        assert!(svc.list_rules().iter().any(|r| r.system));
        let ids: Vec<_> = svc.configured_rules().into_iter().map(|r| r.id.0).collect();
        assert_eq!(ids, ["fw-own"]);

        svc.enter_deny_all().unwrap();
        svc.reload_rules(vec![make_rule("fw-kept", 20)]).unwrap();
        let ids: Vec<_> = svc.configured_rules().into_iter().map(|r| r.id.0).collect();
        assert_eq!(ids, ["fw-kept"], "the posture answers the set it puts back");
    }

    #[test]
    fn anti_lockout_turned_off_during_the_posture_stays_on_until_it_is_lifted() {
        let mut svc = make_service();
        svc.enter_deny_all().unwrap();
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: false,
            interfaces: Vec::new(),
            ports: vec![2222],
        });
        svc.reload_rules(Vec::new()).unwrap();
        assert!(
            svc.list_rules()
                .iter()
                .any(|r| r.id.0 == "anti-lockout-2222"),
            "the posture keeps the management port open"
        );

        svc.exit_deny_all().unwrap();
        assert!(!svc.list_rules().iter().any(|r| r.system));
    }

    #[test]
    fn the_posture_keeps_the_management_ports_open_over_ipv6_too() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: true,
            interfaces: Vec::new(),
            ports: vec![22],
        });

        svc.enter_deny_all().unwrap();

        // Each array holds the pass for port 22 and the deny of its family,
        // so a v6 management session is not closed by the v6 deny.
        assert_eq!(map.v4.lock().unwrap().len(), 2);
        assert_eq!(map.v6.lock().unwrap().len(), 2);
        let v6: Vec<&FirewallRule> = svc.list_rules().iter().filter(|r| r.is_v6()).collect();
        assert_eq!(v6[0].id.0, "anti-lockout-22-v6");
        assert_eq!(v6[0].action, FirewallAction::Allow);
        assert_eq!(v6[1].id.0, DENY_ALL_RULE_ID_V6);
    }

    #[test]
    fn reloading_installs_the_configured_anti_lockout_ports() {
        let mut svc = make_service();
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: true,
            interfaces: Vec::new(),
            ports: vec![2222],
        });
        svc.reload_rules(Vec::new()).unwrap();
        let ids: Vec<_> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(ids, ["anti-lockout-2222", "anti-lockout-2222-v6"]);
    }

    #[test]
    fn exiting_the_deny_all_posture_puts_back_what_was_there() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));
        svc.set_default_policy(DEFAULT_POLICY_PASS);
        svc.add_rule(make_rule("allow-web", 10)).unwrap();
        svc.add_rule(make_rule("allow-db", 20)).unwrap();

        svc.enter_deny_all().unwrap();
        svc.exit_deny_all().unwrap();

        assert!(!svc.is_deny_all());
        let restored: Vec<&str> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(restored, vec!["allow-web", "allow-db"]);
        assert_eq!(*map.policy.lock().unwrap(), Some(DEFAULT_POLICY_PASS));
    }

    #[test]
    fn entering_the_deny_all_posture_twice_does_not_lose_the_rules() {
        let mut svc = make_service();
        svc.add_rule(make_rule("allow-web", 10)).unwrap();

        // A cluster that reports the same degradation twice must not snapshot
        // the posture's own rules over the operator's.
        svc.enter_deny_all().unwrap();
        svc.enter_deny_all().unwrap();
        svc.exit_deny_all().unwrap();

        let restored: Vec<&str> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(restored, vec!["allow-web"]);
    }

    fn ids(svc: &FirewallAppService) -> Vec<&str> {
        svc.list_rules().iter().map(|r| r.id.0.as_str()).collect()
    }

    #[test]
    fn a_reload_during_the_posture_is_kept_for_when_it_is_lifted() {
        let map = RecordingMap::default();
        let mut svc = make_service_without_management_ports();
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(make_rule("allow-web", 10)).unwrap();
        svc.enter_deny_all().unwrap();

        // A configuration reload arrives while the cluster holds the node closed.
        svc.set_mode(DomainMode::Alert);
        svc.reload_rules(vec![make_rule("allow-db", 20)]).unwrap();

        assert_eq!(ids(&svc), [DENY_ALL_RULE_ID_V4, DENY_ALL_RULE_ID_V6]);
        assert_eq!(svc.mode(), DomainMode::Block);
        assert_eq!(
            map.v4.lock().unwrap()[0].action,
            ebpf_common::firewall::ACTION_DROP,
            "the reload reopened the node"
        );

        svc.exit_deny_all().unwrap();
        assert_eq!(ids(&svc), ["allow-db"]);
        assert_eq!(svc.mode(), DomainMode::Alert);
    }

    #[test]
    fn a_reload_the_engine_would_refuse_is_refused_during_the_posture() {
        let mut svc = make_service();
        svc.add_rule(make_rule("allow-web", 10)).unwrap();
        svc.enter_deny_all().unwrap();

        let refused = svc.reload_rules(vec![make_rule("dup", 10), make_rule("dup", 20)]);
        assert!(refused.is_err());

        svc.exit_deny_all().unwrap();
        assert_eq!(ids(&svc), ["allow-web"]);
    }

    fn peers() -> Vec<SocketAddr> {
        vec![
            "10.0.0.2:9443".parse().unwrap(),
            "[fd00::2]:9443".parse().unwrap(),
        ]
    }

    #[test]
    fn the_posture_keeps_the_peers_it_was_entered_with() {
        let map = RecordingMap::default();
        let mut svc = make_service_without_management_ports();
        svc.set_map_port(Box::new(map.clone()));

        svc.enter_deny_all_keeping(&peers(), 9443).unwrap();

        assert_eq!(
            ids(&svc),
            vec![
                "fail-closed-peer-10-0-0-2-9443",
                "fail-closed-peer-10-0-0-2-in",
                "fail-closed-peer-fd00--2-9443",
                "fail-closed-peer-fd00--2-in",
                DENY_ALL_RULE_ID_V4,
                DENY_ALL_RULE_ID_V6,
            ]
        );
        // Each peer is exempted in the array of its own family, above the
        // deny of that family.
        assert_eq!(map.v4.lock().unwrap().len(), 3);
        assert_eq!(map.v6.lock().unwrap().len(), 3);

        let answers = &svc.list_rules()[0];
        assert_eq!(answers.action, FirewallAction::Allow);
        assert_eq!(answers.protocol, Protocol::Tcp);
        assert!(answers.system);
        assert_eq!(
            answers.src_ip,
            Some(IpNetwork::V4 {
                addr: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                prefix_len: 32,
            })
        );
        assert_eq!(
            answers.src_port.map(|p| (p.start, p.end)),
            Some((9443, 9443))
        );
        assert!(answers.dst_port.is_none());

        let calls = &svc.list_rules()[1];
        assert!(calls.src_port.is_none());
        assert_eq!(calls.dst_port.map(|p| (p.start, p.end)), Some((9443, 9443)));
    }

    #[test]
    fn a_peer_named_twice_is_let_in_once() {
        let mut svc = make_service_without_management_ports();
        let twice: Vec<SocketAddr> = vec![
            "10.0.0.2:9443".parse().unwrap(),
            "10.0.0.2:9444".parse().unwrap(),
            "10.0.0.2:9443".parse().unwrap(),
        ];

        svc.enter_deny_all_keeping(&twice, 9443).unwrap();

        assert_eq!(
            ids(&svc),
            vec![
                "fail-closed-peer-10-0-0-2-9443",
                "fail-closed-peer-10-0-0-2-in",
                "fail-closed-peer-10-0-0-2-9444",
                DENY_ALL_RULE_ID_V4,
                DENY_ALL_RULE_ID_V6,
            ]
        );
    }

    #[test]
    fn no_listen_port_keeps_only_the_answers() {
        let mut svc = make_service_without_management_ports();

        svc.enter_deny_all_keeping(&peers()[..1], 0).unwrap();

        assert_eq!(
            ids(&svc),
            vec![
                "fail-closed-peer-10-0-0-2-9443",
                DENY_ALL_RULE_ID_V4,
                DENY_ALL_RULE_ID_V6,
            ]
        );
    }

    #[test]
    fn the_peers_stay_reachable_across_a_reload_and_leave_with_the_posture() {
        let mut svc = make_service_without_management_ports();
        svc.add_rule(make_rule("allow-web", 10)).unwrap();
        svc.enter_deny_all_keeping(&peers(), 9443).unwrap();

        svc.reload_rules(vec![make_rule("allow-db", 20)]).unwrap();
        assert!(ids(&svc).contains(&"fail-closed-peer-10-0-0-2-in"));
        assert!(!ids(&svc).contains(&"allow-db"));

        svc.exit_deny_all().unwrap();
        assert_eq!(ids(&svc), vec!["allow-db"]);
    }

    #[test]
    fn rules_added_and_removed_during_the_posture_survive_it() {
        let mut svc = make_service_without_management_ports();
        svc.add_rule(make_rule("allow-web", 10)).unwrap();
        svc.add_rule(make_rule("allow-db", 20)).unwrap();
        svc.enter_deny_all().unwrap();

        svc.add_rule(make_rule("allow-dns", 30)).unwrap();
        assert!(svc.add_rule(make_rule("allow-web", 40)).is_err());
        svc.remove_rule(&RuleId("allow-db".to_string())).unwrap();
        assert!(svc.remove_rule(&RuleId("nope".to_string())).is_err());
        assert!(
            svc.remove_rule(&RuleId(DENY_ALL_RULE_ID_V4.to_string()))
                .is_err()
        );
        assert_eq!(ids(&svc), [DENY_ALL_RULE_ID_V4, DENY_ALL_RULE_ID_V6]);

        svc.exit_deny_all().unwrap();
        assert_eq!(ids(&svc), ["allow-web", "allow-dns"]);
    }

    #[test]
    fn exiting_a_posture_that_was_never_entered_changes_nothing() {
        let mut svc = make_service();
        svc.add_rule(make_rule("allow-web", 10)).unwrap();

        svc.exit_deny_all().unwrap();

        let kept: Vec<&str> = svc.list_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(kept, vec!["allow-web"]);
    }

    #[test]
    fn set_backed_alias_reaches_the_kernel_entry() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));

        let mut rule = make_rule("fw-alias", 10);
        rule.src_alias = Some("blocklist".to_string());
        svc.add_rule(rule).unwrap();

        // Before the alias is bound the rule cannot be installed: matching on
        // an unknown name would mean matching everything.
        assert!(map.v4.lock().unwrap().is_empty());

        let mut bindings = AliasBindings::default();
        bindings.bind_set("blocklist", 4);
        svc.set_alias_bindings(bindings);

        let entries = map.v4.lock().unwrap().clone();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].src_set_id, 4);
        assert_ne!(
            entries[0].match_flags & ebpf_common::firewall::MATCH_SRC_SET,
            0
        );
        // A set holds IPv6 prefixes too: the IPv6 array matches it as well.
        let v6 = map.v6.lock().unwrap().clone();
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].src_set_id, 4);
        assert_ne!(v6[0].match_flags & ebpf_common::firewall::MATCH_SRC_SET, 0);
    }

    #[test]
    fn statically_resolved_alias_expands_into_one_entry_per_network() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_map_port(Box::new(map.clone()));

        let mut rule = make_rule("fw-alias", 10);
        rule.src_alias = Some("lan".to_string());
        svc.add_rule(rule).unwrap();

        let mut bindings = AliasBindings::default();
        bindings.bind_ips(
            "lan",
            vec![
                domain::firewall::entity::IpNetwork::V4 {
                    addr: 0x0A00_0000,
                    prefix_len: 24,
                },
                domain::firewall::entity::IpNetwork::V4 {
                    addr: 0xC0A8_0000,
                    prefix_len: 16,
                },
            ],
        );
        svc.set_alias_bindings(bindings);

        let entries = map.v4.lock().unwrap().clone();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.src_set_id == 0));
        assert_eq!(entries[0].src_ip, 0x0A00_0000);
        assert_eq!(entries[1].src_ip, 0xC0A8_0000);
    }

    #[test]
    fn add_and_list_rules() {
        let mut svc = make_service();
        svc.add_rule(make_rule("fw-001", 10)).unwrap();
        svc.add_rule(make_rule("fw-002", 20)).unwrap();

        assert_eq!(svc.list_rules().len(), 2);
        assert_eq!(svc.rule_count(), 2);
    }

    #[test]
    fn add_duplicate_fails() {
        let mut svc = make_service();
        svc.add_rule(make_rule("fw-001", 10)).unwrap();
        assert!(svc.add_rule(make_rule("fw-001", 20)).is_err());
        assert_eq!(svc.rule_count(), 1);
    }

    #[test]
    fn remove_rule_succeeds() {
        let mut svc = make_service();
        svc.add_rule(make_rule("fw-001", 10)).unwrap();
        svc.remove_rule(&RuleId("fw-001".to_string())).unwrap();
        assert_eq!(svc.rule_count(), 0);
    }

    #[test]
    fn remove_nonexistent_fails() {
        let mut svc = make_service();
        assert!(svc.remove_rule(&RuleId("nope".to_string())).is_err());
    }

    #[test]
    fn reload_replaces_all() {
        let mut svc = make_service();
        svc.add_rule(make_rule("old", 10)).unwrap();
        svc.reload_rules(vec![make_rule("new-1", 1), make_rule("new-2", 2)])
            .unwrap();
        assert_eq!(svc.rule_count(), 2);
        assert_eq!(svc.list_rules()[0].id.0, "new-1");
    }

    #[test]
    fn works_without_ebpf_map() {
        let mut svc = make_service(); // map_port = None
        svc.add_rule(make_rule("fw-001", 10)).unwrap();
        svc.remove_rule(&RuleId("fw-001".to_string())).unwrap();
        // No panic - graceful degraded mode
    }

    /// eth0 carries a named group (bit 0) and its own bit (bit 1); eth1 only
    /// its own bit (bit 2).
    fn two_interfaces() -> InterfaceScopeBits {
        InterfaceScopeBits {
            bits: [("eth0".to_string(), 0b010), ("eth1".to_string(), 0b100)]
                .into_iter()
                .collect(),
            membership: [("eth0".to_string(), 0b011), ("eth1".to_string(), 0b100)]
                .into_iter()
                .collect(),
        }
    }

    fn scoped(id: &str, iface: &str, group_mask: u32) -> FirewallRule {
        let mut rule = make_rule(id, 10);
        rule.scope = Scope::Interface(iface.to_string());
        rule.group_mask = group_mask;
        rule
    }

    #[test]
    fn an_interface_scope_reaches_the_kernel_as_that_interface_bit() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_interface_scope(two_interfaces());
        svc.set_map_port(Box::new(map.clone()));

        svc.add_rule(scoped("deny-eth1", "eth1", 0)).unwrap();
        svc.add_rule(make_rule("deny-all", 20)).unwrap();

        let v4 = map.v4.lock().unwrap();
        assert_eq!(v4.len(), 2);
        // Without the bit the kernel would install the rule on every
        // interface, since it never sees the interface name.
        assert_eq!(v4[0].group_mask, 0b100);
        assert_eq!(v4[1].group_mask, 0);
        drop(v4);
        // What the API reads back is what the operator wrote.
        assert_eq!(svc.list_rules()[0].group_mask, 0);
    }

    #[test]
    fn an_interface_scope_narrows_a_rule_that_also_names_a_group() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_interface_scope(two_interfaces());
        svc.set_map_port(Box::new(map.clone()));

        // eth0 is in group bit 0, so both limits hold and eth0 is the narrower.
        svc.add_rule(scoped("in-group", "eth0", 0b001)).unwrap();
        // eth1 is not in group bit 0, so the rule can match nothing.
        svc.add_rule(scoped("out-of-group", "eth1", 0b001)).unwrap();
        // An inverted group excluding eth1 admits eth0.
        svc.add_rule(scoped("inverted", "eth0", 0x8000_0004))
            .unwrap();

        let masks: Vec<u32> = map
            .v4
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.group_mask)
            .collect();
        assert_eq!(masks, vec![0b010, 0b010]);
    }

    #[test]
    fn a_rule_scoped_to_an_interface_with_no_bit_is_refused() {
        let mut svc = make_service();
        svc.set_interface_scope(two_interfaces());

        let err = svc.add_rule(scoped("deny-eth9", "eth9", 0)).unwrap_err();
        assert!(err.to_string().contains("eth9"), "{err}");
        assert!(svc.list_rules().is_empty());
    }

    #[test]
    fn a_reloaded_rule_whose_interface_has_no_bit_stays_out_of_the_kernel() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_interface_scope(two_interfaces());
        svc.set_map_port(Box::new(map.clone()));

        svc.reload_rules(vec![scoped("deny-eth9", "eth9", 0)])
            .unwrap();

        assert!(map.v4.lock().unwrap().is_empty());
    }

    #[test]
    fn an_anti_lockout_rule_with_no_bit_is_installed_wider_rather_than_dropped() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_anti_lockout(AntiLockoutSettings {
            enabled: true,
            interfaces: vec!["mgmt0".to_string()],
            ports: vec![22],
        });
        svc.set_interface_scope(two_interfaces());
        svc.set_map_port(Box::new(map.clone()));

        svc.reload_rules(Vec::new()).unwrap();

        let v4 = map.v4.lock().unwrap();
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].group_mask, 0);
    }

    #[test]
    fn handing_over_the_map_writes_the_rules_already_held() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.add_rule(make_rule("deny-all", 20)).unwrap();

        svc.set_map_port(Box::new(map.clone()));

        assert_eq!(map.v4.lock().unwrap().len(), 1);
    }

    #[test]
    fn new_interface_bits_re_project_the_rules_already_installed() {
        let map = RecordingMap::default();
        let mut svc = make_service();
        svc.set_interface_scope(two_interfaces());
        svc.set_map_port(Box::new(map.clone()));
        svc.add_rule(scoped("deny-eth1", "eth1", 0)).unwrap();

        let mut moved = two_interfaces();
        moved.bits.insert("eth1".to_string(), 0b1000);
        moved.membership.insert("eth1".to_string(), 0b1000);
        svc.set_interface_scope(moved);

        assert_eq!(map.v4.lock().unwrap()[0].group_mask, 0b1000);
    }

    fn rule_ids(svc: &FirewallAppService) -> Vec<String> {
        let mut ids: Vec<String> = svc.configured_rules().into_iter().map(|r| r.id.0).collect();
        ids.sort();
        ids
    }

    #[test]
    fn a_rule_written_through_the_api_survives_a_reload() {
        let mut svc = make_service();
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["api-a", "file-a"]);
        assert_eq!(svc.origin_of(&RuleId("api-a".into())), RuleOrigin::Api);
        assert_eq!(svc.origin_of(&RuleId("file-a".into())), RuleOrigin::Config);
    }

    #[test]
    fn a_whole_set_replacing_an_api_rule_forgets_it() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-gone", 20)).unwrap();
        svc.add_api_rule(make_rule("api-kept", 30)).unwrap();

        svc.reload_rules(vec![make_rule("api-kept", 30), make_rule("peer", 40)])
            .unwrap();
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["api-kept", "file-a"]);
        assert_eq!(
            svc.origin_of(&RuleId("api-gone".into())),
            RuleOrigin::Config
        );
    }

    #[test]
    fn a_copied_set_keeps_the_origin_each_rule_had_on_its_node() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-local", 50)).unwrap();

        svc.reload_rules_with_api_origins(
            vec![make_rule("peer-file", 10), make_rule("peer-api", 20)],
            [RuleId("peer-api".into()), RuleId("not-in-set".into())],
        )
        .unwrap();

        assert_eq!(svc.origin_of(&RuleId("peer-api".into())), RuleOrigin::Api);
        assert_eq!(
            svc.origin_of(&RuleId("peer-file".into())),
            RuleOrigin::Config
        );
        assert_eq!(
            svc.origin_of(&RuleId("not-in-set".into())),
            RuleOrigin::Config
        );
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();
        assert_eq!(rule_ids(&svc), ["file-a", "peer-api"]);
    }

    #[test]
    fn a_refused_copied_set_keeps_the_rules_and_their_origins() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        let refused = svc.reload_rules_with_api_origins(
            vec![make_rule("dup", 10), make_rule("dup", 11)],
            [RuleId("dup".into())],
        );

        assert!(refused.is_err());
        assert_eq!(rule_ids(&svc), ["api-a"]);
        assert_eq!(svc.origin_of(&RuleId("api-a".into())), RuleOrigin::Api);
    }

    #[test]
    fn a_reload_replaces_the_rules_the_file_gave() {
        let mut svc = make_service();
        svc.reload_config_rules(vec![make_rule("file-old", 10)], true)
            .unwrap();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        svc.reload_config_rules(vec![make_rule("file-new", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["api-a", "file-new"]);
    }

    #[test]
    fn a_rule_added_the_old_way_is_the_files_and_goes_at_reload() {
        let mut svc = make_service();
        svc.add_rule(make_rule("plain", 20)).unwrap();
        assert_eq!(svc.origin_of(&RuleId("plain".into())), RuleOrigin::Config);

        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["file-a"]);
    }

    #[test]
    fn the_file_wins_when_it_names_a_rule_the_api_wrote() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("shared", 99)).unwrap();

        let mut from_file = make_rule("shared", 10);
        from_file.action = FirewallAction::Allow;
        svc.reload_config_rules(vec![from_file], true).unwrap();

        let rules = svc.configured_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].priority, 10);
        assert_eq!(rules[0].action, FirewallAction::Allow);
        assert_eq!(svc.origin_of(&RuleId("shared".into())), RuleOrigin::Config);
        // The file dropping it later takes it away: the API's version is
        // forgotten, not waiting underneath.
        svc.reload_config_rules(Vec::new(), true).unwrap();
        assert!(rule_ids(&svc).is_empty());
    }

    #[test]
    fn an_api_rule_deleted_does_not_come_back_at_reload() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();
        svc.remove_rule(&RuleId("api-a".into())).unwrap();

        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["file-a"]);
        assert_eq!(svc.origin_of(&RuleId("api-a".into())), RuleOrigin::Config);
    }

    #[test]
    fn a_config_rule_deleted_through_the_api_comes_back_at_reload() {
        let mut svc = make_service();
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();
        svc.remove_rule(&RuleId("file-a".into())).unwrap();
        assert!(rule_ids(&svc).is_empty());

        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();

        assert_eq!(rule_ids(&svc), ["file-a"]);
    }

    #[test]
    fn turning_the_firewall_off_drops_the_api_rules_too() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        svc.reload_config_rules(Vec::new(), false).unwrap();
        assert!(rule_ids(&svc).is_empty());

        // Turned back on, the rule written before is not resurrected.
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();
        assert_eq!(rule_ids(&svc), ["file-a"]);
    }

    #[test]
    fn a_refused_reload_keeps_the_rules_and_their_origins() {
        let mut svc = make_service();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        let refused =
            svc.reload_config_rules(vec![make_rule("dup", 10), make_rule("dup", 11)], true);

        assert!(refused.is_err());
        assert_eq!(rule_ids(&svc), ["api-a"]);
        assert_eq!(svc.origin_of(&RuleId("api-a".into())), RuleOrigin::Api);
    }

    #[test]
    fn under_deny_all_an_api_rule_is_kept_for_when_the_posture_lifts() {
        let mut svc = make_service_without_management_ports();
        svc.reload_config_rules(vec![make_rule("file-a", 10)], true)
            .unwrap();
        svc.enter_deny_all().unwrap();
        svc.add_api_rule(make_rule("api-a", 20)).unwrap();

        svc.reload_config_rules(vec![make_rule("file-b", 10)], true)
            .unwrap();
        svc.exit_deny_all().unwrap();

        assert_eq!(rule_ids(&svc), ["api-a", "file-b"]);
        assert_eq!(svc.origin_of(&RuleId("api-a".into())), RuleOrigin::Api);
    }
}
