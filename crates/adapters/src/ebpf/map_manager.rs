use std::collections::HashSet;

use crate::ebpf::feature_gates::{self, Feature};
use crate::ebpf::map_store::MapStore;
use crate::ebpf::port_table::PortTable;
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuValues};
use domain::common::error::DomainError;
use domain::trace::RulePlacement;
use ebpf_common::firewall::{
    ACTION_PASS, DSCP_MARK_NONE, FAST_HIT_NONE, FIREWALL_RULE_BANKS, FirewallRuleEntry,
    FirewallRuleEntryV6, FwHashKey5Tuple, FwHashValue, MATCH_CT_STATE, MATCH_DST_IP,
    MATCH_DST_PORT, MATCH_PROTO, MATCH_SRC_IP, MATCH_SRC_PORT, MAX_FIREWALL_RULES,
    MAX_SHADOW_RULES, SHADOW_FAMILY_V4, SHADOW_FAMILY_V6, ShadowFlowKey, ShadowRuleStats,
    ShadowSample, VLAN_ANY, bank_base, fast_hit_slot, generation_bank, port_table_index,
    rule_generation, rule_state_slot,
};
use ports::secondary::ebpf_map_port::{FirewallArrayMapPort, RuleHit, RuleHitCounts, ShadowCounts};
use tracing::{info, warn};

/// Manages the array-based eBPF firewall maps.
///
/// Uses 5 maps:
/// - `FIREWALL_RULES`: `Array<FirewallRuleEntry>` (V4 rules, two banks)
/// - `FIREWALL_RULE_COUNT`: `Array<u32>` (V4 generation word: bank and count)
/// - `FIREWALL_RULES_V6`: `Array<FirewallRuleEntryV6>` (V6 rules, two banks)
/// - `FIREWALL_RULE_COUNT_V6`: `Array<u32>` (V6 generation word)
/// - `FIREWALL_DEFAULT_POLICY`: `Array<u8>` (single element: default action)
///
/// LPM Trie maps for CIDR-only rules are written separately, by the LPM
/// coordinator.
///
/// Reload protocol: the datapath reads the bank the generation word names.
/// A reload writes the other bank in full, fast-path keys included, then
/// flips the word in one write, then removes the old bank's keys. A write
/// that fails before the flip leaves the word, and so every rule the
/// datapath enforces, as it was.
// Each flag is one independent reason the conntrack gate stays open.
#[allow(clippy::struct_excessive_bools)]
pub struct FirewallMapManager {
    rules_v4: Array<MapData, FirewallRuleEntry>,
    rule_count_v4: Array<MapData, u32>,
    rules_v6: Array<MapData, FirewallRuleEntryV6>,
    rule_count_v6: Array<MapData, u32>,
    default_policy: Array<MapData, u8>,
    /// Fast-path: 5-tuple exact-match `HashMap`.
    hash_5tuple: Option<HashMap<MapData, FwHashKey5Tuple, FwHashValue>>,
    /// Fast-path: the protocol+port table, mapped.
    port_table: Option<PortTable>,
    /// Cached counts for `rule_count()` without map reads.
    cached_v4_count: usize,
    cached_v6_count: usize,
    /// The bank each family's generation word names, the one being enforced.
    bank_v4: u32,
    bank_v6: u32,
    /// Fast-path entries of the enforced IPv4 bank, five-tuple then port, so
    /// an abandoned reload can publish the gates of the set still in force.
    hash_counts_v4: (u32, u32),
    /// Port table entries of the enforced IPv6 bank.
    port_count_v6: u32,
    /// Single-entry gate telling the datapath whether the conntrack probe can
    /// still change a verdict. Absent on an object built before the gate.
    ct_gate: Option<Array<MapData, u8>>,
    /// Whether a loaded V4 rule reads conntrack state.
    v4_needs_ct: bool,
    /// Whether a loaded V6 rule reads conntrack state.
    v6_needs_ct: bool,
    /// Whether the default policy needs the ESTABLISHED/RELATED bypass, which
    /// is exactly the case where it is not `pass`.
    policy_needs_ct: bool,
    /// Whether a per-source connection ceiling is configured: without the
    /// conntrack state every packet of a flow reads as its first one.
    source_limits_need_ct: bool,
    /// The maps of the rules read after the verdict. Absent on an object built
    /// before them, in which case loading a shadow rule is refused.
    shadow: Option<ShadowMaps>,
    /// The per-rule hit counters. Absent on an object built before them, in
    /// which case no rule reports a count.
    hits: Option<RuleHitMaps>,
    /// The hit slot of each IPv4 entry of the enforced set, in load order.
    hit_slots_v4: Vec<Option<u32>>,
    /// The hit slot of each IPv6 entry of the enforced set, in load order.
    hit_slots_v6: Vec<Option<u32>>,
}

/// The maps behind the per-rule hit counters, taken together or not at all.
struct RuleHitMaps {
    packets: PerCpuArray<MapData, u64>,
    last: Array<MapData, u64>,
    cpus: usize,
}

impl RuleHitMaps {
    fn take(ebpf: &mut dyn MapStore) -> Option<Self> {
        let packets = PerCpuArray::try_from(ebpf.take_map("FW_RULE_HITS")?).ok()?;
        let last = Array::try_from(ebpf.take_map("FW_RULE_LAST_HIT")?).ok()?;
        let cpus = usize::try_from(aya::util::nr_cpus().ok()?.get()).ok()?;
        Some(Self {
            packets,
            last,
            cpus,
        })
    }

    /// Start a slot from nothing, before the entry counted in it is written:
    /// a slot of the bank being written last counted a rule two loads ago.
    fn zero(&mut self, slot: u32) -> Result<(), DomainError> {
        let zero = PerCpuValues::try_from(vec![0u64; self.cpus])
            .map_err(|e| DomainError::EngineError(format!("rule hits: zeroing failed: {e}")))?;
        self.packets
            .set(slot, zero, 0)
            .map_err(map_err(format!("zero the hits of slot {slot}")))?;
        self.last
            .set(slot, &0, 0)
            .map_err(map_err(format!("zero the last hit of slot {slot}")))
    }

    fn read(&self, slot: u32) -> Result<RuleHit, DomainError> {
        let packets = self
            .packets
            .get(&slot, 0)
            .map_err(|e| DomainError::EngineError(format!("rule hits not read: {e}")))?
            .iter()
            .sum();
        let last = self
            .last
            .get(&slot, 0)
            .map_err(|e| DomainError::EngineError(format!("rule last hit not read: {e}")))?;
        Ok(RuleHit {
            packets,
            last_ns: if last == 0 {
                0
            } else {
                super::ringbuf_observer::boottime_to_epoch_ns(last)
            },
        })
    }

    fn read_all(&self, slots: &[Option<u32>]) -> Result<Vec<Option<RuleHit>>, DomainError> {
        slots
            .iter()
            .map(|slot| slot.map(|slot| self.read(slot)).transpose())
            .collect()
    }
}

/// The maps behind the shadow rules, taken together or not at all.
struct ShadowMaps {
    rules_v4: Array<MapData, FirewallRuleEntry>,
    rules_v6: Array<MapData, FirewallRuleEntryV6>,
    count: Array<MapData, u32>,
    stats: PerCpuArray<MapData, ShadowRuleStats>,
    flows: HashMap<MapData, ShadowFlowKey, u8>,
    sample: HashMap<MapData, ShadowFlowKey, ShadowSample>,
    /// What was last loaded, so an identical load keeps its counters.
    loaded_v4: Vec<FirewallRuleEntry>,
    loaded_v6: Vec<FirewallRuleEntryV6>,
    /// Whether a loaded shadow rule reads conntrack state. Starts asserted,
    /// like every other half of the gate.
    needs_ct: bool,
}

impl ShadowMaps {
    fn take(ebpf: &mut dyn MapStore) -> Option<Self> {
        let rules_v4 = Array::try_from(ebpf.take_map("FW_SHADOW_RULES")?).ok()?;
        let rules_v6 = Array::try_from(ebpf.take_map("FW_SHADOW_RULES_V6")?).ok()?;
        let count = Array::try_from(ebpf.take_map("FW_SHADOW_COUNT")?).ok()?;
        let stats = PerCpuArray::try_from(ebpf.take_map("FW_SHADOW_STATS")?).ok()?;
        let flows = HashMap::try_from(ebpf.take_map("FW_SHADOW_FLOWS")?).ok()?;
        let sample = HashMap::try_from(ebpf.take_map("FW_SHADOW_SAMPLE")?).ok()?;
        Some(Self {
            rules_v4,
            rules_v6,
            count,
            stats,
            flows,
            sample,
            loaded_v4: Vec::new(),
            loaded_v6: Vec::new(),
            needs_ct: true,
        })
    }

    /// Replace the shadow rules: hide both families, write the entries, start
    /// every counter and the sample afresh, then publish the counts.
    #[allow(clippy::cast_possible_truncation)] // both ≤ MAX_SHADOW_RULES (64)
    fn load(
        &mut self,
        v4: &[FirewallRuleEntry],
        v6: &[FirewallRuleEntryV6],
    ) -> Result<(), DomainError> {
        let err = |what: &str, e: aya::maps::MapError| {
            DomainError::EngineError(format!("shadow rules: {what} failed: {e}"))
        };
        self.count
            .set(SHADOW_FAMILY_V4, &0, 0)
            .map_err(|e| err("hiding v4", e))?;
        self.count
            .set(SHADOW_FAMILY_V6, &0, 0)
            .map_err(|e| err("hiding v6", e))?;
        for (i, entry) in v4.iter().enumerate() {
            self.rules_v4
                .set(i as u32, entry, 0)
                .map_err(|e| err("writing a v4 rule", e))?;
        }
        for (i, entry) in v6.iter().enumerate() {
            self.rules_v6
                .set(i as u32, entry, 0)
                .map_err(|e| err("writing a v6 rule", e))?;
        }
        let cpus = aya::util::nr_cpus()
            .map_err(|(_, e)| DomainError::EngineError(format!("shadow rules: CPU count: {e}")))
            .and_then(|n| {
                usize::try_from(n.get())
                    .map_err(|e| DomainError::EngineError(format!("shadow rules: CPU count: {e}")))
            })?;
        for slot in 0..MAX_SHADOW_RULES * 2 {
            let zero = PerCpuValues::try_from(vec![ShadowRuleStats::default(); cpus])
                .map_err(|e| err("zeroing counters", e.into()))?;
            self.stats
                .set(slot, zero, 0)
                .map_err(|e| err("zeroing counters", e))?;
        }
        let flows: Vec<ShadowFlowKey> = self.flows.keys().filter_map(Result::ok).collect();
        for key in &flows {
            let _ = self.flows.remove(key);
        }
        let sampled: Vec<ShadowFlowKey> = self.sample.keys().filter_map(Result::ok).collect();
        for key in &sampled {
            let _ = self.sample.remove(key);
        }
        self.count
            .set(SHADOW_FAMILY_V4, &(v4.len() as u32), 0)
            .map_err(|e| err("publishing the v4 count", e))?;
        self.count
            .set(SHADOW_FAMILY_V6, &(v6.len() as u32), 0)
            .map_err(|e| err("publishing the v6 count", e))?;
        self.loaded_v4 = v4.to_vec();
        self.loaded_v6 = v6.to_vec();
        Ok(())
    }

    #[allow(clippy::cast_possible_truncation)] // slots < 2 * MAX_SHADOW_RULES
    fn read(&self) -> Result<ShadowCounts, DomainError> {
        let slot = |index: u32| -> Result<ShadowRuleStats, DomainError> {
            let values = self
                .stats
                .get(&index, 0)
                .map_err(|e| DomainError::EngineError(format!("shadow counters not read: {e}")))?;
            Ok(values
                .iter()
                .fold(ShadowRuleStats::default(), |mut sum, cpu| {
                    sum.packets += cpu.packets;
                    sum.flows += cpu.flows;
                    sum.changed_packets += cpu.changed_packets;
                    sum.changed_flows += cpu.changed_flows;
                    sum
                }))
        };
        let v4 = (0..self.loaded_v4.len() as u32)
            .map(slot)
            .collect::<Result<Vec<_>, _>>()?;
        let v6 = (0..self.loaded_v6.len() as u32)
            .map(|i| slot(MAX_SHADOW_RULES + i))
            .collect::<Result<Vec<_>, _>>()?;
        let sample = self
            .sample
            .iter()
            .filter_map(Result::ok)
            .map(|(key, mut flow)| {
                flow.first_seen_ns =
                    super::ringbuf_observer::boottime_to_epoch_ns(flow.first_seen_ns);
                flow.last_seen_ns =
                    super::ringbuf_observer::boottime_to_epoch_ns(flow.last_seen_ns);
                (key, flow)
            })
            .collect();
        Ok(ShadowCounts { v4, v6, sample })
    }
}

impl FirewallMapManager {
    /// Create a new `FirewallMapManager` by taking ownership of the
    /// five array-based firewall maps from the loaded eBPF program.
    ///
    /// The LPM Trie maps are not taken here, so the LPM coordinator can take
    /// them from the same object; `take_map()` is destructive.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let rules_v4 = Array::try_from(
            ebpf.take_map("FIREWALL_RULES")
                .ok_or_else(|| anyhow::anyhow!("map 'FIREWALL_RULES' not found"))?,
        )?;
        let rule_count_v4 = Array::try_from(
            ebpf.take_map("FIREWALL_RULE_COUNT")
                .ok_or_else(|| anyhow::anyhow!("map 'FIREWALL_RULE_COUNT' not found"))?,
        )?;
        let rules_v6 = Array::try_from(
            ebpf.take_map("FIREWALL_RULES_V6")
                .ok_or_else(|| anyhow::anyhow!("map 'FIREWALL_RULES_V6' not found"))?,
        )?;
        let rule_count_v6 = Array::try_from(
            ebpf.take_map("FIREWALL_RULE_COUNT_V6")
                .ok_or_else(|| anyhow::anyhow!("map 'FIREWALL_RULE_COUNT_V6' not found"))?,
        )?;
        let default_policy = Array::try_from(
            ebpf.take_map("FIREWALL_DEFAULT_POLICY")
                .ok_or_else(|| anyhow::anyhow!("map 'FIREWALL_DEFAULT_POLICY' not found"))?,
        )?;

        // Fast-path HashMap maps (optional - absent if program doesn't have them)
        let hash_5tuple = ebpf
            .take_map("FW_HASH_5TUPLE")
            .and_then(|m| HashMap::try_from(m).ok());
        let port_table = ebpf
            .take_map("FW_PORT_TABLE")
            .and_then(|m| match PortTable::open(m) {
                Ok(table) => Some(table),
                Err(e) => {
                    warn!(error = %e, "FW_PORT_TABLE not mapped, port rules go to the array scan");
                    None
                }
            });
        let ct_gate = ebpf
            .take_map("FW_CT_GATE")
            .and_then(|m| Array::try_from(m).ok());
        let shadow = ShadowMaps::take(ebpf);
        let hits = RuleHitMaps::take(ebpf);

        // The datapath's empty-feature mask. This manager adopts it because it
        // is the one that owns the firewall's own configuration maps; the
        // other six publishers reach it through the module. The maps behind
        // the two fast paths have just been created by this load, so nothing
        // is in them until `load_v4_rules` says otherwise - and a fast path
        // this object does not carry is one nothing can ever write to.
        if let Some(map) = ebpf
            .take_map("FW_EMPTY_FEATURES")
            .and_then(|m| Array::try_from(m).ok())
        {
            feature_gates::publish(Feature::Hash5Tuple, true);
            feature_gates::publish(Feature::HashPort, true);
            feature_gates::adopt(map);
        }

        if hash_5tuple.is_some() {
            info!("FW_HASH_5TUPLE fast-path map acquired");
        }
        if let Some(ref table) = port_table {
            // A reused pin may hold slots of an earlier run in either bank;
            // the first reload writes one and retires the other, and until
            // then the gate says the fast path is empty.
            for bank in 0..FIREWALL_RULE_BANKS {
                table.clear_bank(false, bank);
                table.clear_bank(true, bank);
            }
            info!("FW_PORT_TABLE fast-path map acquired");
        }

        // The maps of a fresh load read zero, which is bank 0 holding nothing,
        // and a reused pinned map names whichever bank it was left on.
        let bank_v4 = rule_count_v4.get(&0, 0).map_or(0, generation_bank);
        let bank_v6 = rule_count_v6.get(&0, 0).map_or(0, generation_bank);

        crate::ebpf::connection_limits::publish_live_banks(bank_v4, bank_v6);

        info!("firewall array maps acquired (rules + default_policy)");
        Ok(Self {
            rules_v4,
            rule_count_v4,
            rules_v6,
            rule_count_v6,
            default_policy,
            hash_5tuple,
            port_table,
            cached_v4_count: 0,
            cached_v6_count: 0,
            bank_v4,
            bank_v6,
            hash_counts_v4: (0, 0),
            port_count_v6: 0,
            ct_gate,
            // Every half starts asserted so the gate is open until a load has
            // actually proved otherwise. A firewall that probes conntrack it
            // did not need is slow; one that skips a probe it needed is wrong.
            v4_needs_ct: true,
            v6_needs_ct: true,
            policy_needs_ct: true,
            source_limits_need_ct: false,
            shadow,
            hits,
            hit_slots_v4: Vec::new(),
            hit_slots_v6: Vec::new(),
        })
    }
}

impl FirewallMapManager {
    /// Remove every fast-path entry belonging to `bank`.
    ///
    /// eBPF `HashMap` maps have no bulk clear, so the keys are walked. Called
    /// on the bank about to be written, to drop what an abandoned reload left
    /// there, and on the bank just retired. Neither is the bank the datapath
    /// reads, so a key left behind by a failed removal decides nothing.
    fn drop_hash_bank(&mut self, bank: u8) {
        if let Some(ref mut map) = self.hash_5tuple {
            let keys: Vec<FwHashKey5Tuple> = map
                .keys()
                .filter_map(Result::ok)
                .filter(|k| k.bank == bank)
                .collect();
            for key in &keys {
                let _ = map.remove(key);
            }
        }
        if let Some(ref table) = self.port_table {
            table.clear_bank(false, u32::from(bank));
        }
    }

    /// Clear `bank` of the IPv6 port table, as `drop_hash_bank` does for
    /// IPv4.
    fn drop_port_bank_v6(&self, bank: u32) {
        if let Some(ref table) = self.port_table {
            table.clear_bank(true, bank);
        }
    }

    /// Publish which fast paths the enforced banks leave empty. The port
    /// table has one gate for both families, so it is closed only while
    /// neither has an entry.
    fn publish_hash_gates(&self) {
        feature_gates::publish(Feature::Hash5Tuple, self.hash_counts_v4.0 == 0);
        feature_gates::publish(
            Feature::HashPort,
            self.hash_counts_v4.1 == 0 && self.port_count_v6 == 0,
        );
    }

    /// Say whether a per-source connection ceiling is configured, so the
    /// conntrack gate stays open for it.
    pub fn set_source_limits(&mut self, configured: bool) {
        self.source_limits_need_ct = configured;
        self.sync_ct_gate();
    }

    /// Publish whether the datapath still has to probe conntrack.
    ///
    /// Called after every load and after the default policy moves, because the
    /// answer is a property of the two together. A failed write leaves the
    /// previous value, which is why the gate defaults open: the worst outcome
    /// of a stale gate is a probe nobody needed.
    fn sync_ct_gate(&mut self) {
        let open = self.v4_needs_ct
            || self.v6_needs_ct
            || self.policy_needs_ct
            || self.source_limits_need_ct
            || self.shadow.as_ref().is_some_and(|s| s.needs_ct);
        if let Some(ref mut map) = self.ct_gate {
            if let Err(e) = map.set(0, &u8::from(open), 0) {
                info!(error = %e, "conntrack gate not written, datapath keeps probing");
                return;
            }
            info!(open, "conntrack gate published");
        }
    }
}

/// Whether a rule's verdict can depend on the packet's conntrack state.
///
/// Two criteria reach it: an explicit `ct_state` match, and a connection
/// ceiling, which is only enforced on a flow the datapath believes is new.
fn rule_reads_ct(match_flags: u8, max_states: u16) -> bool {
    (match_flags & MATCH_CT_STATE) != 0 || max_states > 0
}

/// Whether a rule carries a criterion the fast-path hash maps cannot express,
/// so it has to go through the linear array scan instead.
///
/// The hash keys hold a tuple and nothing else. A rule scoped to an interface
/// group or to a tenant would therefore have its verdict served to traffic the
/// scope excludes - and for a tenant that is the whole point of the scope,
/// since two tenants may run the same private range behind the same ports.
///
/// A per-rule state ceiling goes the same way: the datapath counts those
/// against a rule index, and a fast-path hit answers with an action and no
/// index, so a ceiling served from there would be a number nothing enforces.
/// A DSCP mark is read off the matched rule by index for the same reason, so a
/// marking rule on the fast path would pass its traffic unmarked.
fn has_extended_match(rule: &FirewallRuleEntry) -> bool {
    rule.match_flags2 != 0
        || rule.vlan_id != VLAN_ANY
        || rule.ct_state_mask != 0
        || rule.group_mask != 0
        || rule.tenant_id != 0
        || rule.src_set_id != 0
        || rule.dst_set_id != 0
        || rule.max_states != 0
        || rule.dscp_mark != DSCP_MARK_NONE
}

/// [`has_extended_match`] for an IPv6 rule, which carries the same criteria.
fn has_extended_match_v6(rule: &FirewallRuleEntryV6) -> bool {
    rule.match_flags2 != 0
        || rule.vlan_id != VLAN_ANY
        || rule.ct_state_mask != 0
        || rule.group_mask != 0
        || rule.tenant_id != 0
        || rule.src_set_id != 0
        || rule.dst_set_id != 0
        || rule.max_states != 0
        || rule.dscp_mark != DSCP_MARK_NONE
}

/// The exact five-tuple a fast-path entry is keyed on.
type FiveTupleKey = (u32, u32, u16, u16, u8);

/// Where the loader puts one IPv4 rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// The exact five-tuple map.
    FiveTuple(FiveTupleKey),
    /// The protocol and destination port map.
    Port((u16, u8)),
    /// A rule before it holds the same fast-path key and matches every packet
    /// this one would, so this one is never reached and is written nowhere.
    Covered,
    /// The array the datapath scans in priority order.
    Array,
}

/// Route each rule, given in ascending priority, to a fast-path map or to the
/// array.
///
/// The datapath checks the O(1) hash fast-paths BEFORE the linear array scan,
/// so a rule may only be fast-pathed while no higher-priority rule has already
/// been routed to the array - otherwise the hash hit would short-circuit and
/// skip that higher-priority rule (e.g. a broad whitelist `allow` losing to a
/// narrow `reject` on the same port). Once the first array-bound rule is seen,
/// every subsequent fast-path candidate is demoted to the array so priority
/// order is preserved.
///
/// A map holds one action per key, so a later rule on a key already taken
/// would overwrite the earlier rule's action and reverse their priority. The
/// earlier rule matches everything the later one does, which leaves the later
/// one nothing to decide: it is covered rather than written.
///
/// The five-tuple map is read before the port map, so a five-tuple rule after
/// a port rule on its port and protocol would be read first and win against
/// the rule above it. That port rule matches every packet the five-tuple rule
/// would, so the five-tuple rule is covered too.
fn route_v4(rules: &[FirewallRuleEntry], five_tuple_map: bool, port_map: bool) -> Vec<Route> {
    let mut routes = Vec::with_capacity(rules.len());
    let mut five_tuples: HashSet<FiveTupleKey> = HashSet::new();
    let mut ports: HashSet<(u16, u8)> = HashSet::new();
    let mut seen_array_rule = false;
    for rule in rules {
        let flags = routing_flags(rule);
        let fast = !seen_array_rule && !has_extended_match(rule);
        let route = if fast
            && five_tuple_map
            && flags
                == (MATCH_SRC_IP | MATCH_DST_IP | MATCH_SRC_PORT | MATCH_DST_PORT | MATCH_PROTO)
            && rule.src_port_start == rule.src_port_end
            && rule.dst_port_start == rule.dst_port_end
            && rule.src_mask == 0xFFFF_FFFF
            && rule.dst_mask == 0xFFFF_FFFF
        {
            let key = (
                rule.src_ip,
                rule.dst_ip,
                rule.src_port_start,
                rule.dst_port_start,
                rule.protocol,
            );
            if ports.contains(&(rule.dst_port_start, rule.protocol)) {
                Route::Covered
            } else if five_tuples.insert(key) {
                Route::FiveTuple(key)
            } else {
                Route::Covered
            }
        } else if fast
            && port_map
            && flags == (MATCH_DST_PORT | MATCH_PROTO)
            && rule.dst_port_start == rule.dst_port_end
            && port_table_index(false, 0, rule.protocol, rule.dst_port_start).is_some()
        {
            let key = (rule.dst_port_start, rule.protocol);
            if ports.insert(key) {
                Route::Port(key)
            } else {
                Route::Covered
            }
        } else {
            seen_array_rule = true;
            Route::Array
        };
        routes.push(route);
    }
    routes
}

/// Route each IPv6 rule, given in ascending priority, to the port table or to
/// the array, under the same priority rule as [`route_v4`]. IPv6 has no
/// five-tuple map, so a rule is either one TCP or UDP port and nothing else,
/// or scanned.
fn route_v6(rules: &[FirewallRuleEntryV6], port_map: bool) -> Vec<Route> {
    let mut routes = Vec::with_capacity(rules.len());
    let mut ports: HashSet<(u16, u8)> = HashSet::new();
    let mut seen_array_rule = false;
    for rule in rules {
        let route = if !seen_array_rule
            && port_map
            && !has_extended_match_v6(rule)
            && routing_flags_v6(rule) == (MATCH_DST_PORT | MATCH_PROTO)
            && rule.dst_port_start == rule.dst_port_end
            && port_table_index(true, 0, rule.protocol, rule.dst_port_start).is_some()
        {
            let key = (rule.dst_port_start, rule.protocol);
            if ports.insert(key) {
                Route::Port(key)
            } else {
                Route::Covered
            }
        } else {
            seen_array_rule = true;
            Route::Array
        };
        routes.push(route);
    }
    routes
}

/// [`routing_flags`] for an IPv6 rule: an address under an all-zero mask
/// matches every address.
fn routing_flags_v6(rule: &FirewallRuleEntryV6) -> u8 {
    let mut flags = rule.match_flags;
    if rule.src_mask == [0; 4] {
        flags &= !MATCH_SRC_IP;
    }
    if rule.dst_mask == [0; 4] {
        flags &= !MATCH_DST_IP;
    }
    flags
}

/// How many of `rules` the scan would have to hold.
fn routes_needing_scan(rules: &[FirewallRuleEntry], five_tuple_map: bool, port_map: bool) -> usize {
    route_v4(rules, five_tuple_map, port_map)
        .iter()
        .filter(|r| matches!(r, Route::Array))
        .count()
}

/// The match flags a rule is routed by. An address matched under a zero
/// mask matches every address, which is what a rule naming `0.0.0.0/0` says
/// (the anti-lockout rules name it so their IPv4 copy is told from the IPv6
/// one), so it routes as a rule naming no address: otherwise every default
/// configuration starts with an array rule and demotes each fast-path rule
/// after it.
fn routing_flags(rule: &FirewallRuleEntry) -> u8 {
    let mut flags = rule.match_flags;
    if rule.src_mask == 0 {
        flags &= !MATCH_SRC_IP;
    }
    if rule.dst_mask == 0 {
        flags &= !MATCH_DST_IP;
    }
    flags
}

/// Called after each map write of a reload. Production passes one that does
/// nothing; the in-kernel test passes one that runs a packet through the
/// program at that point, and one that fails, to stand in for a refused write.
pub(crate) type ReloadStep<'a> = &'a mut dyn FnMut() -> Result<(), DomainError>;

/// What a bank write left: the placements, the array count, the five-tuple
/// and port entry counts, and the hit slot of each entry.
type WrittenBank = (Vec<RulePlacement>, usize, (u32, u32), Vec<Option<u32>>);

/// What writing one bank of the IPv6 set produced: the placements, the array
/// count, the port table count and the hit slot of each entry.
type WrittenBankV6 = (Vec<RulePlacement>, usize, u32, Vec<Option<u32>>);

fn map_err(what: String) -> impl FnOnce(aya::maps::MapError) -> DomainError {
    move |e| DomainError::EngineError(format!("{what} failed: {e}"))
}

impl FirewallMapManager {
    /// Load the IPv4 rules into the bank the datapath does not read, then
    /// publish that bank. See the type's reload protocol.
    #[allow(clippy::cast_possible_truncation)] // count ≤ MAX_FIREWALL_RULES (4096), bank ≤ 1
    pub(crate) fn load_v4_stepwise(
        &mut self,
        rules: &[FirewallRuleEntry],
        step: ReloadStep<'_>,
    ) -> Result<Vec<RulePlacement>, DomainError> {
        let current = self.bank_v4;
        let next = 1 - current;
        // Both fast paths may hold entries of the next bank from here on, so
        // neither may be skipped until the flip says which bank is read.
        feature_gates::publish(Feature::Hash5Tuple, false);
        feature_gates::publish(Feature::HashPort, false);
        self.drop_hash_bank(next as u8);

        match self.write_v4_bank(rules, next, step) {
            Ok((placements, count, hash_counts, hit_slots)) => {
                self.bank_v4 = next;
                self.hit_slots_v4 = hit_slots;
                crate::ebpf::connection_limits::publish_live_banks(self.bank_v4, self.bank_v6);
                self.hash_counts_v4 = hash_counts;
                self.drop_hash_bank(current as u8);
                self.publish_hash_gates();
                self.cached_v4_count = count + (hash_counts.0 + hash_counts.1) as usize;
                self.v4_needs_ct = rules
                    .iter()
                    .any(|r| rule_reads_ct(r.match_flags, r.max_states));
                self.sync_ct_gate();
                info!(
                    bank = next,
                    array_count = count,
                    hash_5tuple = hash_counts.0,
                    hash_port = hash_counts.1,
                    "V4 firewall rules loaded (multi-level)"
                );
                Ok(placements)
            }
            Err(e) => {
                // The generation word was never flipped: the datapath still
                // enforces the previous set, whole.
                self.drop_hash_bank(next as u8);
                self.publish_hash_gates();
                warn!(error = %e, bank = current, "V4 reload abandoned, the previous rules stay enforced");
                Err(e)
            }
        }
    }

    /// Write `rules` into `bank`, fast-path keys and array, and flip the
    /// generation word to it as the last write. Returns the placements, the
    /// array count and the fast-path counts.
    #[allow(clippy::cast_possible_truncation)] // count ≤ MAX_FIREWALL_RULES (4096), bank ≤ 1
    /// The counter of the next fast-path entry of `bank`, zeroed before the
    /// entry exists so its first packet counts from nothing.
    fn next_fast_hit(
        &mut self,
        v6: bool,
        bank: u32,
        taken: &mut u32,
    ) -> Result<(u16, Option<u32>), DomainError> {
        let hit = u16::try_from(*taken).unwrap_or(FAST_HIT_NONE);
        *taken += 1;
        let slot = fast_hit_slot(v6, bank, hit);
        if let (Some(slot), Some(hits)) = (slot, self.hits.as_mut()) {
            hits.zero(slot)?;
        }
        Ok((hit, slot))
    }

    fn write_v4_bank(
        &mut self,
        rules: &[FirewallRuleEntry],
        bank: u32,
        step: ReloadStep<'_>,
    ) -> Result<WrittenBank, DomainError> {
        // Classify rules into fast-path HashMaps vs array fallback; `rules`
        // arrive sorted by ascending priority (lowest number wins).
        let mut array_rules: Vec<FirewallRuleEntry> = Vec::new();
        let mut placements = Vec::with_capacity(rules.len());
        let mut hash_5tuple_count = 0u32;
        let mut hash_port_count = 0u32;
        let mut hit_slots = Vec::with_capacity(rules.len());
        let mut fast_hits = 0u32;

        let routes = route_v4(rules, self.hash_5tuple.is_some(), self.port_table.is_some());
        for (rule, route) in rules.iter().zip(routes) {
            let (hit, fast_slot) = if matches!(route, Route::FiveTuple(_) | Route::Port(_)) {
                self.next_fast_hit(false, bank, &mut fast_hits)?
            } else {
                (FAST_HIT_NONE, None)
            };
            let val = FwHashValue {
                action: rule.action,
                set: 1,
                hit,
            };
            match route {
                Route::FiveTuple((src_ip, dst_ip, src_port, dst_port, protocol)) => {
                    if let Some(ref mut map) = self.hash_5tuple {
                        let key = FwHashKey5Tuple {
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            protocol,
                            bank: bank as u8,
                            _pad: [0; 2],
                        };
                        map.insert(&key, &val, 0)
                            .map_err(map_err("insert V4 five-tuple entry".into()))?;
                        step()?;
                        placements.push(RulePlacement::Hash5Tuple);
                        hit_slots.push(fast_slot);
                        hash_5tuple_count += 1;
                    }
                }
                Route::Port((dst_port, protocol)) => {
                    if let (Some(table), Some(index)) = (
                        self.port_table.as_ref(),
                        port_table_index(false, bank, protocol, dst_port),
                    ) {
                        table.set(index, val);
                        step()?;
                        placements.push(RulePlacement::HashPort);
                        hit_slots.push(fast_slot);
                        hash_port_count += 1;
                    }
                }
                Route::Covered => {
                    placements.push(RulePlacement::NotInstalled);
                    hit_slots.push(None);
                }
                Route::Array => {
                    // A rule the scan cannot hold would be dropped without a
                    // word while the set reports itself loaded; the reload is
                    // refused instead and the rules in force stay.
                    if array_rules.len() >= MAX_FIREWALL_RULES as usize {
                        return Err(DomainError::EngineError(format!(
                            "{} IPv4 rules need the scan, which holds {MAX_FIREWALL_RULES}; \
                             rules on one TCP or UDP port, or on an exact five-tuple, do not count",
                            routes_needing_scan(
                                rules,
                                self.hash_5tuple.is_some(),
                                self.port_table.is_some()
                            )
                        )));
                    }
                    let index = array_rules.len() as u32;
                    placements.push(RulePlacement::Array(index));
                    hit_slots.push(Some(rule_state_slot(false, bank_base(bank), index)));
                    array_rules.push(*rule);
                }
            }
        }

        let count = array_rules.len().min(MAX_FIREWALL_RULES as usize);
        let base = bank_base(bank);
        for (i, rule) in array_rules.iter().take(count).enumerate() {
            if let Some(hits) = self.hits.as_mut() {
                hits.zero(rule_state_slot(false, base, i as u32))?;
            }
            self.rules_v4
                .set(base + i as u32, rule, 0)
                .map_err(map_err(format!("set V4 rule[{i}]")))?;
            step()?;
        }
        self.rule_count_v4
            .set(0, &rule_generation(bank, count as u32), 0)
            .map_err(map_err("publish the V4 rules".into()))?;
        step()?;
        Ok((
            placements,
            count,
            (hash_5tuple_count, hash_port_count),
            hit_slots,
        ))
    }

    /// Load the IPv6 rules into the bank the datapath does not read, then
    /// publish that bank, as `load_v4_stepwise` does.
    pub(crate) fn load_v6_stepwise(
        &mut self,
        rules: &[FirewallRuleEntryV6],
        step: ReloadStep<'_>,
    ) -> Result<Vec<RulePlacement>, DomainError> {
        let current = self.bank_v6;
        let next = 1 - current;
        // The next bank's port slots may be filled from here on, so the port
        // table may not be skipped until the flip says which bank is read.
        feature_gates::publish(Feature::HashPort, false);
        self.drop_port_bank_v6(next);

        match self.write_v6_bank(rules, next, step) {
            Ok((placements, count, port_count, hit_slots)) => {
                self.bank_v6 = next;
                self.hit_slots_v6 = hit_slots;
                crate::ebpf::connection_limits::publish_live_banks(self.bank_v4, self.bank_v6);
                self.port_count_v6 = port_count;
                self.drop_port_bank_v6(current);
                self.publish_hash_gates();
                self.cached_v6_count = count + port_count as usize;
                self.v6_needs_ct = rules
                    .iter()
                    .any(|r| rule_reads_ct(r.match_flags, r.max_states));
                self.sync_ct_gate();
                info!(
                    bank = next,
                    array_count = count,
                    port_table = port_count,
                    "V6 firewall rules loaded"
                );
                Ok(placements)
            }
            Err(e) => {
                self.drop_port_bank_v6(next);
                self.publish_hash_gates();
                warn!(error = %e, bank = current, "V6 reload abandoned, the previous rules stay enforced");
                Err(e)
            }
        }
    }

    /// Write `rules` into `bank` of the IPv6 set, port table and array, and
    /// flip the generation word to it as the last write. Returns the
    /// placements, the array count, the port table count and the hit slot of
    /// each entry.
    #[allow(clippy::cast_possible_truncation)] // count ≤ MAX_FIREWALL_RULES, bank ≤ 1
    fn write_v6_bank(
        &mut self,
        rules: &[FirewallRuleEntryV6],
        bank: u32,
        step: ReloadStep<'_>,
    ) -> Result<WrittenBankV6, DomainError> {
        let routes = route_v6(rules, self.port_table.is_some());
        // A rule the scan cannot hold would be dropped without a word while
        // the set reports itself loaded; the reload is refused instead and
        // the rules in force stay.
        let scanned = routes.iter().filter(|r| matches!(r, Route::Array)).count();
        if scanned > MAX_FIREWALL_RULES as usize {
            return Err(DomainError::EngineError(format!(
                "{scanned} IPv6 rules need the scan, which holds {MAX_FIREWALL_RULES}; \
                 rules on one TCP or UDP port do not count"
            )));
        }

        let base = bank_base(bank);
        let mut placements = Vec::with_capacity(rules.len());
        let mut hit_slots = Vec::with_capacity(rules.len());
        let mut port_count = 0u32;
        let mut fast_hits = 0u32;
        let mut count = 0u32;
        for (rule, route) in rules.iter().zip(routes) {
            match route {
                Route::Port((dst_port, protocol)) => {
                    // Routed here only with the table present and the
                    // protocol one it holds.
                    let Some(index) = port_table_index(true, bank, protocol, dst_port) else {
                        placements.push(RulePlacement::NotInstalled);
                        hit_slots.push(None);
                        continue;
                    };
                    let (hit, slot) = self.next_fast_hit(true, bank, &mut fast_hits)?;
                    if let Some(table) = self.port_table.as_ref() {
                        table.set(
                            index,
                            FwHashValue {
                                action: rule.action,
                                set: 1,
                                hit,
                            },
                        );
                    }
                    step()?;
                    placements.push(RulePlacement::HashPort);
                    hit_slots.push(slot);
                    port_count += 1;
                }
                Route::Array => {
                    if let Some(hits) = self.hits.as_mut() {
                        hits.zero(rule_state_slot(true, base, count))?;
                    }
                    self.rules_v6
                        .set(base + count, rule, 0)
                        .map_err(map_err(format!("set V6 rule[{count}]")))?;
                    step()?;
                    placements.push(RulePlacement::Array(count));
                    hit_slots.push(Some(rule_state_slot(true, base, count)));
                    count += 1;
                }
                Route::Covered | Route::FiveTuple(_) => {
                    placements.push(RulePlacement::NotInstalled);
                    hit_slots.push(None);
                }
            }
        }
        self.rule_count_v6
            .set(0, &rule_generation(bank, count), 0)
            .map_err(map_err("publish the V6 rules".into()))?;
        step()?;
        Ok((placements, count as usize, port_count, hit_slots))
    }
}

impl FirewallArrayMapPort for FirewallMapManager {
    fn load_v4_rules(
        &mut self,
        rules: &[FirewallRuleEntry],
    ) -> Result<Vec<RulePlacement>, DomainError> {
        self.load_v4_stepwise(rules, &mut || Ok(()))
    }

    fn load_v6_rules(
        &mut self,
        rules: &[FirewallRuleEntryV6],
    ) -> Result<Vec<RulePlacement>, DomainError> {
        self.load_v6_stepwise(rules, &mut || Ok(()))
    }

    fn set_default_policy(&mut self, policy: u8) -> Result<(), DomainError> {
        self.default_policy
            .set(0, &policy, 0)
            .map_err(|e| DomainError::EngineError(format!("set default policy failed: {e}")))?;
        self.policy_needs_ct = policy != ACTION_PASS;
        self.sync_ct_gate();
        info!(policy, "firewall default policy set");
        Ok(())
    }

    fn rule_count(&self) -> Result<usize, DomainError> {
        Ok(self.cached_v4_count + self.cached_v6_count)
    }

    fn load_shadow_rules(
        &mut self,
        v4: &[FirewallRuleEntry],
        v6: &[FirewallRuleEntryV6],
    ) -> Result<bool, DomainError> {
        let limit = MAX_SHADOW_RULES as usize;
        if v4.len() > limit || v6.len() > limit {
            return Err(DomainError::InvalidRule(format!(
                "too many shadow rules: {} IPv4 and {} IPv6, the datapath holds {limit} of each",
                v4.len(),
                v6.len()
            )));
        }
        let Some(shadow) = self.shadow.as_mut() else {
            if v4.is_empty() && v6.is_empty() {
                return Ok(false);
            }
            return Err(DomainError::EngineError(
                "shadow rules: the loaded firewall program carries no shadow maps".to_string(),
            ));
        };
        let needs_ct = v4
            .iter()
            .any(|r| rule_reads_ct(r.match_flags, r.max_states))
            || v6
                .iter()
                .any(|r| rule_reads_ct(r.match_flags, r.max_states));
        if shadow.loaded_v4 == v4 && shadow.loaded_v6 == v6 {
            // The first load of an empty set matches the empty set the maps
            // start with, and still has to close this half of the gate.
            if shadow.needs_ct != needs_ct {
                shadow.needs_ct = needs_ct;
                self.sync_ct_gate();
            }
            return Ok(false);
        }
        shadow.load(v4, v6)?;
        shadow.needs_ct = needs_ct;
        self.sync_ct_gate();
        info!(v4 = v4.len(), v6 = v6.len(), "firewall shadow rules loaded");
        Ok(true)
    }

    fn read_rule_hits(&self) -> Result<RuleHitCounts, DomainError> {
        let Some(hits) = self.hits.as_ref() else {
            return Ok(RuleHitCounts::default());
        };
        Ok(RuleHitCounts {
            v4: hits.read_all(&self.hit_slots_v4)?,
            v6: hits.read_all(&self.hit_slots_v6)?,
        })
    }

    fn read_shadow(&self) -> Result<ShadowCounts, DomainError> {
        match self.shadow.as_ref() {
            Some(shadow) => shadow.read(),
            None => Ok(ShadowCounts::default()),
        }
    }

    fn set_source_limits(&mut self, enforced: bool) {
        FirewallMapManager::set_source_limits(self, enforced);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exact 5-tuple rule, the shape the fast path exists for.
    fn fast_path_candidate() -> FirewallRuleEntry {
        FirewallRuleEntry {
            src_ip: 0x0A00_0001,
            src_mask: 0xFFFF_FFFF,
            dst_ip: 0x0A00_0002,
            dst_mask: 0xFFFF_FFFF,
            src_port_start: 1024,
            src_port_end: 1024,
            dst_port_start: 443,
            dst_port_end: 443,
            protocol: 6,
            match_flags: MATCH_SRC_IP
                | MATCH_DST_IP
                | MATCH_SRC_PORT
                | MATCH_DST_PORT
                | MATCH_PROTO,
            vlan_id: VLAN_ANY,
            action: 0,
            ct_state_mask: 0,
            src_set_id: 0,
            dst_set_id: 0,
            tcp_flags_match: 0,
            tcp_flags_mask: 0,
            icmp_type: 0,
            icmp_code: 0,
            match_flags2: 0,
            dscp_match: 0,
            max_states: 0,
            src_mac: [0; 6],
            dst_mac: [0; 6],
            dscp_mark: DSCP_MARK_NONE,
            _reserved: [0; 3],
            group_mask: 0,
            tenant_id: 0,
        }
    }

    #[test]
    fn a_global_exact_tuple_rule_stays_on_the_fast_path() {
        assert!(!has_extended_match(&fast_path_candidate()));
    }

    #[test]
    fn a_tenant_scoped_rule_is_demoted_to_the_array_scan() {
        let mut rule = fast_path_candidate();
        rule.tenant_id = 3;
        // The hash key holds no tenant, so a cached verdict here would reach
        // every tenant using the same tuple.
        assert!(has_extended_match(&rule));
    }

    #[test]
    fn an_interface_scoped_rule_is_demoted_the_same_way() {
        let mut rule = fast_path_candidate();
        rule.group_mask = 0b10;
        assert!(has_extended_match(&rule));
    }

    #[test]
    fn a_plain_rule_lets_the_conntrack_gate_close() {
        assert!(!rule_reads_ct(MATCH_DST_PORT | MATCH_PROTO, 0));
    }

    #[test]
    fn a_ct_state_match_holds_the_conntrack_gate_open() {
        assert!(rule_reads_ct(MATCH_DST_PORT | MATCH_CT_STATE, 0));
    }

    #[test]
    fn a_state_ceiling_holds_the_conntrack_gate_open_on_its_own() {
        // The ceiling is enforced only on a flow the datapath believes is new,
        // so it reads conntrack even with no ct_state criterion on the rule.
        assert!(rule_reads_ct(MATCH_DST_PORT, 32));
    }

    #[test]
    fn a_rule_carrying_a_state_ceiling_is_demoted_too() {
        let mut rule = fast_path_candidate();
        rule.max_states = 128;
        // The ceiling is counted per rule index, and the fast path has none to
        // count against, so serving the verdict from there drops the ceiling.
        assert!(has_extended_match(&rule));
    }

    #[test]
    fn a_rule_carrying_a_dscp_mark_is_demoted_too() {
        let mut rule = fast_path_candidate();
        rule.dscp_mark = 46;
        // The mark is read off the matched rule index, which a fast-path hit
        // does not have, so the traffic would pass unmarked.
        assert!(has_extended_match(&rule));
    }

    /// A rule on the protocol and destination port alone, the shape the port
    /// map exists for.
    fn port_rule(dst_port: u16, action: u8) -> FirewallRuleEntry {
        FirewallRuleEntry {
            src_ip: 0,
            src_mask: 0,
            dst_ip: 0,
            dst_mask: 0,
            src_port_start: 0,
            src_port_end: 0,
            dst_port_start: dst_port,
            dst_port_end: dst_port,
            match_flags: MATCH_DST_PORT | MATCH_PROTO,
            action,
            ..fast_path_candidate()
        }
    }

    #[test]
    fn a_later_rule_on_a_port_already_taken_does_not_overwrite_it() {
        // An allow at a better priority and a deny on the same port later on,
        // the shape a tier ordered before another one compiles to.
        let routes = route_v4(&[port_rule(9997, 1), port_rule(9997, 2)], true, true);
        assert_eq!(routes, vec![Route::Port((9997, 6)), Route::Covered]);
    }

    #[test]
    fn a_later_exact_tuple_already_taken_is_covered_the_same_way() {
        let rule = fast_path_candidate();
        let routes = route_v4(&[rule, rule], true, true);
        assert!(matches!(routes[0], Route::FiveTuple(_)));
        assert_eq!(routes[1], Route::Covered);
    }

    #[test]
    fn a_fast_path_rule_after_an_array_rule_is_demoted() {
        let mut ranged = port_rule(80, 1);
        ranged.dst_port_end = 90;
        let routes = route_v4(&[ranged, port_rule(85, 2)], true, true);
        assert_eq!(routes, vec![Route::Array, Route::Array]);
    }

    #[test]
    fn a_port_rule_naming_any_ipv4_address_stays_on_the_port_map() {
        // The shape of an anti-lockout rule: every default configuration
        // starts with one, and the isolation that follows keeps its 5-tuple.
        let mut any = port_rule(22, 1);
        any.match_flags |= MATCH_DST_IP;
        any.dst_ip = 0;
        any.dst_mask = 0;
        let routes = route_v4(&[any, fast_path_candidate()], true, true);
        assert_eq!(routes[0], Route::Port((22, 6)));
        assert!(matches!(routes[1], Route::FiveTuple(_)));
    }

    #[test]
    fn a_five_tuple_rule_below_a_port_rule_on_its_port_is_covered() {
        let mut tuple = fast_path_candidate();
        tuple.dst_port_start = 22;
        tuple.dst_port_end = 22;
        let routes = route_v4(&[port_rule(22, 1), tuple], true, true);
        assert_eq!(routes, vec![Route::Port((22, 6)), Route::Covered]);
        let routes = route_v4(&[tuple, port_rule(22, 1)], true, true);
        assert!(matches!(routes[0], Route::FiveTuple(_)));
        assert_eq!(routes[1], Route::Port((22, 6)));
    }

    #[test]
    fn without_the_port_map_a_port_rule_goes_to_the_array() {
        assert_eq!(
            route_v4(&[port_rule(53, 1)], true, false),
            vec![Route::Array]
        );
    }

    #[test]
    fn a_port_rule_on_a_protocol_the_table_has_no_slot_for_is_scanned() {
        let mut sctp = port_rule(5060, 1);
        sctp.protocol = 132;
        let mut udp = port_rule(5060, 1);
        udp.protocol = 17;
        assert_eq!(
            route_v4(&[udp, sctp], true, true),
            vec![Route::Port((5060, 17)), Route::Array]
        );
    }

    #[test]
    fn every_port_rule_counts_nothing_against_the_scan() {
        let rules: Vec<_> = (1..=10_000).map(|p| port_rule(p, 2)).collect();
        assert_eq!(routes_needing_scan(&rules, true, true), 0);
    }

    fn port_rule_v6(dst_port: u16, action: u8) -> FirewallRuleEntryV6 {
        FirewallRuleEntryV6 {
            src_addr: [0; 4],
            src_mask: [0; 4],
            dst_addr: [0; 4],
            dst_mask: [0; 4],
            src_port_start: 0,
            src_port_end: 0,
            dst_port_start: dst_port,
            dst_port_end: dst_port,
            protocol: 17,
            match_flags: MATCH_DST_PORT | MATCH_PROTO,
            vlan_id: VLAN_ANY,
            action,
            ct_state_mask: 0,
            src_set_id: 0,
            dst_set_id: 0,
            tcp_flags_match: 0,
            tcp_flags_mask: 0,
            icmp_type: 0,
            icmp_code: 0,
            match_flags2: 0,
            dscp_match: 0,
            max_states: 0,
            src_mac: [0; 6],
            dst_mac: [0; 6],
            dscp_mark: DSCP_MARK_NONE,
            _reserved: [0; 3],
            group_mask: 0,
            tenant_id: 0,
        }
    }

    #[test]
    fn an_ipv6_port_rule_goes_to_the_table_until_a_rule_is_scanned() {
        let mut ranged = port_rule_v6(1000, 1);
        ranged.dst_port_end = 2000;
        let mut scoped = port_rule_v6(53, 1);
        scoped.tenant_id = 7;
        assert_eq!(
            route_v6(
                &[
                    port_rule_v6(53, 2),
                    port_rule_v6(53, 1),
                    ranged,
                    port_rule_v6(80, 1)
                ],
                true
            ),
            vec![
                Route::Port((53, 17)),
                Route::Covered,
                Route::Array,
                Route::Array
            ]
        );
        assert_eq!(route_v6(&[scoped], true), vec![Route::Array]);
        assert_eq!(route_v6(&[port_rule_v6(53, 1)], false), vec![Route::Array]);
    }

    #[test]
    fn an_ipv6_rule_naming_an_address_is_scanned() {
        let mut named = port_rule_v6(443, 1);
        named.dst_addr = [0x2001_0db8, 0, 0, 1];
        named.dst_mask = [u32::MAX; 4];
        named.match_flags |= MATCH_DST_IP;
        let mut anywhere = named;
        anywhere.dst_addr = [0; 4];
        anywhere.dst_mask = [0; 4];
        assert_eq!(
            route_v6(&[anywhere, named], true),
            vec![Route::Port((443, 17)), Route::Array]
        );
    }

    #[test]
    fn ten_thousand_ipv6_port_rules_leave_the_scan_empty() {
        let rules: Vec<_> = (1..=10_000).map(|p| port_rule_v6(p, 2)).collect();
        assert!(
            route_v6(&rules, true)
                .iter()
                .all(|r| matches!(r, Route::Port(_)))
        );
    }

    /// The in-kernel half: the firewall object loaded for real, and a packet
    /// a rule denies pushed through it after every single map write of a
    /// reload. Needs the built objects and the privilege to load them; without
    /// either it says so and returns, as the program harness does, except
    /// where `EBPFSENTINEL_EBPF_DIR` names the objects: a job that set it
    /// promised them, and their absence there is a broken build step.
    mod in_kernel {
        use super::*;
        use crate::ebpf::loader::EbpfLoader;
        use crate::ebpf::prog_test_run::{self, XDP_DROP};
        use ebpf_common::firewall::ACTION_DROP;
        use std::os::fd::{AsFd, OwnedFd};
        use std::path::PathBuf;

        fn object() -> Option<Vec<u8>> {
            let dir = std::env::var("EBPFSENTINEL_EBPF_DIR").map_or_else(
                |_| {
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("../../target/bpfel-unknown-none/release")
                },
                PathBuf::from,
            );
            let bytes = std::fs::read(dir.join("xdp-firewall")).ok();
            if bytes.is_none() {
                assert!(
                    std::env::var_os("EBPFSENTINEL_EBPF_DIR").is_none(),
                    "EBPFSENTINEL_EBPF_DIR names {}, which holds no xdp-firewall object",
                    dir.display()
                );
                eprintln!("skipped: no xdp-firewall object in {}", dir.display());
            }
            bytes
        }

        /// The firewall loaded, its maps handed to a manager, its entry
        /// program's descriptor, and a pass-by-default policy, so a drop can
        /// only come from a rule.
        fn firewall() -> Option<(EbpfLoader, FirewallMapManager, OwnedFd)> {
            let bytes = object()?;
            let mut loaded = match EbpfLoader::load_unpinned(&bytes) {
                Ok(loaded) => loaded,
                Err(e) => {
                    eprintln!("skipped: cannot load eBPF objects here: {e}");
                    return None;
                }
            };
            let mut manager = FirewallMapManager::new(loaded.ebpf_mut()).expect("firewall maps");
            manager
                .set_default_policy(ACTION_PASS)
                .expect("default policy");
            let fd = loaded
                .program_fd_owned("xdp_firewall")
                .expect("xdp_firewall entry program");
            Some((loaded, manager, fd))
        }

        /// 10.0.0.1:1024 to 10.0.0.2:80, or `fd00::1` to `fd00::2`.
        fn syn(v6: bool) -> Vec<u8> {
            let mut pkt = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02];
            if v6 {
                pkt.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0x00, 0x14, 0x06, 0x40]);
                pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            } else {
                pkt.extend_from_slice(&[0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x01]);
                pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x06, 0x00, 0x00]);
                pkt.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            }
            pkt.extend_from_slice(&[0x04, 0x00, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0]);
            pkt.extend_from_slice(&[0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
            pkt
        }

        /// Whether the program drops `packet`, or `None` where the kernel
        /// will not run it here.
        fn drops(fd: &OwnedFd, packet: &[u8]) -> Option<bool> {
            match prog_test_run::run(fd.as_fd(), packet, 1) {
                Ok(outcome) => Some(outcome.retval == XDP_DROP),
                Err(e) if e.is_unavailable() => {
                    eprintln!("skipped: {e}");
                    None
                }
                Err(e) => panic!("xdp_firewall could not be run: {e}"),
            }
        }

        /// A TCP rule on a destination port range, with `action`.
        fn ports(start: u16, end: u16, action: u8) -> FirewallRuleEntry {
            let mut rule = port_rule(start, action);
            rule.dst_port_end = end;
            rule
        }

        fn ports_v6(start: u16, end: u16, action: u8) -> FirewallRuleEntryV6 {
            FirewallRuleEntryV6 {
                src_addr: [0; 4],
                src_mask: [0; 4],
                dst_addr: [0; 4],
                dst_mask: [0; 4],
                src_port_start: 0,
                src_port_end: 0,
                dst_port_start: start,
                dst_port_end: end,
                protocol: 6,
                match_flags: MATCH_DST_PORT | MATCH_PROTO,
                vlan_id: VLAN_ANY,
                action,
                ct_state_mask: 0,
                src_set_id: 0,
                dst_set_id: 0,
                tcp_flags_match: 0,
                tcp_flags_mask: 0,
                icmp_type: 0,
                icmp_code: 0,
                match_flags2: 0,
                dscp_match: 0,
                max_states: 0,
                src_mac: [0; 6],
                dst_mac: [0; 6],
                dscp_mark: DSCP_MARK_NONE,
                _reserved: [0; 3],
                group_mask: 0,
                tenant_id: 0,
            }
        }

        #[test]
        fn the_conntrack_gate_closes_once_nothing_loaded_reads_the_state() {
            let Some((_loaded, mut manager, _fd)) = firewall() else {
                return;
            };
            let gate = |m: &FirewallMapManager| {
                m.ct_gate
                    .as_ref()
                    .and_then(|g| g.get(&0, 0).ok())
                    .expect("gate")
            };
            manager
                .load_v4_rules(&[port_rule(80, ACTION_DROP)])
                .expect("v4");
            manager.load_v6_rules(&[]).expect("v6");
            manager.set_default_policy(ACTION_PASS).expect("policy");
            assert_eq!(gate(&manager), 1, "no shadow set loaded yet");
            // The empty shadow set equals the one the maps start with.
            assert!(!manager.load_shadow_rules(&[], &[]).expect("shadow"));
            assert_eq!(gate(&manager), 0);
            manager.set_default_policy(ACTION_DROP).expect("policy");
            assert_eq!(gate(&manager), 1);
        }

        #[test]
        fn a_packet_counts_against_the_rule_that_decided_it_and_a_reload_starts_over() {
            let Some((_loaded, mut manager, fd)) = firewall() else {
                return;
            };
            // Port 80 on the port fast path, port 8080 in the array behind a
            // ranged rule, and one rule that sees nothing.
            let rules = [
                port_rule(80, ACTION_DROP),
                ports(8000, 8100, ACTION_DROP),
                port_rule(443, ACTION_PASS),
            ];
            manager.load_v4_rules(&rules).expect("load");
            let Some(true) = drops(&fd, &syn(false)) else {
                return;
            };
            let hits = manager.read_rule_hits().expect("hits");
            assert_eq!(hits.v4.len(), 3);
            assert_eq!(hits.v4[0].map(|h| h.packets), Some(1), "{hits:?}");
            assert!(hits.v4[0].is_some_and(|h| h.last_ns > 0));
            assert_eq!(hits.v4[2].map(|h| h.packets), Some(0));

            manager.load_v4_rules(&rules).expect("reload");
            manager
                .load_v4_rules(&rules)
                .expect("back to the first bank");
            let hits = manager.read_rule_hits().expect("hits");
            assert_eq!(
                hits.v4[0].map(|h| h.packets),
                Some(0),
                "a reused slot starts at zero"
            );
        }

        #[test]
        fn a_denied_packet_stays_denied_through_every_step_of_a_reload() {
            let Some((_loaded, mut manager, fd)) = firewall() else {
                return;
            };
            let packet = syn(false);
            // The deny on port 80 sits on the port fast path in one set and
            // in the array behind a ranged allow in the other, so a reload
            // between them moves it from one map to another. Before the
            // banks, both directions opened port 80 for a moment: the fast
            // path was flushed before the array was written, and the array
            // was read with its count at zero while it was rewritten.
            let on_fast_path = [port_rule(80, ACTION_DROP), ports(8000, 8100, ACTION_DROP)];
            let in_array = [
                ports(20, 23, ACTION_PASS),
                port_rule(80, ACTION_DROP),
                ports(1, 65535, ACTION_PASS),
            ];
            manager.load_v4_rules(&on_fast_path).expect("first load");
            let Some(dropped) = drops(&fd, &packet) else {
                return;
            };
            assert!(dropped, "the first set must deny port 80");

            for (name, rules) in [
                ("into the array", &in_array[..]),
                ("onto the fast path", &on_fast_path[..]),
                ("into the array again", &in_array[..]),
            ] {
                let mut steps = 0usize;
                manager
                    .load_v4_stepwise(rules, &mut || {
                        steps += 1;
                        assert_eq!(
                            drops(&fd, &packet),
                            Some(true),
                            "port 80 opened at write {steps} of the reload {name}"
                        );
                        Ok(())
                    })
                    .expect("reload");
                assert!(steps > 1, "the reload {name} wrote nothing");
                assert_eq!(drops(&fd, &packet), Some(true), "after the reload {name}");
            }
        }

        #[test]
        fn a_reload_refused_part_way_leaves_the_previous_rules_enforced() {
            let Some((_loaded, mut manager, fd)) = firewall() else {
                return;
            };
            let packet = syn(false);
            manager
                .load_v4_rules(&[ports(70, 90, ACTION_DROP)])
                .expect("first load");
            let Some(true) = drops(&fd, &packet) else {
                return;
            };
            // The new set would let port 80 through; the second write is
            // refused, so it must never take effect.
            let allow = [ports(1, 65535, ACTION_PASS), ports(70, 90, ACTION_DROP)];
            let mut steps = 0usize;
            let refused = manager.load_v4_stepwise(&allow, &mut || {
                steps += 1;
                if steps == 2 {
                    return Err(DomainError::EngineError("refused".into()));
                }
                Ok(())
            });
            assert!(refused.is_err(), "a refused write is the reload's error");
            assert_eq!(drops(&fd, &packet), Some(true), "the previous deny holds");
            // The bank left half written is rewritten whole by the next load.
            manager
                .load_v4_rules(&allow)
                .expect("reload after a refusal");
            assert_eq!(drops(&fd, &packet), Some(false), "the new set took effect");
        }

        #[test]
        fn an_ipv6_reload_keeps_the_deny_through_every_step() {
            let Some((_loaded, mut manager, fd)) = firewall() else {
                return;
            };
            let packet = syn(true);
            manager
                .load_v6_rules(&[ports_v6(80, 80, ACTION_DROP)])
                .expect("first load");
            let Some(true) = drops(&fd, &packet) else {
                return;
            };
            let shifted = [
                ports_v6(20, 23, ACTION_PASS),
                ports_v6(80, 80, ACTION_DROP),
                ports_v6(1, 65535, ACTION_PASS),
            ];
            let mut steps = 0usize;
            manager
                .load_v6_stepwise(&shifted, &mut || {
                    steps += 1;
                    assert_eq!(
                        drops(&fd, &packet),
                        Some(true),
                        "port 80 opened at write {steps} of the IPv6 reload"
                    );
                    Ok(())
                })
                .expect("reload");
            assert_eq!(drops(&fd, &packet), Some(true));
        }
    }
}
