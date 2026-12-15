//! Load-time sizing of the kernel tables whose capacity is a configuration
//! choice rather than a property of the program.
//!
//! Every eBPF object declares its maps with a `max_entries` baked in at
//! compile time. For a rule array that is the right place: the number is the
//! ceiling the userspace side writes up to. For a table the kernel fills on
//! its own - IOCs loaded from feeds, rate-limit buckets, per-source `DDoS`
//! counters, the `DDoS` connection table - it is a sizing decision, and locked
//! memory is paid for every slot whether or not it is ever used: a million
//! IOC slots on an agent with no feed cost 168 MB, and a per-CPU table costs
//! its slots once per possible CPU, so a figure that fits a 4-vCPU test VM is
//! sixteen times larger on a 64-core node, and a guest whose hypervisor
//! reserves CPUs for hotplug pays for those as well.
//!
//! This module turns the relevant configuration fields into one plan, `map
//! name -> max_entries`, installed once per process before the first object
//! is loaded and read by the loader at every `BPF_MAP_CREATE`. Only the map
//! types the plan names and [`is_resizable`] admits are touched; arrays,
//! per-CPU arrays, program arrays and ring buffers keep what the object says.
//!
//! A pinned map keeps the size it was created with, which is why the plan is
//! applied at agent start, after the previous generation's pins are cleared,
//! and why a size changed by a hot reload is reported rather than applied.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use aya_obj::generated::bpf_map_type;
use ebpf_common::conntrack::{CT_LIMIT_HOLD_MAX, CT_SRC_COUNTER_MAX};
use ebpf_common::nat::{
    MAX_HAIRPIN_CT, MAX_NAT_REVERSE_ENTRIES, NAT_DECISION_ENTRIES, NAT_DECISION_MIN_RULES,
};
use ebpf_common::netpol::NETPOL_MAX_REPLIES;
use ebpf_common::qos::MAX_QOS_FLOW_STATES;
use infrastructure::config::{AgentConfig, NetworkPolicyMode};

/// The maps the plan sizes, with the configuration field each one follows.
///
/// Names are the ELF map names, which is what the loader sees and what
/// `bpftool map show` prints. A name absent from the object it is expected
/// in is not an error: the plan is a lookup the loader consults, not a
/// contract the object must honour.
pub const SIZED_MAPS: &[(&str, &str)] = &[
    ("THREATINTEL_IOCS_A", "threatintel.max_entries"),
    ("THREATINTEL_IOCS_B", "threatintel.max_entries"),
    ("THREATINTEL_IOCS_V6_A", "threatintel.max_entries"),
    ("THREATINTEL_IOCS_V6_B", "threatintel.max_entries"),
    ("THREATINTEL_NETS_A", "threatintel.max_entries"),
    ("THREATINTEL_NETS_B", "threatintel.max_entries"),
    ("THREATINTEL_NETS_V6_A", "threatintel.max_entries"),
    ("THREATINTEL_NETS_V6_B", "threatintel.max_entries"),
    ("RL_BUCKETS", "ratelimit.max_buckets"),
    ("SYN_RATE_TRACKER", "ddos.max_tracked_sources"),
    ("ICMP_RATE_BUCKETS", "ddos.max_tracked_sources"),
    ("AMP_RATE_BUCKETS", "ddos.max_tracked_sources"),
    ("HALF_OPEN_COUNTERS", "ddos.max_tracked_sources"),
    ("FLOOD_COUNTERS", "ddos.max_tracked_sources"),
    ("CONN_TABLE", "ddos.connection_tracking.max_entries"),
    ("CT_SRC_COUNTERS", "conntrack.max_src_states"),
    ("CT_LIMIT_HOLDS", "firewall.rules[].max_states"),
    ("NAT_HAIRPIN_CT", "nat.hairpin.enabled"),
    ("NAT_DNAT_REVERSE", "nat.enabled"),
    ("NAT_DNAT_REVERSE_V6", "nat.enabled"),
    ("NAT_SNAT_REVERSE", "nat.enabled"),
    ("NAT_SNAT_REVERSE_V6", "nat.enabled"),
    ("NAT_SNAT_DECISIONS", "nat.snat_rules"),
    ("NAT_SNAT_DECISIONS_V6", "nat.snat_rules"),
    ("NAT_DNAT_DECISIONS", "nat.dnat_rules"),
    ("NAT_DNAT_DECISIONS_V6", "nat.dnat_rules"),
    (
        "REJECT_RATELIMIT",
        "firewall.rules[].action, l7.rules[].action",
    ),
    ("SOCKET_IDENTITY", "attribution.max_sockets"),
    ("SOCKET_FLOW", "attribution.max_sockets"),
    ("LB_MAGLEV", "loadbalancer.max_maglev_services"),
    ("LB_BACKENDS", "loadbalancer.max_backends"),
    ("LB_BACKEND_MAC", "loadbalancer.max_backends"),
    ("LB_BACKEND_CONNS", "loadbalancer.max_backends"),
    ("LB_FLOWS", "loadbalancer.max_flows"),
    ("LB_REVERSE", "loadbalancer.max_flows"),
    ("NETPOL_REPLIES", "container.kubernetes.network_policy.mode"),
    ("QOS_FLOW_STATE", "qos.pipes[].delay"),
];

/// What a table belonging to a feature the configuration switches off is
/// created with.
///
/// It is not zero, because a map is created before a reload can turn the
/// feature on and a table of no entries would refuse every insert until the
/// next start. It is small enough that the buckets a live feature does use
/// stay in cache: the three tables below are 14 MB between them at their full
/// size on a four-CPU node, locked whether or not anything can ever be
/// written into them.
pub const IDLE_TABLE_ENTRIES: u32 = 1_024;

/// The reject program's throttle table at full size, which is what its own
/// declaration carries. It is declared here rather than imported because the
/// program is built for another target and shares no crate with this one.
pub const REJECT_RATELIMIT_ENTRIES: u32 = 65_536;

/// Most entries the kernel creates a hash table with. Its bucket count is
/// `max_entries` rounded up to a power of two and the bucket array must stay
/// under 4 GiB at 16 bytes a bucket, so 2^27 is the last capacity it accepts.
pub const KERNEL_MAX_TABLE_ENTRIES: u32 = 1 << 27;

/// A capacity the kernel accepts: never zero, which `BPF_MAP_CREATE`
/// refuses, and never above [`KERNEL_MAX_TABLE_ENTRIES`].
#[must_use]
pub fn kernel_capacity(n: u32) -> u32 {
    n.clamp(1, KERNEL_MAX_TABLE_ENTRIES)
}

/// The capacity every sized map is created with, derived from one
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSizing {
    entries: BTreeMap<&'static str, u32>,
}

impl MapSizing {
    /// Derive the plan from the configuration.
    #[must_use]
    pub fn from_config(config: &AgentConfig) -> Self {
        let threatintel = config.threatintel.capacity();
        let buckets = config.ratelimit.max_buckets;
        // Each DDoS guard is the only writer of its tables, and the
        // datapath reads them only behind the guard's own switch, which the
        // agent writes off unless both `ddos.enabled` and the guard are on.
        // The tables are per-CPU LRUs the kernel allocates whole, so a guard
        // left off would otherwise lock every slot on every CPU for nothing.
        let ddos = &config.ddos;
        let guarded = |guard: bool, n: u32| {
            if ddos.enabled && guard {
                n
            } else {
                IDLE_TABLE_ENTRIES
            }
        };
        let sources = ddos.max_tracked_sources;
        let tracking = ddos.connection_tracking.enabled;
        let conn_table = guarded(tracking, ddos.connection_tracking.capacity());
        // The per-source state counters are written inside one branch of the
        // firewall's connection-limit check, which is entered only when one of
        // these two limits is set. Both default to zero, so the table is full
        // size on every deployment that never asked for a per-source limit.
        let src_counters =
            if config.conntrack.max_src_states > 0 || config.conntrack.max_src_conn_rate > 0 {
                CT_SRC_COUNTER_MAX
            } else {
                IDLE_TABLE_ENTRIES
            };
        // One hold per flow a connection ceiling admitted, written only when a
        // per-source limit or a per-rule ceiling exists. The table is an LRU,
        // allocated whole, so a deployment with no ceiling pays for no slots;
        // a ceiling added through the API applies to a table this plan sized,
        // as every other sized map does, until the next start.
        let limit_holds =
            if src_counters == CT_SRC_COUNTER_MAX || config.firewall.caps_connections() {
                CT_LIMIT_HOLD_MAX
            } else {
                IDLE_TABLE_ENTRIES
            };
        // Hairpin NAT is the only writer of the reflection table, and the
        // program gates on the same flag before it reads a header.
        let hairpin = if config.nat.hairpin.enabled {
            MAX_HAIRPIN_CT
        } else {
            IDLE_TABLE_ENTRIES
        };
        // The reverse tables hold one entry per translated flow, and nothing
        // is translated while NAT is off.
        let nat_reverse = if config.nat.enabled {
            MAX_NAT_REVERSE_ENTRIES
        } else {
            IDLE_TABLE_ENTRIES
        };
        // A translation program records its rule decisions only once its
        // rule set is long enough for the lookup to cost less than the walk.
        let decisions = |rules: usize| {
            if config.nat.enabled && rules >= NAT_DECISION_MIN_RULES as usize {
                NAT_DECISION_ENTRIES
            } else {
                IDLE_TABLE_ENTRIES
            }
        };
        let snat_decisions = decisions(config.nat.snat_rules.len());
        let dnat_decisions = decisions(config.nat.dnat_rules.len());
        // The reject throttle is reached only through a rule that forges a
        // refusal: a firewall reject, or an L7 deny answered with a RST pair
        // before the server. A rule added through the API after the agent
        // started lands in the table this plan created, which is the same
        // rule every sized map already follows: a capacity applies at the
        // next start.
        let reject = if config.firewall.forges_a_refusal() || config.l7.may_refuse_before_server() {
            REJECT_RATELIMIT_ENTRIES
        } else {
            IDLE_TABLE_ENTRIES
        };
        // The socket table is filled by the cgroup hooks and by nothing else,
        // so a configuration that does not attach them pays for no slots.
        let sockets = if config.attribution.enabled {
            config.attribution.max_sockets
        } else {
            IDLE_TABLE_ENTRIES
        };
        // The datagram replies an ingress-isolated pod is owed are written by
        // the network policy hooks alone. The table is an LRU, which the
        // kernel cannot create without allocating every slot, so a node that
        // enforces no policy would otherwise lock all of them for nothing.
        let netpol_replies =
            if config.container.kubernetes.network_policy.mode == NetworkPolicyMode::Off {
                IDLE_TABLE_ENTRIES
            } else {
                NETPOL_MAX_REPLIES
            };
        let qos_flows = qos_flow_states(config);
        let maglev = config.loadbalancer.maglev_capacity();
        let lb_backends = config.loadbalancer.backend_capacity();
        let lb_flows = config.loadbalancer.flow_capacity();
        let entries = SIZED_MAPS
            .iter()
            .map(|(name, field)| {
                let n = match *field {
                    "threatintel.max_entries" => threatintel,
                    "ratelimit.max_buckets" => buckets,
                    "ddos.max_tracked_sources" => match *name {
                        "SYN_RATE_TRACKER" => guarded(ddos.syn_protection.enabled, sources),
                        "ICMP_RATE_BUCKETS" => guarded(ddos.icmp_protection.enabled, sources),
                        "AMP_RATE_BUCKETS" => {
                            guarded(ddos.amplification_protection.enabled, sources)
                        }
                        // The half-open counts and the flood counters are
                        // written by the connection tracking guard.
                        _ => guarded(tracking, sources),
                    },
                    "ddos.connection_tracking.max_entries" => conn_table,
                    "conntrack.max_src_states" => src_counters,
                    "firewall.rules[].max_states" => limit_holds,
                    "nat.hairpin.enabled" => hairpin,
                    "nat.enabled" => nat_reverse,
                    "nat.snat_rules" => snat_decisions,
                    "nat.dnat_rules" => dnat_decisions,
                    "firewall.rules[].action, l7.rules[].action" => reject,
                    "attribution.max_sockets" => sockets,
                    "loadbalancer.max_maglev_services" => maglev,
                    "loadbalancer.max_backends" => lb_backends,
                    "loadbalancer.max_flows" => lb_flows,
                    "container.kubernetes.network_policy.mode" => netpol_replies,
                    "qos.pipes[].delay" => qos_flows,
                    other => unreachable!("unmapped sizing field {other}"),
                };
                (*name, kernel_capacity(n))
            })
            .collect();
        Self { entries }
    }

    /// The capacity the plan holds for a map, by ELF name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<u32> {
        self.entries.get(name).copied()
    }

    /// Every sized map with its capacity, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, u32)> + '_ {
        self.entries.iter().map(|(n, v)| (*n, *v))
    }

    /// The plan as one line for the start-up log.
    #[must_use]
    pub fn describe(&self) -> String {
        self.iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Whether a map type takes its capacity from the plan.
///
/// Hash tables, their LRU and per-CPU variants, LPM tries and bloom filters
/// are the kernel-filled tables the plan is about. An array's `max_entries`
/// is an index space the userspace writer and the program agree on, and a
/// ring buffer's is its byte size, so neither may move.
#[must_use]
pub fn is_resizable(map_type: u32) -> bool {
    use bpf_map_type::{
        BPF_MAP_TYPE_BLOOM_FILTER, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_LRU_HASH,
        BPF_MAP_TYPE_LRU_PERCPU_HASH, BPF_MAP_TYPE_PERCPU_HASH,
    };
    [
        BPF_MAP_TYPE_HASH,
        BPF_MAP_TYPE_PERCPU_HASH,
        BPF_MAP_TYPE_LRU_HASH,
        BPF_MAP_TYPE_LRU_PERCPU_HASH,
        BPF_MAP_TYPE_LPM_TRIE,
        BPF_MAP_TYPE_BLOOM_FILTER,
    ]
    .iter()
    .any(|t| *t as u32 == map_type)
}

/// The capacity `plan` assigns to a map of this name and type, if any.
#[must_use]
pub fn planned_capacity(plan: Option<&MapSizing>, name: &str, map_type: u32) -> Option<u32> {
    if !is_resizable(map_type) {
        return None;
    }
    plan?.get(name)
}

static INSTALLED: OnceLock<MapSizing> = OnceLock::new();

/// Install the process-wide plan. The first call wins: a later plan that
/// differs is handed back so the caller can say it applies at the next start.
///
/// # Errors
///
/// Returns the plan already in force when one is installed and differs from
/// `plan`.
pub fn install(plan: &MapSizing) -> Result<(), &'static MapSizing> {
    if INSTALLED.set(plan.clone()).is_ok() {
        return Ok(());
    }
    let current = INSTALLED.get().expect("set failed, so a plan is installed");
    if *current == *plan {
        Ok(())
    } else {
        Err(current)
    }
}

/// The plan in force, once one is installed.
#[must_use]
pub fn installed() -> Option<&'static MapSizing> {
    INSTALLED.get()
}

/// The capacity the installed plan assigns to a map, by name and type.
#[must_use]
pub fn override_for(name: &str, map_type: u32) -> Option<u32> {
    planned_capacity(installed(), name, map_type)
}

/// The pacing state is written only for a packet whose pipe adds a delay;
/// a shaper with none keeps no per-flow departure time.
fn qos_flow_states(config: &AgentConfig) -> u32 {
    if config.qos.enabled && config.qos.pipes.iter().any(|p| p.delay > 0) {
        MAX_QOS_FLOW_STATES
    } else {
        IDLE_TABLE_ENTRIES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    fn default_config() -> AgentConfig {
        AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").expect("minimal config parses")
    }

    fn plan() -> MapSizing {
        MapSizing::from_config(&default_config())
    }

    #[test]
    fn every_sized_map_has_a_capacity_in_the_default_plan() {
        let p = plan();
        for (name, _) in SIZED_MAPS {
            assert!(p.get(name).is_some(), "{name} missing from plan");
        }
        assert_eq!(p.iter().count(), SIZED_MAPS.len());
    }

    #[test]
    fn the_default_plan_follows_the_configuration_defaults() {
        let p = plan();
        assert_eq!(p.get("THREATINTEL_IOCS_A"), Some(4_096));
        assert_eq!(p.get("THREATINTEL_NETS_V6_B"), Some(4_096));
        assert_eq!(p.get("RL_BUCKETS"), Some(65_536));
    }

    fn ddos_on() -> AgentConfig {
        let mut config = default_config();
        config.ddos.enabled = true;
        config.ddos.syn_protection.enabled = true;
        config.ddos.icmp_protection.enabled = true;
        config.ddos.amplification_protection.enabled = true;
        config.ddos.connection_tracking.enabled = true;
        config
    }

    #[test]
    fn every_ddos_guard_on_takes_the_configured_capacities() {
        let p = MapSizing::from_config(&ddos_on());
        for name in [
            "SYN_RATE_TRACKER",
            "ICMP_RATE_BUCKETS",
            "AMP_RATE_BUCKETS",
            "HALF_OPEN_COUNTERS",
            "FLOOD_COUNTERS",
        ] {
            assert_eq!(p.get(name), Some(16_384), "{name}");
        }
        assert_eq!(p.get("CONN_TABLE"), Some(65_536));
    }

    #[test]
    fn a_ddos_guard_left_off_is_sized_down_alone() {
        let mut config = ddos_on();
        config.ddos.icmp_protection.enabled = false;
        config.ddos.connection_tracking.enabled = false;
        let p = MapSizing::from_config(&config);
        assert_eq!(p.get("SYN_RATE_TRACKER"), Some(16_384));
        assert_eq!(p.get("AMP_RATE_BUCKETS"), Some(16_384));
        assert_eq!(p.get("ICMP_RATE_BUCKETS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("HALF_OPEN_COUNTERS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("FLOOD_COUNTERS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("CONN_TABLE"), Some(IDLE_TABLE_ENTRIES));
    }

    #[test]
    fn ddos_off_sizes_every_guard_table_down() {
        let mut config = ddos_on();
        config.ddos.enabled = false;
        let p = MapSizing::from_config(&config);
        for name in [
            "SYN_RATE_TRACKER",
            "ICMP_RATE_BUCKETS",
            "AMP_RATE_BUCKETS",
            "HALF_OPEN_COUNTERS",
            "FLOOD_COUNTERS",
            "CONN_TABLE",
        ] {
            assert_eq!(p.get(name), Some(IDLE_TABLE_ENTRIES), "{name}");
        }
    }

    #[test]
    fn a_feature_the_configuration_switches_off_is_sized_down() {
        let p = plan();
        assert_eq!(p.get("CT_SRC_COUNTERS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("CT_LIMIT_HOLDS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NAT_HAIRPIN_CT"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NAT_DNAT_REVERSE"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NAT_SNAT_REVERSE_V6"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NAT_SNAT_DECISIONS"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NAT_DNAT_DECISIONS_V6"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("REJECT_RATELIMIT"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("NETPOL_REPLIES"), Some(IDLE_TABLE_ENTRIES));
        assert_eq!(p.get("QOS_FLOW_STATE"), Some(IDLE_TABLE_ENTRIES));
    }

    #[test]
    fn a_delaying_pipe_brings_the_pacing_table_back() {
        let config = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nqos:\n  enabled: true\n  pipes:\n    - id: slow\n      bandwidth: 10mbps\n      delay: 20\n",
        )
        .expect("config with a delaying pipe parses");
        assert_eq!(
            MapSizing::from_config(&config).get("QOS_FLOW_STATE"),
            Some(MAX_QOS_FLOW_STATES)
        );
    }

    #[test]
    fn enforcing_network_policy_brings_the_reply_table_back() {
        let mut config = default_config();
        config.container.kubernetes.network_policy.mode = NetworkPolicyMode::Enforce;
        assert_eq!(
            MapSizing::from_config(&config).get("NETPOL_REPLIES"),
            Some(NETPOL_MAX_REPLIES)
        );
    }

    #[test]
    fn nat_brings_the_reverse_tables_back() {
        let mut config = default_config();
        config.nat.enabled = true;
        let p = MapSizing::from_config(&config);
        for name in [
            "NAT_DNAT_REVERSE",
            "NAT_DNAT_REVERSE_V6",
            "NAT_SNAT_REVERSE",
            "NAT_SNAT_REVERSE_V6",
        ] {
            assert_eq!(p.get(name), Some(MAX_NAT_REVERSE_ENTRIES), "{name}");
        }
    }

    #[test]
    fn a_long_rule_set_brings_its_decision_tables_back() {
        let mut config = default_config();
        config.nat.enabled = true;
        let short = MapSizing::from_config(&config);
        assert_eq!(short.get("NAT_SNAT_DECISIONS"), Some(IDLE_TABLE_ENTRIES));
        let rule: infrastructure::config::NatRuleConfig = serde_json::from_value(
            serde_json::json!({"id": "r", "type": "snat", "translated_addr": "192.0.2.1"}),
        )
        .expect("a rule");
        config.nat.snat_rules = vec![rule; NAT_DECISION_MIN_RULES as usize];
        let long = MapSizing::from_config(&config);
        assert_eq!(long.get("NAT_SNAT_DECISIONS"), Some(NAT_DECISION_ENTRIES));
        assert_eq!(
            long.get("NAT_SNAT_DECISIONS_V6"),
            Some(NAT_DECISION_ENTRIES)
        );
        assert_eq!(long.get("NAT_DNAT_DECISIONS"), Some(IDLE_TABLE_ENTRIES));
    }

    #[test]
    fn a_per_source_limit_brings_the_counter_table_back() {
        let mut config = default_config();
        config.conntrack.max_src_conn_rate = 40;
        assert_eq!(
            MapSizing::from_config(&config).get("CT_SRC_COUNTERS"),
            Some(CT_SRC_COUNTER_MAX)
        );
        let mut config = default_config();
        config.conntrack.max_src_states = 200;
        assert_eq!(
            MapSizing::from_config(&config).get("CT_SRC_COUNTERS"),
            Some(CT_SRC_COUNTER_MAX)
        );
        assert_eq!(
            MapSizing::from_config(&config).get("CT_LIMIT_HOLDS"),
            Some(CT_LIMIT_HOLD_MAX)
        );
    }

    #[test]
    fn hairpin_nat_brings_the_reflection_table_back() {
        let mut config = default_config();
        config.nat.hairpin.enabled = true;
        assert_eq!(
            MapSizing::from_config(&config).get("NAT_HAIRPIN_CT"),
            Some(MAX_HAIRPIN_CT)
        );
    }

    #[test]
    fn a_rule_that_forges_a_refusal_brings_the_throttle_back() {
        let config = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nfirewall:\n  rules:\n    - id: r1\n      priority: 10\n      action: reject\n",
        )
        .expect("config with a reject rule parses");
        assert_eq!(
            MapSizing::from_config(&config).get("REJECT_RATELIMIT"),
            Some(REJECT_RATELIMIT_ENTRIES)
        );
        let config = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nfirewall:\n  rules:\n    - id: r1\n      priority: 10\n      action: deny\n",
        )
        .expect("config with a deny rule parses");
        assert_eq!(
            MapSizing::from_config(&config).get("REJECT_RATELIMIT"),
            Some(IDLE_TABLE_ENTRIES)
        );
    }

    #[test]
    fn an_l7_deny_rule_brings_the_throttle_back() {
        let config = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nl7:\n  enabled: true\n  ports: [80]\n  rules:\n    - id: r1\n      priority: 10\n      action: deny\n      protocol: http\n      path: /admin\n",
        )
        .expect("config with an L7 deny rule parses");
        assert_eq!(
            MapSizing::from_config(&config).get("REJECT_RATELIMIT"),
            Some(REJECT_RATELIMIT_ENTRIES)
        );
    }

    #[test]
    fn the_plan_moves_with_the_configuration() {
        let mut config = ddos_on();
        config.ratelimit.max_buckets = 2_048;
        config.ddos.max_tracked_sources = 4_096;
        config.ddos.connection_tracking.max_entries = Some(8_192);
        config.threatintel.max_entries = Some(262_144);
        let p = MapSizing::from_config(&config);
        assert_eq!(p.get("RL_BUCKETS"), Some(2_048));
        assert_eq!(p.get("ICMP_RATE_BUCKETS"), Some(4_096));
        assert_eq!(p.get("CONN_TABLE"), Some(8_192));
        assert_eq!(p.get("THREATINTEL_IOCS_V6_A"), Some(262_144));
    }

    fn load_balancer(yaml: &str) -> MapSizing {
        let config = AgentConfig::from_yaml(&format!(
            "agent:\n  interfaces: [eth0]\nloadbalancer:\n{yaml}"
        ))
        .expect("config with a load balancer block parses");
        MapSizing::from_config(&config)
    }

    fn lb_service(id: &str, port: u16, algorithm: &str, backends: usize) -> String {
        let mut s = format!(
            "    - id: {id}\n      name: {id}\n      listen_port: {port}\n      algorithm: {algorithm}\n      backends:\n"
        );
        for i in 0..backends {
            let _ = write!(
                s,
                "        - id: {id}-b{i}\n          addr: 10.0.{}.{}\n          port: 8080\n",
                i / 250,
                i % 250 + 1
            );
        }
        s
    }

    #[test]
    fn a_load_balancer_that_is_off_gets_the_smallest_tables() {
        let p = plan();
        assert_eq!(p.get("LB_MAGLEV"), Some(1));
        assert_eq!(p.get("LB_BACKENDS"), Some(1));
        assert_eq!(p.get("LB_BACKEND_MAC"), Some(1));
        assert_eq!(p.get("LB_BACKEND_CONNS"), Some(1));
        assert_eq!(p.get("LB_FLOWS"), Some(1));
        assert_eq!(p.get("LB_REVERSE"), Some(1));
    }

    #[test]
    fn the_flow_table_follows_max_flows() {
        let p = load_balancer("  enabled: true\n");
        assert_eq!(
            p.get("LB_FLOWS"),
            Some(infrastructure::config::LB_DEFAULT_FLOW_CAPACITY)
        );
        let p = load_balancer("  enabled: true\n  max_flows: 1000000\n");
        assert_eq!(p.get("LB_FLOWS"), Some(1_000_000));
        assert_eq!(p.get("LB_REVERSE"), Some(1_000_000));
    }

    #[test]
    fn a_load_balancer_with_no_maglev_service_keeps_one_ring() {
        let p = load_balancer("  enabled: true\n  services: []\n");
        assert_eq!(p.get("LB_MAGLEV"), Some(1));
        assert_eq!(
            p.get("LB_BACKENDS"),
            Some(infrastructure::config::LB_MIN_BACKEND_CAPACITY)
        );
        assert_eq!(
            p.get("LB_BACKEND_MAC"),
            Some(infrastructure::config::LB_MIN_BACKEND_CAPACITY)
        );
    }

    #[test]
    fn n_maglev_services_get_n_rings() {
        let mut yaml = String::from("  enabled: true\n  services:\n");
        for i in 0..3_u16 {
            yaml.push_str(&lb_service(&format!("m{i}"), 8000 + i, "maglev", 2));
        }
        yaml.push_str(&lb_service("rr", 9000, "round_robin", 2));
        let p = load_balancer(&yaml);
        assert_eq!(p.get("LB_MAGLEV"), Some(3));
    }

    #[test]
    fn the_backend_tables_follow_the_backends_listed() {
        let mut yaml = String::from("  enabled: true\n  services:\n");
        for i in 0..3_u16 {
            yaml.push_str(&lb_service(&format!("s{i}"), 8000 + i, "round_robin", 200));
        }
        let p = load_balancer(&yaml);
        assert_eq!(p.get("LB_BACKENDS"), Some(600));
        assert_eq!(p.get("LB_BACKEND_MAC"), Some(600));
    }

    #[test]
    fn explicit_load_balancer_capacities_are_held_to_the_data_plane() {
        let p = load_balancer("  enabled: true\n  max_maglev_services: 16\n  max_backends: 4096\n");
        assert_eq!(p.get("LB_MAGLEV"), Some(16));
        assert_eq!(p.get("LB_BACKENDS"), Some(4_096));
        let mut config = default_config();
        config.loadbalancer.enabled = true;
        config.loadbalancer.max_maglev_services = Some(u32::MAX);
        config.loadbalancer.max_backends = Some(u32::MAX);
        let p = MapSizing::from_config(&config);
        assert_eq!(
            p.get("LB_MAGLEV"),
            Some(ebpf_common::loadbalancer::MAX_MAGLEV_SERVICES)
        );
        assert_eq!(
            p.get("LB_BACKENDS"),
            Some(ebpf_common::loadbalancer::MAX_LB_BACKENDS_TOTAL)
        );
    }

    #[test]
    fn no_plan_asks_the_kernel_for_an_empty_or_oversized_table() {
        let mut config = ddos_on();
        config.ratelimit.max_buckets = 0;
        config.ddos.max_tracked_sources = u32::MAX;
        config.attribution.enabled = true;
        config.attribution.max_sockets = 0;
        let p = MapSizing::from_config(&config);
        assert_eq!(p.get("RL_BUCKETS"), Some(1));
        assert_eq!(p.get("SOCKET_FLOW"), Some(1));
        assert_eq!(p.get("SYN_RATE_TRACKER"), Some(KERNEL_MAX_TABLE_ENTRIES));
        for (name, n) in p.iter() {
            assert!((1..=KERNEL_MAX_TABLE_ENTRIES).contains(&n), "{name}={n}");
        }
        assert_eq!(kernel_capacity(0), 1);
        assert_eq!(kernel_capacity(u32::MAX), KERNEL_MAX_TABLE_ENTRIES);
        assert_eq!(kernel_capacity(4_096), 4_096);
    }

    #[test]
    fn only_kernel_filled_table_types_are_resized() {
        use bpf_map_type::*;
        for t in [
            BPF_MAP_TYPE_HASH,
            BPF_MAP_TYPE_PERCPU_HASH,
            BPF_MAP_TYPE_LRU_HASH,
            BPF_MAP_TYPE_LRU_PERCPU_HASH,
            BPF_MAP_TYPE_LPM_TRIE,
            BPF_MAP_TYPE_BLOOM_FILTER,
        ] {
            assert!(is_resizable(t as u32), "{t:?}");
        }
        for t in [
            BPF_MAP_TYPE_ARRAY,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            BPF_MAP_TYPE_PROG_ARRAY,
            BPF_MAP_TYPE_RINGBUF,
            BPF_MAP_TYPE_CPUMAP,
            BPF_MAP_TYPE_DEVMAP,
        ] {
            assert!(!is_resizable(t as u32), "{t:?}");
        }
    }

    #[test]
    fn a_planned_capacity_never_reaches_an_array_or_an_unplanned_map() {
        use bpf_map_type::*;
        let p = plan();
        assert_eq!(
            planned_capacity(Some(&p), "RL_BUCKETS", BPF_MAP_TYPE_LRU_PERCPU_HASH as u32),
            Some(65_536)
        );
        // Same name, array type: the plan does not apply.
        assert_eq!(
            planned_capacity(Some(&p), "RL_BUCKETS", BPF_MAP_TYPE_ARRAY as u32),
            None
        );
        // A hash table the plan does not name keeps the object's figure.
        assert_eq!(
            planned_capacity(Some(&p), "FW_HASH_5TUPLE", BPF_MAP_TYPE_HASH as u32),
            None
        );
        assert_eq!(
            planned_capacity(None, "RL_BUCKETS", BPF_MAP_TYPE_LRU_PERCPU_HASH as u32),
            None
        );
    }

    #[test]
    fn describe_is_one_line_in_name_order() {
        let d = plan().describe();
        assert!(d.starts_with("AMP_RATE_BUCKETS=1024 "));
        assert!(!d.contains('\n'));
    }
}
