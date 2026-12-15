use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

/// HTTP client for the eBPFsentinel REST API.
pub struct ApiClient {
    client: reqwest::Client,
    /// Second client for the two Server-Sent Events routes. The ordinary one
    /// carries a total request deadline, which a stream that is meant to stay
    /// open would trip on its first quiet minute; this one has no deadline and
    /// a per-read timeout instead, so a connection that has gone silent past
    /// several keepalives is still noticed.
    stream_client: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

// ── Response DTOs ──────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct HealthResponse {
    pub status: String,
}

#[derive(Deserialize, Serialize)]
pub struct ReadyResponse {
    pub status: String,
    pub ebpf_loaded: bool,
}

#[derive(Deserialize, Serialize)]
pub struct AgentStatusResponse {
    pub version: String,
    pub uptime_seconds: u64,
    pub ebpf_loaded: bool,
    pub rule_count: usize,
    /// What the agent sees of the containers on this node. An agent too old
    /// to answer leaves it out, and the CLI says so rather than inventing one.
    #[serde(default)]
    pub container_coverage: Option<ContainerCoverage>,
}

/// The container half of `GET /api/v1/agent/status`, mirrored for the CLI.
#[derive(Deserialize, Serialize)]
pub struct ContainerCoverage {
    pub proc_root: String,
    pub host_proc: bool,
    pub resolver: bool,
    pub docker: String,
    /// Absent from an agent that predates Podman.
    #[serde(default)]
    pub podman: Option<String>,
    /// Absent from an agent that predates LXC.
    #[serde(default)]
    pub lxc: Option<String>,
    pub kubernetes: String,
    #[serde(default)]
    pub podman_runtimes: Vec<PodmanRuntime>,
}

/// One Podman runtime the agent has gone to.
#[derive(Deserialize, Serialize)]
pub struct PodmanRuntime {
    pub uid: Option<u32>,
    pub socket: String,
    pub reach: String,
}

#[derive(Deserialize, Serialize)]
pub struct AgentIdentityResponse {
    pub version: String,
    pub hostname: String,
    pub uptime_seconds: u64,
    pub operator_managed: bool,
    #[serde(default)]
    pub operator_endpoint: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct RuleResponse {
    pub id: String,
    pub enabled: bool,
    pub priority: u32,
    pub action: String,
    pub protocol: String,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    pub scope: String,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// `enforce` or `shadow`. An older agent sends none, and every rule it
    /// has enforces.
    #[serde(default = "enforce_mode")]
    pub mode: String,
    /// `config` (the configuration file) or `api` (written through the API:
    /// kept by a reload, gone after a restart). An older agent sends none,
    /// and every rule it lists came from its file as far as a reload goes.
    #[serde(default = "config_origin")]
    pub origin: String,
    /// Why the rule exists, as its author wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Packets the rule decided since the agent started; absent where the
    /// rules are not in the kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits: Option<u64>,
    /// When the rule last decided a packet, nanoseconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_ns: Option<u64>,
}

fn enforce_mode() -> String {
    "enforce".to_string()
}

fn config_origin() -> String {
    "config".to_string()
}

/// What every shadow rule would have done.
#[derive(Deserialize, Serialize)]
pub struct ShadowReportResponse {
    pub counting_since_ns: u64,
    pub rules: Vec<ShadowRuleEntry>,
}

/// One shadow rule and what it would have done.
#[derive(Deserialize, Serialize)]
pub struct ShadowRuleEntry {
    pub rule_id: String,
    pub action: String,
    pub would: String,
    pub installed: bool,
    pub packets: u64,
    pub flows: u64,
    pub changed_packets: u64,
    pub changed_flows: u64,
    pub sample: Vec<ShadowFlowEntry>,
}

/// One flow a shadow rule matched.
#[derive(Deserialize, Serialize)]
pub struct ShadowFlowEntry {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub live_verdict: String,
    pub packets: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

/// One rule naming a workload, as the reach route answers it.
#[derive(Deserialize, Serialize)]
pub struct WorkloadReachEntry {
    pub rule: String,
    pub allows: bool,
    pub mode: String,
    pub selector: String,
    pub destination: String,
    pub denials: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_only_reason: Option<String>,
}

/// What the workload policy lets a workload reach.
#[derive(Deserialize, Serialize)]
pub struct WorkloadReachResponse {
    pub exe: Option<String>,
    pub unit: Option<String>,
    pub cgroup: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub enforcing: bool,
    pub rules: Vec<WorkloadReachEntry>,
}

/// The body of `POST /api/v1/trace`.
#[derive(Debug, Clone, Serialize)]
pub struct TraceBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
}

/// One stage a traced packet crossed.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TraceStage {
    pub stage: String,
    pub hook: String,
    pub verdict: String,
    pub reason: String,
    pub rule_id: Option<u32>,
    pub rule: Option<String>,
    pub detail: Option<String>,
}

/// A verdict that holds for this packet now and not for every packet.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TraceStateDependence {
    pub stage: String,
    pub depends_on: String,
}

/// The answer of `POST /api/v1/trace`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TraceResponse {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub direction: String,
    pub stages: Vec<TraceStage>,
    pub stopped_at: Option<String>,
    pub verdict: String,
    pub state_dependent: Vec<TraceStateDependence>,
    pub not_loaded: Vec<String>,
}

/// The body of `POST /api/v1/netpol/replay`.
#[derive(Debug, Clone, Serialize)]
pub struct NetpolReplayBody {
    pub manifests: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// A flow shape the proposed policies would refuse.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NetpolRefusedFlow {
    pub direction: String,
    pub peer: String,
    pub protocol: u8,
    pub port: u16,
    pub already_refused: bool,
    pub flows: usize,
}

/// Everything one pod would refuse.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NetpolWorkloadReplay {
    pub namespace: String,
    pub pod: String,
    pub refused: Vec<NetpolRefusedFlow>,
}

/// What a replay found.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NetpolReplayResponse {
    pub flows: usize,
    pub judged: usize,
    pub newly_refused: usize,
    pub still_refused: usize,
    pub workloads: Vec<NetpolWorkloadReplay>,
}

/// One of the selectors a learning scope is written with.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct LearningSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

/// What a learning window watches.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LearningScopeBody {
    Node,
    Cgroup { path: String },
    Workloads { selectors: Vec<LearningSelector> },
}

/// The body of `POST /api/v1/learning/sessions`.
#[derive(Debug, Clone, Serialize)]
pub struct StartLearningBody {
    pub scope: LearningScopeBody,
    pub duration_secs: u64,
}

/// A learning window as the agent reports it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningSessionResponse {
    pub id: String,
    pub status: String,
    pub scope: LearningScopeBody,
    pub scope_description: String,
    pub requested_duration_secs: u64,
    pub started_at_ns: u64,
    #[serde(default)]
    pub ended_at_ns: Option<u64>,
    pub elapsed_secs: u64,
    pub gap_secs: u64,
    pub remaining_secs: u64,
    pub edges: usize,
    pub capacity: usize,
    pub dropped_edges: u64,
    pub observations: u64,
    pub unattributed: u64,
    pub out_of_scope: u64,
    #[serde(default)]
    pub last_new_edge_ns: Option<u64>,
    #[serde(default)]
    pub secs_since_new_edge: Option<u64>,
    pub continuous: bool,
}

/// The allow-list a window describes, as the agent renders it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningPolicyResponse {
    pub session: LearningSessionResponse,
    pub yaml: String,
    pub workloads: usize,
    pub rules: usize,
    pub collapsed_rules: usize,
    pub skipped_edges: usize,
}

/// How a window names a workload.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningWorkload {
    pub kind: String,
    pub value: String,
}

/// One thing a workload reached during a window.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningEdge {
    pub workload: LearningWorkload,
    pub destination: String,
    pub port: u16,
    pub protocol: String,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub observations: u64,
}

/// The local addresses one workload dialled from during a window.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningWorkloadAddresses {
    pub workload: LearningWorkload,
    pub addresses: Vec<String>,
}

/// What a window saw, edge by edge.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningEdgesResponse {
    pub session: LearningSessionResponse,
    pub edges: Vec<LearningEdge>,
    #[serde(default)]
    pub addresses: Vec<LearningWorkloadAddresses>,
}

/// The bridge segmentation a window describes, as the agent renders it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LearningSegmentationResponse {
    pub session: LearningSessionResponse,
    pub yaml: String,
    pub bridges: usize,
    pub containers: usize,
    pub rules: usize,
    pub peer_rules: usize,
    #[serde(default)]
    pub unlearned: Vec<String>,
    #[serde(default)]
    pub unnamed: Vec<String>,
}

/// The workload rules in force.
#[derive(Deserialize, Serialize)]
pub struct WorkloadRulesResponse {
    pub enforcing: bool,
    pub rules: Vec<WorkloadReachEntry>,
}

/// The containers whose labels carry policy.
#[derive(Deserialize, Serialize)]
pub struct ContainerLabelsResponse {
    pub containers: Vec<ContainerLabelEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ContainerLabelEntry {
    pub container_id: String,
    pub container_name: String,
    pub mode: String,
    pub rules: Vec<String>,
    pub problems: Vec<ContainerLabelProblem>,
}

#[derive(Deserialize, Serialize)]
pub struct ContainerLabelProblem {
    pub label: String,
    pub reason: String,
}

/// What the rules naming destinations by name have resolved.
#[derive(Deserialize, Serialize)]
pub struct WorkloadFqdnResponse {
    pub rules: Vec<FqdnRuleEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct FqdnRuleEntry {
    pub rule: String,
    pub patterns: Vec<FqdnPatternEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct FqdnPatternEntry {
    pub pattern: String,
    pub names: Vec<FqdnNameEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct FqdnNameEntry {
    pub name: String,
    pub addresses: usize,
    pub workloads: usize,
    pub refreshed_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

#[derive(Deserialize, Serialize)]
pub struct L7RuleResponse {
    pub id: String,
    pub priority: u32,
    pub action: String,
    pub matcher: serde_json::Value,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<String>,
    pub enabled: bool,
    /// `before_server` or `after_request`; absent from an older agent.
    #[serde(default)]
    pub enforced_at: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct IpsRuleResponse {
    pub id: String,
    pub description: String,
    pub severity: String,
    pub mode: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub pattern: String,
    pub enabled: bool,
    pub domain_pattern: Option<String>,
    pub domain_match_mode: Option<String>,
    /// Absent unless another rule holds a kernel map slot this rule claims.
    pub kernel_slot: Option<SlotContentionResponse>,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// The rule also stops the process behind a flow it blocks.
    #[serde(default)]
    pub kill_process: bool,
}

/// Reported by the agent when two rules claim the same kernel map slot.
#[derive(Deserialize, Serialize)]
pub struct SlotContentionResponse {
    pub shadowed_by: Vec<String>,
    pub evaluated_in_userspace: bool,
}

#[derive(Deserialize, Serialize)]
pub struct BlacklistEntryResponse {
    pub ip: String,
    pub reason: String,
    pub auto_generated: bool,
    pub ttl_remaining_secs: u64,
}

#[derive(Deserialize, Serialize)]
pub struct DomainBlockResponse {
    pub ip: String,
    pub domain: String,
    pub source: String,
    pub reason: String,
    pub ttl_remaining_secs: u64,
}

#[derive(Deserialize, Serialize)]
pub struct RateLimitRuleResponse {
    pub id: String,
    pub rate: u64,
    pub burst: u64,
    pub action: String,
    pub algorithm: String,
    pub src_ip: String,
    pub enabled: bool,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct ThreatIntelStatusResponse {
    pub enabled: bool,
    pub mode: String,
    pub ioc_count: u64,
    pub feed_count: u64,
}

#[derive(Deserialize, Serialize)]
pub struct IocResponse {
    pub ip: String,
    pub feed_id: String,
    pub confidence: u8,
    pub threat_type: String,
    pub source_feed: String,
}

#[derive(Deserialize, Serialize)]
pub struct FeedResponse {
    pub id: String,
    pub name: String,
    pub url: String,
    pub format: String,
    pub enabled: bool,
    pub refresh_interval_secs: u64,
    pub max_iocs: u64,
    pub min_confidence: u8,
}

#[derive(Deserialize, Serialize)]
pub struct AlertListResponse {
    pub alerts: Vec<AlertResponse>,
    pub total: u64,
    pub limit: u64,
    pub offset: u64,
}

#[derive(Deserialize, Serialize)]
pub struct AlertResponse {
    pub id: String,
    pub timestamp_ns: u64,
    pub component: String,
    pub severity: String,
    pub rule_id: String,
    pub action: String,
    /// Source address: `[v4, 0, 0, 0]` for IPv4, full 128-bit for IPv6.
    pub src_addr: Vec<u32>,
    /// Destination address (same encoding).
    pub dst_addr: Vec<u32>,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    #[serde(default)]
    pub is_ipv6: bool,
    pub message: String,
    #[serde(default)]
    pub false_positive: bool,
    #[serde(default)]
    pub src_domain: Option<String>,
    #[serde(default)]
    pub dst_domain: Option<String>,
    #[serde(default)]
    pub src_domain_score: Option<f64>,
    #[serde(default)]
    pub dst_domain_score: Option<f64>,
    #[serde(default)]
    pub src_geo: Option<String>,
    #[serde(default)]
    pub dst_geo: Option<String>,
    #[serde(default)]
    pub ja4_fingerprint: Option<String>,
    /// DLP: the binary the writing process was running, when the agent could
    /// still read it.
    #[serde(default)]
    pub executable_path: Option<String>,
    /// DLP: device of that binary.
    #[serde(default)]
    pub executable_dev: Option<u64>,
    /// DLP: inode of that binary.
    #[serde(default)]
    pub executable_inode: Option<u64>,
    /// DLP: how the binary was obtained.
    #[serde(default)]
    pub executable_source: Option<String>,
    /// DLP: how the five-tuple was obtained. Absent means the addresses are
    /// zero because nothing was resolved.
    #[serde(default)]
    pub flow_source: Option<String>,
    /// Where the alert stands in the queue; an older agent sends nothing
    /// and every alert it holds is open.
    #[serde(default = "open_status")]
    pub status: String,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub notes: Vec<AlertNoteResponse>,
    /// The process behind the flow, where the agent could name one. Absent
    /// from an older agent and from a flow with no local process, which the
    /// JSON output reproduces by leaving the key out rather than printing a
    /// pid of zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadResponse>,
}

/// The workload block as the agent writes it, kept whole on the way through
/// so `--output json` prints what the API answered.
#[derive(Deserialize, Serialize)]
pub struct WorkloadResponse {
    pub pid: u32,
    /// `socket`, `flow` or `process`: how the process was reached.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestry: Option<WorkloadAncestryResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerWorkloadResponse>,
}

/// The other end of a flow, named from the list of remote identities.
#[derive(Deserialize, Serialize)]
pub struct PeerWorkloadResponse {
    pub address: String,
    /// `remote_list`: a corroboration, never a kernel reading.
    pub source: String,
    pub node: String,
    pub kind: String,
    pub list_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<String>,
}

impl PeerWorkloadResponse {
    /// The peer on one line, saying where the name came from.
    #[must_use]
    pub fn summary(&self) -> String {
        let what = match (
            self.pod.as_deref(),
            self.container.as_deref(),
            self.guest.as_deref(),
        ) {
            (Some(pod), _, _) => match self.namespace.as_deref() {
                Some(ns) => format!("pod {ns}/{pod}"),
                None => format!("pod {pod}"),
            },
            (None, Some(container), _) => format!("container {container}"),
            (None, None, Some(guest)) => format!("guest {guest}"),
            (None, None, None) => self.kind.clone(),
        };
        format!("{what} on {} [{}]", self.node, self.source)
    }
}

/// One process above the one behind a flow.
#[derive(Deserialize, Serialize)]
pub struct WorkloadAncestorResponse {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    pub name: String,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    #[serde(default)]
    pub exited: bool,
}

/// The chain above the process behind a flow, parent first.
#[derive(Deserialize, Serialize)]
pub struct WorkloadAncestryResponse {
    pub ancestors: Vec<WorkloadAncestorResponse>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub incomplete: bool,
}

impl WorkloadAncestryResponse {
    /// The chain on one line, closest ancestor first, saying where it stops
    /// short of the root.
    #[must_use]
    pub fn chain(&self) -> String {
        let mut out = self
            .ancestors
            .iter()
            .map(|a| {
                let what = a
                    .exe
                    .as_deref()
                    .map_or_else(|| format!("[{}]", a.name), str::to_string);
                if a.exited {
                    format!("{what} ({}, exited)", a.pid)
                } else {
                    format!("{what} ({})", a.pid)
                }
            })
            .collect::<Vec<_>>()
            .join(" < ");
        if self.truncated {
            out.push_str(" < ...");
        } else if self.incomplete {
            out.push_str(" < (not held)");
        }
        out
    }
}

impl WorkloadResponse {
    /// One line for a table view: the process, and the container or pod
    /// where there is one. The source word rides along because a correlated
    /// match is a weaker claim than a socket read.
    #[must_use]
    pub fn summary(&self) -> String {
        use std::fmt::Write;

        let mut out = match self.exe.as_deref() {
            Some(exe) => format!("{} ({})", exe, self.pid),
            None => format!("pid {}", self.pid),
        };
        if let Some(pod) = self.pod.as_deref() {
            let _ = write!(out, " in pod {pod}");
        } else if let Some(container) = self.container.as_deref() {
            let _ = write!(out, " in container {container}");
        }
        let _ = write!(out, " [{}]", self.source);
        if let Some(peer) = self.peer.as_ref() {
            let _ = write!(out, " -> {}", peer.summary());
        }
        out
    }
}

fn open_status() -> String {
    "open".to_string()
}

#[derive(Deserialize, Serialize)]
pub struct AlertNoteResponse {
    pub author: String,
    pub via: String,
    pub at_ns: u64,
    pub text: String,
}

/// Triage filters on an alert listing.
#[derive(Debug, Default)]
pub struct TriageFilter {
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub unassigned: bool,
}

impl TriageFilter {
    /// No triage filter at all.
    pub const NONE: Self = Self {
        status: None,
        assignee: None,
        unassigned: false,
    };
}

/// A listing with no triage filter, for readers that page the whole queue.
pub static ANY_TRIAGE: TriageFilter = TriageFilter::NONE;

/// One triage change, as the command line states it.
#[derive(Debug, Default)]
pub struct TriageBody {
    pub status: Option<String>,
    pub assign: Option<String>,
    pub unassign: bool,
    pub note: Option<String>,
    pub author: Option<String>,
}

impl TriageBody {
    /// The request body: `assignee` absent keeps, `null` clears.
    fn to_json(&self) -> serde_json::Value {
        let mut body = serde_json::Map::new();
        if let Some(s) = &self.status {
            body.insert("status".into(), s.clone().into());
        }
        if self.unassign {
            body.insert("assignee".into(), serde_json::Value::Null);
        } else if let Some(a) = &self.assign {
            body.insert("assignee".into(), a.clone().into());
        }
        if let Some(n) = &self.note {
            body.insert("note".into(), n.clone().into());
        }
        if let Some(a) = &self.author {
            body.insert("author".into(), a.clone().into());
        }
        serde_json::Value::Object(body)
    }
}

#[derive(Deserialize, Serialize)]
pub struct TriageResponse {
    pub alert_id: String,
    pub status: String,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub notes: Vec<AlertNoteResponse>,
    pub updated_ns: u64,
}

#[derive(Deserialize, Serialize)]
pub struct BulkTriageResponse {
    pub updated: Vec<String>,
    pub missing: Vec<String>,
}

impl AlertResponse {
    /// Format source IP as string.
    pub fn src_ip_str(&self) -> String {
        addr_to_string(&self.src_addr, self.is_ipv6)
    }
    /// Format destination IP as string.
    pub fn dst_ip_str(&self) -> String {
        addr_to_string(&self.dst_addr, self.is_ipv6)
    }

    /// What a one-line listing adds for a DLP alert: the binary that wrote,
    /// and a mark where the destination is a correlation rather than a
    /// reading. Empty for every alert that resolved neither, so the column
    /// stays off the other components' rows.
    pub fn origin_suffix(&self) -> String {
        let binary = self.executable_path.as_deref().map(|path| {
            path.rsplit_once('/')
                .map_or(path, |(_, name)| name)
                .to_string()
        });
        let correlated = self.flow_source.as_deref() == Some("task_socket_correlation");
        match (binary, correlated) {
            (Some(name), true) => format!("  [{name}, correlated]"),
            (Some(name), false) => format!("  [{name}]"),
            (None, true) => "  [correlated]".to_string(),
            (None, false) => String::new(),
        }
    }
}

/// Convert a `[u32; 4]`-style address to a human-readable IP string.
fn addr_to_string(addr: &[u32], is_ipv6: bool) -> String {
    if is_ipv6 {
        let mut bytes = [0u8; 16];
        for (i, &word) in addr.iter().take(4).enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        std::net::Ipv6Addr::from(bytes).to_string()
    } else {
        let v4 = addr.first().copied().unwrap_or(0);
        if v4 == 0 {
            "-".to_string()
        } else {
            std::net::Ipv4Addr::from(v4).to_string()
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct FalsePositiveResponse {
    pub alert_id: String,
    pub marked: bool,
}

#[derive(Deserialize, Serialize)]
pub struct MitreCoverageResponse {
    pub attack_version: String,
    pub total_techniques: usize,
    pub techniques: Vec<MitreTechniqueEntry>,
    pub by_tactic: Vec<MitreTacticSummary>,
    #[serde(default)]
    pub switched_off: Vec<MitreTechniqueEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct MitreTechniqueEntry {
    pub component: String,
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub description: String,
}

#[derive(Deserialize, Serialize)]
pub struct MitreTacticSummary {
    pub tactic: String,
    pub covered_techniques: usize,
    pub components: Vec<String>,
}

// ── Response Actions ────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ResponseActionResponse {
    pub id: String,
    pub action_type: String,
    pub target: String,
    pub ttl_secs: u64,
    pub remaining_secs: u64,
    pub rule_id: String,
    #[serde(default)]
    pub rate_pps: Option<u64>,
    pub revoked: bool,
}

#[derive(Deserialize, Serialize)]
pub struct ResponseListResponse {
    pub actions: Vec<ResponseActionResponse>,
    pub active_count: usize,
}

#[derive(Serialize)]
struct CreateResponseBody {
    action: String,
    target: String,
    ttl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_pps: Option<u64>,
}

// ── Captures ────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct CaptureResponse {
    pub id: String,
    pub filter: String,
    pub duration_secs: u64,
    pub snap_length: u32,
    pub output_path: String,
    pub interface: String,
    pub status: String,
    pub file_size_bytes: u64,
    pub packets_captured: u64,
}

#[derive(Deserialize, Serialize)]
pub struct CaptureListResponse {
    pub captures: Vec<CaptureResponse>,
}

#[derive(Serialize)]
struct StartCaptureBody {
    filter: String,
    duration_seconds: u64,
    snap_length: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct FingerprintSummaryResponse {
    pub cached_count: usize,
    pub max_size: usize,
    pub ttl_seconds: u64,
    /// Whether the cache is mirrored to a store that survives a restart. The
    /// route has always answered it and this side dropped it, so a cache that
    /// fell back to memory looked the same as one that did not.
    pub persistent: bool,
}

#[derive(Deserialize, Serialize)]
pub struct AuditLogResponse {
    pub entries: Vec<AuditEntryResponse>,
    pub total: u64,
    pub limit: u64,
    pub offset: u64,
}

#[derive(Deserialize, Serialize)]
pub struct AuditEntryResponse {
    pub timestamp_ns: u64,
    pub component: String,
    pub action: String,
    /// Source address as four big-endian u32 words, IPv4 in the first.
    #[serde(default)]
    pub src_addr: Vec<u32>,
    /// Destination address, same encoding as `src_addr`.
    #[serde(default)]
    pub dst_addr: Vec<u32>,
    #[serde(default)]
    pub is_ipv6: bool,
    pub src_port: u32,
    pub dst_port: u32,
    pub protocol: u32,
    pub rule_id: String,
    pub detail: String,
}

impl AuditEntryResponse {
    /// Format source IP as string.
    pub fn src_ip_str(&self) -> String {
        addr_to_string(&self.src_addr, self.is_ipv6)
    }
    /// Format destination IP as string.
    pub fn dst_ip_str(&self) -> String {
        addr_to_string(&self.dst_addr, self.is_ipv6)
    }
}

#[derive(Deserialize, Serialize)]
pub struct RuleHistoryResponse {
    pub rule_id: String,
    pub entries: Vec<RuleHistoryEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct RuleHistoryEntry {
    pub version: u32,
    pub timestamp_ns: u64,
    pub component: String,
    pub action: String,
    pub actor: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

// ── DNS Intelligence ────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct DnsCacheListResponse {
    pub entries: Vec<DnsCacheEntryResponse>,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Deserialize, Serialize)]
pub struct DnsCacheEntryResponse {
    pub domain: String,
    pub ips: Vec<String>,
    pub ttl_remaining_secs: i64,
    pub query_count: u64,
    pub is_blocked: bool,
}

#[derive(Deserialize, Serialize)]
pub struct DnsStatsResponse {
    pub total_entries: usize,
    pub hit_count: u64,
    pub miss_count: u64,
    pub eviction_count: u64,
    pub expired_count: u64,
    pub top_queried: Vec<TopQueriedEntry>,
    pub blocklist_pattern_count: usize,
    pub blocklist_domains_blocked: u64,
    pub blocklist_ips_injected: usize,
}

#[derive(Deserialize, Serialize)]
pub struct TopQueriedEntry {
    pub domain: String,
    pub query_count: u64,
}

#[derive(Deserialize, Serialize)]
pub struct DnsStatusResponse {
    pub enabled: bool,
    pub blocklist_pattern_count: usize,
    pub blocklist_domains_blocked: u64,
    pub blocklist_ips_injected: usize,
}

#[derive(Deserialize, Serialize)]
pub struct BlocklistRuleResponse {
    pub pattern: String,
    pub action: String,
    pub match_count: u64,
}

#[derive(Deserialize, Serialize)]
pub struct DnsFlushResponse {
    pub flushed_entries: usize,
}

// ── Domain Intelligence ──────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct DomainReputationListResponse {
    pub entries: Vec<DomainReputationEntry>,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Deserialize, Serialize)]
pub struct DomainReputationEntry {
    pub domain: String,
    pub score: f64,
    pub factors: Vec<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub is_blocked: bool,
}

#[derive(Deserialize, Serialize)]
pub struct BlocklistAddResponse {
    pub domain: String,
    pub added: bool,
}

#[derive(Deserialize, Serialize)]
pub struct BlocklistRemoveResponse {
    pub domain: String,
    pub removed: bool,
}

// ── Flow Export ──────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct FlowSinkStatusResponse {
    pub name: String,
    pub healthy: bool,
    #[serde(default)]
    pub detail: Option<String>,
    pub records_sent: u64,
    pub records_failed: u64,
    pub consecutive_failures: u32,
}

#[derive(Deserialize, Serialize)]
pub struct FlowExportStatusResponse {
    pub enabled: bool,
    pub observed: u64,
    pub exported: u64,
    pub sampled_out: u64,
    pub evicted: u64,
    pub restarted: u64,
    pub queue_drops: u64,
    pub active_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub sampling: u32,
    pub table_capacity: usize,
    pub queue_depth: usize,
    pub batch_size: usize,
    #[serde(default)]
    pub sinks: Vec<FlowSinkStatusResponse>,
}

// ── Service graph ───────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ServiceEndBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub address: String,
}

#[derive(Deserialize, Serialize)]
pub struct ServiceEdgeBody {
    pub client: ServiceEndBody,
    pub server: ServiceEndBody,
    pub server_port: u16,
    pub protocol: String,
    pub observed_from: String,
    pub requests: u64,
    pub errors: u64,
    pub unanswered: u64,
    pub answered: u64,
    pub duration_ns_sum: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip: Option<RoundTripBody>,
}

#[derive(Deserialize, Serialize)]
pub struct RoundTripBody {
    pub buckets: Vec<u64>,
    pub first_bound_us: u64,
    pub sum_us: u64,
    pub count: u64,
}

#[derive(Deserialize, Serialize)]
pub struct ServiceGraphResponse {
    pub minutes: u64,
    pub dropped: u64,
    pub max_edges_per_minute: usize,
    #[serde(default)]
    pub edges: Vec<ServiceEdgeBody>,
}

// ── Connection Tracking ──────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ConnTrackStatusResponse {
    pub enabled: bool,
    // Absent when the agent could not read the kernel conntrack table, which
    // is a different answer from a table holding nothing.
    #[serde(default)]
    pub connection_count: Option<u64>,
    pub max_connections: u64,
}

#[derive(Deserialize, Serialize)]
pub struct ConnectionResponse {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub state: String,
    pub packets_fwd: u32,
    pub packets_rev: u32,
    pub bytes_fwd: u32,
    pub bytes_rev: u32,
    /// The local process that opened the flow, where the agent could name
    /// one. A forwarded flow has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadResponse>,
}

/// One frame of `GET /api/v1/conntrack/events`. The body carries the same
/// spelling as the SSE event name and as the list endpoint, so a state read
/// off one route is the state read off the other.
#[derive(Deserialize, Serialize)]
pub struct ConntrackEventFrame {
    pub event_type: String,
    pub connection: ConnectionResponse,
}

// ── eBPF Status ─────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct EbpfStatusResponse {
    pub programs: Vec<EbpfProgramStatus>,
    /// Attaches the kernel refused. `programs[].loaded` says a program is in
    /// the kernel; this says whether it reached the wire.
    #[serde(default)]
    pub attach_blocked: Vec<EbpfAttachBlockEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct EbpfProgramStatus {
    pub name: String,
    pub loaded: bool,
    /// Code of the last failure of a program that is not loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// The page that code names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// The failure as the loader worded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One attach the kernel refused, and what is standing in the way.
#[derive(Deserialize, Serialize)]
pub struct EbpfAttachBlockEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    pub program: String,
    pub interface: String,
    pub reason: String,
    /// The interface already carries somebody else's XDP program.
    pub nested_xdp: bool,
}

// ── DDoS Protection ─────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct DdosStatusResponse {
    pub enabled: bool,
    pub active_attacks: usize,
    pub total_mitigated: u64,
    pub policy_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct DdosAttackResponse {
    pub id: String,
    pub attack_type: String,
    pub status: String,
    pub start_time_ns: u64,
    #[serde(default)]
    pub last_seen_ns: u64,
    pub peak_pps: u64,
    pub current_pps: u64,
    pub total_packets: u64,
    pub source_count: u64,
    /// Absent where `GeoIP` resolved no country for the sources.
    #[serde(default)]
    pub src_country: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct DdosPolicyResponse {
    pub id: String,
    pub attack_type: String,
    pub detection_threshold_pps: u64,
    pub mitigation_action: String,
    pub auto_block_duration_secs: u64,
    pub enabled: bool,
    /// Absent where the policy judges every source against one threshold.
    #[serde(default)]
    pub country_thresholds: Option<std::collections::HashMap<String, u64>>,
}

// ── QoS ─────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct QosStatusResponse {
    pub enabled: bool,
    pub pipe_count: usize,
    pub queue_count: usize,
    pub classifier_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct QosShapingResponse {
    pub supported: bool,
    pub active: bool,
    #[serde(default)]
    pub rules: Vec<QosShapingRuleResponse>,
    #[serde(default)]
    pub interfaces: Vec<QosShapingInterfaceResponse>,
    #[serde(default)]
    pub cgroups: Vec<QosShapedCgroupResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct QosShapingRuleResponse {
    pub id: String,
    pub rate_bps: u64,
    pub horizon_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default)]
    pub kubernetes: bool,
}

#[derive(Deserialize, Serialize)]
pub struct QosShapingInterfaceResponse {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_qdisc: Option<String>,
    pub honoured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct QosShapedCgroupResponse {
    pub cgroup_id: u64,
    pub rule_id: String,
    pub rate_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    pub dropped_horizon: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub achieved_bps: Option<u64>,
}

#[derive(Deserialize, Serialize)]
pub struct QosPipeResponse {
    pub id: String,
    pub rate_bps: u64,
    pub burst_bytes: u64,
    pub direction: String,
    pub delay_ms: u32,
    pub loss_pct: f32,
    pub enabled: bool,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct QosQueueResponse {
    pub id: String,
    pub pipe_id: String,
    pub enabled: bool,
}

#[derive(Deserialize, Serialize)]
pub struct QosClassifierResponse {
    pub id: String,
    pub queue_id: String,
    pub priority: u32,
    pub match_rule: serde_json::Value,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

// ── Load Balancer ────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct LbStatusResponse {
    pub enabled: bool,
    pub service_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct LbServiceResponse {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// Destination address the service answers on, absent for every address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    pub listen_port: u16,
    pub algorithm: String,
    /// How packets reach the backend: `dnat` rewrites, `l2dsr` does not.
    pub mode: String,
    pub backend_count: usize,
    /// Whether the service carries a health check at all.
    pub health_checked: bool,
    pub enabled: bool,
}

#[derive(Deserialize, Serialize)]
pub struct LbServiceDetailResponse {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// Destination address the service answers on, absent for every address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    pub listen_port: u16,
    pub algorithm: String,
    pub mode: String,
    pub enabled: bool,
    /// The probe behind the backend statuses, absent where there is none.
    pub health_check: Option<LbHealthCheckResponse>,
    pub backends: Vec<LbBackendResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct LbHealthCheckResponse {
    pub protocol: String,
    pub interval_secs: u32,
    pub timeout_secs: u32,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
}

#[derive(Deserialize, Serialize)]
pub struct LbBackendResponse {
    pub id: String,
    pub addr: String,
    pub port: u16,
    pub weight: u32,
    pub enabled: bool,
    /// Whether the backend sits on the LB's own segment, which l2dsr requires.
    pub same_segment: bool,
    pub status: String,
    /// Whether anything ever measured the status beside it.
    pub probed: bool,
    pub active_connections: u64,
}

#[derive(Deserialize, Serialize)]
pub struct LbVipStatusResponse {
    pub role: String,
    pub interface: String,
    pub is_speaker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_remaining_ms: Option<u64>,
    pub bindings_count: usize,
    #[serde(default)]
    pub arp_responder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arp_responder_reason: Option<String>,
    pub vips: Vec<LbVipResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct LbVipBgpResponse {
    pub enabled: bool,
    pub exporting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub sessions: Vec<LbVipBgpSessionResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct LbVipBgpSessionResponse {
    pub peer: String,
    pub state: String,
    pub since: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct LbVipResponse {
    pub name: String,
    pub addr: String,
    pub arp_replies: u64,
    pub self_announced: bool,
}

// ── NAT ─────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct NatStatusResponse {
    pub enabled: bool,
    pub rule_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct NatRuleResponse {
    pub id: String,
    pub nat_type: String,
    pub direction: String,
    pub priority: u32,
    pub enabled: bool,
    /// What the rule rewrites to. Two rules of the same type read alike
    /// without it, since the addresses are the whole of what they do.
    pub translation: NatTranslationResponse,
    /// What the rule is narrowed to, each absent where the rule names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_src: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_dst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_dst_port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_src_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_dst_alias: Option<String>,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

/// The addresses and ports a translation rewrites to, as the agent answers
/// them.
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NatTranslationResponse {
    Snat {
        addr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port_range: Option<String>,
    },
    Dnat {
        addr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    Masquerade {
        interface: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port_range: Option<String>,
    },
    OneToOne {
        external: String,
        internal: String,
    },
    Redirect {
        port: u16,
    },
    PortForward {
        ext_port: String,
        int_addr: String,
        int_port: String,
    },
}

impl NatTranslationResponse {
    /// The rewrite written on one line, in the vocabulary the rule used.
    #[must_use]
    pub fn words(&self) -> String {
        fn with_ports(addr: &str, ports: Option<&String>) -> String {
            ports.map_or_else(|| addr.to_string(), |p| format!("{addr}:{p}"))
        }
        match self {
            Self::Snat { addr, port_range } => with_ports(addr, port_range.as_ref()),
            Self::Dnat { addr, port } => {
                port.map_or_else(|| addr.clone(), |p| format!("{addr}:{p}"))
            }
            Self::Masquerade {
                interface,
                port_range,
            } => with_ports(interface, port_range.as_ref()),
            Self::OneToOne { external, internal } => format!("{external} <-> {internal}"),
            Self::Redirect { port } => format!("localhost:{port}"),
            Self::PortForward {
                ext_port,
                int_addr,
                int_port,
            } => format!("{ext_port} -> {int_addr}:{int_port}"),
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct NptV6RuleResponse {
    pub id: String,
    pub enabled: bool,
    pub internal_prefix: String,
    pub external_prefix: String,
    pub prefix_len: u8,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

// ── Zones ─────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ZoneStatusResponse {
    pub enabled: bool,
    pub zone_count: usize,
    pub policy_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct ZoneResponse {
    pub id: String,
    pub interfaces: Vec<String>,
    pub default_policy: String,
}

#[derive(Deserialize, Serialize)]
pub struct ZonePolicyResponse {
    /// Stable identifier `{from}__{to}`, which is also what the delete route takes.
    pub id: String,
    pub from: String,
    pub to: String,
    pub policy: String,
    pub action: String,
}

// ── Policy routing ───────────────────────────

#[derive(Deserialize, Serialize)]
pub struct RoutingStatusResponse {
    pub enabled: bool,
    pub gateway_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct GatewayResponse {
    pub id: String,
    pub name: String,
    pub interface: String,
    pub gateway_ip: String,
    pub priority: u32,
    pub weight: u32,
    pub enabled: bool,
    pub status: String,
    pub health_status: String,
}

#[derive(Deserialize, Serialize)]
pub struct RouteResponse {
    pub destination: String,
    pub gateway_id: String,
    pub gateway_ip: String,
}

#[derive(Deserialize, Serialize)]
pub struct RoutePolicyResponse {
    pub id: String,
    pub priority: u32,
    pub source: Option<String>,
    pub zone: Option<String>,
    pub fwmark: Option<u32>,
    pub dscp: Option<u8>,
    pub gateway_id: Option<String>,
    pub table: Option<u32>,
    pub enabled: bool,
    pub state: String,
    pub rules: usize,
}

#[derive(Deserialize, Serialize)]
pub struct RoutePoliciesResponse {
    pub policies: Vec<RoutePolicyResponse>,
    pub written: bool,
    pub error: Option<String>,
}

// ── IDS ──────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct IdsStatusResponse {
    pub enabled: bool,
    pub mode: String,
    pub rule_count: usize,
}

/// Per-rule threshold detection, present only on rate-based IDS rules.
#[derive(Deserialize, Serialize)]
pub struct IdsThresholdResponse {
    pub threshold_type: String,
    pub count: u32,
    pub window_secs: u64,
    pub track_by: String,
}

/// What the imported Suricata rulesets compiled to.
#[derive(Deserialize, Serialize)]
pub struct SuricataReportResponse {
    pub rulesets: Vec<SuricataRulesetResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct SuricataRulesetResponse {
    pub source: String,
    pub total: usize,
    pub compiled: usize,
    pub native_rules: usize,
    pub disabled: usize,
    pub refused_share: f64,
    #[serde(default)]
    pub refused_by_keyword: Vec<SuricataKeywordCount>,
    #[serde(default)]
    pub refused: Vec<SuricataRefusalResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct SuricataKeywordCount {
    pub keyword: String,
    pub count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct SuricataRefusalResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    pub line: usize,
    pub keyword: String,
    pub reason: String,
}

#[derive(Deserialize, Serialize)]
pub struct IdsRuleResponse {
    pub id: String,
    pub description: String,
    pub severity: String,
    pub mode: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    /// Source-port match, set on rules watching the reply leg of a flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    pub pattern: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<IdsThresholdResponse>,
    /// Domain the rule matches on, for rules evaluated against resolved names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_pattern: Option<String>,
    /// How `domain_pattern` is read: `exact`, `wildcard` or `regex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_match_mode: Option<String>,
    /// Per-country threshold overrides, keyed by ISO 3166-1 alpha-2 code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_thresholds: Option<std::collections::BTreeMap<String, IdsThresholdResponse>>,
    /// Present only when another rule holds a kernel map slot this rule also claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_slot: Option<SlotContentionResponse>,
    /// Interface groups the rule is scoped to, in the words the agent's
    /// configuration file used. Empty is a floating rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

// ── GeoIP ───────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct GeoIpStatusResponse {
    pub enabled: bool,
    /// A database is loaded and answering.
    pub ready: bool,
}

#[derive(Deserialize, Serialize)]
pub struct GeoIpLookupResponse {
    pub ip: String,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
}

// ── DLP ──────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct DlpStatusResponse {
    pub enabled: bool,
    pub mode: String,
    pub pattern_count: usize,
}

#[derive(Deserialize, Serialize)]
pub struct DlpPatternResponse {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub regex: String,
    pub severity: String,
    pub data_type: String,
    /// `alert` or `block`, this pattern's own rather than the service's.
    #[serde(default)]
    pub mode: String,
    pub enabled: bool,
}

/// One workload the scope decided on.
#[derive(Deserialize, Serialize)]
pub struct DlpScopeWorkloadResponse {
    #[serde(default)]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub cgroup_id: Option<u64>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub pod: Option<String>,
    #[serde(default)]
    pub container: Option<String>,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub exe: Option<String>,
    pub rule: String,
}

impl DlpScopeWorkloadResponse {
    /// The workload as one line, in the vocabulary that resolved it: the pod
    /// where the node reads pods, the unit where it reads units, the cgroup
    /// where it reads neither.
    #[must_use]
    pub fn label(&self) -> String {
        if let (Some(namespace), Some(pod)) = (&self.namespace, &self.pod) {
            return format!("{namespace}/{pod}");
        }
        [
            &self.pod,
            &self.container,
            &self.unit,
            &self.exe,
            &self.cgroup,
        ]
        .into_iter()
        .flatten()
        .next()
        .cloned()
        .unwrap_or_else(|| "unknown".to_string())
    }
}

/// A rule that matched nothing, and why.
#[derive(Deserialize, Serialize)]
pub struct DlpScopeUnmatchedResponse {
    pub rule: String,
    pub selector: String,
    pub action: String,
    pub reason: String,
}

/// What the probes are reading right now.
#[derive(Deserialize, Serialize)]
pub struct DlpScopeResponse {
    pub mode: String,
    pub selectors: usize,
    pub allowed_cgroups: usize,
    pub enabled: bool,
    #[serde(default)]
    pub in_scope: Vec<DlpScopeWorkloadResponse>,
    #[serde(default)]
    pub excluded: Vec<DlpScopeWorkloadResponse>,
    #[serde(default)]
    pub unmatched: Vec<DlpScopeUnmatchedResponse>,
    pub unselected: usize,
    pub refreshed_unix: u64,
}

// ── TLS ──────────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct TlsStatusResponse {
    /// The request that asked reached the agent over TLS.
    pub tls: bool,
    pub negotiated_group: Option<String>,
    /// The negotiated group is a post-quantum hybrid.
    pub post_quantum: bool,
}

#[derive(Deserialize, Serialize)]
pub struct CertificateBody {
    /// `not_observable`, `not_captured` or `read`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
}

#[derive(Deserialize, Serialize)]
pub struct TlsHandshakeBody {
    pub client: String,
    pub client_port: u16,
    pub server: String,
    pub server_port: u16,
    pub observed_at_ns: u64,
    pub version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    pub cipher: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    pub key_exchange: String,
    pub posture: String,
    pub certificate: CertificateBody,
}

#[derive(Deserialize, Serialize)]
pub struct TlsHandshakesResponse {
    pub recording: bool,
    pub capacity: usize,
    pub handshakes: Vec<TlsHandshakeBody>,
}

#[derive(Deserialize, Serialize, Default)]
pub struct PostureSharesBody {
    pub post_quantum: f64,
    pub classical: f64,
    pub legacy_tls: f64,
    pub clear_text: f64,
}

#[derive(Deserialize, Serialize, Default)]
pub struct PostureCountsBody {
    pub connections: u64,
    pub post_quantum: u64,
    pub classical: u64,
    pub legacy_tls: u64,
    pub clear_text: u64,
    #[serde(default)]
    pub clear_text_protocols: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub shares: PostureSharesBody,
}

#[derive(Deserialize, Serialize)]
pub struct PostureEdgeBody {
    pub client: ServiceEndBody,
    pub server: ServiceEndBody,
    pub server_port: u16,
    #[serde(flatten)]
    pub counts: PostureCountsBody,
    #[serde(default)]
    pub suites: Vec<serde_json::Value>,
    #[serde(default)]
    pub unlisted_suites: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

#[derive(Deserialize, Serialize)]
pub struct LinkGroupCountBody {
    pub group: String,
    pub post_quantum: bool,
    pub handshakes: u64,
}

#[derive(Deserialize, Serialize)]
pub struct LinkPostureBody {
    pub link: String,
    pub mode: Option<String>,
    pub last_group: Option<String>,
    pub last_post_quantum: bool,
    pub last_at_unix: Option<u64>,
    #[serde(default)]
    pub groups: Vec<LinkGroupCountBody>,
}

#[derive(Deserialize, Serialize)]
pub struct CryptoPostureResponse {
    pub outbound_mode: String,
    pub all_required: bool,
    pub links: Vec<LinkPostureBody>,
    /// Absent from an agent that predates the signing block.
    #[serde(default)]
    pub signing: Option<SigningPostureBody>,
    /// Absent from an agent that predates the token block.
    #[serde(default)]
    pub tokens: Vec<TokenCosignatureBody>,
}

/// What a token from one key source must carry beside its classical
/// signature.
#[derive(Deserialize, Serialize)]
pub struct TokenCosignatureBody {
    pub source: String,
    pub configured: String,
    pub effective: String,
    pub ml_dsa_key_published: bool,
    pub reason: String,
}

/// Whether the kernel verifies the agent's programs, and what the agent does
/// about it.
#[derive(Deserialize, Serialize)]
pub struct SigningPostureBody {
    pub kernel_verifies_signatures: bool,
    pub bpf_lsm_active: bool,
    pub state: String,
    #[serde(default)]
    pub load_guard_attached: bool,
    #[serde(default)]
    pub refused_programs: u64,
    #[serde(default)]
    pub not_enforced_because: Option<String>,
    #[serde(default)]
    pub first_measured_under_guard: Option<bool>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize, Serialize)]
pub struct TlsPostureResponse {
    pub totals: PostureCountsBody,
    pub evicted_edges: u64,
    pub edges: Vec<PostureEdgeBody>,
}

// ── Aliases ──────────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct AliasStatusResponse {
    pub alias_count: usize,
}

// ── eBPF inventory ───────────────────────────

/// One uprobe the DLP module currently holds a link for.
#[derive(Deserialize, Serialize)]
pub struct UprobeEntry {
    pub lib: String,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub program: String,
    pub symbol: String,
    pub offset: u64,
    pub retprobe: bool,
    pub brokered: bool,
    pub sticky: bool,
}

#[derive(Deserialize, Serialize)]
pub struct UprobeInventoryResponse {
    pub libraries: usize,
    pub probes: Vec<UprobeEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct DropReasonEntry {
    pub reason: String,
    pub interface: String,
    pub packets: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct DropReasonsResponse {
    pub counting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub total: u64,
    pub uncounted: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub drops: Vec<DropReasonEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ProgramHolderEntry {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct NetworkProgramEntry {
    pub prog_id: u32,
    pub prog_type: String,
    pub name: String,
    pub tag: String,
    pub hook: String,
    pub place: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_uid: Option<u32>,
    #[serde(default)]
    pub holders: Vec<ProgramHolderEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct NetworkProgramsResponse {
    pub reading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub own_programs: usize,
    #[serde(default)]
    pub programs: Vec<NetworkProgramEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct RawSocketEntry {
    pub inode: u64,
    pub kind: String,
    pub protocol: String,
    pub interface: String,
    pub uid: u32,
    pub netns: u64,
    pub host_netns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    pub filter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_instructions: Option<u32>,
}

#[derive(Deserialize, Serialize)]
pub struct RawSocketsResponse {
    pub reading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub sockets: Vec<RawSocketEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct HiddenPortEntry {
    pub netns: u64,
    pub host_netns: bool,
    pub transport: String,
    pub address: String,
    pub port: u16,
}

#[derive(Deserialize, Serialize)]
pub struct UnreachableNamespaceEntry {
    pub netns: u64,
    pub reason: String,
}

#[derive(Default, Deserialize, Serialize)]
pub struct HiddenPortCounts {
    pub namespaces: u32,
    pub unreachable_namespaces: u32,
    pub probed: u32,
    pub unprobed: u32,
    pub refused: u32,
    pub explained_by_listener: u32,
    pub explained_by_time_wait: u32,
    pub explained_by_other_socket: u32,
    pub unconfirmed: u32,
    pub hidden: u32,
}

#[derive(Deserialize, Serialize)]
pub struct HiddenPortsResponse {
    pub reading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub probed_ports: usize,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub counts: HiddenPortCounts,
    #[serde(default)]
    pub hidden: Vec<HiddenPortEntry>,
    #[serde(default)]
    pub unreachable: Vec<UnreachableNamespaceEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct HiddenProcessEntry {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
pub struct HiddenProcessCounts {
    pub pid_space: u32,
    pub probed: u32,
    pub listed: u32,
    pub answered_unlisted: u32,
    pub explained_by_thread: u32,
    pub explained_by_exit: u32,
    pub unconfirmed: u32,
    pub reused: u32,
    pub hidden: u32,
}

#[derive(Deserialize, Serialize)]
pub struct HiddenProcessesResponse {
    pub reading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub pids_per_second: u32,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub counts: HiddenProcessCounts,
    #[serde(default)]
    pub hidden: Vec<HiddenProcessEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct PackageEntry {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<usize>,
}

#[derive(Deserialize, Serialize)]
pub struct PackageDatabaseEntry {
    pub manager: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
    #[serde(default)]
    pub packages: Vec<PackageEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct PackageRootEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub databases: Vec<PackageDatabaseEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct PackagesResponse {
    pub reading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub roots_not_read: u32,
    #[serde(default)]
    pub roots: Vec<PackageRootEntry>,
    #[serde(default)]
    pub executables_examined: u32,
    #[serde(default)]
    pub go_executables_not_read: u32,
    #[serde(default)]
    pub go_executables: Vec<GoExecutableEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct LoadedResponse {
    pub reading: bool,
    pub scanned_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub processes_listed: u32,
    #[serde(default)]
    pub processes_reread: u32,
    #[serde(default)]
    pub processes_not_read: u32,
    #[serde(default)]
    pub objects_not_listed: u32,
    #[serde(default)]
    pub objects: Vec<LoadedObjectEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct OwnerEntry {
    pub manager: String,
    pub name: String,
    pub version: String,
}

#[derive(Deserialize, Serialize)]
pub struct LoadedObjectEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pid: Option<u32>,
    pub path: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<OwnerEntry>,
    #[serde(default)]
    pub pids: Vec<u32>,
    #[serde(default)]
    pub processes: u32,
}

#[derive(Deserialize, Serialize)]
pub struct SurfaceInstalled {
    pub roots: u32,
    #[serde(default)]
    pub roots_not_read: u32,
    pub packages: u32,
    #[serde(default)]
    pub go_programs: u32,
}

#[derive(Deserialize, Serialize)]
pub struct SurfaceRuns {
    pub processes: u32,
    #[serde(default)]
    pub processes_not_read: u32,
    pub files_mapped: u32,
    #[serde(default)]
    pub files_not_listed: u32,
    #[serde(default)]
    pub files_unowned: u32,
    #[serde(default)]
    pub files_deleted: u32,
    pub packages_mapped: u32,
    pub packages_not_mapped: u32,
}

#[derive(Deserialize, Serialize)]
pub struct SurfaceListens {
    pub sockets: u32,
    pub took_traffic: u32,
    pub took_no_traffic: u32,
    pub unmeasured: u32,
    pub anywhere: u32,
    pub private_only: u32,
    pub blocked: u32,
    pub loopback: u32,
}

#[derive(Deserialize, Serialize)]
pub struct SurfaceResponse {
    pub inventory_read: bool,
    pub listeners_read: bool,
    #[serde(default)]
    pub scanned_at_ns: u64,
    pub installed: SurfaceInstalled,
    pub runs: SurfaceRuns,
    pub listens: SurfaceListens,
    #[serde(default)]
    pub reachable: Vec<ListeningEntry>,
    #[serde(default)]
    pub blocked: Vec<ListeningEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ListeningResponse {
    pub listeners_read: bool,
    pub inventory_read: bool,
    #[serde(default)]
    pub scanned_at_ns: u64,
    #[serde(default)]
    pub listeners: Vec<ListeningEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ListeningEntry {
    pub address: String,
    pub port: u16,
    pub protocol: String,
    pub scope: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    pub class: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default)]
    pub mapped_read: bool,
    #[serde(default)]
    pub packages: Vec<OwnerEntry>,
    #[serde(default)]
    pub unowned: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct GoModuleEntry {
    pub path: String,
    pub version: String,
    #[serde(default)]
    pub main: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct GoExecutableEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub path: String,
    #[serde(default)]
    pub pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_package: Option<String>,
    #[serde(default)]
    pub modules: Vec<GoModuleEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct IntentFieldEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub doc: String,
}

#[derive(Deserialize, Serialize)]
pub struct IntentEntry {
    pub name: String,
    pub family: String,
    pub hook: String,
    pub sources: Vec<String>,
    pub min_kernel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub fields: Vec<IntentFieldEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct RuleIntentEntry {
    pub name: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct HostRuleEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub severity: String,
    pub then: Vec<String>,
    pub state: String,
    pub intents: Vec<RuleIntentEntry>,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow: Option<HostShadowEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_fallback: Option<String>,
    pub spec: serde_json::Value,
}

#[derive(Deserialize, Serialize)]
pub struct HostShadowWorkloadEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    pub events: u64,
}

#[derive(Deserialize, Serialize)]
pub struct HostShadowEntry {
    pub events: u64,
    pub workloads: Vec<HostShadowWorkloadEntry>,
    pub unsampled: u64,
}

#[derive(Deserialize, Serialize)]
pub struct HostRulesResponse {
    pub matched: u64,
    pub shadow_since_ns: u64,
    pub dropped: u64,
    pub pending: usize,
    pub pending_refused: u64,
    pub counting: usize,
    pub counting_refused: u64,
    #[serde(default)]
    pub exempted: u64,
    #[serde(default)]
    pub exceptions: Vec<HostRuleExceptionEntry>,
    pub rules: Vec<HostRuleEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ShadowVerdictEntry {
    pub at_ns: u64,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    pub message: String,
}

#[derive(Deserialize, Serialize)]
pub struct MassEncryptionResponse {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub shadow: HostShadowEntry,
    pub recent: Vec<ShadowVerdictEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct WriteRefusalShadowResponse {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counting_since_ns: Option<u64>,
    pub shadow: HostShadowEntry,
    pub recent: Vec<ShadowVerdictEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct HostRefusalEntry {
    pub id: String,
    pub refused: u64,
    pub would_have: u64,
    pub lost: u64,
}

#[derive(Deserialize, Serialize)]
pub struct HostRefusalsResponse {
    pub route: String,
    pub attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    pub rules: Vec<HostRefusalEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct HostRuleExceptionEntry {
    pub id: String,
    pub rules: Vec<String>,
    pub workload: serde_json::Value,
}

#[derive(Deserialize, Serialize)]
pub struct HostIntentsResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    pub applicable: usize,
    pub intents: Vec<IntentEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ListenerEntry {
    pub address: String,
    pub port: u16,
    pub protocol: String,
    pub scope: String,
    pub sockets: u32,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub bound_at_boot_ns: u64,
    pub class: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_from: Vec<String>,
    pub decided_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_accepted_boot_ns: Option<u64>,
}

#[derive(Deserialize, Serialize)]
pub struct ListenersResponse {
    pub reading: bool,
    pub listeners: Vec<ListenerEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct ProgramTypeSupport {
    pub program_type: String,
    pub supported: bool,
}

#[derive(Deserialize, Serialize)]
pub struct HelperSupportEntry {
    pub program_type: String,
    pub helper: String,
    pub supported: bool,
}

#[derive(Deserialize, Serialize)]
pub struct MissingHelperEntry {
    pub object: String,
    pub program_type: String,
    pub helper: String,
    pub detail: String,
}

/// One link leading into a pod, as the coverage verdict reports it.
#[derive(Deserialize, Serialize)]
pub struct CoverageInterface {
    pub name: String,
    pub kind: String,
    pub attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Whether one class of a pod's traffic is observed, and why not.
#[derive(Deserialize, Serialize)]
pub struct CoverageClass {
    pub class: String,
    pub observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_by_pod_profile: Option<bool>,
}

/// The verdict for one pod.
#[derive(Deserialize, Serialize)]
pub struct PodCoverageEntry {
    pub uid: String,
    pub name: String,
    pub namespace: String,
    pub host_network: bool,
    pub level: String,
    pub interfaces: Vec<CoverageInterface>,
    pub classes: Vec<CoverageClass>,
    #[serde(default)]
    pub pod_profile_recommended: bool,
}

/// What the agent sees of each pod on its node.
#[derive(Deserialize, Serialize)]
pub struct EbpfCoverageResponse {
    pub uplinks_attached: bool,
    pub encapsulated: bool,
    pub links_without_pod: usize,
    pub uncovered: usize,
    pub partial: usize,
    pub full: usize,
    #[serde(default)]
    pub pod_profile_recommended: usize,
    pub pods: Vec<PodCoverageEntry>,
}

/// A guest as its hypervisor names it.
#[derive(Deserialize, Serialize)]
pub struct GuestIdentityEntry {
    pub name: String,
    pub id: String,
    pub source: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// What the agent protects of a guest from the host.
#[derive(Deserialize, Serialize)]
pub struct GuestProtectionEntry {
    pub covered: Vec<String>,
    pub not_covered: Vec<String>,
    pub reason: String,
}

/// One guest device on the agent's host.
#[derive(Deserialize, Serialize)]
pub struct GuestEntry {
    pub interface: String,
    pub ifindex: u32,
    pub kind: String,
    pub attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<GuestIdentityEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnamed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub protection: GuestProtectionEntry,
}

/// The virtual machines whose devices the agent found on its host.
#[derive(Deserialize, Serialize)]
pub struct GuestsResponse {
    pub named: usize,
    pub unnamed: usize,
    pub guests: Vec<GuestEntry>,
}

/// What the kernel answered when the agent probed it at startup.
///
/// `probed = false` means the probe could not run, not that the kernel lacks
/// anything: nothing was measured, and `reason` says why.
#[derive(Deserialize, Serialize)]
pub struct KernelFeaturesResponse {
    pub probed: bool,
    pub reason: Option<String>,
    pub load_mode: String,
    pub program_types: Vec<ProgramTypeSupport>,
    pub helpers: Vec<HelperSupportEntry>,
    pub missing_required: Vec<MissingHelperEntry>,
    pub attribution: AttributionReport,
    #[serde(default)]
    pub process_tracing: ProcessTracingReport,
    #[serde(default)]
    pub workload_firewall: WorkloadFirewallReport,
    #[serde(default)]
    pub process_signal: ProcessSignalReport,
    #[serde(default)]
    pub quarantine: QuarantineReport,
    /// Absent from an agent that predates the block, which is a different
    /// answer from a host where the BPF LSM is inactive.
    #[serde(default)]
    pub bpf_lsm: Option<BpfLsmReport>,
    /// Absent from an agent that predates the signed-load probe.
    #[serde(default)]
    pub bpf_prog_signing: Option<BpfProgSigningReport>,
    /// Absent from an agent that predates the list.
    #[serde(default)]
    pub network_executables: Option<NetworkExecutablesReport>,
    /// Absent from an agent that predates the write refusal.
    #[serde(default)]
    pub write_refusal: Option<WriteRefusalReport>,
    /// Absent from an agent that predates the guard.
    #[serde(default)]
    pub self_protection: Option<SelfProtectionReport>,
    /// Absent from an agent that predates the hand-over.
    #[serde(default)]
    pub preload: Option<PreloadReport>,
    /// Absent from an agent that predates the file kfunc probe.
    #[serde(default)]
    pub file_kfuncs: Option<FileKfuncReport>,
    /// Absent from an agent that predates the kfunc feature probe.
    #[serde(default)]
    pub kfunc_features: Option<KfuncFeaturesReport>,
    /// Absent from an agent that predates the capability report.
    #[serde(default)]
    pub capabilities: Option<Vec<CapabilityEntry>>,
    /// Absent from an agent that predates the degraded-program list.
    #[serde(default)]
    pub degraded_programs: Option<Vec<DegradedProgramEntry>>,
    /// Absent from an agent that predates the degraded-program list.
    #[serde(default)]
    pub weakened_rules: Option<Vec<WeakenedRuleEntry>>,
    /// Absent from an agent that predates the coded load failures.
    #[serde(default)]
    pub load_failures: Option<Vec<LoadFailureEntry>>,
}

/// The last load failure of one program, with its code and page.
#[derive(Deserialize, Serialize)]
pub struct LoadFailureEntry {
    pub program: String,
    pub error_code: String,
    pub doc: String,
    pub error: String,
}

/// A program running with an optional kfunc call neutralized.
#[derive(Deserialize, Serialize)]
pub struct DegradedProgramEntry {
    pub program: String,
    pub kfuncs: Vec<String>,
    pub declared: bool,
    pub reason: String,
}

/// A configured rule a degraded program cannot apply in full.
#[derive(Deserialize, Serialize)]
pub struct WeakenedRuleEntry {
    pub area: String,
    pub detail: String,
}

/// One capability above the kernel floor, as the node answered it.
#[derive(Deserialize, Serialize)]
pub struct CapabilityEntry {
    pub id: String,
    #[serde(default)]
    pub unlocks: String,
    pub active: bool,
    #[serde(default)]
    pub cause: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub since: String,
    #[serde(default)]
    pub fallback: String,
    #[serde(default)]
    pub hint: Option<String>,
}

/// The kernel facts a shipped program rests on, as the node answered.
#[derive(Deserialize, Serialize)]
pub struct KfuncFeaturesReport {
    pub probed: bool,
    #[serde(default)]
    pub features: Vec<KfuncFeatureEntry>,
}

/// One kernel fact on the node.
#[derive(Deserialize, Serialize)]
pub struct KfuncFeatureEntry {
    pub name: String,
    #[serde(default)]
    pub consumer: String,
    #[serde(default)]
    pub kfuncs: Vec<DeclaredKfuncEntry>,
    #[serde(default)]
    pub load_tested: bool,
    #[serde(default)]
    pub usable: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// One kfunc and whether the node's kernel declares it.
#[derive(Deserialize, Serialize)]
pub struct DeclaredKfuncEntry {
    pub name: String,
    #[serde(default)]
    pub declared: Option<bool>,
}

/// Whether the file kfuncs are usable on the node, and which condition failed.
#[derive(Deserialize, Serialize)]
pub struct FileKfuncReport {
    pub probed: bool,
    #[serde(default)]
    pub sleepable_lsm: Option<bool>,
    #[serde(default)]
    pub sleepable_reason: Option<String>,
    #[serde(default)]
    pub kfuncs: Vec<FileKfuncEntry>,
    #[serde(default)]
    pub remedy: Option<String>,
}

/// One file kfunc on the node.
#[derive(Deserialize, Serialize)]
pub struct FileKfuncEntry {
    pub name: String,
    #[serde(default)]
    pub declared: Option<bool>,
    pub usable: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Whether the agent's own maps and links are guarded on the node.
#[derive(Deserialize, Serialize)]
pub struct SelfProtectionReport {
    pub protected: bool,
    #[serde(default)]
    pub maps: usize,
    #[serde(default)]
    pub links: usize,
    #[serde(default)]
    pub tasks: usize,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Whether the agent on the node handed its kernel-reading programs over.
#[derive(Deserialize, Serialize)]
pub struct PreloadReport {
    pub handed_over: bool,
    #[serde(default)]
    pub held: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// What became of the write refusal on the node.
#[derive(Deserialize, Serialize)]
pub struct WriteRefusalReport {
    pub attached: bool,
    #[serde(default)]
    pub enforcing: bool,
    #[serde(default)]
    pub directories: usize,
    #[serde(default)]
    pub system_paths: usize,
    #[serde(default)]
    pub expected_writers: usize,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub marks: usize,
    #[serde(default)]
    pub reason: Option<String>,
}

/// What became of the network executables list on the node.
#[derive(Deserialize, Serialize)]
pub struct NetworkExecutablesReport {
    pub attached: bool,
    #[serde(default)]
    pub enforcing: bool,
    #[serde(default)]
    pub executables: usize,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Whether the kernel verifies BPF program signatures, as the node answered.
#[derive(Deserialize, Serialize)]
pub struct BpfProgSigningReport {
    pub probed: bool,
    pub verifies: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Whether the BPF LSM runs on the host, and what would make it run.
#[derive(Deserialize, Serialize)]
pub struct BpfLsmReport {
    pub active: bool,
    #[serde(default)]
    pub built: Option<bool>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub remedy: Option<String>,
}

impl From<&adapters::ebpf::BpfLsmStatus> for BpfLsmReport {
    fn from(status: &adapters::ebpf::BpfLsmStatus) -> Self {
        Self {
            active: status.active,
            built: status.built,
            modules: status.modules.clone(),
            reason: status.reason.clone(),
            remedy: status.remedy.clone(),
        }
    }
}

/// What this node can do to a workload short of stopping it. Defaulted on
/// decode for the same reason as the blocks below it.
#[derive(Deserialize, Serialize, Default)]
pub struct QuarantineReport {
    pub armed: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub window_ms: u64,
    #[serde(default)]
    pub tears_down_flows: bool,
    #[serde(default)]
    pub protected: usize,
}

/// What this node can do to the process behind a flow. Defaulted on decode
/// for the same reason as the two blocks below it.
#[derive(Deserialize, Serialize, Default)]
pub struct ProcessSignalReport {
    pub attached: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub signal: u32,
    #[serde(default)]
    pub window_ms: u64,
    #[serde(default)]
    pub protected: usize,
    #[serde(default)]
    pub immediate: bool,
    #[serde(default)]
    pub immediate_reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct AttributionReport {
    pub attached: bool,
    pub cgroup: String,
    pub hooks: Vec<String>,
    pub reason: Option<String>,
    pub brokered: bool,
}

/// What became of the workload firewall hooks. Defaulted on decode for the
/// same reason as the block below it.
#[derive(Deserialize, Serialize, Default)]
pub struct WorkloadFirewallReport {
    pub attached: bool,
    #[serde(default)]
    pub cgroup: String,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub brokered: bool,
    #[serde(default)]
    pub dns_rule: Option<DnsRuleReport>,
}

/// Which processes may resolve, and what the rule leaves out. Absent from an
/// agent that predates it, and while the block is off.
#[derive(Debug, Deserialize, Serialize)]
pub struct DnsRuleReport {
    pub mode: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub resolvers: Vec<String>,
    #[serde(default)]
    pub clients: usize,
    #[serde(default)]
    pub not_covered: Vec<String>,
}

/// What became of the two process tracepoints. Defaulted on decode, so an
/// older agent that reports none still answers this command.
// Each flag is a separate fact reported as it stands, not a state of one
// machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Deserialize, Serialize, Default)]
pub struct ProcessTracingReport {
    pub attached: bool,
    #[serde(default)]
    pub tracepoints: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub command_line: bool,
    #[serde(default)]
    pub command_line_kernel: bool,
    #[serde(default)]
    pub command_line_reason: Option<String>,
    #[serde(default)]
    pub lineage: bool,
    #[serde(default)]
    pub lineage_reason: Option<String>,
}

// ── Processes ────────────────────────────────

/// The process table, as `GET /api/v1/processes` answers it.
#[derive(Deserialize, Serialize)]
pub struct ProcessListResponse {
    pub tracing: ProcessTracingReport,
    pub stats: ProcessTableStatsResponse,
    pub processes: Vec<ProcessEntryResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct ProcessTableStatsResponse {
    pub capacity: usize,
    pub entries: usize,
    pub recorded: u64,
    pub replaced: u64,
    pub evicted: u64,
    pub purged: u64,
    pub missing_exit: u64,
    #[serde(default)]
    pub forks: u64,
    #[serde(default)]
    pub ancestors: usize,
    #[serde(default)]
    pub ancestor_capacity: usize,
    #[serde(default)]
    pub ancestors_evicted: u64,
}

/// One ancestor of a process, live or kept after its exit.
#[derive(Deserialize, Serialize)]
pub struct ProcessAncestorResponse {
    pub pid: u32,
    #[serde(default)]
    pub start_ns: Option<u64>,
    pub comm: String,
    pub identity: ProcessIdentityResponse,
    pub uid: u32,
    #[serde(default)]
    pub exited_at_ns: Option<u64>,
}

/// The chain above a process, parent first.
#[derive(Deserialize, Serialize)]
pub struct ProcessAncestryResponse {
    pub ancestors: Vec<ProcessAncestorResponse>,
    pub incomplete: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Deserialize, Serialize)]
pub struct ProcessEntryResponse {
    pub pid: u32,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    pub comm: String,
    pub identity: ProcessIdentityResponse,
    #[serde(default)]
    pub command_line: Option<String>,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    #[serde(default)]
    pub container: Option<ProcessContainerResponse>,
    pub started_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_start_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestry: Option<ProcessAncestryResponse>,
}

#[derive(Deserialize, Serialize)]
pub struct ProcessIdentityResponse {
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct ProcessContainerResponse {
    pub id: String,
    pub runtime: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
}

impl ProcessEntryResponse {
    /// What the row calls the executable: its path where the identity
    /// carries one, and the kernel's `comm` in brackets where it does not,
    /// so a row never silently claims a name it did not resolve.
    #[must_use]
    pub fn executable(&self) -> String {
        match self.identity.path.as_deref() {
            Some(path) => path.to_string(),
            None => format!("[{}]", self.comm),
        }
    }
}

// ── Operations ───────────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ReloadResponse {
    pub status: String,
    pub message: String,
}

/// One entry the configuration overlay lays over the file.
#[derive(Deserialize, Serialize)]
pub struct OverlayEntry {
    pub section: String,
    pub id: String,
    /// `put` or `remove`.
    pub change: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<serde_json::Value>,
    pub written_at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// What the configuration overlay holds.
#[derive(Deserialize, Serialize)]
pub struct OverlayList {
    pub api_writes: String,
    pub stored: bool,
    pub entries: Vec<OverlayEntry>,
}

/// What dropping overlay entries took back.
#[derive(Deserialize, Serialize)]
pub struct OverlayDrop {
    pub dropped: Vec<OverlayEntry>,
    pub reload: String,
}

/// What the agent answered about a section it was asked to check: valid, or
/// each reason it would refuse the write, where that can be placed.
#[derive(Deserialize, Serialize)]
pub struct ConfigCheck {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ConfigCheckIssue>,
}

#[derive(Deserialize, Serialize)]
pub struct ConfigCheckIssue {
    pub code: String,
    /// The page that explains the code, the problem's `type`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
}

/// The body of a `422`: the refusal and its reasons.
#[derive(Deserialize)]
struct UnprocessableBody {
    #[serde(default)]
    errors: Vec<ConfigCheckIssue>,
}

#[derive(Deserialize, Serialize)]
pub struct StopResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_seconds: Option<u64>,
}

// ── Threat intelligence URLs ────────────────────

#[derive(Deserialize, Serialize)]
pub struct UrlIocResponse {
    pub url: String,
    pub feed_id: String,
    pub confidence: u8,
    pub threat_type: String,
}

#[derive(Deserialize, Serialize)]
pub struct RefreshResponse {
    pub status: String,
    pub message: String,
}

// ── IPS blacklist mutation ─────────────────────

#[derive(Deserialize, Serialize)]
pub struct BlacklistMutationResponse {
    pub ip: String,
    pub reason: String,
    pub ttl_remaining_secs: u64,
}

// ── Conntrack flush ──────────────────────────

#[derive(Deserialize, Serialize)]
pub struct ConnTrackFlushResponse {
    pub flushed: usize,
}

/// Why the agent answered no TPM evidence.
#[derive(Deserialize)]
struct AttestationRefusalBody {
    reason: String,
}

/// The secret a TPM credential activation recovered, standard base64.
#[derive(Deserialize, Serialize)]
pub struct ActivateCredentialResponse {
    pub secret: String,
}

/// The agent's refusal: an RFC 9457 problem.
#[derive(Deserialize)]
struct ApiErrorBody {
    code: String,
    detail: String,
    /// The page that explains the code.
    #[serde(rename = "type", default)]
    doc: Option<String>,
}

impl ApiErrorBody {
    /// The refusal as one line: what was refused, its code and status, and
    /// the page that explains it.
    fn said(&self, status: reqwest::StatusCode) -> String {
        match &self.doc {
            Some(doc) => format!("{} ({}): {status} (see {doc})", self.detail, self.code),
            None => format!("{} ({}): {status}", self.detail, self.code),
        }
    }
}

/// The address a request is sent to. An IPv6 literal such as `::1` goes in
/// brackets, or its colons would read as the port.
fn base_url(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    }
}

impl ApiClient {
    pub fn new(host: &str, port: u16, token: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .tcp_nodelay(true)
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4)
            .build()
            .expect("failed to build HTTP client");
        let stream_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(STREAM_READ_TIMEOUT_SECS))
            .tcp_nodelay(true)
            .build()
            .expect("failed to build streaming HTTP client");
        Self {
            client,
            stream_client,
            base_url: base_url(host, port),
            token,
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.base_url));
        if let Some(ref token) = self.token {
            req = req.bearer_auth(token);
        }
        req
    }

    /// Same as [`Self::request`] but on the deadline-free client, for the
    /// routes whose answer is a stream rather than a body.
    fn stream_request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut req = self
            .stream_client
            .request(method, format!("{}{path}", self.base_url));
        if let Some(ref token) = self.token {
            req = req.bearer_auth(token);
        }
        req
    }

    /// One call to a route this client has no typed method for, answered as
    /// the JSON the agent sent, `null` for an empty body. For a binary that
    /// extends the command line with routes of its own: the route stays a
    /// literal at the call site, right after its method, where the parity
    /// check reads it.
    pub async fn send_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let mut req = self.request(method, path);
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if !resp.status().is_success() {
            return handle_response(resp).await;
        }
        let bytes = resp.bytes().await.context("failed to read response body")?;
        if bytes.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&bytes).context("failed to parse response body")
    }

    /// One call to a route answering in text rather than JSON (a list of
    /// addresses, an export), the body as the agent sent it. The route stays
    /// a literal at the call site, as for [`Self::send_json`].
    pub async fn send_text(&self, method: reqwest::Method, path: &str) -> anyhow::Result<String> {
        let resp = self
            .request(method, path)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if !resp.status().is_success() {
            return handle_response(resp).await;
        }
        resp.text().await.context("failed to read response body")
    }

    /// One call to a route answering in bytes (a capture, an archive),
    /// written to `to` as it arrives and on the deadline-free client, so a
    /// large answer neither sits in memory nor times out. Returns how many
    /// bytes were written. A refusal leaves `to` untouched. The route stays a
    /// literal at the call site, as for [`Self::send_json`].
    pub async fn download(
        &self,
        method: reqwest::Method,
        path: &str,
        to: &std::path::Path,
    ) -> anyhow::Result<u64> {
        use std::io::Write as _;
        let mut resp = self
            .stream_request(method, path)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if !resp.status().is_success() {
            return handle_response(resp).await;
        }
        let mut file =
            std::fs::File::create(to).with_context(|| format!("cannot create {}", to.display()))?;
        let mut written = 0u64;
        while let Some(chunk) = resp.chunk().await.context("download interrupted")? {
            file.write_all(&chunk)
                .with_context(|| format!("cannot write {}", to.display()))?;
            written += chunk.len() as u64;
        }
        file.sync_all()
            .with_context(|| format!("cannot write {}", to.display()))?;
        Ok(written)
    }

    /// Open a Server-Sent Events route this client has no typed method for.
    /// The route, with its query, stays a literal at the call site, as for
    /// [`Self::send_json`].
    pub async fn open_event_stream(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<SseStream, StreamOpenError> {
        let req = self.stream_request(method, path);
        self.open_stream(req, None).await
    }

    // ── Health ──────────────────────────────────────────────────────

    pub async fn healthz(&self) -> anyhow::Result<HealthResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/healthz")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn readyz(&self) -> anyhow::Result<ReadyResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/readyz")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        // readyz returns 503 with valid JSON when eBPF is not loaded (degraded mode).
        // Accept both 200 and 503 as valid responses.
        resp.json::<ReadyResponse>()
            .await
            .context("failed to parse readyz response")
    }

    /// The status code `/readyz` (`ready`) or `/healthz` answers, for a
    /// container probe that judges by it rather than by the body.
    pub async fn probe_status(&self, ready: bool) -> anyhow::Result<u16> {
        let req = if ready {
            self.request(reqwest::Method::GET, "/readyz")
        } else {
            self.request(reqwest::Method::GET, "/healthz")
        };
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        Ok(resp.status().as_u16())
    }

    // ── Agent Status ────────────────────────────────────────────────

    pub async fn get_status(&self) -> anyhow::Result<AgentStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/agent/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// `GET /api/v1/agent/identity` - operator-managed metadata.
    pub async fn get_identity(&self) -> anyhow::Result<AgentIdentityResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/agent/identity")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Metrics ─────────────────────────────────────────────────────

    pub async fn metrics(&self) -> anyhow::Result<String> {
        let resp = self
            .request(reqwest::Method::GET, "/metrics")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if resp.status().is_success() {
            return resp.text().await.context("failed to read metrics body");
        }
        bail!("request failed with status {}", resp.status());
    }

    // ── Firewall ────────────────────────────────────────────────────

    pub async fn list_rules(&self) -> anyhow::Result<Vec<RuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_rule(&self, body: &serde_json::Value) -> anyhow::Result<RuleResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/firewall/rules")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_rule(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/firewall/rules/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    /// What the workload policy lets a workload reach.
    ///
    /// The query is passed through as it was typed rather than normalised,
    /// because the agent is what matches a selector and a second opinion
    /// here would answer about a workload the kernel never saw.
    pub async fn workload_reach(
        &self,
        query: &[(&str, String)],
    ) -> anyhow::Result<WorkloadReachResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/workload/reach")
            .query(query)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// The workload rules in force, with what each has refused.
    pub async fn workload_rules(&self) -> anyhow::Result<WorkloadRulesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/workload/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// What each shadow rule would have done since counting started.
    pub async fn firewall_shadow(&self) -> anyhow::Result<ShadowReportResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/shadow")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// What each rule naming a destination by name has resolved.
    pub async fn workload_fqdn(&self) -> anyhow::Result<WorkloadFqdnResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/workload/fqdn")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// The containers whose labels carry policy, and what came of them.
    pub async fn workload_labels(&self) -> anyhow::Result<ContainerLabelsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/workload/labels")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── L7 ──────────────────────────────────────────────────────────

    pub async fn list_l7_rules(&self) -> anyhow::Result<Vec<L7RuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/firewall/l7-rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_l7_rule(&self, body: &serde_json::Value) -> anyhow::Result<L7RuleResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/firewall/l7-rules")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_l7_rule(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/firewall/l7-rules/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── IPS ─────────────────────────────────────────────────────────

    pub async fn list_ips_rules(&self) -> anyhow::Result<Vec<IpsRuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ips/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_ips_blacklist(&self) -> anyhow::Result<Vec<BlacklistEntryResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ips/blacklist")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_ips_domain_blocks(&self) -> anyhow::Result<Vec<DomainBlockResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ips/domain-blocks")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn patch_ips_mode(&self, id: &str, mode: &str) -> anyhow::Result<()> {
        let body = serde_json::json!({ "mode": mode });
        let resp = self
            .request(reqwest::Method::PATCH, &format!("/api/v1/ips/rules/{id}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        if let Ok(body) = resp.json::<ApiErrorBody>().await {
            bail!("{}", body.said(status));
        }
        bail!("request failed with status {status}");
    }

    // ── Rate Limiting ───────────────────────────────────────────────

    pub async fn list_ratelimit_rules(&self) -> anyhow::Result<Vec<RateLimitRuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ratelimit/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_ratelimit_rule(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<RateLimitRuleResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/ratelimit/rules")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_ratelimit_rule(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/ratelimit/rules/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── Threat Intelligence ─────────────────────────────────────────

    pub async fn threatintel_status(&self) -> anyhow::Result<ThreatIntelStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/threatintel/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_iocs(&self) -> anyhow::Result<Vec<IocResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/threatintel/iocs")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_feeds(&self) -> anyhow::Result<Vec<FeedResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/threatintel/feeds")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Alerts ──────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn list_alerts(
        &self,
        component: Option<&str>,
        severity: Option<&str>,
        tactic: Option<&str>,
        technique: Option<&str>,
        triage: &TriageFilter,
        limit: u64,
        offset: u64,
    ) -> anyhow::Result<AlertListResponse> {
        let mut req = self.request(reqwest::Method::GET, "/api/v1/alerts");
        req = req.query(&[("limit", limit.to_string()), ("offset", offset.to_string())]);
        if let Some(c) = component {
            req = req.query(&[("component", c)]);
        }
        if let Some(s) = severity {
            req = req.query(&[("min_severity", s)]);
        }
        if let Some(t) = tactic {
            req = req.query(&[("tactic", t)]);
        }
        if let Some(t) = technique {
            req = req.query(&[("technique", t)]);
        }
        if let Some(s) = triage.status.as_deref() {
            req = req.query(&[("status", s)]);
        }
        if let Some(a) = triage.assignee.as_deref() {
            req = req.query(&[("assignee", a)]);
        }
        if triage.unassigned {
            req = req.query(&[("unassigned", "true")]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// One stored alert by identifier.
    ///
    /// A console opens a row out of the queue without paging the queue again
    /// to find it, and the fields it reads are the queue's own.
    pub async fn get_alert(&self, id: &str) -> anyhow::Result<AlertResponse> {
        let resp = self
            .request(reqwest::Method::GET, &format!("/api/v1/alerts/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn mark_false_positive(&self, id: &str) -> anyhow::Result<FalsePositiveResponse> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &format!("/api/v1/alerts/{id}/false-positive"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Change one alert's status or assignee, or append a note.
    pub async fn triage_alert(
        &self,
        id: &str,
        change: &TriageBody,
    ) -> anyhow::Result<TriageResponse> {
        let resp = self
            .request(
                reqwest::Method::PATCH,
                &format!("/api/v1/alerts/{id}/triage"),
            )
            .json(&change.to_json())
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Apply one change to many alerts.
    pub async fn triage_alerts(
        &self,
        ids: &[String],
        change: &TriageBody,
    ) -> anyhow::Result<BulkTriageResponse> {
        let mut body = change.to_json();
        if let serde_json::Value::Object(map) = &mut body {
            map.insert("ids".into(), ids.into());
        }
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/alerts/triage")
            .json(&body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── MITRE ATT&CK ──────────────────────────────────────────────────

    pub async fn mitre_coverage(&self) -> anyhow::Result<MitreCoverageResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/mitre/coverage")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Captures ──────────────────────────────────────────────────────

    pub async fn start_capture(
        &self,
        filter: &str,
        duration_secs: u64,
        snap_length: u32,
        interface: Option<&str>,
    ) -> anyhow::Result<CaptureResponse> {
        let body = StartCaptureBody {
            filter: filter.to_string(),
            duration_seconds: duration_secs,
            snap_length,
            interface: interface.map(String::from),
        };
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/captures/manual")
            .json(&body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn stop_capture(&self, id: &str) -> anyhow::Result<CaptureResponse> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/captures/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_captures(&self) -> anyhow::Result<CaptureListResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/captures")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Responses ─────────────────────────────────────────────────────

    pub async fn list_responses(&self) -> anyhow::Result<ResponseListResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/responses")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_response(
        &self,
        action: &str,
        target: &str,
        ttl: &str,
        rate_pps: Option<u64>,
    ) -> anyhow::Result<ResponseActionResponse> {
        let body = CreateResponseBody {
            action: action.to_string(),
            target: target.to_string(),
            ttl: ttl.to_string(),
            rate_pps,
        };
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/responses/manual")
            .json(&body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn revoke_response(&self, id: &str) -> anyhow::Result<ResponseActionResponse> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/responses/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Processes ─────────────────────────────────────────────────────

    pub async fn list_processes(&self) -> anyhow::Result<ProcessListResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/processes")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn get_process(&self, pid: u32) -> anyhow::Result<ProcessEntryResponse> {
        let resp = self
            .request(reqwest::Method::GET, &format!("/api/v1/processes/{pid}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Fingerprints ──────────────────────────────────────────────────

    pub async fn fingerprint_summary(&self) -> anyhow::Result<FingerprintSummaryResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/fingerprints/summary")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── DNS Intelligence ─────────────────────────────────────────────

    pub async fn dns_cache(
        &self,
        domain: Option<&str>,
        ip: Option<&str>,
        page: usize,
        page_size: usize,
    ) -> anyhow::Result<DnsCacheListResponse> {
        let mut req = self.request(reqwest::Method::GET, "/api/v1/dns/cache");
        req = req.query(&[
            ("page", page.to_string()),
            ("page_size", page_size.to_string()),
        ]);
        if let Some(d) = domain {
            req = req.query(&[("domain", d)]);
        }
        if let Some(i) = ip {
            req = req.query(&[("ip", i)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn dns_stats(&self) -> anyhow::Result<DnsStatsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dns/stats")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn dns_blocklist(&self) -> anyhow::Result<Vec<BlocklistRuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dns/blocklist")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn dns_flush(&self) -> anyhow::Result<DnsFlushResponse> {
        let resp = self
            .request(reqwest::Method::DELETE, "/api/v1/dns/cache")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Domain Intelligence ──────────────────────────────────────────

    pub async fn list_domain_reputations(
        &self,
        domain: Option<&str>,
        min_score: Option<f64>,
        page: usize,
        page_size: usize,
    ) -> anyhow::Result<DomainReputationListResponse> {
        let mut req = self.request(reqwest::Method::GET, "/api/v1/domains/reputation");
        req = req.query(&[
            ("page", page.to_string()),
            ("page_size", page_size.to_string()),
        ]);
        if let Some(d) = domain {
            req = req.query(&[("domain", d)]);
        }
        if let Some(s) = min_score {
            req = req.query(&[("min_score", s.to_string())]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn domain_block(&self, domain: &str) -> anyhow::Result<BlocklistAddResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/domains/blocklist")
            .json(&serde_json::json!({ "domain": domain }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn domain_unblock(&self, domain: &str) -> anyhow::Result<BlocklistRemoveResponse> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/domains/blocklist/{domain}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Flow Export ─────────────────────────────────────────────────

    pub async fn flow_export_status(&self) -> anyhow::Result<FlowExportStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/flows/export")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Service graph ───────────────────────────────────────────────

    pub async fn service_graph(&self, minutes: u64) -> anyhow::Result<ServiceGraphResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/services/graph")
            .query(&[("minutes", minutes.to_string())])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Connection Tracking ─────────────────────────────────────────

    pub async fn conntrack_status(&self) -> anyhow::Result<ConnTrackStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/conntrack/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_connections(&self, limit: usize) -> anyhow::Result<Vec<ConnectionResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/conntrack/connections")
            .query(&[("limit", limit.to_string())])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Network policy ───────────────────────────────

    pub async fn replay_netpol(
        &self,
        body: &NetpolReplayBody,
    ) -> anyhow::Result<NetpolReplayResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/netpol/replay")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Packet trace ───────────────────────────────

    pub async fn trace(&self, body: &TraceBody) -> anyhow::Result<TraceResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/trace")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Learning mode ───────────────────────────────

    pub async fn start_learning(
        &self,
        body: &StartLearningBody,
    ) -> anyhow::Result<LearningSessionResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/learning/sessions")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn learning_sessions(&self) -> anyhow::Result<Vec<LearningSessionResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/learning/sessions")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn learning_session(&self, id: &str) -> anyhow::Result<LearningSessionResponse> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/learning/sessions/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn stop_learning(&self, id: &str) -> anyhow::Result<LearningSessionResponse> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &format!("/api/v1/learning/sessions/{id}/stop"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn learning_edges(&self, id: &str) -> anyhow::Result<LearningEdgesResponse> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/learning/sessions/{id}/edges"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn learning_policy(&self, id: &str) -> anyhow::Result<LearningPolicyResponse> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/learning/sessions/{id}/policy"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn learning_segmentation(
        &self,
        id: &str,
    ) -> anyhow::Result<LearningSegmentationResponse> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/learning/sessions/{id}/segmentation"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── eBPF Status ──────────────────────────────────────────────────

    pub async fn ebpf_status(&self) -> anyhow::Result<EbpfStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── DDoS Protection ──────────────────────────────────────────────

    pub async fn ddos_status(&self) -> anyhow::Result<DdosStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ddos/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn ddos_attacks(&self) -> anyhow::Result<Vec<DdosAttackResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ddos/attacks")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn ddos_history(&self, limit: usize) -> anyhow::Result<Vec<DdosAttackResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ddos/attacks/history")
            .query(&[("limit", limit.to_string())])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn ddos_policies(&self) -> anyhow::Result<Vec<DdosPolicyResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ddos/policies")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_ddos_policy(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<DdosPolicyResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/ddos/policies")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_ddos_policy(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/ddos/policies/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── Audit ───────────────────────────────────────────────────────

    pub async fn list_audit_logs(
        &self,
        component: Option<&str>,
        action: Option<&str>,
        limit: u64,
        offset: u64,
    ) -> anyhow::Result<AuditLogResponse> {
        let mut req = self.request(reqwest::Method::GET, "/api/v1/audit/logs");
        req = req.query(&[("limit", limit.to_string()), ("offset", offset.to_string())]);
        if let Some(c) = component {
            req = req.query(&[("component", c)]);
        }
        if let Some(a) = action {
            req = req.query(&[("action", a)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn rule_history(&self, id: &str) -> anyhow::Result<RuleHistoryResponse> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/audit/rules/{id}/history"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Load Balancer ──────────────────────────────────────────────

    pub async fn lb_status(&self) -> anyhow::Result<LbStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/lb/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_lb_services(&self) -> anyhow::Result<Vec<LbServiceResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/lb/services")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn get_lb_service(&self, id: &str) -> anyhow::Result<LbServiceDetailResponse> {
        let resp = self
            .request(reqwest::Method::GET, &format!("/api/v1/lb/services/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_lb_service(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<LbServiceResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/lb/services")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_lb_service(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/lb/services/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    pub async fn list_lb_vips(&self) -> anyhow::Result<LbVipStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/lb/vips")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn apply_lb_announce(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<LbVipStatusResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/lb/vips")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn lb_vip_bgp(&self) -> anyhow::Result<LbVipBgpResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/lb/vips/bgp")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn grant_lb_vip_speaker(&self, seconds: u32) -> anyhow::Result<LbVipStatusResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/lb/vips/grant")
            .json(&serde_json::json!({ "seconds": seconds }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── QoS ────────────────────────────────────────────────────────

    pub async fn qos_status(&self) -> anyhow::Result<QosStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/qos/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn qos_shaping(&self) -> anyhow::Result<QosShapingResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/qos/shaping")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_qos_pipes(&self) -> anyhow::Result<Vec<QosPipeResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/qos/pipes")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_qos_pipe(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<QosPipeResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/qos/pipes")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_qos_pipe(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/qos/pipes/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    pub async fn list_qos_queues(&self) -> anyhow::Result<Vec<QosQueueResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/qos/queues")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_qos_queue(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<QosQueueResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/qos/queues")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_qos_queue(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/qos/queues/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    pub async fn list_qos_classifiers(&self) -> anyhow::Result<Vec<QosClassifierResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/qos/classifiers")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_qos_classifier(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<QosClassifierResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/qos/classifiers")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_qos_classifier(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/qos/classifiers/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── NAT ───────────────────────────────────────────────────────

    pub async fn nat_status(&self) -> anyhow::Result<NatStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/nat/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_nat_rules(&self) -> anyhow::Result<Vec<NatRuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/nat/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_nptv6_rules(&self) -> anyhow::Result<Vec<NptV6RuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/nat/nptv6")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_nptv6_rule(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<NptV6RuleResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/nat/nptv6")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_nptv6_rule(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/nat/nptv6/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── Zones ───────────────────────────────────────────────────────

    pub async fn zone_status(&self) -> anyhow::Result<ZoneStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/zones/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_zones(&self) -> anyhow::Result<Vec<ZoneResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/zones")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_zone(&self, body: &serde_json::Value) -> anyhow::Result<ZoneResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/zones")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_zone(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(reqwest::Method::DELETE, &format!("/api/v1/zones/{id}"))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    pub async fn list_zone_policies(&self) -> anyhow::Result<Vec<ZonePolicyResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/zones/policies")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_zone_policy(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<ZonePolicyResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/zones/policies")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_zone_policy(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/zones/policies/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── Policy routing ──────────────────────────────────────────────

    pub async fn routing_status(&self) -> anyhow::Result<RoutingStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/routing/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_gateways(&self) -> anyhow::Result<Vec<GatewayResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/routing/gateways")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn create_gateway(
        &self,
        body: &serde_json::Value,
    ) -> anyhow::Result<GatewayResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/routing/gateways")
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn delete_gateway(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/routing/gateways/{id}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    pub async fn list_routes(&self) -> anyhow::Result<Vec<RouteResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/routing/routes")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_route_policies(&self) -> anyhow::Result<RoutePoliciesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/routing/policies")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── IDS ─────────────────────────────────────────────────────────

    pub async fn ids_status(&self) -> anyhow::Result<IdsStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ids/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_ids_rules(&self) -> anyhow::Result<Vec<IdsRuleResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ids/rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn ids_suricata_report(&self) -> anyhow::Result<SuricataReportResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ids/suricata/report")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── GeoIP ───────────────────────────────────────────────────────

    pub async fn geoip_status(&self) -> anyhow::Result<GeoIpStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/geoip/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn geoip_lookup(&self, ip: &str) -> anyhow::Result<GeoIpLookupResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/geoip/lookup")
            .query(&[("ip", ip)])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── DLP ─────────────────────────────────────────────────────────

    pub async fn dlp_status(&self) -> anyhow::Result<DlpStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dlp/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn list_dlp_patterns(&self) -> anyhow::Result<Vec<DlpPatternResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dlp/patterns")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn dlp_scope(&self) -> anyhow::Result<DlpScopeResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dlp/scope")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── TLS ─────────────────────────────────────────────────────────

    pub async fn tls_status(&self) -> anyhow::Result<TlsStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/tls/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn tls_posture(&self) -> anyhow::Result<TlsPostureResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/tls/posture")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn crypto_posture(&self) -> anyhow::Result<CryptoPostureResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/crypto/posture")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn tls_handshakes(&self, limit: usize) -> anyhow::Result<TlsHandshakesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/tls/handshakes")
            .query(&[("limit", limit.to_string())])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Aliases ─────────────────────────────────────────────────────

    pub async fn alias_status(&self) -> anyhow::Result<AliasStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/aliases/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn set_alias_content(
        &self,
        id: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .request(
                reqwest::Method::PUT,
                &format!("/api/v1/aliases/{id}/content"),
            )
            .json(body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── TPM attestation ─────────────────────────────────────────────

    /// The quote over `nonce` (64 hexadecimal characters) with the IMA log
    /// read from byte `ima_from`, as the agent wrote it, so a verifier reads
    /// the same document the agent answered.
    pub async fn tpm_quote(&self, nonce: &str, ima_from: u64) -> anyhow::Result<serde_json::Value> {
        let ima_from = ima_from.to_string();
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/attestation/quote")
            .query(&[("nonce", nonce), ("ima_from", ima_from.as_str())])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_attestation_response(resp).await
    }

    pub async fn tpm_enrolment(&self) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/attestation/enrolment")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_attestation_response(resp).await
    }

    /// Hands the TPM a credential made for its attestation key and reads back
    /// the secret, both standard base64.
    pub async fn tpm_activate_credential(
        &self,
        credential_blob: &str,
        encrypted_secret: &str,
    ) -> anyhow::Result<ActivateCredentialResponse> {
        let resp = self
            .request(
                reqwest::Method::POST,
                "/api/v1/attestation/activate-credential",
            )
            .json(&serde_json::json!({
                "credential_blob": credential_blob,
                "encrypted_secret": encrypted_secret,
            }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_attestation_response(resp).await
    }

    // ── eBPF inventory ──────────────────────────────────────────────

    pub async fn list_uprobes(&self) -> anyhow::Result<UprobeInventoryResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/uprobes")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn drop_reasons(&self) -> anyhow::Result<DropReasonsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/drop-reasons")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn foreign_programs(&self) -> anyhow::Result<NetworkProgramsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/foreign-programs")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn exposure_listeners(&self) -> anyhow::Result<ListenersResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/exposure/listeners")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn host_rules(&self) -> anyhow::Result<HostRulesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/host-rules")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn mass_encryption(&self) -> anyhow::Result<MassEncryptionResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/host-rules/mass-encryption")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn write_refusal_shadow(&self) -> anyhow::Result<WriteRefusalShadowResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/host-rules/write-refusal")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn host_refusals(&self) -> anyhow::Result<HostRefusalsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/host-rules/refusals")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn host_intents(&self) -> anyhow::Result<HostIntentsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/host-rules/intents")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn raw_sockets(&self) -> anyhow::Result<RawSocketsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/raw-sockets")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn hidden_ports(&self) -> anyhow::Result<HiddenPortsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/hidden-ports")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn hidden_processes(&self) -> anyhow::Result<HiddenProcessesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/hidden-processes")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn surface_packages(&self) -> anyhow::Result<PackagesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/surface/packages")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn surface_sbom(&self, pid: u32, format: &str) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/surface/packages/{pid}/sbom"),
            )
            .query(&[("format", format)])
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn surface_loaded(&self) -> anyhow::Result<LoadedResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/surface/loaded")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn surface(&self) -> anyhow::Result<SurfaceResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/surface")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn surface_listening(&self) -> anyhow::Result<ListeningResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/surface/listening")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn kernel_features(&self) -> anyhow::Result<KernelFeaturesResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/kernel-features")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn ebpf_coverage(&self) -> anyhow::Result<EbpfCoverageResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/coverage")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn guests(&self) -> anyhow::Result<GuestsResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/ebpf/guests")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Operations ──────────────────────────────────────────────────

    pub async fn get_config(&self) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/config")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Write one section of the configuration file and reload.
    ///
    /// The document is rooted at the section's own key, exactly as
    /// `get_config` renders it, so the text an operator edited is the text
    /// that goes back.
    pub async fn put_config_section(
        &self,
        section: &str,
        yaml: &str,
    ) -> anyhow::Result<ReloadResponse> {
        let resp = self
            .request(reqwest::Method::PUT, &format!("/api/v1/config/{section}"))
            .json(&serde_json::json!({ "yaml": yaml }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Check one section the way a write of it is checked, without writing
    /// it. A refusal is an answer here, not a failure: it carries each
    /// reason, placed in `yaml` where it can be.
    pub async fn check_config_section(
        &self,
        section: &str,
        yaml: &str,
    ) -> anyhow::Result<ConfigCheck> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &format!("/api/v1/config/{section}/validate"),
            )
            .json(&serde_json::json!({ "yaml": yaml }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        if resp.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            let body: UnprocessableBody =
                resp.json().await.context("failed to parse response body")?;
            return Ok(ConfigCheck {
                valid: false,
                errors: body.errors,
            });
        }
        handle_response(resp).await
    }

    /// The JSON Schema of one section of the configuration.
    pub async fn get_config_section_schema(
        &self,
        section: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/config/{section}/schema"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn reload_config(&self) -> anyhow::Result<ReloadResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/config/reload")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// What the configuration overlay lays over the file, one section or
    /// all of them.
    pub async fn list_config_overlay(&self, section: Option<&str>) -> anyhow::Result<OverlayList> {
        let mut req = self.request(reqwest::Method::GET, "/api/v1/config/overlay");
        if let Some(section) = section {
            req = req.query(&[("section", section)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Drop overlay entries: one (`section` and `id`), a section, or all.
    pub async fn drop_config_overlay(
        &self,
        section: Option<&str>,
        id: Option<&str>,
        all: bool,
    ) -> anyhow::Result<OverlayDrop> {
        let mut req = self.request(reqwest::Method::DELETE, "/api/v1/config/overlay");
        if all {
            req = req.query(&[("all", "true")]);
        }
        if let Some(section) = section {
            req = req.query(&[("section", section)]);
        }
        if let Some(id) = id {
            req = req.query(&[("id", id)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// Stop the agent; it answers before it ends.
    pub async fn stop_agent(&self, reason: Option<&str>) -> anyhow::Result<StopResponse> {
        let body = serde_json::json!({ "reason": reason });
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/agent/stop")
            .json(&body)
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Threat intelligence URLs and refresh ────────────────────────

    pub async fn list_url_iocs(&self) -> anyhow::Result<Vec<UrlIocResponse>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/threatintel/urls")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn refresh_feeds(&self, feed_id: Option<&str>) -> anyhow::Result<RefreshResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/threatintel/feeds/refresh")
            .json(&serde_json::json!({ "feed_id": feed_id }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── IPS blacklist mutation ──────────────────────────────────────

    pub async fn add_blacklist_entry(
        &self,
        ip: &str,
        reason: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<BlacklistMutationResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/ips/blacklist")
            .json(&serde_json::json!({
                "ip": ip,
                "reason": reason,
                "ttl_secs": ttl_secs,
            }))
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    /// The route answers 204 with no body, so success carries nothing to parse.
    pub async fn remove_blacklist_entry(&self, ip: &str) -> anyhow::Result<()> {
        let resp = self
            .request(
                reqwest::Method::DELETE,
                &format!("/api/v1/ips/blacklist/{ip}"),
            )
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_delete(resp).await
    }

    // ── DNS status and conntrack flush ──────────────────────────────

    pub async fn dns_status(&self) -> anyhow::Result<DnsStatusResponse> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/dns/status")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    pub async fn conntrack_flush(&self) -> anyhow::Result<ConnTrackFlushResponse> {
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/conntrack/flush")
            .send()
            .await
            .map_err(|e| connection_error(&self.base_url, &e))?;
        handle_response(resp).await
    }

    // ── Server-Sent Events ───────────────────────────────────────────

    /// Open the live alert stream. `resume_from` is the id of the last alert
    /// already printed; the agent replays what came after it from its own
    /// buffer, so a reconnect does not leave a hole.
    pub async fn stream_alerts(
        &self,
        component: Option<&str>,
        severity_min: Option<&str>,
        resume_from: Option<&str>,
    ) -> Result<SseStream, StreamOpenError> {
        let mut req = self.stream_request(reqwest::Method::GET, "/api/v1/alerts/stream");
        if let Some(component) = component {
            req = req.query(&[("component", component)]);
        }
        if let Some(severity_min) = severity_min {
            req = req.query(&[("severity_min", severity_min)]);
        }
        if let Some(resume_from) = resume_from {
            req = req.header("Last-Event-ID", resume_from);
        }
        self.open_stream(req, resume_from).await
    }

    /// Open the live conntrack lifecycle stream. The route answers 404 where
    /// the poller has nothing to read, which is what a kernel built without
    /// `CONFIG_NF_CONNTRACK_PROCFS` gives, so the caller falls back to polling
    /// the connection list rather than retrying for ever.
    pub async fn stream_conntrack_events(&self) -> Result<SseStream, StreamOpenError> {
        let req = self.stream_request(reqwest::Method::GET, "/api/v1/conntrack/events");
        self.open_stream(req, None).await
    }

    async fn open_stream(
        &self,
        req: reqwest::RequestBuilder,
        resume_from: Option<&str>,
    ) -> Result<SseStream, StreamOpenError> {
        let resp = req
            .header("Accept", "text/event-stream")
            .send()
            .await
            .map_err(|e| StreamOpenError::Failed(connection_error(&self.base_url, &e)))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(SseStream {
                resp,
                buf: Vec::new(),
                last_id: resume_from.map(ToString::to_string),
            });
        }

        // 404 and 503 are both the server saying this build serves no such
        // stream. Every other status is a refusal of this request in
        // particular - a token that expired, a filter the server rejected -
        // and retrying it unchanged would loop on the same answer.
        let message = stream_error_message(resp).await;
        if matches!(
            status,
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::SERVICE_UNAVAILABLE
        ) {
            return Err(StreamOpenError::NotAvailable { message });
        }
        Err(StreamOpenError::Failed(anyhow::anyhow!(
            "{message} ({status})"
        )))
    }
}

/// How long a stream may stay silent before the client calls the connection
/// dead. The agent sends a keepalive comment every 15 seconds, so this is
/// three of them.
const STREAM_READ_TIMEOUT_SECS: u64 = 45;

/// Why a Server-Sent Events route could not be opened.
#[derive(Debug)]
pub enum StreamOpenError {
    /// The server answered and said it serves no such stream. Nothing about
    /// retrying will change that, so the caller degrades to polling.
    NotAvailable { message: String },
    /// Anything else: the agent is unreachable, the connection broke, the
    /// request was refused. Worth retrying, not worth degrading for.
    Failed(anyhow::Error),
}

impl std::fmt::Display for StreamOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAvailable { message } => f.write_str(message),
            Self::Failed(err) => write!(f, "{err}"),
        }
    }
}

/// One Server-Sent Event, assembled from the `id:`, `event:` and `data:`
/// lines of a frame. Comment lines - which is what the keepalive is - are
/// consumed by the reader and never surface here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub name: Option<String>,
    pub data: String,
}

/// A live Server-Sent Events response, read one frame at a time.
pub struct SseStream {
    resp: reqwest::Response,
    buf: Vec<u8>,
    last_id: Option<String>,
}

impl SseStream {
    /// The id of the last event that carried one, which a reconnect passes
    /// back as `Last-Event-ID` to resume where this stream stopped.
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// The next event, or `None` when the server closed the stream.
    pub async fn next_event(&mut self) -> anyhow::Result<Option<SseEvent>> {
        loop {
            while let Some(frame) = take_frame(&mut self.buf) {
                if let Some(event) = parse_frame(&frame) {
                    if let Some(ref id) = event.id {
                        self.last_id = Some(id.clone());
                    }
                    return Ok(Some(event));
                }
            }
            match self.resp.chunk().await {
                Ok(Some(bytes)) => self.buf.extend_from_slice(&bytes),
                Ok(None) => return Ok(None),
                Err(e) => bail!("stream read failed: {e}"),
            }
        }
    }
}

/// Read whatever the server put in the body of a refusal, so the caller can
/// say why rather than only which status.
async fn stream_error_message(resp: reqwest::Response) -> String {
    let status = resp.status();
    match resp.json::<ApiErrorBody>().await {
        Ok(body) => body.detail,
        Err(_) => format!("request failed with status {status}"),
    }
}

/// Cut the first complete frame out of the buffer. A frame ends at the first
/// blank line; the terminator goes with it. `None` means what is buffered is
/// still a partial frame.
fn take_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    for i in 0..buf.len() {
        if buf[i] != b'\n' {
            continue;
        }
        // A blank line is LF LF, or LF CR LF where the server writes CRLF.
        let terminator = match (buf.get(i + 1), buf.get(i + 2)) {
            (Some(b'\n'), _) => i + 1,
            (Some(b'\r'), Some(b'\n')) => i + 2,
            _ => continue,
        };
        let frame = buf[..i].to_vec();
        buf.drain(..=terminator);
        return Some(frame);
    }
    None
}

/// Assemble one frame's fields. Returns `None` for a frame carrying nothing
/// but comments, which is what a keepalive is.
fn parse_frame(frame: &[u8]) -> Option<SseEvent> {
    let text = String::from_utf8_lossy(frame);
    let mut event = SseEvent::default();
    let mut data = String::new();
    let mut carries_a_field = false;

    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.find(':') {
            Some(at) => {
                let value = &line[at + 1..];
                (&line[..at], value.strip_prefix(' ').unwrap_or(value))
            }
            None => (line, ""),
        };
        match field {
            "id" => {
                event.id = Some(value.to_string());
                carries_a_field = true;
            }
            "event" => {
                event.name = Some(value.to_string());
                carries_a_field = true;
            }
            "data" => {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value);
                carries_a_field = true;
            }
            // `retry` and anything else the spec adds later: the reconnect
            // delay here is the caller's backoff, not the server's suggestion.
            _ => {}
        }
    }

    if !carries_a_field {
        return None;
    }
    event.data = data;
    Some(event)
}

fn connection_error(base_url: &str, err: &reqwest::Error) -> anyhow::Error {
    if err.is_connect() {
        anyhow::anyhow!("cannot connect to agent at {base_url} - is the agent running?")
    } else if err.is_timeout() {
        anyhow::anyhow!("connection to agent at {base_url} timed out")
    } else {
        anyhow::anyhow!("request to agent failed: {err}")
    }
}

async fn handle_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> anyhow::Result<T> {
    if resp.status().is_success() {
        return resp
            .json::<T>()
            .await
            .context("failed to parse response body");
    }
    let status = resp.status();
    if let Ok(body) = resp.json::<ApiErrorBody>().await {
        bail!("{}", body.said(status));
    }
    bail!("request failed with status {status}");
}

/// The attestation routes answer a TPM that is not ready, or that refused,
/// with `{"reason"}` rather than the error envelope, so the reason is read
/// from either shape.
async fn handle_attestation_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> anyhow::Result<T> {
    if resp.status().is_success() {
        return resp
            .json::<T>()
            .await
            .context("failed to parse response body");
    }
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if let Ok(body) = serde_json::from_str::<ApiErrorBody>(&text) {
        bail!("{}", body.said(status));
    }
    if let Ok(refusal) = serde_json::from_str::<AttestationRefusalBody>(&text) {
        bail!("{} ({status})", refusal.reason);
    }
    bail!("request failed with status {status}");
}

async fn handle_delete(resp: reqwest::Response) -> anyhow::Result<()> {
    if resp.status().is_success() {
        return Ok(());
    }
    let status = resp.status();
    if let Ok(body) = resp.json::<ApiErrorBody>().await {
        bail!("{}", body.said(status));
    }
    bail!("request failed with status {status}");
}

#[cfg(test)]
mod tests {

    use super::AlertResponse;

    #[test]
    fn an_ipv6_host_is_bracketed() {
        assert_eq!(super::base_url("::1", 8080), "http://[::1]:8080");
        assert_eq!(super::base_url("[::1]", 8080), "http://[::1]:8080");
        assert_eq!(super::base_url("127.0.0.1", 8080), "http://127.0.0.1:8080");
        assert_eq!(super::base_url("localhost", 8080), "http://localhost:8080");
    }

    #[test]
    fn the_refusals_decode_with_and_without_a_reason() {
        let body = r#"{"route":"lsm","attached":true,
            "rules":[{"id":"no-chroot","refused":2,"would_have":1,"lost":0}]}"#;
        let resp: super::HostRefusalsResponse =
            serde_json::from_str(body).expect("the refusals decode");
        assert_eq!(resp.route, "lsm");
        assert!(resp.reason.is_none() && resp.fallback.is_none());
        assert_eq!((resp.rules[0].refused, resp.rules[0].would_have), (2, 1));

        let body = r#"{"route":"none","attached":false,"reason":"bpf is not in lsm=",
            "fallback":"kill_process","rules":[]}"#;
        let resp: super::HostRefusalsResponse =
            serde_json::from_str(body).expect("the refusals decode");
        assert_eq!(resp.fallback.as_deref(), Some("kill_process"));
        assert_eq!(resp.reason.as_deref(), Some("bpf is not in lsm="));
    }

    fn dlp_row(executable: Option<&str>, flow_source: Option<&str>) -> AlertResponse {
        AlertResponse {
            id: "a".to_string(),
            timestamp_ns: 1,
            component: "dlp".to_string(),
            severity: "high".to_string(),
            rule_id: "dlp-visa".to_string(),
            action: "alert".to_string(),
            src_addr: vec![0, 0, 0, 0],
            dst_addr: vec![0, 0, 0, 0],
            src_port: 0,
            dst_port: 0,
            protocol: 0,
            is_ipv6: false,
            message: "pci match".to_string(),
            false_positive: false,
            src_domain: None,
            dst_domain: None,
            src_domain_score: None,
            dst_domain_score: None,
            src_geo: None,
            dst_geo: None,
            ja4_fingerprint: None,
            executable_path: executable.map(str::to_string),
            executable_dev: executable.map(|_| 66_307),
            executable_inode: executable.map(|_| 918_273),
            executable_source: executable.map(|_| "process_at_alert_time".to_string()),
            flow_source: flow_source.map(str::to_string),
            workload: None,
            status: "open".to_string(),
            assignee: None,
            notes: Vec::new(),
        }
    }

    /// A peer named from the list says so on the one-line view, so a reader
    /// never takes it for something this node read.
    #[test]
    fn a_peer_on_the_listing_says_where_its_name_came_from() {
        let block: super::WorkloadResponse = serde_json::from_value(serde_json::json!({
            "pid": 4242,
            "source": "socket",
            "exe": "/usr/bin/curl",
            "peer": {
                "address": "10.1.2.3",
                "source": "remote_list",
                "node": "node-b",
                "kind": "pod",
                "list_version": "v7",
                "pod": "db-0",
                "namespace": "shop"
            }
        }))
        .expect("the block parses");
        assert_eq!(
            block.summary(),
            "/usr/bin/curl (4242) [socket] -> pod shop/db-0 on node-b [remote_list]"
        );
    }

    /// The one-line listing names the binary, and says when the destination
    /// beside it was correlated rather than read off the socket.
    #[test]
    fn a_dlp_row_names_its_binary_and_marks_a_correlation() {
        assert_eq!(
            dlp_row(Some("/usr/bin/curl"), Some("kernel_socket")).origin_suffix(),
            "  [curl]"
        );
        assert_eq!(
            dlp_row(Some("/usr/bin/curl"), Some("task_socket_correlation")).origin_suffix(),
            "  [curl, correlated]"
        );
        assert_eq!(
            dlp_row(None, Some("task_socket_correlation")).origin_suffix(),
            "  [correlated]"
        );
    }

    /// A row that resolved neither adds no column, so the other components
    /// print exactly as they did.
    #[test]
    fn a_row_with_nothing_resolved_adds_nothing() {
        assert_eq!(dlp_row(None, None).origin_suffix(), "");
    }

    /// An older agent sends none of the new fields and must still decode.
    #[test]
    fn an_older_agents_alert_still_decodes() {
        let body = r#"{"id":"a","timestamp_ns":1,"component":"dlp","severity":"high",
            "rule_id":"dlp-visa","action":"alert","src_addr":[0,0,0,0],
            "dst_addr":[0,0,0,0],"src_port":0,"dst_port":0,"protocol":0,
            "message":"pci match"}"#;
        let alert: AlertResponse = serde_json::from_str(body).expect("an alert decodes");
        assert!(alert.executable_path.is_none());
        assert!(alert.flow_source.is_none());
        assert_eq!(alert.origin_suffix(), "");
    }

    /// Every operation the agent serves is reached by a command or excluded
    /// in `cli-parity-exclusions.toml` with a reason, and every request names
    /// its route beside the verb. The same check runs as `cargo xtask
    /// cli-parity`; here it runs with the unit tests.
    #[test]
    fn every_operation_has_a_command_or_a_written_exclusion() {
        let documented =
            ebpfsentinel_cli_parity::documented(include_str!("../../../../openapi.json"))
                .expect("openapi.json is a document");
        assert!(
            documented.len() > 90,
            "only {} operations: the document failed to load",
            documented.len()
        );
        let sources = [("api_client.rs", include_str!("api_client.rs"))]
            .map(|(file, text)| (file.to_string(), text.to_string()));
        let (requested, anonymous) = ebpfsentinel_cli_parity::requested(&sources);
        let exclusions = ebpfsentinel_cli_parity::exclusions(include_str!(
            "../../../../cli-parity-exclusions.toml"
        ))
        .expect("the exclusion file parses");
        let report =
            ebpfsentinel_cli_parity::check(&documented, &requested, anonymous, &exclusions);
        assert!(report.is_clean(), "{report}");
    }

    #[test]
    fn a_frame_carries_its_id_event_and_data() {
        let mut buf = b"id: alert-7\nevent: alert\ndata: {\"id\":\"alert-7\"}\n\n".to_vec();
        let frame = super::take_frame(&mut buf).expect("one complete frame");
        assert!(buf.is_empty(), "the terminator goes with the frame");
        let event = super::parse_frame(&frame).expect("the frame carries fields");
        assert_eq!(event.id.as_deref(), Some("alert-7"));
        assert_eq!(event.name.as_deref(), Some("alert"));
        assert_eq!(event.data, "{\"id\":\"alert-7\"}");
    }

    #[test]
    fn a_partial_frame_waits_for_the_rest() {
        let mut buf = b"event: alert\ndata: {\"id\":\"al".to_vec();
        let before = buf.len();
        assert!(super::take_frame(&mut buf).is_none());
        assert_eq!(buf.len(), before, "nothing was consumed");

        buf.extend_from_slice(b"ert-7\"}\n\n");
        let frame = super::take_frame(&mut buf).expect("the frame completed");
        let event = super::parse_frame(&frame).expect("fields");
        assert_eq!(event.data, "{\"id\":\"alert-7\"}");
    }

    #[test]
    fn a_keepalive_comment_is_not_an_event() {
        let mut buf = b":keepalive\n\n".to_vec();
        let frame = super::take_frame(&mut buf).expect("a complete frame");
        assert!(
            super::parse_frame(&frame).is_none(),
            "a frame of nothing but comments is the keepalive, not an event"
        );
    }

    #[test]
    fn two_frames_come_out_one_at_a_time() {
        let mut buf = b"data: one\n\ndata: two\n\n".to_vec();
        let first = super::parse_frame(&super::take_frame(&mut buf).expect("first")).expect("a");
        assert_eq!(first.data, "one");
        let second = super::parse_frame(&super::take_frame(&mut buf).expect("second")).expect("b");
        assert_eq!(second.data, "two");
        assert!(super::take_frame(&mut buf).is_none());
    }

    #[test]
    fn carriage_returns_are_a_line_ending_and_not_content() {
        let mut buf = b"event: new\r\ndata: {}\r\n\r\n".to_vec();
        let frame = super::take_frame(&mut buf).expect("a complete frame");
        assert!(buf.is_empty());
        let event = super::parse_frame(&frame).expect("fields");
        assert_eq!(event.name.as_deref(), Some("new"));
        assert_eq!(event.data, "{}");
    }

    #[test]
    fn several_data_lines_join_with_a_newline() {
        let mut buf = b"data: one\ndata: two\n\n".to_vec();
        let frame = super::take_frame(&mut buf).expect("a complete frame");
        let event = super::parse_frame(&frame).expect("fields");
        assert_eq!(event.data, "one\ntwo");
    }

    #[test]
    fn a_frame_split_across_a_multibyte_character_is_not_corrupted() {
        // A chunk boundary can land inside a UTF-8 sequence, which is why the
        // reader buffers bytes and decodes a whole frame rather than decoding
        // every chunk as it arrives.
        let whole = "data: caf\u{e9}\n\n".as_bytes().to_vec();
        let split = whole.len() - 3; // inside the two bytes of the accent
        let mut buf = whole[..split].to_vec();
        assert!(super::take_frame(&mut buf).is_none());
        buf.extend_from_slice(&whole[split..]);
        let frame = super::take_frame(&mut buf).expect("the frame completed");
        assert_eq!(
            super::parse_frame(&frame).expect("fields").data,
            "caf\u{e9}"
        );
    }

    #[test]
    fn an_alert_frame_parses_into_the_shape_the_printer_reads() {
        // The stream serialises the agent's own alert record, so the severity
        // and the action arrive capitalised and the addresses as an array.
        let body = serde_json::json!({
            "id": "alert-1",
            "timestamp_ns": 1_700_000_000_000_000_000u64,
            "component": "ids",
            "severity": "High",
            "rule_id": "ids-001",
            "action": "Alert",
            "src_addr": [0xC0A8_0001u32, 0, 0, 0],
            "dst_addr": [0x0A00_0001u32, 0, 0, 0],
            "src_port": 4444,
            "dst_port": 80,
            "protocol": 6,
            "is_ipv6": false,
            "message": "signature match",
            "mitre_attack": { "technique_id": "T1071" },
        })
        .to_string();

        let alert: super::AlertResponse =
            serde_json::from_str(&body).expect("the frame body is an alert");
        assert_eq!(alert.id, "alert-1");
        assert_eq!(alert.severity, "High");
        assert_eq!(alert.src_ip_str(), "192.168.0.1");
        assert_eq!(alert.dst_ip_str(), "10.0.0.1");
        assert!(!alert.false_positive, "an absent field takes its default");
    }

    /// The entry carries the whole address, so an IPv6 decision reads as
    /// one rather than as a dotted quad made of its first 32 bits.
    #[test]
    fn an_audit_entry_reads_both_address_families() {
        let body = serde_json::json!({
            "entries": [
                {
                    "timestamp_ns": 1_000_000_000u64,
                    "component": "firewall",
                    "action": "drop",
                    "src_addr": [0xC0A8_0001u32, 0, 0, 0],
                    "dst_addr": [0x0A00_0001u32, 0, 0, 0],
                    "is_ipv6": false,
                    "src_port": 4444,
                    "dst_port": 80,
                    "protocol": 6,
                    "rule_id": "fw-001",
                    "detail": "Denied by rule",
                },
                {
                    "timestamp_ns": 2_000_000_000u64,
                    "component": "firewall",
                    "action": "drop",
                    "src_addr": [0x2001_0DB8u32, 0, 0, 1],
                    "dst_addr": [0xFD00_0000u32, 0, 0, 2],
                    "is_ipv6": true,
                    "src_port": 4445,
                    "dst_port": 443,
                    "protocol": 6,
                    "rule_id": "fw-006",
                    "detail": "Denied by rule",
                },
            ],
            "total": 2,
            "limit": 100,
            "offset": 0,
        })
        .to_string();

        let resp: super::AuditLogResponse =
            serde_json::from_str(&body).expect("the body is an audit log page");
        assert_eq!(resp.entries[0].src_ip_str(), "192.168.0.1");
        assert_eq!(resp.entries[0].dst_ip_str(), "10.0.0.1");
        assert_eq!(resp.entries[1].src_ip_str(), "2001:db8::1");
        assert_eq!(resp.entries[1].dst_ip_str(), "fd00::2");
    }

    #[test]
    fn a_conntrack_frame_parses_into_an_event_and_a_connection() {
        let body = serde_json::json!({
            "event_type": "new",
            "connection": {
                "src_ip": "10.0.0.2",
                "dst_ip": "10.0.0.3",
                "src_port": 51_000,
                "dst_port": 443,
                "protocol": 6,
                "state": "established",
                "packets_fwd": 3,
                "packets_rev": 2,
                "bytes_fwd": 300,
                "bytes_rev": 200,
                "first_seen_ns": 1u64,
                "last_seen_ns": 2u64,
            },
        })
        .to_string();

        let frame: super::ConntrackEventFrame =
            serde_json::from_str(&body).expect("the frame body is a conntrack event");
        assert_eq!(frame.event_type, "new");
        assert_eq!(frame.connection.state, "established");
        assert_eq!(frame.connection.src_ip, "10.0.0.2");
        assert_eq!(frame.connection.dst_port, 443);
    }

    /// Serve `app` on a loopback port and hand back a client pointed at it.
    async fn client_for(app: axum::Router) -> super::ApiClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener.local_addr().expect("the bound address").port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        super::ApiClient::new("127.0.0.1", port, None)
    }

    #[tokio::test]
    async fn a_download_lands_in_the_file_and_a_refusal_leaves_none() {
        use axum::routing::get;

        let app = axum::Router::new()
            .route("/capture", get(|| async { vec![0u8, 1, 2, 255] }))
            .route(
                "/refused",
                get(|| async { (axum::http::StatusCode::FORBIDDEN, "no") }),
            );
        let client = client_for(app).await;
        let dir = tempfile::tempdir().expect("a directory");

        let to = dir.path().join("c.pcapng");
        let written = client
            .download(reqwest::Method::GET, "/capture", &to)
            .await
            .expect("the download");
        assert_eq!(written, 4);
        assert_eq!(std::fs::read(&to).expect("the file"), vec![0u8, 1, 2, 255]);

        let refused = dir.path().join("r.pcapng");
        assert!(
            client
                .download(reqwest::Method::GET, "/refused", &refused)
                .await
                .is_err()
        );
        assert!(!refused.exists(), "a refusal writes no file");
    }

    #[tokio::test]
    async fn the_client_reads_a_live_stream_frame_by_frame() {
        use axum::response::sse::{Event, Sse};
        use axum::routing::get;

        async fn stream()
        -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
            let events = vec![
                Ok(Event::default().comment("keepalive")),
                Ok(Event::default()
                    .id("alert-1")
                    .event("alert")
                    .data("{\"n\":1}")),
                Ok(Event::default()
                    .id("alert-2")
                    .event("alert")
                    .data("{\"n\":2}")),
            ];
            Sse::new(tokio_stream::iter(events))
        }

        let app = axum::Router::new().route("/api/v1/alerts/stream", get(stream));
        let client = client_for(app).await;

        let mut stream = client
            .stream_alerts(None, None, None)
            .await
            .expect("the stream opened");

        let first = stream
            .next_event()
            .await
            .expect("a read")
            .expect("an event");
        assert_eq!(
            first.id.as_deref(),
            Some("alert-1"),
            "the keepalive is not an event"
        );
        assert_eq!(first.name.as_deref(), Some("alert"));
        assert_eq!(first.data, "{\"n\":1}");

        let second = stream
            .next_event()
            .await
            .expect("a read")
            .expect("an event");
        assert_eq!(second.id.as_deref(), Some("alert-2"));

        assert!(
            stream.next_event().await.expect("a read").is_none(),
            "the server closed the stream"
        );
        assert_eq!(
            stream.last_event_id(),
            Some("alert-2"),
            "a reconnect resumes after the last event that carried an id"
        );
    }

    #[tokio::test]
    async fn a_reconnect_hands_back_the_last_event_id() {
        use axum::http::HeaderMap;
        use axum::response::sse::{Event, Sse};
        use axum::routing::get;

        async fn stream(
            headers: HeaderMap,
        ) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>>
        {
            let seen = headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            Sse::new(tokio_stream::iter(vec![Ok(Event::default().data(seen))]))
        }

        let app = axum::Router::new().route("/api/v1/alerts/stream", get(stream));
        let client = client_for(app).await;

        let mut stream = client
            .stream_alerts(None, None, Some("alert-9"))
            .await
            .expect("the stream opened");
        let event = stream
            .next_event()
            .await
            .expect("a read")
            .expect("an event");
        assert_eq!(event.data, "alert-9");
    }

    #[tokio::test]
    async fn a_404_is_the_answer_that_makes_the_caller_poll() {
        use axum::http::StatusCode;
        use axum::routing::get;

        async fn refuse() -> (StatusCode, axum::Json<serde_json::Value>) {
            (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({
                    "type": "https://docs.ebpfsentinel.io/errors/API-009",
                    "title": "Section not enabled on this agent",
                    "status": 404,
                    "code": "API-009",
                    "detail": "Conntrack event stream not enabled",
                })),
            )
        }

        let app = axum::Router::new().route("/api/v1/conntrack/events", get(refuse));
        let client = client_for(app).await;

        match client.stream_conntrack_events().await {
            Err(super::StreamOpenError::NotAvailable { message }) => {
                assert_eq!(message, "Conntrack event stream not enabled");
            }
            Err(other) => panic!("a 404 must degrade to polling, got {other}"),
            Ok(_) => panic!("a 404 is not an open stream"),
        }
    }

    #[tokio::test]
    async fn a_refusal_that_is_not_about_the_stream_is_worth_retrying() {
        use axum::http::StatusCode;
        use axum::routing::get;

        async fn refuse() -> (StatusCode, axum::Json<serde_json::Value>) {
            (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({
                    "type": "https://docs.ebpfsentinel.io/errors/API-001",
                    "title": "Authentication required",
                    "status": 401,
                    "code": "API-001",
                    "detail": "Authentication required",
                })),
            )
        }

        let app = axum::Router::new().route("/api/v1/alerts/stream", get(refuse));
        let client = client_for(app).await;

        match client.stream_alerts(None, None, None).await {
            Err(super::StreamOpenError::Failed(e)) => {
                let said = e.to_string();
                assert!(said.contains("Authentication required"), "said {said}");
            }
            Err(other) => panic!("a 401 is not the server saying it has no stream: {other}"),
            Ok(_) => panic!("a 401 is not an open stream"),
        }
    }

    #[test]
    fn a_triage_body_sends_null_only_to_unassign() {
        let keep = crate::cli::api_client::TriageBody {
            status: Some("resolved".to_string()),
            ..crate::cli::api_client::TriageBody::default()
        }
        .to_json();
        assert_eq!(keep, serde_json::json!({ "status": "resolved" }));

        let clear = crate::cli::api_client::TriageBody {
            unassign: true,
            note: Some("done".to_string()),
            ..crate::cli::api_client::TriageBody::default()
        }
        .to_json();
        assert_eq!(
            clear,
            serde_json::json!({ "assignee": null, "note": "done" })
        );

        let set = crate::cli::api_client::TriageBody {
            assign: Some("bob".to_string()),
            author: Some("alice".to_string()),
            ..crate::cli::api_client::TriageBody::default()
        }
        .to_json();
        assert_eq!(
            set,
            serde_json::json!({ "assignee": "bob", "author": "alice" })
        );
    }

    #[test]
    fn an_ancestry_reads_closest_first_and_says_where_it_stops() {
        let ancestry: super::WorkloadAncestryResponse = serde_json::from_str(
            r#"{"ancestors":[{"pid":900,"exe":"/bin/sh","name":"sh","uid":33,"exited":true},
                {"pid":120,"name":"nginx","uid":0}],"truncated":false,"incomplete":true}"#,
        )
        .expect("the agent's ancestry block parses");
        assert_eq!(
            ancestry.chain(),
            "/bin/sh (900, exited) < [nginx] (120) < (not held)"
        );
    }
}
