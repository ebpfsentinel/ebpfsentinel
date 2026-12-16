use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use infrastructure::config::{LogFormat, LogLevel};
use infrastructure::constants::{DEFAULT_CONFIG_PATH, DEFAULT_HTTP_PORT};

#[derive(Parser, Debug)]
#[command(
    name = "ebpfsentinel-agent",
    about = "eBPFsentinel network security agent",
    version = env!("CARGO_PKG_VERSION"),
)]
pub struct Cli {
    /// Path to the YAML configuration file
    #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
    pub config: String,

    /// Log level override (takes precedence over config file)
    #[arg(short, long)]
    pub log_level: Option<LogLevel>,

    /// Log format: json (default, production) or text (development)
    #[arg(long)]
    pub log_format: Option<LogFormat>,

    /// Credential for authenticated API requests. Without it, a command run
    /// beside the agent reads the key the agent drew for itself
    #[arg(long, env = "EBPFSENTINEL_TOKEN", global = true)]
    pub token: Option<String>,

    /// Output format
    #[arg(short, long, default_value = "table", global = true)]
    pub output: OutputFormat,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Output format for CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable table (default)
    Table,
    /// Raw JSON from the API
    Json,
}

/// Which probe `health --probe` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProbeKind {
    /// The process answers: `/healthz`.
    Live,
    /// The datapath is loaded and nothing is stalled: `/readyz`.
    Ready,
}

/// Connection parameters for reaching a running agent.
#[derive(Args, Debug, Clone)]
pub struct ConnectionArgs {
    /// Agent API host
    #[arg(long, default_value = "127.0.0.1", env = "EBPFSENTINEL_HOST")]
    pub host: String,

    /// Agent API port
    #[arg(long, default_value_t = DEFAULT_HTTP_PORT, env = "EBPFSENTINEL_PORT")]
    pub port: u16,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Display version and build information
    Version,

    /// Take the agent's XDP, TC and cgroup hooks off this node: remove the
    /// link pins that keep them enforcing after the agent stops, and the map
    /// pins with them
    Uninstall {
        /// The warden holding the pins for a rootless agent; without one the
        /// pins are removed from the host bpffs directly
        #[arg(long, env = "EBPFSENTINEL_WARDEN_SOCK")]
        warden_sock: Option<std::path::PathBuf>,
    },

    /// Write the policy the warden serves this configuration with: which
    /// privileged operations it answers, fenced by the gateways, VIPs, ports
    /// and paths the configuration names. Run by the deployment before the
    /// warden starts, from the file the agent reads
    WardenPolicy {
        /// File the policy is written to, replaced in one rename; standard
        /// output without one. Not `--output`: that name is the global
        /// output format, and clap would read the path as a format
        #[arg(short = 'f', long)]
        output_file: Option<std::path::PathBuf>,
    },

    /// Stop the running agent and keep it stopped: the stop is recorded under
    /// the caller's name, and the agent exits with a status its service unit
    /// does not restart
    Stop {
        #[command(flatten)]
        conn: ConnectionArgs,
        /// Why, kept in the run record and the audit trail
        #[arg(long)]
        reason: Option<String>,
    },

    /// Query running agent status
    Status {
        #[command(flatten)]
        conn: ConnectionArgs,
    },

    /// Display the agent's identity metadata (operator-managed flag, version, hostname)
    Identity {
        #[command(flatten)]
        conn: ConnectionArgs,
    },

    /// Check agent liveness and readiness
    Health {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// Answer as a container probe: print nothing and exit non-zero
        /// unless the agent answers 200 on `/healthz` (live) or `/readyz`
        /// (ready). What a Kubernetes `exec` probe runs against an agent
        /// listening on loopback
        #[arg(long, value_enum)]
        probe: Option<ProbeKind>,
    },

    /// Display Prometheus metrics
    Metrics {
        #[command(flatten)]
        conn: ConnectionArgs,
    },

    /// Stream alerts as they happen, reconnecting on its own if the agent
    /// restarts. Falls back to polling, and says so, where the agent serves
    /// no alert stream.
    Watch {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// Seconds between reads of the alert list, used only by the polling
        /// fallback
        #[arg(short, long, default_value_t = 2)]
        interval: u64,

        /// Filter by component (ids, ddos, dns, dlp, etc.)
        #[arg(long)]
        component: Option<String>,

        /// Filter by minimum severity (low, medium, high, critical)
        #[arg(long)]
        severity: Option<String>,
    },

    /// Top talkers - live view of most active connections by traffic volume
    Top {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// Number of entries to display
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,

        /// Sort by: bytes (default), packets, or alerts
        #[arg(short, long, default_value = "bytes")]
        sort: String,
    },

    /// Network flows - aggregated connection map from conntrack
    Flows {
        #[command(subcommand)]
        action: Option<FlowsAction>,

        #[command(flatten)]
        conn: ConnectionArgs,

        /// Maximum connections to fetch for aggregation
        #[arg(short = 'n', long, default_value_t = 1000)]
        limit: usize,
    },

    /// Network risk score - single 0-10 metric summarizing security posture
    Score {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// Max alerts to analyze for scoring
        #[arg(long, default_value_t = 200)]
        alert_limit: u64,
    },

    /// Investigate an IP - correlate alerts, connections, DNS, blacklist, and fingerprints -
    /// or, with `--pid`, a process: its lineage, command lines and the intents that fired
    Investigate {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// IP address to investigate
        #[arg(required_unless_present = "pid", conflicts_with = "pid")]
        ip: Option<String>,

        /// Investigate a process of this machine instead of an address
        #[arg(long)]
        pid: Option<u32>,

        /// Max alerts to fetch
        #[arg(long, default_value_t = 100)]
        alert_limit: u64,
    },

    /// Learning mode - watch what this node reaches, for a window you declare
    Learning(DomainArgs<LearningCommand>),

    /// Kubernetes network policy - what a proposed policy would refuse
    Netpol(DomainArgs<NetpolCommand>),

    /// Trace one packet through the loaded eBPF programs - each stage's
    /// verdict, the rule that decided and where the packet stopped. Sends
    /// nothing on the wire and changes no state.
    Trace {
        #[command(flatten)]
        conn: ConnectionArgs,

        /// Destination address, IPv4 or IPv6
        dst: String,

        /// Destination port, required for tcp and udp
        #[arg(long, default_value_t = 0)]
        dport: u16,

        /// Source address; leave out when --workload names the source
        #[arg(long)]
        src: Option<String>,

        /// Source port; an ephemeral one when left out
        #[arg(long, default_value_t = 0)]
        sport: u16,

        /// tcp, udp or icmp
        #[arg(long, default_value = "tcp")]
        proto: String,

        /// ingress or egress
        #[arg(long, default_value = "ingress")]
        direction: String,

        /// A pod as namespace/name, whose address becomes the source
        #[arg(long)]
        workload: Option<String>,
    },

    /// Connection tracking - live flow events and status
    Conntrack {
        #[command(subcommand)]
        action: ConntrackAction,

        #[command(flatten)]
        conn: ConnectionArgs,
    },

    /// Manage firewall L3/L4 rules
    Firewall(DomainArgs<FirewallCommand>),

    /// Manage L7 firewall rules
    L7(DomainArgs<L7Command>),

    /// Manage Intrusion Prevention System
    Ips(DomainArgs<IpsCommand>),

    /// Manage rate limiting rules
    Ratelimit(DomainArgs<RatelimitCommand>),

    /// Threat intelligence status and data
    Threatintel(DomainArgs<ThreatintelCommand>),

    /// List and manage alerts
    Alerts(DomainArgs<AlertsCommand>),

    /// View audit logs and rule history
    Audit(DomainArgs<AuditCommand>),

    /// DNS intelligence: cache, stats, blocklist
    Dns(DomainArgs<DnsCommand>),

    /// Domain intelligence: reputation, blocklist management
    Domains(DomainArgs<DomainsCommand>),

    /// `DDoS` protection: status, attacks, policies
    Ddos(DomainArgs<DdosCommand>),

    /// Load balancer: status, services, backends
    Lb(DomainArgs<LbCommand>),

    /// `QoS` / traffic shaping: status, pipes, queues, classifiers
    Qos(DomainArgs<QosCommand>),

    /// NAT: status, rules, `NPTv6` prefix translation
    Nat(DomainArgs<NatCommand>),

    /// MITRE ATT&CK: coverage matrix
    Mitre(DomainArgs<MitreCommand>),

    /// TLS fingerprints: JA4 client fingerprint cache
    Fingerprints(DomainArgs<FingerprintsCommand>),

    /// Processes: what a pid is, from its exec to its exit
    Processes(DomainArgs<ProcessesCommand>),

    /// Manual response actions: block/throttle with TTL
    Responses(DomainArgs<ResponsesCommand>),

    /// Manual packet capture (pcap)
    Capture(DomainArgs<CaptureCommand>),

    /// Security zones and inter-zone policies
    Zones(DomainArgs<ZonesCommand>),

    /// Policy routing: gateways and routes
    Routing(DomainArgs<RoutingCommand>),

    /// Intrusion Detection System: status and rules
    Ids(DomainArgs<IdsCommand>),

    /// `GeoIP` database status and address lookup
    Geoip(DomainArgs<GeoipCommand>),

    /// eBPF programs, uprobes and kernel feature support
    Ebpf(DomainArgs<EbpfCommand>),

    /// What this node exposes: listening sockets and who bound them
    Exposure(DomainArgs<ExposureCommand>),

    /// This node's own surface: what is installed, what runs, what listens,
    /// what is reachable and what the policy blocks; a subcommand for detail
    Surface(SurfaceArgs),

    /// Host rules: the intentions a rule may name and which this host serves
    HostRules(DomainArgs<HostRulesCommand>),

    /// Running configuration: show and reload
    Config(DomainArgs<ConfigCommand>),

    /// Data Loss Prevention: status and patterns
    Dlp(DomainArgs<DlpCommand>),

    /// TLS posture of the agent API listener
    Tls(DomainArgs<TlsCommand>),

    /// External alias lists: status and content
    Aliases(DomainArgs<AliasesCommand>),

    /// TPM evidence for a remote verifier: quote, enrolment keys, credential
    /// activation
    Attestation(DomainArgs<AttestationCommand>),
}

/// The surface: a summary with no subcommand, the detail of one part with
/// one.
#[derive(Args, Debug)]
pub struct SurfaceArgs {
    #[command(flatten)]
    pub conn: ConnectionArgs,

    #[command(subcommand)]
    pub command: Option<SurfaceCommand>,
}

/// Generic domain args: connection + subcommand.
#[derive(Args, Debug)]
pub struct DomainArgs<T: Subcommand> {
    #[command(flatten)]
    pub conn: ConnectionArgs,

    #[command(subcommand)]
    pub command: T,
}

// ── Flows ──────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum FlowsAction {
    /// Show flow record export status: the table's counters and every sink
    Export,
    /// Show who called whom over the last minutes, read from L7 requests
    Services {
        /// How many minutes back, from 1 to 60
        #[arg(short, long, default_value_t = 15)]
        minutes: u64,
    },
}

// ── Learning ────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum LearningCommand {
    /// Open a window and start watching
    Start {
        /// How long to watch for, in seconds
        #[arg(short, long)]
        duration: u64,

        /// Watch one cgroup v2 subtree, by absolute path
        #[arg(long, conflicts_with_all = ["exe", "unit", "container"])]
        cgroup: Option<String>,

        /// Watch the workload running this executable, repeatable
        #[arg(long)]
        exe: Vec<String>,

        /// Watch this systemd unit, repeatable
        #[arg(long)]
        unit: Vec<String>,

        /// Watch this container, by name or by id prefix, repeatable
        #[arg(long)]
        container: Vec<String>,
    },
    /// List the windows this node remembers
    List,
    /// Show one window, or the open one when no id is given
    Status {
        /// The window's id
        id: Option<String>,
    },
    /// Close a window before its time is up
    Stop {
        /// The window's id
        id: Option<String>,
    },
    /// List what a window saw, edge by edge, with the addresses each
    /// workload dialled from
    Edges {
        /// The window's id
        id: Option<String>,
    },
    /// Write the allow-list a window describes, as rules the agent loads
    Policy {
        /// The window's id
        id: Option<String>,

        /// Write the document to this file instead of to standard output
        #[arg(short = 'f', long)]
        output_file: Option<PathBuf>,
    },
    /// Write the rules keeping each bridge container to the peers a window saw
    Segmentation {
        /// The window's id
        id: Option<String>,

        /// Write the document to this file instead of to standard output
        #[arg(short = 'f', long)]
        output_file: Option<PathBuf>,
    },
}

// ── Network policy ──────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum NetpolCommand {
    /// Replay network policy manifests against the connections this node
    /// tracks, and list what they would refuse, by pod. Changes nothing.
    Replay {
        /// The manifests, as a YAML file, or `-` for standard input
        file: String,

        /// How many tracked connections to replay
        #[arg(long)]
        limit: Option<usize>,
    },
}

// ── Conntrack ──────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ConntrackAction {
    /// Stream conntrack flow events as they happen (new / update / destroy),
    /// reconnecting on its own. Falls back to diffing the connection list,
    /// and says so, on a kernel that gives the agent nothing to stream.
    Watch {
        /// Seconds between reads of the connection list, used only by the
        /// polling fallback
        #[arg(short, long, default_value_t = 2)]
        interval: u64,
    },
    /// List current connections from the kernel conntrack table
    List {
        /// Maximum connections to display
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
    },
    /// Show conntrack status (enabled, connection count)
    Status,
    /// Flush the connection tracking table
    Flush,
}

// ── Firewall ────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum FirewallCommand {
    /// List all firewall rules
    List,
    /// Add a new firewall rule from inline JSON
    Add {
        /// JSON rule body
        #[arg(long)]
        json: String,
    },
    /// Delete a firewall rule by ID
    Delete {
        /// Rule ID to delete
        id: String,
    },
    /// List the workload rules in force and what each has refused
    Workload,
    /// List what each shadow rule would have allowed or denied
    Shadow,
    /// List what the rules naming destinations by name have resolved
    Fqdn,
    /// List the containers whose labels carry policy, and any label refused
    Labels,
    /// List what the workload rules let a workload reach
    Reach {
        /// Read the facts of this running task out of the process table
        #[arg(long)]
        pid: Option<u32>,
        /// Absolute path of the executable
        #[arg(long)]
        exe: Option<String>,
        /// systemd unit, such as nginx.service
        #[arg(long)]
        unit: Option<String>,
        /// Container id, in full
        #[arg(long)]
        container_id: Option<String>,
        /// Container name, as the runtime names it
        #[arg(long)]
        container_name: Option<String>,
    },
}

// ── L7 ──────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum L7Command {
    /// List all L7 firewall rules
    List,
    /// Add a new L7 rule from inline JSON
    Add {
        /// JSON rule body
        #[arg(long)]
        json: String,
    },
    /// Delete an L7 rule by ID
    Delete {
        /// Rule ID to delete
        id: String,
    },
}

// ── IPS ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum IpsCommand {
    /// List all IPS rules
    List,
    /// Blacklisted IPs: list, add, delete
    Blacklist {
        /// Omit to list the blacklist
        #[command(subcommand)]
        action: Option<BlacklistAction>,
    },
    /// List domain-based IPS blocks (from DNS blocklist or reputation)
    DomainBlocks,
    /// Set IPS rule mode (alert or block)
    SetMode {
        /// Rule ID
        id: String,
        /// New mode
        #[arg(long)]
        mode: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum BlacklistAction {
    /// Blacklist an IP address
    Add {
        /// IP address to blacklist
        ip: String,
        /// Why the address is being blacklisted
        #[arg(long)]
        reason: Option<String>,
        /// Lifetime in seconds; omit for the configured default
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Remove an IP address from the blacklist
    Delete {
        /// IP address to remove
        ip: String,
    },
}

// ── Rate Limiting ───────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum RatelimitCommand {
    /// List all rate limiting rules
    List,
    /// Add a new rate limiting rule from inline JSON
    Add {
        /// JSON rule body
        #[arg(long)]
        json: String,
    },
    /// Delete a rate limiting rule by ID
    Delete {
        /// Rule ID to delete
        id: String,
    },
}

// ── Threat Intelligence ─────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ThreatintelCommand {
    /// Show threat intelligence status
    Status,
    /// List Indicators of Compromise
    Iocs,
    /// List URL Indicators of Compromise
    Urls,
    /// Configured feeds: list, refresh
    Feeds {
        /// Omit to list the feeds
        #[command(subcommand)]
        action: Option<FeedsAction>,
    },
}

#[derive(Subcommand, Debug)]
pub enum FeedsAction {
    /// Refresh feeds now
    Refresh {
        /// Refresh a single feed instead of all of them
        #[arg(long)]
        feed_id: Option<String>,
    },
}

// ── Alerts ──────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum AlertsCommand {
    /// List alerts with optional filters
    List {
        /// Filter by component (ids, dlp, threatintel, etc.)
        #[arg(long)]
        component: Option<String>,
        /// Filter by minimum severity (low, medium, high, critical)
        #[arg(long)]
        severity: Option<String>,
        /// Filter by MITRE ATT&CK tactic (e.g. exfiltration, impact)
        #[arg(long)]
        tactic: Option<String>,
        /// Filter by MITRE ATT&CK technique ID (e.g. T1041)
        #[arg(long)]
        technique: Option<String>,
        /// Filter by triage status (open, acknowledged, investigating, resolved)
        #[arg(long)]
        status: Option<String>,
        /// Filter by assignee
        #[arg(long, conflicts_with = "unassigned")]
        assignee: Option<String>,
        /// Keep only alerts nobody holds
        #[arg(long)]
        unassigned: bool,
        /// Maximum number of results
        #[arg(long, default_value_t = 100)]
        limit: u64,
        /// Offset for pagination
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Change the status or assignee of one or more alerts, or add a note
    Triage {
        /// Alert IDs; one changes that alert, several apply the same change to all
        #[arg(required = true, num_args = 1..)]
        ids: Vec<String>,
        /// New status (open, acknowledged, investigating, resolved)
        #[arg(long)]
        status: Option<String>,
        /// Hand the alerts to somebody
        #[arg(long, conflicts_with = "unassign")]
        assign: Option<String>,
        /// Take the alerts off whoever holds them
        #[arg(long)]
        unassign: bool,
        /// Append a note
        #[arg(long)]
        note: Option<String>,
        /// Who is writing, when not the authenticated identity
        #[arg(long)]
        author: Option<String>,
    },
    /// Show one alert by identifier
    Show {
        /// Alert ID to read
        id: String,
    },
    /// Mark an alert as false positive
    MarkFp {
        /// Alert ID to mark
        id: String,
    },
    /// Alert statistics: top sources, top rules, severity distribution
    Stats {
        /// Maximum alerts to analyze
        #[arg(long, default_value_t = 500)]
        limit: u64,
    },
}

// ── MITRE ATT&CK ────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum MitreCommand {
    /// Show MITRE ATT&CK coverage matrix for active features
    Coverage,
}

// ── Fingerprints ────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum FingerprintsCommand {
    /// Show the JA4 client fingerprint cache summary
    Summary,
}

// ── Processes ───────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ProcessesCommand {
    /// List the processes alive on the node, newest first
    List {
        /// Show at most this many rows (0 for every one of them)
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show one process by pid
    Show {
        /// The process id
        pid: u32,
    },
}

// ── Capture ─────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum CaptureCommand {
    /// Start a time-bounded packet capture
    Start {
        /// BPF filter expression (e.g. "host 1.2.3.4 and port 443")
        #[arg(long)]
        filter: String,
        /// Capture duration (e.g. 60s, 5m)
        #[arg(long, default_value = "60s")]
        duration: String,
        /// Snap length in bytes
        #[arg(long, default_value_t = 1500)]
        snap_length: u32,
        /// Network interface
        #[arg(long)]
        interface: Option<String>,
    },
    /// Stop a running capture
    Stop {
        /// Capture session ID
        id: String,
    },
    /// List all capture sessions
    List,
}

// ── Responses ───────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ResponsesCommand {
    /// List active response actions
    List,
    /// Create a time-bounded block or throttle
    Create {
        /// Action type: `block_ip` or `throttle_ip`
        #[arg(long)]
        action: String,
        /// Target host address (a prefix is not a response target)
        #[arg(long)]
        target: String,
        /// TTL duration (e.g. 1h, 30m, 3600s)
        #[arg(long)]
        ttl: String,
        /// Rate limit in pps, required on `throttle_ip`
        #[arg(long)]
        rate_pps: Option<u64>,
    },
    /// Revoke a response action early
    Revoke {
        /// Response action ID
        id: String,
    },
}

// ── Audit ───────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum AuditCommand {
    /// List audit log entries
    Logs {
        /// Filter by component
        #[arg(long)]
        component: Option<String>,
        /// Filter by action
        #[arg(long)]
        action: Option<String>,
        /// Maximum number of results
        #[arg(long, default_value_t = 100)]
        limit: u64,
        /// Offset for pagination
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Show change history for a specific rule
    History {
        /// Rule ID
        id: String,
    },
}

// ── Domains ─────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum DomainsCommand {
    /// List domain reputations
    Reputation {
        /// Filter by domain (exact match)
        #[arg(long)]
        domain: Option<String>,
        /// Minimum reputation score (0.0-1.0)
        #[arg(long)]
        min_score: Option<f64>,
        /// Page number (0-indexed)
        #[arg(long, default_value_t = 0)]
        page: usize,
        /// Page size
        #[arg(long, default_value_t = 50)]
        page_size: usize,
    },
    /// Add a domain to the runtime blocklist
    Block {
        /// Domain pattern to block (e.g. "evil.com" or "*.malware.com")
        domain: String,
    },
    /// Remove a domain from the runtime blocklist
    Unblock {
        /// Domain pattern to unblock
        domain: String,
    },
}

// ── DDoS ────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum DdosCommand {
    /// Show `DDoS` protection status
    Status,
    /// List active `DDoS` attacks
    Attacks,
    /// List historical `DDoS` attacks
    History {
        /// Maximum number of results
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// List `DDoS` mitigation policies
    Policies,
    /// Add a new `DDoS` policy from inline JSON
    Add {
        /// JSON policy body
        #[arg(long)]
        json: String,
    },
    /// Delete a `DDoS` policy by ID
    Delete {
        /// Policy ID to delete
        id: String,
    },
}

// ── Load Balancer ──────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum LbCommand {
    /// Show load balancer status
    Status,
    /// List all load balancer services
    Services,
    /// Show a specific service and its backends
    Service {
        /// Service ID
        id: String,
    },
    /// Add a new load balancer service from inline JSON
    Add {
        /// JSON service body
        #[arg(long)]
        json: String,
    },
    /// Delete a load balancer service by ID
    Delete {
        /// Service ID to delete
        id: String,
    },
    /// Show the L2 VIP announcer status (role, interface, VIPs)
    Vips,
    /// Apply a VIP announce configuration from inline JSON
    Announce {
        /// JSON `{"role":"primary|standby|elected|disabled","interface":"eth0","vips":[{"name":"web","addr":"192.0.2.10"}]}`
        #[arg(long)]
        json: String,
    },
    /// Grant this `elected` node the speaker role for a number of seconds
    /// (at most 300), or release it with 0. Renew before it runs out.
    Grant {
        /// Seconds the node speaks for its VIPs unless renewed
        seconds: u32,
    },
    /// Show the BGP sessions announcing the VIPs (state, since, last error)
    Bgp,
}

// ── QoS ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum QosCommand {
    /// Show `QoS` / traffic shaping status
    Status,
    /// Show per-workload rates, where they act and what each cgroup achieved
    Shaping,
    /// List all `QoS` pipes
    Pipes,
    /// List all `QoS` queues
    Queues,
    /// List all `QoS` classifiers
    Classifiers,
    /// Add a new `QoS` pipe from inline JSON
    AddPipe {
        /// JSON pipe body
        #[arg(long)]
        json: String,
    },
    /// Delete a `QoS` pipe by ID
    DeletePipe {
        /// Pipe ID to delete
        id: String,
    },
    /// Add a new `QoS` queue from inline JSON
    AddQueue {
        /// JSON queue body
        #[arg(long)]
        json: String,
    },
    /// Delete a `QoS` queue by ID
    DeleteQueue {
        /// Queue ID to delete
        id: String,
    },
    /// Add a new `QoS` classifier from inline JSON
    AddClassifier {
        /// JSON classifier body
        #[arg(long)]
        json: String,
    },
    /// Delete a `QoS` classifier by ID
    DeleteClassifier {
        /// Classifier ID to delete
        id: String,
    },
}

// ── DNS ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum DnsCommand {
    /// List DNS cache entries
    Cache {
        /// Filter by domain substring
        #[arg(long)]
        domain: Option<String>,
        /// Reverse lookup by IP
        #[arg(long)]
        ip: Option<String>,
        /// Page number (0-indexed)
        #[arg(long, default_value_t = 0)]
        page: usize,
        /// Page size
        #[arg(long, default_value_t = 50)]
        page_size: usize,
    },
    /// Show DNS interception status
    Status,
    /// Show DNS cache and blocklist statistics
    Stats,
    /// List loaded blocklist rules
    Blocklist,
    /// Flush the DNS cache
    Flush,
}

// ── NAT ──────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum NatCommand {
    /// Show NAT status
    Status,
    /// List all NAT rules (DNAT + SNAT)
    Rules,
    /// `NPTv6` (RFC 6296) prefix translation management
    #[command(subcommand)]
    Nptv6(NptV6Command),
}

#[derive(Subcommand, Debug)]
pub enum NptV6Command {
    /// List `NPTv6` prefix translation rules
    List,
    /// Create an `NPTv6` prefix translation rule
    Create {
        /// Rule ID
        #[arg(long)]
        id: String,
        /// Internal (site-local) IPv6 prefix, e.g. `fd00:1::`
        #[arg(long)]
        internal_prefix: String,
        /// External (provider) IPv6 prefix, e.g. `2001:db8:1::`
        #[arg(long)]
        external_prefix: String,
        /// Prefix length in bits: 16, 32, 48 or 64
        #[arg(long)]
        prefix_len: u8,
    },
    /// Delete an `NPTv6` rule by ID
    Delete {
        /// Rule ID to delete
        id: String,
    },
}

// ── Zones ───────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ZonesCommand {
    /// Show zone engine status
    Status,
    /// List all zones
    List,
    /// Add a new zone from inline JSON
    Add {
        /// JSON zone body
        #[arg(long)]
        json: String,
    },
    /// Delete a zone by ID
    Delete {
        /// Zone ID to delete
        id: String,
    },
    /// List inter-zone policies
    Policies,
    /// Add an inter-zone policy from inline JSON
    AddPolicy {
        /// JSON policy body
        #[arg(long)]
        json: String,
    },
    /// Delete an inter-zone policy by ID
    DeletePolicy {
        /// Policy ID to delete, in `from__to` form
        id: String,
    },
}

// ── Policy routing ──────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum RoutingCommand {
    /// Show policy routing status
    Status,
    /// List configured gateways
    Gateways,
    /// Add a gateway from inline JSON
    AddGateway {
        /// JSON gateway body
        #[arg(long)]
        json: String,
    },
    /// Delete a gateway by ID
    DeleteGateway {
        /// Gateway ID to delete
        id: String,
    },
    /// List active routes and the gateway each resolves to
    Routes,
    /// List routing policies and whether the kernel holds their rules
    Policies,
}

// ── IDS ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum IdsCommand {
    /// Show IDS status
    Status,
    /// List IDS rules
    Rules,
    /// Show what the imported Suricata rulesets compiled to
    Suricata {
        /// List every refused rule, not only the count per keyword
        #[arg(long)]
        refusals: bool,
    },
    /// Compile a Suricata ruleset file locally and report, without an agent
    SuricataCheck {
        /// The ruleset file to compile
        file: std::path::PathBuf,
        /// Override an address variable, as NAME=VALUE (repeatable)
        #[arg(long = "address-var", value_name = "NAME=VALUE")]
        address_vars: Vec<String>,
        /// Override a port variable, as NAME=VALUE (repeatable)
        #[arg(long = "port-var", value_name = "NAME=VALUE")]
        port_vars: Vec<String>,
        /// List every refused rule, not only the count per keyword
        #[arg(long)]
        refusals: bool,
    },
}

// ── GeoIP ───────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum GeoipCommand {
    /// Show `GeoIP` database status
    Status,
    /// Look up an IP address
    Lookup {
        /// IP address to look up
        ip: String,
    },
}

// ── eBPF ────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum EbpfCommand {
    /// Show loaded programs and the attaches the kernel refused
    Status,
    /// List uprobe attachments and the libraries behind them
    Uprobes,
    /// Show the kernel feature probe: load mode, program types, helpers
    KernelFeatures,
    /// Show what the agent sees of each pod on this node, uncovered first
    Coverage,
    /// List the virtual machines whose devices are on this host: taps, macvtaps, KubeVirt launcher links
    Guests,
    /// Answer for this host, with no agent running: can an LSM program attach
    HostCheck,
    /// Show why the kernel dropped packets, by reason and interface
    Drops,
    /// List the packet sockets open on this node, their holder and filter
    RawSockets,
    /// Compare the socket listings with a bind probe: ports held and listed nowhere
    HiddenPorts,
    /// Compare the listing of /proc with a signal sweep: processes alive and listed nowhere
    HiddenProcesses,
    /// List the eBPF programs on the network path that the agent did not load
    ForeignPrograms,
}

// ── Attestation ─────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum AttestationCommand {
    /// Ask the TPM for a quote over a nonce, with the logs a verifier replays
    Quote {
        /// 32 bytes as 64 hexadecimal characters; a random one is drawn and
        /// printed on stderr when omitted
        #[arg(long)]
        nonce: Option<String>,
        /// Byte offset in the IMA log to read from, the `next` of the
        /// previous quote
        #[arg(long, default_value_t = 0)]
        ima_from: u64,
        /// Write the quote document to this file instead of standard output
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show the attestation key, the endorsement key and its certificate
    Enrolment,
    /// Recover the secret of a credential made for this node's attestation key
    ActivateCredential {
        /// The credential blob, standard base64
        #[arg(long)]
        credential_blob: String,
        /// The encrypted secret, standard base64
        #[arg(long)]
        encrypted_secret: String,
    },
}

// ── Config ──────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Print the running configuration
    Show,
    /// Write one section of the configuration file and reload
    Set {
        /// Configuration key, dotted for a nested one
        section: String,
        /// YAML document rooted at that key; standard input when omitted
        #[arg(long)]
        file: Option<String>,
    },
    /// Check one section the way a write checks it, and write nothing
    Check {
        /// Configuration key, dotted for a nested one
        section: String,
        /// YAML document rooted at that key; standard input when omitted
        #[arg(long)]
        file: Option<String>,
    },
    /// Print the JSON Schema of one section of the configuration
    Schema {
        /// Configuration key, dotted for a nested one
        section: String,
    },
    /// Reload the configuration from disk
    Reload,
    /// What the control API wrote over the configuration file
    Overlay {
        #[command(subcommand)]
        action: OverlayCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum OverlayCommand {
    /// List the entries the overlay lays over the file
    List {
        /// Only this section, by its dotted path (e.g. ratelimit.rules)
        #[arg(long)]
        section: Option<String>,
    },
    /// Drop entries, then reload: the agent runs what the file says for them
    Drop {
        /// The section, by its dotted path (e.g. ratelimit.rules)
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        section: Option<String>,
        /// One entry of the section; the whole section when omitted
        #[arg(long, requires = "section")]
        id: Option<String>,
        /// Drop every entry of every section
        #[arg(long)]
        all: bool,
    },
}

// ── DLP ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum DlpCommand {
    /// Show Data Loss Prevention status
    Status,
    /// List DLP patterns
    Patterns,
    /// Show which workloads DLP is reading, and which it is not
    Scope,
}

// ── TLS ─────────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum TlsCommand {
    /// Show the TLS posture of the API listener
    Status,
    /// List what recent TLS handshakes on the node negotiated
    Handshakes {
        /// Most handshakes to list, newest first
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
    },
    /// Show the cryptographic posture of each edge between workloads
    Posture,
    /// Show the key exchange policy of each of the agent's own links and
    /// the group each last negotiated
    Links,
}

// ── Exposure ────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum ExposureCommand {
    /// List the sockets the node accepts traffic on and the workload that
    /// bound each
    Listeners,
}

#[derive(Subcommand, Debug)]
pub enum SurfaceCommand {
    /// List what the dpkg, rpm and Alpine databases say is installed, root
    /// by root
    Packages,
    /// List every file live processes have mapped executable, the
    /// processes mapping it and the package owning it
    Loaded,
    /// List every listener with the packages its process maps, whether it
    /// took traffic and who the policy lets reach it
    Listening,
    /// Print one root's installed packages as a software bill of materials
    /// a scanner reads
    Sbom {
        /// Process whose root is described, as listed by `surface packages`
        pid: u32,
        /// Document format
        #[arg(long, value_enum, default_value = "cyclonedx")]
        format: SbomFormat,
    },
}

/// Software bill of materials format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SbomFormat {
    /// `CycloneDX` 1.6 JSON
    Cyclonedx,
    /// SPDX 2.3 JSON
    Spdx,
}

impl SbomFormat {
    /// The value the route's `format` parameter takes.
    #[must_use]
    pub const fn as_query(self) -> &'static str {
        match self {
            Self::Cyclonedx => "cyclonedx",
            Self::Spdx => "spdx",
        }
    }
}

// ── Host rules ──────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum HostRulesCommand {
    /// List the loaded host rules, whether this host can match each and
    /// how many events matched
    List,
    /// List every intention a host rule may name, its fields, the hook
    /// serving it and whether this host serves it
    Intents,
    /// Show the mass encryption verdict's mode and the verdicts it reached
    /// in shadow, by workload and the last ones as they would have read
    MassEncryption,
    /// Show the write refusal's mode, when its reading started and the
    /// writes it would have refused in shadow, by workload
    WriteRefusal,
    /// Show, per rule decided in the kernel, the acts refused, those it
    /// would have refused and the alerts lost, and whether the BPF LSM
    /// refuses on this host
    Refusals,
}

// ── Aliases ─────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum AliasesCommand {
    /// Show alias engine status
    Status,
    /// Replace the content of an external alias
    SetContent {
        /// Alias ID
        id: String,
        /// JSON body `{"ips":["192.0.2.1","198.51.100.0/24"]}`
        #[arg(long)]
        json: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn cli_default_config_path() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent"]).unwrap();
        assert_eq!(cli.config, DEFAULT_CONFIG_PATH);
        assert!(cli.log_level.is_none());
        assert!(cli.command.is_none());
    }

    #[test]
    fn cli_custom_config_path() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "--config", "/tmp/test.yaml"]).unwrap();
        assert_eq!(cli.config, "/tmp/test.yaml");
    }

    #[test]
    fn cli_log_level_override() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "--log-level", "debug"]).unwrap();
        assert_eq!(cli.log_level, Some(LogLevel::Debug));
    }

    #[test]
    fn cli_version_subcommand() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "version"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Version)));
    }

    #[test]
    fn uninstall_takes_the_warden_socket() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "uninstall",
            "--warden-sock",
            "/run/w.sock",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Uninstall { warden_sock: Some(ref p) }) if p.as_os_str() == "/run/w.sock"
        ));
    }

    #[test]
    fn stop_takes_a_reason() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "stop", "--reason", "kernel upgrade"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Stop { reason: Some(ref r), .. }) if r == "kernel upgrade"
        ));
    }

    #[test]
    fn cli_status_subcommand() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "status"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Status { .. })));
    }

    #[test]
    fn cli_status_with_connection_args() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "status",
            "--host",
            "10.0.0.1",
            "--port",
            "9090",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Status { conn }) => {
                assert_eq!(conn.host, "10.0.0.1");
                assert_eq!(conn.port, 9090);
            }
            _ => panic!("expected Status command"),
        }
    }

    #[test]
    fn cli_token_global_flag() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "--token", "my-secret-token", "status"])
                .unwrap();
        assert_eq!(cli.token.as_deref(), Some("my-secret-token"));
    }

    #[test]
    fn warden_policy_takes_its_file_beside_the_global_output_format() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "--config",
            "/etc/ebpfsentinel/config.yaml",
            "warden-policy",
            "--output-file",
            "/run/ebpfsentinel/warden-policy.json",
        ])
        .unwrap();
        assert_eq!(cli.output, OutputFormat::Table);
        match cli.command {
            Some(Command::WardenPolicy { output_file }) => assert_eq!(
                output_file.as_deref(),
                Some(std::path::Path::new("/run/ebpfsentinel/warden-policy.json"))
            ),
            other => panic!("expected warden-policy, got {other:?}"),
        }
    }

    #[test]
    fn cli_output_json() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "--output", "json", "status"]).unwrap();
        assert_eq!(cli.output, OutputFormat::Json);
    }

    #[test]
    fn cli_output_table_default() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "status"]).unwrap();
        assert_eq!(cli.output, OutputFormat::Table);
    }

    #[test]
    fn cli_health_subcommand() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "health"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Health { probe: None, .. })
        ));
    }

    #[test]
    fn cli_health_answers_as_a_probe() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "health", "--probe", "ready"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Health {
                probe: Some(ProbeKind::Ready),
                ..
            })
        ));
        assert!(
            Cli::try_parse_from(["ebpfsentinel-agent", "health", "--probe", "started"]).is_err()
        );
    }

    #[test]
    fn cli_metrics_subcommand() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "metrics"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Metrics { .. })));
    }

    #[test]
    fn cli_firewall_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "firewall", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Firewall(DomainArgs {
                command: FirewallCommand::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_firewall_add() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "firewall",
            "add",
            "--json",
            r#"{"id":"fw-001"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Firewall(args)) => match args.command {
                FirewallCommand::Add { json } => assert!(json.contains("fw-001")),
                _ => panic!("expected Add"),
            },
            _ => panic!("expected Firewall command"),
        }
    }

    #[test]
    fn cli_firewall_delete() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "firewall", "delete", "fw-001"]).unwrap();
        match cli.command {
            Some(Command::Firewall(args)) => match args.command {
                FirewallCommand::Delete { id } => assert_eq!(id, "fw-001"),
                _ => panic!("expected Delete"),
            },
            _ => panic!("expected Firewall command"),
        }
    }

    #[test]
    fn cli_l7_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "l7", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::L7(DomainArgs {
                command: L7Command::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ips_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ips", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ips(DomainArgs {
                command: IpsCommand::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ips_blacklist() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ips", "blacklist"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ips(DomainArgs {
                command: IpsCommand::Blacklist { action: None },
                ..
            }))
        ));
    }

    #[test]
    fn cli_ips_domain_blocks() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ips", "domain-blocks"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ips(DomainArgs {
                command: IpsCommand::DomainBlocks,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ips_set_mode() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "ips",
            "set-mode",
            "ips-001",
            "--mode",
            "block",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Ips(args)) => match args.command {
                IpsCommand::SetMode { id, mode } => {
                    assert_eq!(id, "ips-001");
                    assert_eq!(mode, "block");
                }
                _ => panic!("expected SetMode"),
            },
            _ => panic!("expected Ips command"),
        }
    }

    #[test]
    fn cli_ratelimit_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ratelimit", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ratelimit(DomainArgs {
                command: RatelimitCommand::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_threatintel_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "threatintel", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Threatintel(DomainArgs {
                command: ThreatintelCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_threatintel_iocs() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "threatintel", "iocs"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Threatintel(DomainArgs {
                command: ThreatintelCommand::Iocs,
                ..
            }))
        ));
    }

    #[test]
    fn cli_threatintel_feeds() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "threatintel", "feeds"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Threatintel(DomainArgs {
                command: ThreatintelCommand::Feeds { action: None },
                ..
            }))
        ));
    }

    #[test]
    fn cli_alerts_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "alerts", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Alerts(DomainArgs {
                command: AlertsCommand::List { .. },
                ..
            }))
        ));
    }

    #[test]
    fn cli_alerts_list_with_filters() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "alerts",
            "list",
            "--component",
            "ids",
            "--severity",
            "high",
            "--limit",
            "50",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::List {
                    component,
                    severity,
                    tactic,
                    technique,
                    limit,
                    offset,
                    ..
                } => {
                    assert_eq!(component.as_deref(), Some("ids"));
                    assert_eq!(severity.as_deref(), Some("high"));
                    assert!(tactic.is_none());
                    assert!(technique.is_none());
                    assert_eq!(limit, 50);
                    assert_eq!(offset, 0);
                }
                _ => panic!("expected List"),
            },
            _ => panic!("expected Alerts command"),
        }
    }

    #[test]
    fn cli_alerts_list_with_mitre_filters() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "alerts",
            "list",
            "--tactic",
            "exfiltration",
            "--technique",
            "T1041",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::List {
                    tactic, technique, ..
                } => {
                    assert_eq!(tactic.as_deref(), Some("exfiltration"));
                    assert_eq!(technique.as_deref(), Some("T1041"));
                }
                _ => panic!("expected List"),
            },
            _ => panic!("expected Alerts command"),
        }
    }

    #[test]
    fn cli_mitre_coverage() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "mitre", "coverage"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Mitre(DomainArgs {
                command: MitreCommand::Coverage,
                ..
            }))
        ));
    }

    #[test]
    fn cli_alerts_show() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "alerts", "show", "alert-001"]).unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::Show { id } => assert_eq!(id, "alert-001"),
                _ => panic!("expected Show"),
            },
            _ => panic!("expected Alerts command"),
        }
    }

    /// The section is positional and the document is a file or standard
    /// input, so a section piped in carries no path at all.
    #[test]
    fn cli_config_set_reads_a_file_or_standard_input() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "config",
            "set",
            "firewall",
            "--file",
            "firewall.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Config(args)) => match args.command {
                ConfigCommand::Set { section, file } => {
                    assert_eq!(section, "firewall");
                    assert_eq!(file.as_deref(), Some("firewall.yaml"));
                }
                _ => panic!("expected Set"),
            },
            _ => panic!("expected Config command"),
        }

        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "config", "set", "ids.rules"]).unwrap();
        match cli.command {
            Some(Command::Config(args)) => match args.command {
                ConfigCommand::Set { section, file } => {
                    assert_eq!(section, "ids.rules");
                    assert!(file.is_none());
                }
                _ => panic!("expected Set"),
            },
            _ => panic!("expected Config command"),
        }
    }

    #[test]
    fn cli_alerts_list_with_triage_filters() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "alerts",
            "list",
            "--status",
            "investigating",
            "--unassigned",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::List {
                    status, unassigned, ..
                } => {
                    assert_eq!(status.as_deref(), Some("investigating"));
                    assert!(unassigned);
                }
                _ => panic!("expected List"),
            },
            _ => panic!("expected Alerts command"),
        }
        assert!(
            Cli::try_parse_from([
                "ebpfsentinel-agent",
                "alerts",
                "list",
                "--assignee",
                "bob",
                "--unassigned",
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_alerts_triage() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "alerts",
            "triage",
            "a1",
            "a2",
            "--status",
            "resolved",
            "--unassign",
            "--note",
            "benign scanner",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::Triage {
                    ids,
                    status,
                    assign,
                    unassign,
                    note,
                    author,
                } => {
                    assert_eq!(ids, ["a1", "a2"]);
                    assert_eq!(status.as_deref(), Some("resolved"));
                    assert!(assign.is_none());
                    assert!(unassign);
                    assert_eq!(note.as_deref(), Some("benign scanner"));
                    assert!(author.is_none());
                }
                _ => panic!("expected Triage"),
            },
            _ => panic!("expected Alerts command"),
        }
        assert!(Cli::try_parse_from(["ebpfsentinel-agent", "alerts", "triage"]).is_err());
        assert!(
            Cli::try_parse_from([
                "ebpfsentinel-agent",
                "alerts",
                "triage",
                "a1",
                "--assign",
                "bob",
                "--unassign",
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_alerts_mark_fp() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "alerts", "mark-fp", "alert-001"]).unwrap();
        match cli.command {
            Some(Command::Alerts(args)) => match args.command {
                AlertsCommand::MarkFp { id } => assert_eq!(id, "alert-001"),
                _ => panic!("expected MarkFp"),
            },
            _ => panic!("expected Alerts command"),
        }
    }

    #[test]
    fn cli_audit_logs() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "audit", "logs"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Audit(DomainArgs {
                command: AuditCommand::Logs { .. },
                ..
            }))
        ));
    }

    #[test]
    fn cli_audit_history() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "audit", "history", "fw-001"]).unwrap();
        match cli.command {
            Some(Command::Audit(args)) => match args.command {
                AuditCommand::History { id } => assert_eq!(id, "fw-001"),
                AuditCommand::Logs { .. } => panic!("expected History"),
            },
            _ => panic!("expected Audit command"),
        }
    }

    #[test]
    fn cli_firewall_with_connection_args() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "firewall",
            "--host",
            "192.168.1.1",
            "--port",
            "3000",
            "list",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Firewall(args)) => {
                assert_eq!(args.conn.host, "192.168.1.1");
                assert_eq!(args.conn.port, 3000);
            }
            _ => panic!("expected Firewall command"),
        }
    }

    #[test]
    fn cli_log_format_json() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "--log-format", "json"]).unwrap();
        assert_eq!(cli.log_format, Some(LogFormat::Json));
    }

    #[test]
    fn cli_log_format_text() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "--log-format", "text"]).unwrap();
        assert_eq!(cli.log_format, Some(LogFormat::Text));
    }

    #[test]
    fn cli_log_format_invalid_rejected() {
        let result = Cli::try_parse_from(["ebpfsentinel-agent", "--log-format", "xml"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_invalid_log_level_rejected() {
        let result = Cli::try_parse_from(["ebpfsentinel-agent", "--log-level", "banana"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_output_invalid_rejected() {
        let result = Cli::try_parse_from(["ebpfsentinel-agent", "--output", "xml"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_dns_cache() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dns", "cache"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dns(DomainArgs {
                command: DnsCommand::Cache { .. },
                ..
            }))
        ));
    }

    #[test]
    fn cli_dns_cache_with_domain_filter() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "dns",
            "cache",
            "--domain",
            "example.com",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Dns(args)) => match args.command {
                DnsCommand::Cache { domain, ip, .. } => {
                    assert_eq!(domain.as_deref(), Some("example.com"));
                    assert!(ip.is_none());
                }
                _ => panic!("expected Cache"),
            },
            _ => panic!("expected Dns command"),
        }
    }

    #[test]
    fn cli_dns_cache_with_ip_filter() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "dns", "cache", "--ip", "1.2.3.4"]).unwrap();
        match cli.command {
            Some(Command::Dns(args)) => match args.command {
                DnsCommand::Cache { ip, .. } => {
                    assert_eq!(ip.as_deref(), Some("1.2.3.4"));
                }
                _ => panic!("expected Cache"),
            },
            _ => panic!("expected Dns command"),
        }
    }

    #[test]
    fn cli_dns_stats() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dns", "stats"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dns(DomainArgs {
                command: DnsCommand::Stats,
                ..
            }))
        ));
    }

    #[test]
    fn cli_dns_blocklist() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dns", "blocklist"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dns(DomainArgs {
                command: DnsCommand::Blocklist,
                ..
            }))
        ));
    }

    #[test]
    fn cli_dns_flush() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dns", "flush"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dns(DomainArgs {
                command: DnsCommand::Flush,
                ..
            }))
        ));
    }

    #[test]
    fn cli_domains_reputation() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "domains", "reputation"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Domains(DomainArgs {
                command: DomainsCommand::Reputation { .. },
                ..
            }))
        ));
    }

    #[test]
    fn cli_domains_reputation_with_filters() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "domains",
            "reputation",
            "--domain",
            "evil.com",
            "--min-score",
            "0.7",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Domains(args)) => match args.command {
                DomainsCommand::Reputation {
                    domain, min_score, ..
                } => {
                    assert_eq!(domain.as_deref(), Some("evil.com"));
                    assert!((min_score.unwrap() - 0.7).abs() < 0.01);
                }
                _ => panic!("expected Reputation"),
            },
            _ => panic!("expected Domains command"),
        }
    }

    #[test]
    fn cli_domains_block() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "domains", "block", "evil.com"]).unwrap();
        match cli.command {
            Some(Command::Domains(args)) => match args.command {
                DomainsCommand::Block { domain } => assert_eq!(domain, "evil.com"),
                _ => panic!("expected Block"),
            },
            _ => panic!("expected Domains command"),
        }
    }

    #[test]
    fn cli_domains_unblock() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "domains", "unblock", "evil.com"]).unwrap();
        match cli.command {
            Some(Command::Domains(args)) => match args.command {
                DomainsCommand::Unblock { domain } => assert_eq!(domain, "evil.com"),
                _ => panic!("expected Unblock"),
            },
            _ => panic!("expected Domains command"),
        }
    }

    #[test]
    fn cli_ddos_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ddos(DomainArgs {
                command: DdosCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ddos_attacks() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "attacks"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ddos(DomainArgs {
                command: DdosCommand::Attacks,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ddos_history() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "history"]).unwrap();
        match cli.command {
            Some(Command::Ddos(args)) => match args.command {
                DdosCommand::History { limit } => assert_eq!(limit, 100),
                _ => panic!("expected History"),
            },
            _ => panic!("expected Ddos command"),
        }
    }

    #[test]
    fn cli_ddos_history_with_limit() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "history", "--limit", "50"])
            .unwrap();
        match cli.command {
            Some(Command::Ddos(args)) => match args.command {
                DdosCommand::History { limit } => assert_eq!(limit, 50),
                _ => panic!("expected History"),
            },
            _ => panic!("expected Ddos command"),
        }
    }

    #[test]
    fn cli_ddos_policies() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "policies"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ddos(DomainArgs {
                command: DdosCommand::Policies,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ddos_add() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "ddos",
            "add",
            "--json",
            r#"{"id":"ddos-001","attack_type":"syn_flood","detection_threshold_pps":5000}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Ddos(args)) => match args.command {
                DdosCommand::Add { json } => assert!(json.contains("ddos-001")),
                _ => panic!("expected Add"),
            },
            _ => panic!("expected Ddos command"),
        }
    }

    #[test]
    fn cli_ddos_delete() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "ddos", "delete", "ddos-001"]).unwrap();
        match cli.command {
            Some(Command::Ddos(args)) => match args.command {
                DdosCommand::Delete { id } => assert_eq!(id, "ddos-001"),
                _ => panic!("expected Delete"),
            },
            _ => panic!("expected Ddos command"),
        }
    }

    #[test]
    fn cli_lb_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "lb", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Lb(DomainArgs {
                command: LbCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_lb_services() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "lb", "services"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Lb(DomainArgs {
                command: LbCommand::Services,
                ..
            }))
        ));
    }

    #[test]
    fn cli_lb_service() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "lb", "service", "lb-001"]).unwrap();
        match cli.command {
            Some(Command::Lb(args)) => match args.command {
                LbCommand::Service { id } => assert_eq!(id, "lb-001"),
                _ => panic!("expected Service"),
            },
            _ => panic!("expected Lb command"),
        }
    }

    #[test]
    fn cli_lb_add() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "lb",
            "add",
            "--json",
            r#"{"id":"lb-001","name":"web","protocol":"tcp","listen_port":443,"backends":[{"id":"be-1","addr":"10.0.0.1","port":8080}]}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Lb(args)) => match args.command {
                LbCommand::Add { json } => assert!(json.contains("lb-001")),
                _ => panic!("expected Add"),
            },
            _ => panic!("expected Lb command"),
        }
    }

    #[test]
    fn cli_lb_delete() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "lb", "delete", "lb-001"]).unwrap();
        match cli.command {
            Some(Command::Lb(args)) => match args.command {
                LbCommand::Delete { id } => assert_eq!(id, "lb-001"),
                _ => panic!("expected Delete"),
            },
            _ => panic!("expected Lb command"),
        }
    }

    #[test]
    fn cli_qos_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Qos(DomainArgs {
                command: QosCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_qos_shaping() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "shaping"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Qos(DomainArgs {
                command: QosCommand::Shaping,
                ..
            }))
        ));
    }

    #[test]
    fn cli_qos_pipes() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "pipes"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Qos(DomainArgs {
                command: QosCommand::Pipes,
                ..
            }))
        ));
    }

    #[test]
    fn cli_qos_queues() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "queues"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Qos(DomainArgs {
                command: QosCommand::Queues,
                ..
            }))
        ));
    }

    #[test]
    fn cli_qos_classifiers() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "classifiers"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Qos(DomainArgs {
                command: QosCommand::Classifiers,
                ..
            }))
        ));
    }

    #[test]
    fn cli_qos_add_pipe() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "qos",
            "add-pipe",
            "--json",
            r#"{"id":"pipe-1","rate_bps":1000000}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::AddPipe { json } => assert!(json.contains("pipe-1")),
                _ => panic!("expected AddPipe"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    #[test]
    fn cli_qos_delete_pipe() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "qos", "delete-pipe", "pipe-1"]).unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::DeletePipe { id } => assert_eq!(id, "pipe-1"),
                _ => panic!("expected DeletePipe"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    #[test]
    fn cli_qos_add_queue() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "qos",
            "add-queue",
            "--json",
            r#"{"id":"q-1","pipe_id":"pipe-1","weight":50}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::AddQueue { json } => assert!(json.contains("q-1")),
                _ => panic!("expected AddQueue"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    #[test]
    fn cli_qos_delete_queue() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "qos", "delete-queue", "q-1"]).unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::DeleteQueue { id } => assert_eq!(id, "q-1"),
                _ => panic!("expected DeleteQueue"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    #[test]
    fn cli_qos_add_classifier() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "qos",
            "add-classifier",
            "--json",
            r#"{"id":"cls-1","queue_id":"q-1"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::AddClassifier { json } => assert!(json.contains("cls-1")),
                _ => panic!("expected AddClassifier"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    #[test]
    fn cli_qos_delete_classifier() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "qos", "delete-classifier", "cls-1"])
            .unwrap();
        match cli.command {
            Some(Command::Qos(args)) => match args.command {
                QosCommand::DeleteClassifier { id } => assert_eq!(id, "cls-1"),
                _ => panic!("expected DeleteClassifier"),
            },
            _ => panic!("expected Qos command"),
        }
    }

    // ── NAT ────────────────────────────────────────────────────────

    #[test]
    fn cli_nat_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "nat", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Nat(DomainArgs {
                command: NatCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_nat_rules() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "nat", "rules"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Nat(DomainArgs {
                command: NatCommand::Rules,
                ..
            }))
        ));
    }

    #[test]
    fn cli_nat_nptv6_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "nat", "nptv6", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Nat(DomainArgs {
                command: NatCommand::Nptv6(NptV6Command::List),
                ..
            }))
        ));
    }

    #[test]
    fn cli_nat_nptv6_create() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "nat",
            "nptv6",
            "create",
            "--id",
            "nptv6-1",
            "--internal-prefix",
            "fd00:1::",
            "--external-prefix",
            "2001:db8:1::",
            "--prefix-len",
            "48",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Nat(args)) => match args.command {
                NatCommand::Nptv6(NptV6Command::Create {
                    id,
                    internal_prefix,
                    external_prefix,
                    prefix_len,
                }) => {
                    assert_eq!(id, "nptv6-1");
                    assert_eq!(internal_prefix, "fd00:1::");
                    assert_eq!(external_prefix, "2001:db8:1::");
                    assert_eq!(prefix_len, 48);
                }
                _ => panic!("expected Nptv6 Create"),
            },
            _ => panic!("expected Nat command"),
        }
    }

    #[test]
    fn cli_nat_nptv6_delete() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "nat", "nptv6", "delete", "nptv6-1"])
            .unwrap();
        match cli.command {
            Some(Command::Nat(args)) => match args.command {
                NatCommand::Nptv6(NptV6Command::Delete { id }) => {
                    assert_eq!(id, "nptv6-1");
                }
                _ => panic!("expected Nptv6 Delete"),
            },
            _ => panic!("expected Nat command"),
        }
    }

    #[test]
    fn cli_ips_blacklist_add() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "ips",
            "blacklist",
            "add",
            "192.0.2.1",
            "--reason",
            "scanner",
            "--ttl-secs",
            "3600",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Ips(args)) => match args.command {
                IpsCommand::Blacklist {
                    action:
                        Some(BlacklistAction::Add {
                            ip,
                            reason,
                            ttl_secs,
                        }),
                } => {
                    assert_eq!(ip, "192.0.2.1");
                    assert_eq!(reason.as_deref(), Some("scanner"));
                    assert_eq!(ttl_secs, Some(3600));
                }
                _ => panic!("expected Blacklist Add"),
            },
            _ => panic!("expected Ips command"),
        }
    }

    #[test]
    fn cli_ips_blacklist_delete() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "ips",
            "blacklist",
            "delete",
            "192.0.2.1",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Ips(args)) => match args.command {
                IpsCommand::Blacklist {
                    action: Some(BlacklistAction::Delete { ip }),
                } => assert_eq!(ip, "192.0.2.1"),
                _ => panic!("expected Blacklist Delete"),
            },
            _ => panic!("expected Ips command"),
        }
    }

    #[test]
    fn cli_threatintel_urls() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "threatintel", "urls"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Threatintel(DomainArgs {
                command: ThreatintelCommand::Urls,
                ..
            }))
        ));
    }

    #[test]
    fn cli_threatintel_feeds_refresh() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "threatintel",
            "feeds",
            "refresh",
            "--feed-id",
            "abuse-ch",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Threatintel(args)) => match args.command {
                ThreatintelCommand::Feeds {
                    action: Some(FeedsAction::Refresh { feed_id }),
                } => assert_eq!(feed_id.as_deref(), Some("abuse-ch")),
                _ => panic!("expected Feeds Refresh"),
            },
            _ => panic!("expected Threatintel command"),
        }
    }

    #[test]
    fn cli_conntrack_flush() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "conntrack", "flush"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Conntrack {
                action: ConntrackAction::Flush,
                ..
            })
        ));
    }

    #[test]
    fn cli_dns_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dns", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dns(DomainArgs {
                command: DnsCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_zones_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "zones", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Zones(DomainArgs {
                command: ZonesCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_zones_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "zones", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Zones(DomainArgs {
                command: ZonesCommand::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_zones_add() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "zones",
            "add",
            "--json",
            r#"{"id":"lan"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Zones(args)) => match args.command {
                ZonesCommand::Add { json } => assert_eq!(json, r#"{"id":"lan"}"#),
                _ => panic!("expected Zones Add"),
            },
            _ => panic!("expected Zones command"),
        }
    }

    #[test]
    fn cli_zones_delete() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "zones", "delete", "lan"]).unwrap();
        match cli.command {
            Some(Command::Zones(args)) => match args.command {
                ZonesCommand::Delete { id } => assert_eq!(id, "lan"),
                _ => panic!("expected Zones Delete"),
            },
            _ => panic!("expected Zones command"),
        }
    }

    #[test]
    fn cli_zones_policies() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "zones", "policies"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Zones(DomainArgs {
                command: ZonesCommand::Policies,
                ..
            }))
        ));
    }

    #[test]
    fn cli_zones_add_policy() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "zones",
            "add-policy",
            "--json",
            r#"{"from":"lan","to":"wan"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Zones(args)) => match args.command {
                ZonesCommand::AddPolicy { json } => {
                    assert_eq!(json, r#"{"from":"lan","to":"wan"}"#);
                }
                _ => panic!("expected Zones AddPolicy"),
            },
            _ => panic!("expected Zones command"),
        }
    }

    #[test]
    fn cli_zones_delete_policy() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "zones", "delete-policy", "lan__wan"])
            .unwrap();
        match cli.command {
            Some(Command::Zones(args)) => match args.command {
                ZonesCommand::DeletePolicy { id } => assert_eq!(id, "lan__wan"),
                _ => panic!("expected Zones DeletePolicy"),
            },
            _ => panic!("expected Zones command"),
        }
    }

    #[test]
    fn cli_routing_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "routing", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Routing(DomainArgs {
                command: RoutingCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_routing_gateways() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "routing", "gateways"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Routing(DomainArgs {
                command: RoutingCommand::Gateways,
                ..
            }))
        ));
    }

    #[test]
    fn cli_routing_add_gateway() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "routing",
            "add-gateway",
            "--json",
            r#"{"id":"wan1"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Routing(args)) => match args.command {
                RoutingCommand::AddGateway { json } => assert_eq!(json, r#"{"id":"wan1"}"#),
                _ => panic!("expected Routing AddGateway"),
            },
            _ => panic!("expected Routing command"),
        }
    }

    #[test]
    fn cli_routing_delete_gateway() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "routing", "delete-gateway", "wan1"])
            .unwrap();
        match cli.command {
            Some(Command::Routing(args)) => match args.command {
                RoutingCommand::DeleteGateway { id } => assert_eq!(id, "wan1"),
                _ => panic!("expected Routing DeleteGateway"),
            },
            _ => panic!("expected Routing command"),
        }
    }

    #[test]
    fn cli_routing_routes() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "routing", "routes"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Routing(DomainArgs {
                command: RoutingCommand::Routes,
                ..
            }))
        ));
    }

    #[test]
    fn cli_routing_policies() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "routing", "policies"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Routing(DomainArgs {
                command: RoutingCommand::Policies,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ids_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ids", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ids(DomainArgs {
                command: IdsCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ids_rules() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ids", "rules"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ids(DomainArgs {
                command: IdsCommand::Rules,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ids_suricata() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "ids", "suricata", "--refusals"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ids(DomainArgs {
                command: IdsCommand::Suricata { refusals: true },
                ..
            }))
        ));
    }

    #[test]
    fn cli_ids_suricata_check() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "ids",
            "suricata-check",
            "emerging-scan.rules",
            "--address-var",
            "HOME_NET=10.0.0.0/8",
        ])
        .unwrap();
        let Some(Command::Ids(DomainArgs {
            command:
                IdsCommand::SuricataCheck {
                    file,
                    address_vars,
                    port_vars,
                    refusals,
                },
            ..
        })) = cli.command
        else {
            panic!("expected ids suricata-check");
        };
        assert_eq!(file, std::path::PathBuf::from("emerging-scan.rules"));
        assert_eq!(address_vars, ["HOME_NET=10.0.0.0/8"]);
        assert!(port_vars.is_empty());
        assert!(!refusals);
    }

    #[test]
    fn cli_geoip_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "geoip", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Geoip(DomainArgs {
                command: GeoipCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_geoip_lookup() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "geoip", "lookup", "1.1.1.1"]).unwrap();
        match cli.command {
            Some(Command::Geoip(args)) => match args.command {
                GeoipCommand::Lookup { ip } => assert_eq!(ip, "1.1.1.1"),
                GeoipCommand::Status => panic!("expected Geoip Lookup"),
            },
            _ => panic!("expected Geoip command"),
        }
    }

    #[test]
    fn cli_ebpf_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_uprobes() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "uprobes"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::Uprobes,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_drops() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "drops"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::Drops,
                ..
            }))
        ));
    }

    #[test]
    fn cli_exposure_listeners() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "exposure", "listeners"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Exposure(DomainArgs {
                command: ExposureCommand::Listeners,
                ..
            }))
        ));
    }

    #[test]
    fn cli_surface_packages() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "surface", "packages"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs {
                command: Some(SurfaceCommand::Packages),
                ..
            }))
        ));
    }

    #[test]
    fn cli_surface_alone_is_the_summary() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "surface"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs { command: None, .. }))
        ));
    }

    #[test]
    fn cli_surface_listening() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "surface", "listening"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs {
                command: Some(SurfaceCommand::Listening),
                ..
            }))
        ));
    }

    #[test]
    fn cli_surface_sbom() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "surface", "sbom", "4242"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs {
                command: Some(SurfaceCommand::Sbom {
                    pid: 4242,
                    format: SbomFormat::Cyclonedx
                }),
                ..
            }))
        ));
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "surface",
            "sbom",
            "7",
            "--format",
            "spdx",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs {
                command: Some(SurfaceCommand::Sbom {
                    pid: 7,
                    format: SbomFormat::Spdx
                }),
                ..
            }))
        ));
        assert!(
            Cli::try_parse_from([
                "ebpfsentinel-agent",
                "surface",
                "sbom",
                "7",
                "--format",
                "xml"
            ])
            .is_err()
        );
        assert_eq!(SbomFormat::Spdx.as_query(), "spdx");
        assert_eq!(SbomFormat::Cyclonedx.as_query(), "cyclonedx");
    }

    #[test]
    fn cli_surface_loaded() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "surface", "loaded"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Surface(SurfaceArgs {
                command: Some(SurfaceCommand::Loaded),
                ..
            }))
        ));
    }

    #[test]
    fn cli_host_rules_list() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "host-rules", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::HostRules(DomainArgs {
                command: HostRulesCommand::List,
                ..
            }))
        ));
    }

    #[test]
    fn cli_host_rules_mass_encryption() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "host-rules", "mass-encryption"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::HostRules(DomainArgs {
                command: HostRulesCommand::MassEncryption,
                ..
            }))
        ));
    }

    #[test]
    fn cli_host_rules_write_refusal() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "host-rules", "write-refusal"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::HostRules(DomainArgs {
                command: HostRulesCommand::WriteRefusal,
                ..
            }))
        ));
    }

    #[test]
    fn cli_host_rules_refusals() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "host-rules", "refusals"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::HostRules(DomainArgs {
                command: HostRulesCommand::Refusals,
                ..
            }))
        ));
    }

    #[test]
    fn cli_host_rules_intents() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "host-rules", "intents"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::HostRules(DomainArgs {
                command: HostRulesCommand::Intents,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_hidden_ports() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "hidden-ports"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::HiddenPorts,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_hidden_processes() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "hidden-processes"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::HiddenProcesses,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_raw_sockets() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "raw-sockets"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::RawSockets,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_foreign_programs() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "foreign-programs"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::ForeignPrograms,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_coverage() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "coverage"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::Coverage,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_guests() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "guests"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::Guests,
                ..
            }))
        ));
    }

    #[test]
    fn cli_ebpf_kernel_features() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "ebpf", "kernel-features"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ebpf(DomainArgs {
                command: EbpfCommand::KernelFeatures,
                ..
            }))
        ));
    }

    #[test]
    fn cli_config_show() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "config", "show"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config(DomainArgs {
                command: ConfigCommand::Show,
                ..
            }))
        ));
    }

    #[test]
    fn cli_config_overlay_drop_names_an_entry_a_section_or_all() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "config",
            "overlay",
            "drop",
            "--section",
            "ratelimit.rules",
            "--id",
            "r1",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Config(args)) => match args.command {
                ConfigCommand::Overlay {
                    action: OverlayCommand::Drop { section, id, all },
                } => {
                    assert_eq!(section.as_deref(), Some("ratelimit.rules"));
                    assert_eq!(id.as_deref(), Some("r1"));
                    assert!(!all);
                }
                _ => panic!("expected overlay drop"),
            },
            _ => panic!("expected Config command"),
        }

        assert!(
            Cli::try_parse_from(["ebpfsentinel-agent", "config", "overlay", "drop", "--all"])
                .is_ok()
        );
        for refused in [
            &["ebpfsentinel-agent", "config", "overlay", "drop"][..],
            &[
                "ebpfsentinel-agent",
                "config",
                "overlay",
                "drop",
                "--id",
                "r1",
            ][..],
            &[
                "ebpfsentinel-agent",
                "config",
                "overlay",
                "drop",
                "--all",
                "--section",
                "qos.pipes",
            ][..],
        ] {
            assert!(Cli::try_parse_from(refused).is_err(), "{refused:?}");
        }
        assert!(Cli::try_parse_from(["ebpfsentinel-agent", "config", "overlay", "list"]).is_ok());
    }

    #[test]
    fn cli_config_check_reads_a_file_or_standard_input_and_schema_names_a_section() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "config",
            "check",
            "firewall.rules",
            "--file",
            "rules.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Config(args)) => match args.command {
                ConfigCommand::Check { section, file } => {
                    assert_eq!(section, "firewall.rules");
                    assert_eq!(file.as_deref(), Some("rules.yaml"));
                }
                _ => panic!("expected Check"),
            },
            _ => panic!("expected Config command"),
        }

        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "config", "schema", "ids"]).unwrap();
        match cli.command {
            Some(Command::Config(args)) => match args.command {
                ConfigCommand::Schema { section } => assert_eq!(section, "ids"),
                _ => panic!("expected Schema"),
            },
            _ => panic!("expected Config command"),
        }
    }

    #[test]
    fn cli_config_reload() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "config", "reload"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config(DomainArgs {
                command: ConfigCommand::Reload,
                ..
            }))
        ));
    }

    #[test]
    fn cli_dlp_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dlp", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dlp(DomainArgs {
                command: DlpCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_dlp_patterns() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "dlp", "patterns"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Dlp(DomainArgs {
                command: DlpCommand::Patterns,
                ..
            }))
        ));
    }

    #[test]
    fn cli_tls_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "tls", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Tls(DomainArgs {
                command: TlsCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_tls_handshakes() {
        let cli =
            Cli::try_parse_from(["ebpfsentinel-agent", "tls", "handshakes", "-n", "5"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Tls(DomainArgs {
                command: TlsCommand::Handshakes { limit: 5 },
                ..
            }))
        ));
    }

    #[test]
    fn cli_tls_posture() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "tls", "posture"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Tls(DomainArgs {
                command: TlsCommand::Posture,
                ..
            }))
        ));
    }

    #[test]
    fn cli_tls_links() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "tls", "links"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Tls(DomainArgs {
                command: TlsCommand::Links,
                ..
            }))
        ));
    }

    #[test]
    fn cli_aliases_status() {
        let cli = Cli::try_parse_from(["ebpfsentinel-agent", "aliases", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Aliases(DomainArgs {
                command: AliasesCommand::Status,
                ..
            }))
        ));
    }

    #[test]
    fn cli_aliases_set_content() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "aliases",
            "set-content",
            "bogons",
            "--json",
            r#"{"ips":["192.0.2.1"]}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Command::Aliases(args)) => match args.command {
                AliasesCommand::SetContent { id, json } => {
                    assert_eq!(id, "bogons");
                    assert_eq!(json, r#"{"ips":["192.0.2.1"]}"#);
                }
                AliasesCommand::Status => panic!("expected Aliases SetContent"),
            },
            _ => panic!("expected Aliases command"),
        }
    }

    #[test]
    fn investigate_takes_an_address_or_a_pid_and_never_both() {
        let by_ip = Cli::try_parse_from(["ebpfsentinel-agent", "investigate", "203.0.113.9"])
            .expect("an address");
        assert!(matches!(
            by_ip.command,
            Some(Command::Investigate {
                ip: Some(_),
                pid: None,
                ..
            })
        ));
        let by_pid = Cli::try_parse_from(["ebpfsentinel-agent", "investigate", "--pid", "4410"])
            .expect("a pid");
        assert!(matches!(
            by_pid.command,
            Some(Command::Investigate {
                ip: None,
                pid: Some(4410),
                ..
            })
        ));
        assert!(Cli::try_parse_from(["ebpfsentinel-agent", "investigate"]).is_err());
        assert!(
            Cli::try_parse_from([
                "ebpfsentinel-agent",
                "investigate",
                "10.0.0.1",
                "--pid",
                "1"
            ])
            .is_err()
        );
    }

    #[test]
    fn attestation_quote_takes_a_nonce_an_offset_and_a_file() {
        let cli = Cli::try_parse_from([
            "ebpfsentinel-agent",
            "attestation",
            "quote",
            "--nonce",
            "00",
            "--ima-from",
            "4096",
            "--out",
            "/tmp/quote.json",
        ])
        .expect("a quote");
        match cli.command {
            Some(Command::Attestation(DomainArgs {
                command:
                    AttestationCommand::Quote {
                        nonce,
                        ima_from,
                        out,
                    },
                ..
            })) => {
                assert_eq!(nonce.as_deref(), Some("00"));
                assert_eq!(ima_from, 4096);
                assert_eq!(out, Some(PathBuf::from("/tmp/quote.json")));
            }
            _ => panic!("expected attestation quote"),
        }

        let bare = Cli::try_parse_from(["ebpfsentinel-agent", "attestation", "quote"])
            .expect("a quote with nothing given");
        assert!(matches!(
            bare.command,
            Some(Command::Attestation(DomainArgs {
                command: AttestationCommand::Quote {
                    nonce: None,
                    ima_from: 0,
                    out: None,
                },
                ..
            }))
        ));
        assert!(
            Cli::try_parse_from([
                "ebpfsentinel-agent",
                "attestation",
                "activate-credential",
                "--credential-blob",
                "AAAA"
            ])
            .is_err(),
            "activation needs both halves"
        );
    }
}
