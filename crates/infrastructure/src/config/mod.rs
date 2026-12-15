//! Agent configuration: structs, parsing, and validation.
//!
//! The config module is split across several sub-modules:
//! - `common`: shared helpers and `ConfigError`
//! - `firewall`, `ids`, `ips`, `l7`, `dlp`, `dns`, `ratelimit`,
//!   `threatintel`, `alerting`, `audit`, `auth`: domain-specific configs

mod alerting;
mod alias;
mod attestation;
mod attribution;
mod audit;
mod auth;
mod capture;
mod common;
mod conntrack;
mod container;
mod ddos;
mod dlp;
mod dns;
mod egress;
mod file_watch;
mod firewall;
mod flow_export;
mod geoip;
mod hidden_checks;
mod host_rules;
mod ids;
mod ips;
mod kernel_drops;
mod l7;
mod learning;
mod loadbalancer;
mod management;
mod nat;
mod network_inventory;
mod package_inventory;
mod process_table;
mod profile;
pub mod provenance;
mod qos;
mod ratelimit;
mod response;
mod routing;
mod share_writes;
mod tcp_health;
mod telemetry;
mod threatintel;
mod zone;

// ── Public re-exports ─────────────────────────────────────────────
//
// Everything that was previously `pub` in config.rs must remain accessible
// as `infrastructure::config::X`.

pub use alerting::{
    ALERT_NOTIFICATIONS_FEATURE, AlertRouteConfig, AlertingConfig, OtlpExportConfig, OtlpProtocol,
    SmtpConfig, register_alert_destination, registered_alert_destinations, validate_header,
};
pub use alias::AliasConfig;
pub use attestation::{AttestationConfig, TpmAttestationConfig};
pub use attribution::AttributionConfig;
pub use audit::AuditConfig;
pub use auth::{ApiKeyConfig, AuthConfig, JwtAlgorithm, JwtConfig, JwtKeySource, OidcConfig};
pub use capture::{
    CaptureConfig, DEFAULT_MAX_CAPTURE_DURATION_SECS, MAX_CAPTURE_DURATION_CEILING_SECS,
};
pub use common::{ConfigError, parse_cidr, parse_domain_mode, refusal_code};
pub use conntrack::{ConnTrackConfig, DdosConnTrackConfig};
pub use container::{
    ContainerConfig, NetworkPolicyConfig, NetworkPolicyMode,
    ResolverConfig as ContainerResolverConfig,
};
pub use ddos::{
    AmpPortConfig, AmpProtectionConfig, DdosConfig, DdosPolicyConfig, IcmpProtectionConfig,
    SynProtectionConfig,
};
pub use dlp::{DLP_SCOPE_ALL, DLP_SCOPE_WORKLOADS, DlpConfig, DlpPatternConfig, DlpScopeConfig};
pub use dns::{
    DnsBlocklistFeedConfig, DnsBlocklistSectionConfig, DnsCacheConfig, DnsConfig,
    ReputationSectionConfig,
};
pub use egress::EgressConfig;
pub use file_watch::{FileWatchConfig, MAX_FILE_WATCH_FILESYSTEMS, WriteRefusalConfig};
pub use firewall::{
    DefaultPolicy, FirewallConfig, FirewallRuleConfig, PortRangeConfig, ScopeConfig, ScopeMap,
};
pub use flow_export::{
    FlowExportConfig, FlowTargetConfig, FlowTransport, IpfixSinkConfig, JsonLinesSinkConfig,
    OtlpFlowSinkConfig, SyslogSinkConfig,
};
pub use geoip::{GeoIpConfig, GeoIpSource};
pub use hidden_checks::{HiddenChecksConfig, HiddenPortsConfig, HiddenProcessesConfig};
pub use host_rules::{HostRulesConfig, MAX_HOST_RULES};
pub use ids::{IdsConfig, IdsRuleConfig, SamplingConfig, ThresholdRuleConfig};
pub use ips::{IpsConfig, IpsRuleConfig};
pub use kernel_drops::KernelDropsConfig;
pub use l7::{L7Config, L7RuleConfig};
pub use learning::LearningConfig;
pub use loadbalancer::{
    AnnounceConfig, LB_DEFAULT_FLOW_CAPACITY, LB_MAX_FLOW_CAPACITY, LB_MIN_BACKEND_CAPACITY,
    LbBackendConfig, LbHealthCheckConfig, LbServiceConfig as LbServiceCfg, LoadBalancerConfig,
    VipConfig,
};
pub use management::ManagementConfig;
pub use nat::{HairpinNatConfig, NatConfig, NatRuleConfig, NptV6RuleConfig};
pub use network_inventory::NetworkInventoryConfig;
pub use package_inventory::PackageInventoryConfig;
pub use process_table::{ProcessDetectionConfig, ProcessTableConfig};
pub use profile::{AgentProfile, POD_REFUSED_SECTIONS, PodSelectorConfig};
pub use qos::{
    QosCgroupShapingConfig, QosClassifierConfig, QosMatchConfig, QosPipeConfig, QosQueueConfig,
    QosSectionConfig,
};
pub use ratelimit::{RateLimitRuleConfig, RateLimitSectionConfig};
pub use response::{
    DEFAULT_MAX_RESPONSE_TTL_SECS, KillProcessConfig, MAX_KILL_WINDOW_MS,
    MAX_RESPONSE_TTL_CEILING_SECS, MAX_SIGNAL_NUMBER, ResponseConfig,
};
pub use routing::{
    GatewayConfig, HealthCheckConfig, RouteMatchConfig, RoutePolicyConfig, RoutingConfig,
};
pub use share_writes::ShareWritesConfig;
pub use tcp_health::{ResetScanConfig, TcpHealthConfig};
pub use telemetry::{DISABLE_ENV as TELEMETRY_DISABLE_ENV, TelemetryConfig};
pub use threatintel::{
    THREATINTEL_MAX_CAPACITY, THREATINTEL_MIN_CAPACITY, ThreatIntelConfig, ThreatIntelFeedConfig,
};
pub use zone::{ZoneEntryConfig, ZonePairConfig, ZoneSectionConfig};

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use domain::alert::entity::AlertRoute;
use domain::alias::entity::Alias;
use domain::common::entity::DomainMode;
use domain::conntrack::entity::ConnTrackSettings;
use domain::ddos::entity::DdosPolicy;
use domain::dlp::entity::DlpPattern;
use domain::firewall::entity::{FirewallRule, IpNetwork, Scope};
use domain::firewall::fqdn::WorkloadDnsSettings;
use domain::ids::entity::{IdsRule, SamplingMode};
use domain::ids::suricata::{MAX_PORTS_PER_RULE, RulesetImport};
use domain::ips::entity::{IpsPolicy, WhitelistEntry};
use domain::l7::entity::L7Rule;
use domain::nat::entity::{NatRule, NptV6Rule};
use domain::ratelimit::entity::RateLimitPolicy;
use domain::threatintel::entity::FeedConfig;
use domain::zone::entity::ZoneConfig;
use serde::{Deserialize, Serialize};

use crate::constants::{DEFAULT_GRPC_PORT, DEFAULT_HTTP_PORT, DEFAULT_METRICS_PORT};
use alias::MAX_ALIASES;
use common::{
    MAX_ALERTING_ROUTES, MAX_DLP_PATTERNS, MAX_FIREWALL_RULES, MAX_IDS_RULES, MAX_IPS_RULES,
    MAX_L7_PORTS, MAX_L7_RULES, MAX_RATELIMIT_RULES, MAX_THREATINTEL_FEEDS, check_limit,
    parse_domain_mode as pdm, reject_if_world_readable, validate_key_path,
};
use ddos::MAX_DDOS_POLICIES;
use loadbalancer::MAX_LB_SERVICES;
use nat::{MAX_NAT_RULES, MAX_NPTV6_RULES};
use zone::MAX_ZONES;

// ── Top-level config ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub agent: AgentInfo,

    #[serde(default)]
    pub firewall: FirewallConfig,

    #[serde(default)]
    pub ids: IdsConfig,

    #[serde(default)]
    pub ips: IpsConfig,

    #[serde(default)]
    pub dlp: DlpConfig,

    #[serde(default)]
    pub dns: DnsConfig,

    #[serde(default)]
    pub ratelimit: RateLimitSectionConfig,

    #[serde(default)]
    pub ddos: DdosConfig,

    #[serde(default)]
    pub threatintel: ThreatIntelConfig,

    #[serde(default)]
    pub l7: L7Config,

    #[serde(default)]
    pub alerting: AlertingConfig,

    #[serde(default)]
    pub audit: AuditConfig,

    #[serde(default)]
    pub auth: AuthConfig,

    #[serde(default)]
    pub conntrack: ConnTrackConfig,

    #[serde(default)]
    pub container: ContainerConfig,

    /// Socket attribution: the workload behind a flow, recorded by the cgroup
    /// socket hooks at the moment the socket is opened.
    #[serde(default)]
    pub attribution: AttributionConfig,

    /// The process table: the executable, the parent and the container
    /// behind a pid, kept from the exec that created it to the exit that
    /// ended it.
    #[serde(default)]
    pub process_table: ProcessTableConfig,

    /// Learning mode: the window an operator opens to find out what this
    /// node reaches, before anything is allowed or refused.
    #[serde(default)]
    pub learning: LearningConfig,

    /// Flow export: the conntrack readings turned into flow records and sent
    /// to a collector in the formats a SOC already reads.
    #[serde(default)]
    pub flow_export: FlowExportConfig,

    #[serde(default)]
    pub nat: NatConfig,

    #[serde(default)]
    pub zones: ZoneSectionConfig,

    #[serde(default)]
    pub routing: RoutingConfig,

    #[serde(default)]
    pub loadbalancer: LoadBalancerConfig,

    #[serde(default)]
    pub qos: QosSectionConfig,

    #[serde(default)]
    pub geoip: Option<GeoIpConfig>,

    /// Top-level aliases shared across all domains (firewall, NAT, L7, etc.).
    #[serde(default)]
    pub aliases: HashMap<String, alias::AliasConfig>,

    /// Interface groups for multi-interface rule scoping.
    /// Each group maps a name to a set of interfaces. Rules can target
    /// specific groups via the `interfaces` field.
    #[serde(default)]
    pub interface_groups: HashMap<String, InterfaceGroupConfig>,

    /// Namespaces this agent serves, each bound to the addresses its
    /// workloads use. An operator holding a namespace may only write
    /// firewall rules whose match stays inside that namespace's CIDRs.
    #[serde(default)]
    pub namespaces: HashMap<String, NamespaceConfig>,

    /// Simple auto-response: automatic block/throttle on high-severity alerts.
    /// Limited to 3 policies. Enterprise adds unlimited policies, MITRE matching,
    /// SOAR webhooks, cooldowns, and full audit trail.
    #[serde(default)]
    pub auto_response: AutoResponseConfig,

    /// Auto-capture: start a PCAP when a high-severity alert fires.
    /// 1 capture at a time, max 60s. Enterprise adds ring buffer, multi-capture,
    /// flow timeline, and forensics API.
    #[serde(default)]
    pub auto_capture: AutoCaptureConfig,

    /// Manual packet capture: the ceiling `POST /api/v1/capture` is held to.
    /// Separate from `auto_capture`, which decides whether a capture starts
    /// on its own.
    #[serde(default)]
    pub capture: CaptureConfig,

    /// Manual response actions: the TTL ceiling `POST /api/v1/response` is
    /// held to. Separate from `auto_response`, which decides whether an
    /// action fires on its own.
    #[serde(default)]
    pub response: ResponseConfig,

    /// Management metadata exposed via `GET /api/v1/agent/identity`. Used
    /// by the dashboard to lock the config-edit UI on operator-managed
    /// agents and deep-link to the operator UI.
    #[serde(default)]
    pub management: ManagementConfig,

    /// Anonymous usage telemetry: an installation identifier hashed one way
    /// from `/etc/machine-id` (random where there is none), the agent version,
    /// and which eBPF programs are loaded. On by default, and what it
    /// reports is fixed in the domain rather than widenable from here.
    #[serde(default)]
    pub telemetry: TelemetryConfig,

    /// Where the agent may connect on its own initiative: the private
    /// destinations its feeds and pushes may reach, and the proxy they go
    /// through. Absent, no private destination is reached and requests go
    /// direct.
    #[serde(default)]
    pub egress: EgressConfig,

    /// The packets the kernel drops, counted by the reason it gives and the
    /// interface the packet was on. On by default.
    #[serde(default)]
    pub kernel_drops: KernelDropsConfig,

    /// Evidence the node gives about what it runs: each program load
    /// measured into the TPM by the warden. Off by default.
    #[serde(default)]
    pub attestation: AttestationConfig,

    /// Changes to whole filesystems and the process behind each. Off by
    /// default.
    #[serde(default)]
    pub file_watch: FileWatchConfig,

    /// Retransmissions, resets and connections opened, failed and closed,
    /// counted per edge between two services. On by default.
    #[serde(default)]
    pub tcp_health: TcpHealthConfig,

    /// The packet sockets open on the node, who holds them and what filter
    /// is attached to them. On by default.
    #[serde(default)]
    pub network_inventory: NetworkInventoryConfig,

    /// Writes pushed over SMB to file servers this host never wrote to
    /// before. Off by default.
    #[serde(default)]
    pub share_writes: ShareWritesConfig,

    /// Kernel state its own listings leave out: a port that refuses a bind
    /// and appears in no socket listing. On by default.
    #[serde(default)]
    pub hidden_checks: HiddenChecksConfig,

    /// What the package managers say is installed, in the host's root and
    /// every container's. On by default.
    #[serde(default)]
    pub package_inventory: PackageInventoryConfig,

    /// Host rules: an intention named in the product's words, a map of
    /// matchers on its fields and what to do. None until one is written.
    #[serde(default)]
    pub host_rules: HostRulesConfig,

    /// Enterprise configuration block. The OSS agent never reads this - the
    /// enterprise edition parses it with its own loader. It is declared here
    /// only so a *combined* agent+enterprise config file (the enterprise
    /// deployment model) still parses under `deny_unknown_fields` instead of
    /// being rejected and silently falling back to defaults. Captured opaquely
    /// and never serialized back out by the OSS agent.
    #[serde(default, skip_serializing)]
    #[schemars(with = "Option<serde_json::Value>")]
    pub enterprise: Option<serde_norway::Value>,
}

/// Maximum number of interface groups (bits 0-30 of `group_mask`).
const MAX_INTERFACE_GROUPS: u32 = 31;

/// Bit 31 of `group_mask`: invert the match.
const GROUP_FLAG_INVERT: u32 = 0x8000_0000;

/// Interface group configuration for multi-interface rule scoping.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InterfaceGroupConfig {
    /// List of interface names in this group.
    pub interfaces: Vec<String>,
}

/// A namespace and the addresses its traffic uses.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NamespaceConfig {
    /// CIDRs owned by this namespace, IPv4 or IPv6.
    pub cidrs: Vec<String>,
}

impl AgentConfig {
    /// Load config from a YAML file.
    ///
    /// On Unix, refuses a config file that is world-readable, since config
    /// may contain sensitive values like auth headers and API keys, and
    /// does the same for the TLS private key and the JWT public key.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with_digest(path).map(|(config, _)| config)
    }

    /// [`AgentConfig::load`], with the digest of the very bytes it parsed,
    /// so a caller recording which document is running never reads the
    /// file a second time and risks digesting a newer one.
    pub fn load_with_digest(path: &Path) -> Result<(Self, String), ConfigError> {
        let content = Self::read_file(path)?;
        let digest = provenance::document_digest(&content);
        let config = Self::from_file_text(&content)?;
        Ok((config, digest))
    }

    /// The text of a configuration file, refused when anyone can read it.
    pub fn read_file(path: &Path) -> Result<String, ConfigError> {
        reject_if_world_readable(path, "config file")?;
        Ok(std::fs::read_to_string(path)?)
    }

    /// What [`AgentConfig::load`] does with the text of the file once it has
    /// read it: [`AgentConfig::from_yaml`], then the refusal of a TLS private
    /// key or JWT public key anyone can read.
    ///
    /// A document checked here without ever being written is held to every
    /// rule the file it would become is held to at start-up.
    pub fn from_file_text(content: &str) -> Result<Self, ConfigError> {
        let config = Self::from_yaml(content)?;

        // Reject if TLS key file is world-readable
        if config.agent.tls.enabled && !config.agent.tls.key_path.is_empty() {
            reject_if_world_readable(Path::new(&config.agent.tls.key_path), "TLS private key")?;
        }

        // Reject if JWT key file is world-readable
        if config.auth.enabled && !config.auth.jwt.public_key_path.is_empty() {
            reject_if_world_readable(
                Path::new(&config.auth.jwt.public_key_path),
                "JWT public key",
            )?;
        }

        Ok(config)
    }

    /// Maximum config YAML size (10 MiB). Prevents `DoS` via oversized payloads.
    const MAX_YAML_SIZE: usize = 10 * 1024 * 1024;

    /// Parse config from a YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self, ConfigError> {
        if yaml.len() > Self::MAX_YAML_SIZE {
            return Err(ConfigError::Validation {
                field: "config".to_string(),
                message: format!(
                    "YAML input too large: {} bytes (max {} bytes)",
                    yaml.len(),
                    Self::MAX_YAML_SIZE
                ),
            });
        }
        let mut config: Self = serde_norway::from_str(yaml)?;
        if config.agent.profile == AgentProfile::Pod {
            let raw: serde_norway::Value = serde_norway::from_str(yaml)?;
            config.apply_pod_profile(&raw)?;
        }
        config.validate()?;
        config.import_suricata()?;
        Ok(config)
    }

    /// Compile the configured Suricata rulesets and check that what they
    /// add still fits the limits the rules written here are held to.
    fn import_suricata(&mut self) -> Result<(), ConfigError> {
        let Some(import) = &self.ids.suricata else {
            return Ok(());
        };
        let imported = import.import()?;
        check_limit(
            "ids.rules",
            self.ids.rules.len() + imported.rules.len(),
            MAX_IDS_RULES,
        )?;
        self.ids.imported = Arc::new(imported);
        check_limit("l7.ports", self.l7_ports().len(), MAX_L7_PORTS)?;
        Ok(())
    }

    /// Adds rules compiled from a source this crate does not read to the
    /// imported ones, held to the limits the rules written here are held to.
    ///
    /// Every rule must carry its imported half, which is what keeps it off the
    /// kernel slots the rules written here hold.
    ///
    /// # Errors
    ///
    /// Returns an error, leaving the configuration as it was, when a rule is
    /// not an imported one or the rules no longer fit the limits.
    pub fn add_imported_rules(&mut self, rules: Vec<IdsRule>) -> Result<(), ConfigError> {
        if let Some(rule) = rules.iter().find(|rule| rule.imported.is_none()) {
            return Err(ConfigError::Validation {
                field: "ids.rules".to_string(),
                message: format!(
                    "{} is added as imported and carries no imported half",
                    rule.id.0
                ),
            });
        }
        if rules.is_empty() {
            return Ok(());
        }
        check_limit(
            "ids.rules",
            self.ids.rules.len() + self.ids.imported.rules.len() + rules.len(),
            MAX_IDS_RULES,
        )?;
        let previous = Arc::clone(&self.ids.imported);
        let mut imported = (*previous).clone();
        imported.rules.extend(rules);
        self.ids.imported = Arc::new(imported);
        if let Err(e) = check_limit("l7.ports", self.l7_ports().len(), MAX_L7_PORTS) {
            self.ids.imported = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Return a copy of the config with sensitive values masked: API keys and
    /// their salt, the TLS key path, the SMTP and CrowdSec passwords, the
    /// CrowdSec bouncer key, feed, webhook and OTLP header values, the path and
    /// query of every webhook, feed and alias URL, and the `GeoIP` licence key.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut sanitized = self.clone();
        for key in &mut sanitized.auth.api_keys {
            key.key = "***".to_string();
        }
        if sanitized.auth.api_key_salt.is_some() {
            sanitized.auth.api_key_salt = Some("***".to_string());
        }
        if !sanitized.agent.tls.key_path.is_empty() {
            sanitized.agent.tls.key_path = "***".to_string();
        }
        // Mask SMTP password
        if let Some(ref mut smtp) = sanitized.alerting.smtp
            && smtp.password.is_some()
        {
            smtp.password = Some("***".to_string());
        }
        // Mask threat intel feed auth headers. A feed URL keeps its host only:
        // a commercial feed commonly carries its token in the query string.
        for feed in &mut sanitized.threatintel.feeds {
            if feed.auth_header.is_some() {
                feed.auth_header = Some("***".to_string());
            }
            feed.url = url_host_only(&feed.url);
        }
        for feed in &mut sanitized.dns.blocklist.feeds {
            feed.url = url_host_only(&feed.url);
        }
        // A proxy URL may carry its credentials as user information.
        if let Some(ref mut proxy) = sanitized.egress.proxy {
            *proxy = url_host_only(proxy);
        }
        for alias in sanitized
            .aliases
            .values_mut()
            .chain(sanitized.firewall.aliases.values_mut())
        {
            if let Some(ref mut url) = alias.url {
                *url = url_host_only(url);
            }
        }
        // Mask the CrowdSec bouncer key and machine password
        let crowdsec = &mut sanitized.threatintel.crowdsec;
        if !crowdsec.bouncer_key.is_empty() {
            crowdsec.bouncer_key = "***".to_string();
        }
        if !crowdsec.report.password.is_empty() {
            crowdsec.report.password = "***".to_string();
        }
        // Mask webhook header values - they commonly carry an `Authorization`
        // bearer token or API key. Keep the header names so the sanitized view
        // still shows which headers are set, but never the secret values.
        // The URL keeps its host only: a Slack or Teams incoming webhook has no
        // header at all, its path is the credential.
        for route in &mut sanitized.alerting.routes {
            if let Some(ref mut headers) = route.webhook_headers {
                for value in headers.values_mut() {
                    *value = "***".to_string();
                }
            }
            if let Some(ref mut url) = route.webhook_url {
                *url = url_host_only(url);
            }
        }
        // The OTLP headers are how a hosted collector is authenticated.
        if let Some(ref mut otlp) = sanitized.alerting.otlp
            && let Some(ref mut headers) = otlp.headers
        {
            for value in headers.values_mut() {
                *value = "***".to_string();
            }
        }
        // Mask GeoIP license key
        if let Some(ref mut geoip_cfg) = sanitized.geoip
            && let GeoIpSource::MaxMindAccount {
                ref mut license_key,
                ..
            } = geoip_cfg.source
        {
            *license_key = "***".to_string();
        }
        sanitized
    }

    /// Validate the config after deserialization.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_profile()?;

        // Check port conflicts
        let ports = [
            ("http_port", self.agent.http_port),
            ("grpc_port", self.agent.grpc_port),
            ("metrics_port", self.agent.metrics_port),
        ];
        for i in 0..ports.len() {
            for j in (i + 1)..ports.len() {
                if ports[i].1 == ports[j].1 {
                    return Err(ConfigError::Validation {
                        field: format!("agent.{}", ports[j].0),
                        message: format!("port {} conflicts with agent.{}", ports[j].1, ports[i].0),
                    });
                }
            }
        }

        // ── Security: enforce rule count limits ──────────────────
        check_limit(
            "firewall.rules",
            self.firewall.rules.len(),
            MAX_FIREWALL_RULES,
        )?;
        check_limit("ids.rules", self.ids.rules.len(), MAX_IDS_RULES)?;
        check_limit("ips.rules", self.ips.rules.len(), MAX_IPS_RULES)?;
        check_limit("l7.rules", self.l7.rules.len(), MAX_L7_RULES)?;
        check_limit("dlp.patterns", self.dlp.patterns.len(), MAX_DLP_PATTERNS)?;
        check_limit(
            "threatintel.feeds",
            self.threatintel.feeds.len(),
            MAX_THREATINTEL_FEEDS,
        )?;
        check_limit(
            "ratelimit.rules",
            self.ratelimit.rules.len(),
            MAX_RATELIMIT_RULES,
        )?;
        check_limit(
            "alerting.routes",
            self.alerting.routes.len(),
            MAX_ALERTING_ROUTES,
        )?;

        // Validate control-plane write-API rate limit
        self.agent.api_rate_limit.validate()?;

        // Validate the manual capture and response ceilings
        self.capture.validate()?;
        self.response.validate()?;

        // Validate management metadata block
        self.management.validate()?;

        // Validate the telemetry block
        self.telemetry.validate()?;
        self.egress.validate()?;
        let egress = self.egress.policy()?;
        self.kernel_drops.validate()?;
        self.attestation.validate()?;
        self.file_watch.validate()?;
        self.tcp_health.validate()?;
        self.network_inventory.validate()?;
        self.share_writes.validate()?;
        self.hidden_checks.validate()?;
        self.package_inventory.validate()?;
        self.host_rules.validate()?;

        // Validate container resolver config
        self.container.validate()?;

        // Validate the socket-attribution block
        self.attribution.validate()?;

        // Validate the process-table block
        self.process_table.validate()?;
        if self.process_table.detections.kill_process && !self.response.kill_process.enabled {
            return Err(ConfigError::Validation {
                field: "process_table.detections.kill_process".to_string(),
                message: "the detections ask for a process to be stopped and \
                          response.kill_process is not enabled"
                    .to_string(),
            });
        }
        let ransom = &self.file_watch.mass_encryption;
        if ransom.stop {
            let refusal = if ransom.mode != domain::firewall::entity::RuleMode::Enforce {
                Some("a run is stopped only on a verdict in force, and mode is not enforce")
            } else if !self.response.kill_process.enabled {
                Some("stopping a run kills its processes, and response.kill_process is not enabled")
            } else if !self.process_table.enabled {
                Some("the run is read from the process table, and process_table.enabled is false")
            } else {
                None
            };
            if let Some(message) = refusal {
                return Err(ConfigError::Validation {
                    field: "file_watch.mass_encryption.stop".to_string(),
                    message: message.to_string(),
                });
            }
        }
        if !self.process_table.enabled && self.host_rules.any() {
            return Err(ConfigError::Validation {
                field: "host_rules.rules".to_string(),
                message: "host rules are evaluated on the process table's events, and \
                          process_table.enabled is false"
                    .to_string(),
            });
        }
        if !self.response.kill_process.enabled
            && let Some(rule) = self.host_rules.rules.iter().find(|r| {
                r.then
                    .contains(&domain::hostrule::HostRuleAction::KillProcess)
            })
        {
            return Err(ConfigError::Validation {
                field: "host_rules.rules".to_string(),
                message: format!(
                    "host rule `{}` asks for a process to be stopped and \
                     response.kill_process is not enabled",
                    rule.id
                ),
            });
        }
        self.learning.validate()?;

        // Validate flow export, sinks included
        self.flow_export.validate()?;

        // The OTLP flow sink has no endpoint of its own on purpose: it rides
        // the collector the alerting section names. Asking for flows with no
        // such block is a configuration error rather than a sink that sits
        // there sending nowhere.
        if self.flow_export.enabled && self.flow_export.otlp.enabled && self.alerting.otlp.is_none()
        {
            return Err(ConfigError::Validation {
                field: "flow_export.otlp.enabled".to_string(),
                message: "is on, but no alerting.otlp block names a collector to send to; \
                          the flow sink reads that endpoint rather than carrying a second one"
                    .to_string(),
            });
        }

        // Validate multi-WAN gateways and the policies routed through them
        self.routing.validate()?;
        check_limit(
            "routing.policies",
            self.routing.policies.len(),
            domain::routing::policy::MAX_ROUTE_POLICIES,
        )?;
        let zone_ids: Vec<&str> = self.zones.zones.iter().map(|z| z.id.as_str()).collect();
        self.routing.validate_policies(&zone_ids)?;

        // Validate the conntrack block, the per-source guard included
        self.conntrack_settings()
            .validate()
            .map_err(|e| ConfigError::Validation {
                field: "conntrack".to_string(),
                message: e.to_string(),
            })?;

        // Validate TLS config
        if self.agent.tls.enabled {
            if self.agent.tls.cert_path.is_empty() {
                return Err(ConfigError::Validation {
                    field: "agent.tls.cert_path".to_string(),
                    message: "TLS is enabled but cert_path is not set".to_string(),
                });
            }
            if self.agent.tls.key_path.is_empty() {
                return Err(ConfigError::Validation {
                    field: "agent.tls.key_path".to_string(),
                    message: "TLS is enabled but key_path is not set".to_string(),
                });
            }
            validate_key_path(&self.agent.tls.cert_path, "agent.tls.cert_path")?;
            validate_key_path(&self.agent.tls.key_path, "agent.tls.key_path")?;

            // The hybrid group only exists in TLS 1.3, and `require` offers
            // nothing else, so a TLS 1.2 client would find no usable key
            // exchange and fail the handshake. The pair reads like a
            // compatibility fallback and is in fact a listener no 1.2 client
            // can reach, which is worth refusing rather than discovering
            // through handshake failures in production.
            if self.agent.tls.allow_tls12 && self.agent.tls.pq_mode == PqMode::Require {
                return Err(ConfigError::Validation {
                    field: "agent.tls.allow_tls12".to_string(),
                    message: "TLS 1.2 cannot be allowed while pq_mode is 'require': the hybrid \
                              key exchange group is TLS 1.3 only, so no TLS 1.2 client could \
                              complete a handshake"
                        .to_string(),
                });
            }
        }

        // Validate JWT key path
        if self.auth.enabled && !self.auth.jwt.public_key_path.is_empty() {
            validate_key_path(&self.auth.jwt.public_key_path, "auth.jwt.public_key_path")?;
        }
        if self.auth.enabled
            && let Some(path) = self.auth.jwt.ml_dsa_public_key_path.as_deref()
        {
            validate_key_path(path, "auth.jwt.ml_dsa_public_key_path")?;
        }

        // The interface groups a rule names are resolved here rather than in
        // the rule's own validate: only the whole config knows which group
        // names exist.
        let group_bits = self.interface_group_bitmasks();
        let check_groups = |field: String, names: &[String]| -> Result<(), ConfigError> {
            parse_group_mask(names, &group_bits)
                .map(|_| ())
                .map_err(|message| ConfigError::Validation { field, message })
        };

        // Validate firewall rules
        for (idx, rule_cfg) in self.firewall.rules.iter().enumerate() {
            rule_cfg.validate(idx)?;
            check_groups(
                format!("firewall.rules[{idx}].interfaces"),
                &rule_cfg.interfaces,
            )?;
        }
        self.firewall.validate_schedules()?;
        self.firewall.network_executables.to_domain()?;
        if self.firewall.dns_clients.to_domain()?.is_some()
            && let Some(idx) = self.firewall.rules.iter().position(|rule| {
                rule.id
                    .starts_with(domain::firewall::dns_clients::DNS_CLIENTS_RULE_PREFIX)
            })
        {
            return Err(ConfigError::Validation {
                field: format!("firewall.rules[{idx}].id"),
                message: format!(
                    "ids starting with {} name the rules firewall.dns_clients expands into",
                    domain::firewall::dns_clients::DNS_CLIENTS_RULE_PREFIX
                ),
            });
        }
        let dns = self.firewall.workload_dns.to_domain()?;
        if dns.resolvers.is_empty()
            && let Some(idx) = self.firewall.rules.iter().position(|rule| {
                rule.workload
                    .as_ref()
                    .is_some_and(|workload| !workload.fqdn.is_empty())
            })
        {
            return Err(ConfigError::Validation {
                field: format!("firewall.rules[{idx}].workload.fqdn"),
                message: "a destination named by DNS name is learned from the answers of a \
                          trusted resolver, and firewall.workload_dns.resolvers is empty"
                    .to_string(),
            });
        }

        // Validate IDS rules
        for (idx, rule_cfg) in self.ids.rules.iter().enumerate() {
            rule_cfg.validate(idx)?;
            check_groups(format!("ids.rules[{idx}].interfaces"), &rule_cfg.interfaces)?;
        }

        // Every other section scoping its rules by interface group is held to
        // the same names. Left to the section's own conversion, a name no
        // group declares only surfaced once the section was loaded, as a
        // warning and an empty table, on a configuration already accepted.
        for (idx, rule) in self.ratelimit.rules.iter().enumerate() {
            check_groups(
                format!("ratelimit.rules[{idx}].interfaces"),
                &rule.interfaces,
            )?;
        }
        for (section, rules) in [
            ("nat.snat_rules", &self.nat.snat_rules),
            ("nat.dnat_rules", &self.nat.dnat_rules),
        ] {
            for (idx, rule) in rules.iter().enumerate() {
                check_groups(format!("{section}[{idx}].interfaces"), &rule.interfaces)?;
            }
        }
        for (idx, rule) in self.nat.nptv6_rules.iter().enumerate() {
            check_groups(
                format!("nat.nptv6_rules[{idx}].interfaces"),
                &rule.interfaces,
            )?;
        }
        for (idx, pipe) in self.qos.pipes.iter().enumerate() {
            check_groups(format!("qos.pipes[{idx}].interfaces"), &pipe.interfaces)?;
        }
        for (idx, classifier) in self.qos.classifiers.iter().enumerate() {
            check_groups(
                format!("qos.classifiers[{idx}].interfaces"),
                &classifier.interfaces,
            )?;
        }

        // Validate IDS sampling
        if let Some(ref suricata) = self.ids.suricata {
            suricata.validate()?;
        }
        if let Some(ref sampling) = self.ids.sampling {
            sampling.validate("ids")?;
        }

        // Validate IPS sampling
        if let Some(ref sampling) = self.ips.sampling {
            sampling.validate("ips")?;
        }

        // Validate IPS whitelist entries
        for (idx, entry_str) in self.ips.whitelist.iter().enumerate() {
            entry_str
                .parse::<WhitelistEntry>()
                .map_err(|e| ConfigError::Validation {
                    field: format!("ips.whitelist[{idx}]"),
                    message: e.to_string(),
                })?;
        }

        // Validate IPS rules
        for (idx, rule_cfg) in self.ips.rules.iter().enumerate() {
            rule_cfg.validate_ips(idx)?;
            self.validate_ips_kill(idx, rule_cfg)?;
        }

        // Validate threat intel feeds and the table they load into
        for (idx, feed_cfg) in self.threatintel.feeds.iter().enumerate() {
            feed_cfg.validate(idx, &egress)?;
        }
        self.threatintel.crowdsec.validate()?;
        self.threatintel.validate_capacity()?;

        // Validate DLP patterns
        for (idx, pattern_cfg) in self.dlp.patterns.iter().enumerate() {
            pattern_cfg.validate(idx)?;
        }

        // Validate the cgroup scope the probes enforce
        self.dlp.scope.validate()?;

        // Validate how much of each TLS record the probes hand over
        self.dlp.validate_record_bytes()?;

        // Reject custom patterns and block mode (paid tiers, Professional and up)
        {
            use domain::dlp::entity::is_builtin_pattern;
            for pattern_cfg in &self.dlp.patterns {
                if !is_builtin_pattern(&pattern_cfg.id, &pattern_cfg.regex) {
                    return Err(ConfigError::Validation {
                        field: format!("dlp.patterns (id: {})", pattern_cfg.id),
                        message: "not a built-in pattern with its own expression; custom \
                                  patterns and changed built-ins require a paid license \
                                  (Professional and up). A built-in may be restated to rename \
                                  it, change its severity or switch it off, with its regex as shipped"
                            .to_string(),
                    });
                }
            }
            if self.dlp.mode == "block" || self.dlp.mode == "enforce" {
                return Err(ConfigError::Validation {
                    field: "dlp.mode".to_string(),
                    message:
                        "DLP block/enforce mode requires a paid license (Professional and up); \
                              OSS supports alert mode only"
                            .to_string(),
                });
            }
            for pattern_cfg in &self.dlp.patterns {
                if pattern_cfg.mode.as_deref() == Some("block")
                    || pattern_cfg.mode.as_deref() == Some("enforce")
                {
                    return Err(ConfigError::Validation {
                        field: format!("dlp.patterns[{}].mode", pattern_cfg.id),
                        message:
                            "per-pattern block mode requires a paid license (Professional and up)"
                                .to_string(),
                    });
                }
            }
        }

        // Validate ratelimit rules and the bucket table
        self.ratelimit.validate_rules()?;
        self.ratelimit.validate_capacity()?;

        // Validate ratelimit country tiers
        for (idx, tier_cfg) in self.ratelimit.country_tiers.iter().enumerate() {
            tier_cfg.validate(idx)?;
        }

        // Validate DDoS policies and the per-source tables
        check_limit("ddos.policies", self.ddos.policies.len(), MAX_DDOS_POLICIES)?;
        self.ddos.validate_capacity()?;
        for (idx, policy_cfg) in self.ddos.policies.iter().enumerate() {
            policy_cfg.validate(idx)?;
        }

        // Every DDoS guard runs inside the rate-limit kernel program, and the
        // detection events the policies count come from it too. Enabled on its
        // own, the whole section is inert and nothing says so at runtime.
        if self.ddos.enabled && !self.ratelimit.enabled {
            return Err(ConfigError::Validation {
                field: "ddos.enabled".to_string(),
                message: "DDoS protection runs inside the rate-limit program; \
                          enable ratelimit.enabled as well or turn ddos off"
                    .to_string(),
            });
        }

        for (idx, port_cfg) in self.ddos.amplification_protection.ports.iter().enumerate() {
            port_cfg.validate(idx)?;
        }

        // The four guards are the only source of DDoS detections, policies
        // included: with all of them off the section counts nothing, however
        // many policies it carries.
        if self.ddos.enabled
            && !(self.ddos.syn_protection.enabled
                || self.ddos.icmp_protection.enabled
                || self.ddos.amplification_protection.enabled
                || self.ddos.connection_tracking.enabled)
        {
            return Err(ConfigError::Validation {
                field: "ddos".to_string(),
                message: "DDoS detections come from the syn, icmp, amplification \
                          and connection-tracking guards; enable at least one of \
                          them or turn ddos off"
                    .to_string(),
            });
        }

        // Validate L7 rules
        for (idx, rule_cfg) in self.l7.rules.iter().enumerate() {
            rule_cfg.validate(idx)?;
        }

        // Validate L7 inspection ports count against the kernel map capacity.
        // Counted after the union with the content-rule ports, which share
        // the same map, and deduped so repeated ports do not trip the limit.
        check_limit("l7.ports", self.l7_ports().len(), MAX_L7_PORTS)?;
        let unique_l7_ports: std::collections::BTreeSet<u16> =
            self.l7.ports.iter().copied().collect();

        // The classifier only copies a payload to userspace when one end of
        // the conversation is a configured port, and that copy is the sole
        // source of L7 events. Enabled with an empty list, nothing is ever
        // parsed: no rule fires and no fingerprint is computed.
        if self.l7.enabled && unique_l7_ports.is_empty() {
            return Err(ConfigError::Validation {
                field: "l7.ports".to_string(),
                message: "L7 inspection is enabled but no port is listed; the data plane \
                          captures a payload only for a listed port, so nothing would be \
                          parsed"
                    .to_string(),
            });
        }

        // Validate L7 stream reassembly tunables.
        self.l7.reassembly.validate()?;
        self.l7.port_mismatch.validate()?;

        // Validate auth config
        if self.auth.enabled {
            // Resolve the JWT key source - counts both the static-PEM path and
            // the EdDSA/JWKS path, and surfaces ambiguous/bad-scheme configs.
            let jwt_source =
                self.auth
                    .jwt
                    .key_source()
                    .map_err(|message| ConfigError::Validation {
                        field: "auth.jwt".to_string(),
                        message,
                    })?;
            let has_jwt = jwt_source != JwtKeySource::None;
            let has_oidc = self.auth.oidc.is_some();
            let has_api_keys = !self.auth.api_keys.is_empty();

            if has_jwt && has_oidc {
                return Err(ConfigError::Validation {
                    field: "auth".to_string(),
                    message: "cannot enable both JWT and OIDC auth simultaneously".to_string(),
                });
            }

            // `require` refuses every token without a cosignature that
            // verifies. With no key to verify one against, that is every
            // token, and an identity provider under `auth.oidc` publishes
            // none: both are a configuration that does not say what its
            // author meant. `prefer` already holds a token to `require`
            // wherever the key set publishes an ML-DSA-65 key.
            if self.auth.pq_tokens == PqMode::Require {
                let no_key = matches!(jwt_source, JwtKeySource::Pem { .. })
                    && self
                        .auth
                        .jwt
                        .ml_dsa_public_key_path
                        .as_deref()
                        .is_none_or(str::is_empty);
                if !has_jwt || no_key {
                    return Err(ConfigError::Validation {
                        field: "auth.pq_tokens".to_string(),
                        message: if has_jwt {
                            "require with a static `auth.jwt.public_key_path` needs \
                             `auth.jwt.ml_dsa_public_key_path`, or every token is refused"
                                .to_string()
                        } else {
                            "require applies to tokens verified through `auth.jwt`, \
                             and none is configured"
                                .to_string()
                        },
                    });
                }
            }

            // A file naming no method is the common case now that
            // authentication is on by default: the agent draws a key for
            // itself and keeps it at `auth.bootstrap_key_path`. Emptying that
            // path is how an operator refuses the generated key, and then a
            // method has to be named.
            let has_bootstrap_key = !self.auth.bootstrap_key_path.is_empty();
            if !has_jwt && !has_oidc && !has_api_keys && !has_bootstrap_key {
                return Err(ConfigError::Validation {
                    field: "auth".to_string(),
                    message: "auth is enabled but no auth method configured (jwt, oidc or \
                              api_keys) and auth.bootstrap_key_path is empty, so no key can be \
                              generated either"
                        .to_string(),
                });
            }

            // Validate OIDC JWKS URL scheme - block non-HTTP schemes (SSRF prevention)
            if let Some(ref oidc) = self.auth.oidc {
                if !oidc.jwks_url.starts_with("http://") && !oidc.jwks_url.starts_with("https://") {
                    return Err(ConfigError::Validation {
                        field: "auth.oidc.jwks_url".to_string(),
                        message: format!(
                            "JWKS URL must use http:// or https:// scheme, got '{}'",
                            oidc.jwks_url
                        ),
                    });
                }
                if !oidc.jwks_url.starts_with("https://") {
                    tracing::warn!(
                        jwks_url = %oidc.jwks_url,
                        "OIDC JWKS URL does not use HTTPS - tokens may be fetched over an insecure channel"
                    );
                }
            }

            // Validate API key entries
            for (idx, key_cfg) in self.auth.api_keys.iter().enumerate() {
                let prefix = format!("auth.api_keys[{idx}]");

                if key_cfg.name.is_empty() {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.name"),
                        message: "API key name must not be empty".to_string(),
                    });
                }
                if key_cfg.key.is_empty() {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.key"),
                        message: "API key value must not be empty".to_string(),
                    });
                }
                if !["admin", "operator", "viewer"].contains(&key_cfg.role.as_str()) {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.role"),
                        message: format!(
                            "invalid role '{}', expected admin, operator, or viewer",
                            key_cfg.role
                        ),
                    });
                }
            }
        }

        // Refuse to serve the control API (HTTP + gRPC) on a network-reachable
        // address while authentication is disabled. A non-loopback bind with
        // `auth.enabled: false` exposes an unauthenticated control plane -
        // firewall, IPS, config reload - to anyone who can reach the port.
        // Operators who fence the API off by other means can opt in explicitly.
        if !self.auth.enabled && !self.agent.allow_unauthenticated_api.is_accepted() {
            let bind_is_loopback = self
                .agent
                .bind_address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
            if !bind_is_loopback {
                return Err(ConfigError::Validation {
                    field: "agent.bind_address".to_string(),
                    message: format!(
                        "refusing to bind the control API to non-loopback address '{}' with \
                         auth.enabled=false: this exposes an unauthenticated control plane. \
                         Enable auth, bind to 127.0.0.1/::1, or set \
                         agent.allow_unauthenticated_api=true if the API is fenced off by \
                         other means",
                        self.agent.bind_address
                    ),
                });
            }
        }

        // Refuse to serve the control API in the clear on a network-reachable
        // address. A credential travels on every call the API answers, so
        // plaintext off the loopback interface hands the key to anything on
        // the path. Loopback keeps the privilege because the packet never
        // leaves the host.
        if !self.agent.tls.enabled && !self.agent.allow_plaintext_api.is_accepted() {
            let bind_is_loopback = self
                .agent
                .bind_address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
            if !bind_is_loopback {
                return Err(ConfigError::Validation {
                    field: "agent.bind_address".to_string(),
                    message: format!(
                        "refusing to serve the control API in the clear on non-loopback address \
                         '{}': set agent.tls.enabled=true with a certificate and key to fix it, \
                         or agent.allow_plaintext_api=true to accept that credentials and \
                         configuration cross the network readable by anything on the path",
                        self.agent.bind_address
                    ),
                });
            }
        }

        // Validate alerting routes and the blocks they read, against the
        // destinations this process registered besides log and OTLP.
        self.alerting
            .validate_with(&registered_alert_destinations())?;
        if let Some(otlp) = self.alerting.otlp.as_ref() {
            otlp.check_egress(&egress)?;
        }

        // Validate aliases (top-level + firewall.aliases for backward compat)
        let total_aliases = self.aliases.len() + self.firewall.aliases.len();
        check_limit("aliases", total_aliases, MAX_ALIASES)?;
        for (name, alias_cfg) in &self.aliases {
            alias_cfg.validate(name)?;
        }
        for (name, alias_cfg) in &self.firewall.aliases {
            alias_cfg.validate(name)?;
        }

        // Validate NAT rules
        check_limit("nat.snat_rules", self.nat.snat_rules.len(), MAX_NAT_RULES)?;
        check_limit("nat.dnat_rules", self.nat.dnat_rules.len(), MAX_NAT_RULES)?;
        check_limit(
            "nat.nptv6_rules",
            self.nat.nptv6_rules.len(),
            MAX_NPTV6_RULES,
        )?;
        self.nat.validate()?;

        // Validate zones
        check_limit("zones.zones", self.zones.zones.len(), MAX_ZONES)?;
        if self.zones.enabled {
            self.zones.validate()?;
        }

        // Validate DNS cache config
        self.dns.validate(&egress)?;
        if self.dns.allowlist.enabled && !self.container.docker.enabled {
            return Err(ConfigError::Validation {
                field: "dns.allowlist.enabled".to_string(),
                message: "a querying container is known by its bridge address, read from the \
                          Docker socket, so container.docker.enabled must be true"
                    .to_string(),
            });
        }

        // Validate load balancer services
        check_limit(
            "loadbalancer.services",
            self.loadbalancer.services.len(),
            MAX_LB_SERVICES,
        )?;
        for (idx, svc_cfg) in self.loadbalancer.services.iter().enumerate() {
            svc_cfg.validate(idx)?;
        }
        self.loadbalancer.validate_capacity()?;
        let lb_services = self.lb_services()?;
        for (idx, svc) in lb_services.iter().enumerate() {
            if let Some(other) = lb_services[idx + 1..]
                .iter()
                .find(|o| o.listen_key() == svc.listen_key())
            {
                return Err(ConfigError::Validation {
                    field: "loadbalancer.services".to_string(),
                    message: format!(
                        "services '{}' and '{}' both listen on {}",
                        svc.id,
                        other.id,
                        svc.listen_label()
                    ),
                });
            }
        }
        self.loadbalancer.announce.validate()?;

        // Validate QoS config
        if self.qos.enabled {
            self.qos.validate()?;
        }

        // Validate GeoIP config
        if let Some(ref geoip_cfg) = self.geoip
            && geoip_cfg.enabled
        {
            geoip_cfg.validate()?;
        }

        // Validate interface groups
        if self.interface_groups.len() > MAX_INTERFACE_GROUPS as usize {
            return Err(ConfigError::Validation {
                field: "interface_groups".to_string(),
                message: format!(
                    "too many interface groups: {} (max {})",
                    self.interface_groups.len(),
                    MAX_INTERFACE_GROUPS
                ),
            });
        }
        for (name, group_cfg) in &self.interface_groups {
            if name.is_empty() {
                return Err(ConfigError::Validation {
                    field: "interface_groups".to_string(),
                    message: "interface group name must not be empty".to_string(),
                });
            }
            for iface in &group_cfg.interfaces {
                if !self.agent.interfaces.contains(iface) {
                    return Err(ConfigError::Validation {
                        field: format!("interface_groups.{name}"),
                        message: format!("interface '{iface}' is not in agent.interfaces"),
                    });
                }
            }
        }

        self.namespace_networks()?;

        let anti_lockout = &self.firewall.anti_lockout;
        for iface in &anti_lockout.interfaces {
            if !self.agent.interfaces.contains(iface) {
                return Err(ConfigError::Validation {
                    field: "firewall.anti_lockout.interfaces".to_string(),
                    message: format!("interface '{iface}' is not in agent.interfaces"),
                });
            }
        }
        if anti_lockout.ports.contains(&0) {
            return Err(ConfigError::Validation {
                field: "firewall.anti_lockout.ports".to_string(),
                message: "port 0 is not a management port".to_string(),
            });
        }

        // Validate auto-response policies
        if self.auto_response.enabled
            && self.auto_response.policies.len() > MAX_AUTO_RESPONSE_POLICIES
        {
            return Err(ConfigError::Validation {
                field: "auto_response.policies".to_string(),
                message: format!(
                    "OSS supports at most {MAX_AUTO_RESPONSE_POLICIES} auto-response policies (found {}). \
                     The Enterprise tier lifts the limit.",
                    self.auto_response.policies.len()
                ),
            });
        }
        let mut seen_policy_names: HashSet<&str> = HashSet::new();
        for (i, policy) in self.auto_response.policies.iter().enumerate() {
            // The name identifies the policy in the metrics, the audit trail
            // and the rule ID a throttle installs, so two policies sharing one
            // would report as a single response and fight over that entry.
            if policy.name.trim().is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("auto_response.policies[{i}].name"),
                    message: "a policy needs a name: it labels the response in the metrics and \
                              the audit trail"
                        .to_string(),
                });
            }
            if !seen_policy_names.insert(policy.name.as_str()) {
                return Err(ConfigError::Validation {
                    field: format!("auto_response.policies[{i}].name"),
                    message: format!("policy name '{}' is already taken", policy.name),
                });
            }
            for component in &policy.components {
                if !AUTO_REACTION_COMPONENTS
                    .iter()
                    .any(|c| component.eq_ignore_ascii_case(c))
                {
                    return Err(ConfigError::Validation {
                        field: format!("auto_response.policies[{i}].components"),
                        message: format!(
                            "'{component}' names no source a response could contain; \
                             expected one of: {}",
                            AUTO_REACTION_COMPONENTS.join(", ")
                        ),
                    });
                }
            }
            if !ALERT_SEVERITIES.contains(&policy.min_severity.as_str()) {
                return Err(ConfigError::Validation {
                    field: format!("auto_response.policies[{i}].min_severity"),
                    message: format!(
                        "invalid severity '{}', expected one of: {}",
                        policy.min_severity,
                        ALERT_SEVERITIES.join(", ")
                    ),
                });
            }
            let valid_actions = ["block", "throttle"];
            if !valid_actions.contains(&policy.action.as_str()) {
                return Err(ConfigError::Validation {
                    field: format!("auto_response.policies[{i}].action"),
                    message: format!(
                        "invalid action '{}', expected one of: block, throttle",
                        policy.action
                    ),
                });
            }
            // A throttle installs a token bucket at this rate; without one
            // there is no bucket to install, and starting anyway would leave
            // the policy matching alerts and enforcing nothing.
            if policy.action == "throttle" && policy.rate_pps.unwrap_or(0) == 0 {
                return Err(ConfigError::Validation {
                    field: format!("auto_response.policies[{i}].rate_pps"),
                    message: "a throttle policy must state rate_pps above zero".to_string(),
                });
            }
        }

        // Validate auto-capture
        if self.auto_capture.enabled {
            // The severity and the components are read the same way an
            // auto-response policy reads them, so a word this block would
            // silently round to "high" - or one no alert ever carries - is
            // refused here rather than at the moment nothing happens.
            if !ALERT_SEVERITIES.contains(&self.auto_capture.min_severity.as_str()) {
                return Err(ConfigError::Validation {
                    field: "auto_capture.min_severity".to_string(),
                    message: format!(
                        "invalid severity '{}', expected one of: {}",
                        self.auto_capture.min_severity,
                        ALERT_SEVERITIES.join(", ")
                    ),
                });
            }
            for component in &self.auto_capture.components {
                if !AUTO_REACTION_COMPONENTS
                    .iter()
                    .any(|c| component.eq_ignore_ascii_case(c))
                {
                    return Err(ConfigError::Validation {
                        field: "auto_capture.components".to_string(),
                        message: format!(
                            "'{component}' names no source a capture could filter on; \
                             expected one of: {}",
                            AUTO_REACTION_COMPONENTS.join(", ")
                        ),
                    });
                }
            }
            if self.auto_capture.duration_secs > MAX_AUTO_CAPTURE_DURATION {
                return Err(ConfigError::Validation {
                    field: "auto_capture.duration_secs".to_string(),
                    message: format!(
                        "OSS auto-capture max duration is {MAX_AUTO_CAPTURE_DURATION}s (got {}s)",
                        self.auto_capture.duration_secs
                    ),
                });
            }
        }

        Ok(())
    }

    /// Parse the firewall mode from config to domain enum.
    pub fn firewall_mode(&self) -> Result<DomainMode, ConfigError> {
        pdm(&self.firewall.mode)
    }

    /// The resolvers and grace the workload rules naming a destination by DNS
    /// name are enforced under.
    pub fn workload_dns(&self) -> Result<WorkloadDnsSettings, ConfigError> {
        self.firewall.workload_dns.to_domain()
    }

    /// A prevention rule asking for the process behind a flow to be stopped
    /// must block, and the agent must be able to stop one. Either missing,
    /// the rule would read as a containment that never happens.
    fn validate_ips_kill(&self, idx: usize, rule: &IpsRuleConfig) -> Result<(), ConfigError> {
        if !rule.kill_process {
            return Ok(());
        }
        let field = format!("ips.rules[{idx}].kill_process");
        let mode = rule.mode.as_deref().unwrap_or(&self.ips.mode);
        if pdm(mode)? != DomainMode::Block {
            return Err(ConfigError::Validation {
                field,
                message: "a rule stops a process only where it blocks the flow; set its \
                          mode, or the IPS mode, to block"
                    .to_string(),
            });
        }
        if !self.response.kill_process.enabled {
            return Err(ConfigError::Validation {
                field,
                message: "the rule asks for a process to be stopped and \
                          response.kill_process is not enabled"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// The executables allowed to reach the network, `None` when the list is
    /// off.
    pub fn network_executables(
        &self,
    ) -> Result<Option<domain::firewall::exec_network::NetworkExecutables>, ConfigError> {
        self.firewall.network_executables.to_domain()
    }

    /// Convert all firewall rule configs to domain rules.
    pub fn firewall_rules(&self) -> Result<Vec<FirewallRule>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        let scope_bits = self.interface_scope_bits();
        self.firewall
            .rules
            .iter()
            .map(|r| {
                let rule = r.to_domain_rule(&group_bits)?;
                // The kernel narrows a rule to an interface through that
                // interface's group bit, so a rule scoped to an interface
                // without one would be installed on every interface.
                if let domain::firewall::entity::Scope::Interface(ref iface) = rule.scope
                    && !scope_bits.contains_key(iface)
                {
                    return Err(ConfigError::Validation {
                        field: format!("firewall.rules.{}.scope", rule.id.0),
                        message: format!(
                            "interface '{iface}' is not in agent.interfaces, or interface_groups \
                             and agent.interfaces together exceed {MAX_INTERFACE_GROUPS}"
                        ),
                    });
                }
                Ok(rule)
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|mut rules| {
                rules.extend(self.dns_clients_rules()?);
                Ok(rules)
            })
    }

    /// The `firewall.dns_clients` block, `None` while it is off.
    pub fn dns_clients(
        &self,
    ) -> Result<Option<domain::firewall::dns_clients::DnsClients>, ConfigError> {
        self.firewall.dns_clients.to_domain()
    }

    /// The workload rules `firewall.dns_clients` stands for, none while it is
    /// off.
    ///
    /// The agent is allowed by its own executable, because it resolves its
    /// feeds and endpoints itself and a block written without it in mind
    /// would otherwise cut it off the moment the mode is enforce.
    pub fn dns_clients_rules(&self) -> Result<Vec<FirewallRule>, ConfigError> {
        let Some(block) = self.dns_clients()? else {
            return Ok(Vec::new());
        };
        let agent = std::env::current_exe()
            .ok()
            .and_then(|path| path.to_str().map(str::to_string))
            .and_then(|exe| {
                domain::firewall::workload::WorkloadSelector::new(Some(exe), None, None, None).ok()
            });
        block
            .rules(agent.as_ref())
            .map_err(|e| ConfigError::Validation {
                field: "firewall.dns_clients".to_string(),
                message: e.to_string(),
            })
    }

    /// Parse the IDS mode from config to domain enum.
    pub fn ids_mode(&self) -> Result<DomainMode, ConfigError> {
        pdm(&self.ids.mode)
    }

    /// Convert all IDS rule configs to domain rules.
    pub fn ids_rules(&self) -> Result<Vec<IdsRule>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        self.ids
            .rules
            .iter()
            .map(|r| r.to_domain_rule(&self.ids.mode, &group_bits))
            .chain(self.ids.imported.rules.iter().cloned().map(Ok))
            .collect()
    }

    /// One report per imported Suricata ruleset, empty when none is
    /// configured.
    pub fn ids_suricata_reports(&self) -> Vec<RulesetImport> {
        self.ids.imported.rulesets.clone()
    }

    /// Convert IDS sampling config to domain `SamplingMode`.
    pub fn ids_sampling(&self) -> Result<SamplingMode, ConfigError> {
        match &self.ids.sampling {
            Some(cfg) => cfg.to_domain_sampling(),
            None => Ok(SamplingMode::None),
        }
    }

    /// Parse the IPS mode from config to domain enum.
    pub fn ips_mode(&self) -> Result<DomainMode, ConfigError> {
        pdm(&self.ips.mode)
    }

    /// Convert IPS sampling config to domain `SamplingMode`.
    pub fn ips_sampling(&self) -> Result<SamplingMode, ConfigError> {
        match &self.ips.sampling {
            Some(cfg) => cfg.to_domain_sampling(),
            None => Ok(SamplingMode::None),
        }
    }

    /// Convert all IPS rule configs to domain IDS rules (IPS reuses IDS rule format).
    pub fn ips_rules(&self) -> Result<Vec<IdsRule>, ConfigError> {
        self.ips
            .rules
            .iter()
            .map(|r| r.to_domain_rule(&self.ips.mode))
            .collect()
    }

    /// Build an `IpsPolicy` from config values.
    pub fn ips_policy(&self) -> IpsPolicy {
        self.ips.to_domain_policy()
    }

    /// Parse whitelist entries from IPS config strings.
    pub fn ips_whitelist(&self) -> Result<Vec<WhitelistEntry>, ConfigError> {
        self.ips
            .whitelist
            .iter()
            .enumerate()
            .map(|(idx, s)| {
                s.parse::<WhitelistEntry>()
                    .map_err(|e| ConfigError::Validation {
                        field: format!("ips.whitelist[{idx}]"),
                        message: e.to_string(),
                    })
            })
            .collect()
    }

    /// Convert all ratelimit rule configs to domain `RateLimitPolicy` vec.
    pub fn ratelimit_policies(&self) -> Result<Vec<RateLimitPolicy>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        self.ratelimit
            .rules
            .iter()
            .map(|r| r.to_domain_policy(&group_bits))
            .collect()
    }

    /// Convert all ratelimit country tier configs to domain `CountryTierConfig` vec.
    pub fn ratelimit_country_tiers(
        &self,
    ) -> Result<Vec<domain::ratelimit::entity::CountryTierConfig>, ConfigError> {
        self.ratelimit
            .country_tiers
            .iter()
            .map(ratelimit::CountryTierConfigYaml::to_domain_tier)
            .collect()
    }

    /// Convert all `DDoS` policy configs to domain policies.
    pub fn ddos_policies(&self) -> Result<Vec<DdosPolicy>, ConfigError> {
        self.ddos
            .policies
            .iter()
            .map(DdosPolicyConfig::to_domain_policy)
            .collect()
    }

    /// Parse the threat intel mode from config to domain enum.
    pub fn threatintel_mode(&self) -> Result<DomainMode, ConfigError> {
        pdm(&self.threatintel.mode)
    }

    /// Convert all threat intel feed configs to domain `FeedConfig` entries.
    pub fn threatintel_feeds(&self) -> Result<Vec<FeedConfig>, ConfigError> {
        let mut feeds = self
            .threatintel
            .feeds
            .iter()
            .map(|f| f.to_domain_feed_config(&self.threatintel.mode))
            .collect::<Result<Vec<_>, _>>()?;
        feeds.extend(self.threatintel.crowdsec.to_domain_feed_config());
        Ok(feeds)
    }

    /// Parse the DLP mode from config to domain enum.
    pub fn dlp_mode(&self) -> Result<DomainMode, ConfigError> {
        pdm(&self.dlp.mode)
    }

    /// The DLP patterns to load: the built-in set, with every pattern the
    /// config restates replaced by the configured one. Listing a pattern is
    /// how an operator re-tunes or switches off a built-in, so the merge is
    /// by id rather than a wholesale replacement that would drop the
    /// patterns the operator did not mention.
    pub fn dlp_patterns(&self) -> Result<Vec<DlpPattern>, ConfigError> {
        let mut patterns = domain::dlp::entity::default_patterns();
        for pattern_cfg in &self.dlp.patterns {
            let pattern = pattern_cfg.to_domain_pattern(&self.dlp.mode)?;
            match patterns.iter_mut().find(|p| p.id == pattern.id) {
                Some(existing) => *existing = pattern,
                None => patterns.push(pattern),
            }
        }
        Ok(patterns)
    }

    /// Convert all L7 rule configs to domain L7 rules.
    pub fn l7_rules(&self) -> Result<Vec<L7Rule>, ConfigError> {
        self.l7
            .rules
            .iter()
            .map(L7RuleConfig::to_domain_rule)
            .collect()
    }

    /// Whether the IDS classifier is attached on the egress hook as well as
    /// on ingress.
    ///
    /// Egress is where the originating socket's cgroup can be read, which
    /// container attribution needs, and where a server's reply leaves the
    /// host, which an L7 refusal needs: a refused connection is shot in both
    /// directions, and its reply only crosses egress on the host that answers.
    /// An imported Suricata ruleset needs it too: Suricata reads a connection
    /// in both directions, and `flow:established` holds only once the
    /// server's half of the handshake was seen, which on the host that
    /// answers leaves through egress.
    pub fn ids_on_egress(&self) -> bool {
        self.ids.inspect_egress
            || self.container.resolver.enabled
            || self.l7.enabled
            || self
                .ids
                .suricata
                .as_ref()
                .is_some_and(|suricata| !suricata.rulesets.is_empty())
    }

    /// Extract the unique set of L7-inspected ports for the eBPF `L7_PORTS` map.
    ///
    /// Carries the ports the content rules name as well as the ones L7
    /// inspection lists: the classifier copies a payload only for a listed
    /// port, and a content rule with no payload to read never matches.
    ///
    /// Carries the `DoT` port too where L7 inspection is on and the DNS engine
    /// with it. Encrypted-DNS detection reads the `ClientHello` the classifier
    /// shipped, so a detection keyed on a port nothing captures is a method
    /// that can never fire. `DoH` is left to the list, because it is decided on
    /// the SNI of an ordinary TLS session and folding 443 in would copy the
    /// payload of every TLS connection on the host.
    pub fn l7_ports(&self) -> Vec<u16> {
        let mut ports = self.l7.ports.clone();
        ports.extend(self.content_rule_ports());
        if self.l7.enabled && self.dns.enabled {
            ports.push(DOT_PORT);
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// The ports named by the enabled IDS and IPS rules that carry a content
    /// pattern. Only TCP traffic is captured, so rules on another protocol
    /// ask for nothing.
    fn content_rule_ports(&self) -> Vec<u16> {
        let ids_ports = self
            .ids
            .rules
            .iter()
            .filter(|rule| {
                self.ids.enabled && rule.enabled && has_content_pattern(rule.pattern.as_ref())
            })
            .filter(|rule| is_tcp_or_any(&rule.protocol))
            .flat_map(|rule| [rule.dst_port, rule.src_port]);
        let ips_ports = self
            .ips
            .rules
            .iter()
            .filter(|rule| {
                self.ips.enabled && rule.enabled && has_content_pattern(rule.pattern.as_ref())
            })
            .filter(|rule| is_tcp_or_any(&rule.protocol))
            .map(|rule| rule.dst_port);
        // An imported rule is captured on the ports its header lists.
        let imported_ports = self
            .ids
            .imported
            .rules
            .iter()
            .filter(|rule| self.ids.enabled && rule.enabled)
            .filter_map(|rule| {
                rule.imported
                    .as_ref()?
                    .scope
                    .as_ref()?
                    .index_ports(MAX_PORTS_PER_RULE)
            })
            .flatten()
            .map(Some);
        ids_ports
            .chain(ips_ports)
            .chain(imported_ports)
            .flatten()
            .collect()
    }

    /// Convert alerting route configs to domain `AlertRoute` vec.
    pub fn alerting_routes(&self) -> Result<Vec<AlertRoute>, ConfigError> {
        self.alerting
            .routes
            .iter()
            .map(AlertRouteConfig::to_domain_route)
            .collect()
    }

    /// Convert alias configs to domain `Alias` entities.
    ///
    /// Merges top-level `aliases` with `firewall.aliases` (backward compat).
    /// Top-level aliases take precedence on name conflicts.
    pub fn aliases(&self) -> Result<Vec<Alias>, ConfigError> {
        let mut merged = self.firewall.aliases.clone();
        // Top-level overrides firewall-level on conflict
        merged.extend(self.aliases.clone());
        alias::aliases_to_domain(&merged)
    }

    /// Convert NAT DNAT rule configs to domain `NatRule` entities.
    pub fn nat_dnat_rules(&self) -> Result<Vec<NatRule>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        self.nat
            .dnat_rules
            .iter()
            .map(|r| r.to_domain_rule(&group_bits))
            .collect()
    }

    /// Convert NAT SNAT rule configs to domain `NatRule` entities.
    pub fn nat_snat_rules(&self) -> Result<Vec<NatRule>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        self.nat
            .snat_rules
            .iter()
            .map(|r| r.to_domain_rule(&group_bits))
            .collect()
    }

    /// Convert `NPTv6` rule configs to domain `NptV6Rule` entities.
    pub fn nat_nptv6_rules(&self) -> Result<Vec<NptV6Rule>, ConfigError> {
        let group_bits = self.interface_group_bitmasks();
        self.nat
            .nptv6_rules
            .iter()
            .map(|r| r.to_domain_rule(&group_bits))
            .collect()
    }

    /// Parse hairpin NAT config to `(subnet_ip, subnet_mask, snat_ip)` as host-order `u32`.
    ///
    /// Returns `(0, 0, 0)` when disabled.
    pub fn nat_hairpin_parsed(&self) -> Result<(u32, u32, u32), ConfigError> {
        self.nat.hairpin.to_parsed()
    }

    /// Convert zone section config to domain `ZoneConfig`.
    pub fn zone_config(&self) -> Result<ZoneConfig, ConfigError> {
        self.zones.to_domain_config()
    }

    /// Build conntrack settings from the conntrack section.
    pub fn conntrack_settings(&self) -> ConnTrackSettings {
        ConnTrackSettings {
            enabled: self.conntrack.enabled,
            max_src_states: self.conntrack.max_src_states,
            max_src_conn_rate: self.conntrack.max_src_conn_rate,
            conn_rate_window_secs: self.conntrack.conn_rate_window_secs,
            overload_ttl_secs: self.conntrack.overload_ttl_secs,
            // The flow export and the share-writes reading both count bytes
            // per flow, which the kernel only keeps with accounting on.
            byte_accounting: self.flow_export.enabled || self.share_writes.enabled,
            ..ConnTrackSettings::default()
        }
    }

    /// Convert DNS config to domain `DnsCacheConfig`.
    pub fn dns_cache_config(&self) -> domain::dns::entity::DnsCacheConfig {
        self.dns.to_domain_cache_config()
    }

    /// Convert DNS blocklist config to domain `DomainBlocklistConfig`.
    pub fn dns_blocklist_config(
        &self,
    ) -> Result<domain::dns::entity::DomainBlocklistConfig, ConfigError> {
        self.dns.to_domain_blocklist_config()
    }

    /// Convert all load balancer service configs to domain `LbService` entities.
    pub fn lb_services(&self) -> Result<Vec<domain::loadbalancer::entity::LbService>, ConfigError> {
        self.loadbalancer
            .services
            .iter()
            .map(loadbalancer::LbServiceConfig::to_domain_service)
            .collect()
    }

    /// Convert the L2 VIP announce config to its domain entity.
    pub fn lb_announce(&self) -> Result<domain::loadbalancer::vip::VipAnnounceConfig, ConfigError> {
        self.loadbalancer.announce.to_domain()
    }

    /// Convert the BGP announcement config to its domain entity, reading
    /// the peers' password files.
    pub fn lb_announce_bgp(&self) -> Result<domain::loadbalancer::bgp::BgpConfig, ConfigError> {
        self.loadbalancer.announce.bgp.to_domain()
    }

    /// Convert all `QoS` pipe configs to domain `QosPipe` entities.
    pub fn qos_pipes(&self) -> Result<Vec<domain::qos::entity::QosPipe>, ConfigError> {
        self.qos.to_domain_pipes(&self.interface_group_bitmasks())
    }

    /// Convert all `QoS` queue configs to domain `QosQueue` entities.
    pub fn qos_queues(&self) -> Result<Vec<domain::qos::entity::QosQueue>, ConfigError> {
        self.qos.to_domain_queues()
    }

    /// Convert all `QoS` classifier configs to domain `QosClassifier` entities.
    pub fn qos_classifiers(&self) -> Result<Vec<domain::qos::entity::QosClassifier>, ConfigError> {
        self.qos
            .to_domain_classifiers(&self.interface_group_bitmasks())
    }

    /// Assign a bit position (0-30) to each group name (sorted alphabetically).
    /// Returns mapping from group name to its single-bit bitmask.
    pub fn interface_group_bitmasks(&self) -> HashMap<String, u32> {
        let mut sorted: Vec<_> = self.interface_groups.keys().cloned().collect();
        sorted.sort();
        sorted
            .into_iter()
            .enumerate()
            .map(|(i, name)| (name, 1u32 << i))
            .collect()
    }

    /// The group bit each monitored interface is given for `scope: interface`.
    ///
    /// The kernel knows a packet's interface only through the groups that
    /// interface belongs to, so a rule scoped to one interface is written as a
    /// rule scoped to a group holding nothing else. Those groups take the bits
    /// the named groups leave free, in the order `agent.interfaces` lists the
    /// interfaces; an interface past the last free bit gets none, and a rule
    /// scoped to it is refused by validation rather than installed wider.
    pub fn interface_scope_bits(&self) -> HashMap<String, u32> {
        let named = u32::try_from(self.interface_groups.len()).unwrap_or(MAX_INTERFACE_GROUPS);
        let mut bits = HashMap::new();
        let mut position = named;
        for iface in &self.agent.interfaces {
            if position >= MAX_INTERFACE_GROUPS {
                break;
            }
            if bits.contains_key(iface) {
                continue;
            }
            bits.insert(iface.clone(), 1u32 << position);
            position += 1;
        }
        bits
    }

    /// What each monitored interface is written into the kernel's
    /// `INTERFACE_GROUPS` map as: the named groups it belongs to plus its own
    /// scope bit from [`Self::interface_scope_bits`].
    pub fn kernel_interface_membership(&self) -> HashMap<String, u32> {
        let mut membership = self.interface_membership();
        for (iface, bit) in self.interface_scope_bits() {
            *membership.entry(iface).or_insert(0) |= bit;
        }
        membership
    }

    /// The CIDRs each declared namespace owns, parsed.
    ///
    /// A namespace name follows the same rule as a `namespace:` scope, and a
    /// namespace with no CIDR is refused: it would bind operators to nothing.
    pub fn namespace_networks(&self) -> Result<HashMap<String, Vec<IpNetwork>>, ConfigError> {
        let mut networks = HashMap::with_capacity(self.namespaces.len());
        for (name, namespace) in &self.namespaces {
            let field = format!("namespaces.{name}");
            Scope::check_namespace_name(name).map_err(|e| ConfigError::Validation {
                field: field.clone(),
                message: e.to_string(),
            })?;
            if namespace.cidrs.is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("{field}.cidrs"),
                    message: "a namespace needs at least one CIDR".to_string(),
                });
            }
            let parsed = namespace
                .cidrs
                .iter()
                .map(|cidr| {
                    parse_cidr(cidr).map_err(|e| ConfigError::Validation {
                        field: format!("{field}.cidrs"),
                        message: e.to_string(),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            networks.insert(name.clone(), parsed);
        }
        Ok(networks)
    }

    /// Compute per-interface group membership bitmask.
    /// Returns mapping from interface name to its combined group bitmask
    /// (OR of all groups it belongs to).
    pub fn interface_membership(&self) -> HashMap<String, u32> {
        let bits = self.interface_group_bitmasks();
        let mut membership: HashMap<String, u32> = HashMap::new();
        for (group_name, group_cfg) in &self.interface_groups {
            if let Some(&bit) = bits.get(group_name) {
                for iface in &group_cfg.interfaces {
                    *membership.entry(iface.clone()).or_insert(0) |= bit;
                }
            }
        }
        membership
    }
}

/// Convert a list of interface group names (with optional "!" prefix for inversion)
/// to a `group_mask` u32 (bit 31 = invert).
#[allow(clippy::implicit_hasher)]
pub fn parse_group_mask(
    interfaces: &[String],
    group_bits: &HashMap<String, u32>,
) -> Result<u32, String> {
    if interfaces.is_empty() {
        return Ok(0); // floating rule
    }
    let mut mask = 0u32;
    let mut invert = false;
    for name in interfaces {
        if let Some(stripped) = name.strip_prefix('!') {
            invert = true;
            if let Some(&bit) = group_bits.get(stripped) {
                mask |= bit;
            } else {
                return Err(format!("unknown interface group: '{stripped}'"));
            }
        } else if let Some(&bit) = group_bits.get(name.as_str()) {
            mask |= bit;
        } else {
            return Err(format!("unknown interface group: '{name}'"));
        }
    }
    if invert {
        mask |= GROUP_FLAG_INVERT;
    }
    Ok(mask)
}

/// The reverse of [`parse_group_mask`]: the words a `group_mask` was written
/// with, so a rule read back through the API names the same interface groups
/// the file that declared it named.
///
/// An empty result is a floating rule. A bit no group name holds is named by
/// its position rather than dropped, since a scope read back short of one
/// group is a rule that looks wider than it is.
#[allow(clippy::implicit_hasher)]
#[must_use]
pub fn group_mask_words(mask: u32, group_bits: &HashMap<String, u32>) -> Vec<String> {
    let bits = mask & !GROUP_FLAG_INVERT;
    if bits == 0 {
        return Vec::new();
    }
    let prefix = if mask & GROUP_FLAG_INVERT == 0 {
        ""
    } else {
        "!"
    };
    let mut names: Vec<String> = Vec::new();
    for position in 0..31 {
        let bit = 1u32 << position;
        if bits & bit == 0 {
            continue;
        }
        match group_bits
            .iter()
            .find(|&(_, &group_bit)| group_bit == bit)
            .map(|(name, _)| name.clone())
        {
            Some(name) => names.push(format!("{prefix}{name}")),
            None => names.push(format!("{prefix}bit-{position}")),
        }
    }
    names
}

/// Whether a rule's optional pattern actually asks for content matching.
/// An absent key and an empty string both mean it does not.
pub(super) fn has_content_pattern(pattern: Option<&String>) -> bool {
    pattern.is_some_and(|p| !p.is_empty())
}

/// Whether a rule's protocol covers TCP, the only protocol whose payload
/// the classifier captures.
pub(super) fn is_tcp_or_any(protocol: &str) -> bool {
    matches!(protocol, "tcp" | "any")
}

// ── Auto-capture ──────────────────────────────────────────────────

/// Auto-capture configuration: start a PCAP capture when a high-severity
/// alert fires. OSS is limited to 1 policy. Enterprise adds ring buffer
/// captures, multi-capture, flow timeline, and forensics API.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoCaptureConfig {
    #[serde(default)]
    pub enabled: bool,

    /// Minimum severity to trigger auto-capture.
    #[serde(default = "default_capture_min_severity")]
    pub min_severity: String,

    /// Optional component filter (empty = all).
    #[serde(default)]
    pub components: Vec<String>,

    /// Capture duration in seconds (max 60 in OSS).
    #[serde(default = "default_capture_duration")]
    pub duration_secs: u64,

    /// Snap length in bytes.
    #[serde(default = "default_capture_snap_length")]
    pub snap_length: u32,

    /// Interface to capture on (default: first agent interface).
    #[serde(default)]
    pub interface: Option<String>,
}

fn default_capture_min_severity() -> String {
    "high".to_string()
}
fn default_capture_duration() -> u64 {
    30
}
fn default_capture_snap_length() -> u32 {
    1500
}

/// The DNS-over-TLS port, which is the whole of the `DoT` detection: a TLS
/// session to it is encrypted DNS whatever the SNI says.
const DOT_PORT: u16 = 853;

/// Maximum auto-capture duration in OSS (seconds).
pub const MAX_AUTO_CAPTURE_DURATION: u64 = 60;

// ── Auto-response ──────────────────────────────────────────────────

/// Simple auto-response configuration (OSS).
///
/// Automatically blocks or throttles source IPs when alerts match
/// severity-based policies. Limited to 3 policies. Enterprise adds
/// MITRE tactic matching, SOAR webhooks, cooldowns, and audit trail.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoResponseConfig {
    /// Enable auto-response. Default: false.
    #[serde(default)]
    pub enabled: bool,

    /// Policies (max 3 in OSS). Each policy matches alerts by minimum
    /// severity and optional component filter, then executes block or throttle.
    #[serde(default)]
    pub policies: Vec<AutoResponsePolicyConfig>,
}

/// A single auto-response policy.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoResponsePolicyConfig {
    /// Policy name (for logging).
    pub name: String,

    /// Minimum severity to trigger: low, medium, high, critical.
    #[serde(default = "default_min_severity")]
    pub min_severity: String,

    /// Component filter, matched case-insensitively against the alert's
    /// component. If empty, matches every component a response can contain.
    /// See [`AUTO_REACTION_COMPONENTS`] for the accepted names.
    #[serde(default)]
    pub components: Vec<String>,

    /// Action: "block" or "throttle".
    #[serde(default = "default_response_action")]
    pub action: String,

    /// TTL for the response action in seconds.
    #[serde(default = "default_response_ttl")]
    pub ttl_secs: u64,

    /// Rate limit in pps (only for "throttle" action).
    #[serde(default)]
    pub rate_pps: Option<u64>,
}

fn default_min_severity() -> String {
    "high".to_string()
}
fn default_response_action() -> String {
    "block".to_string()
}
fn default_response_ttl() -> u64 {
    3600
}

/// The severity words an alert is filed under, and the only ones a policy
/// may name.
pub const ALERT_SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// Maximum number of auto-response policies in OSS.
pub const MAX_AUTO_RESPONSE_POLICIES: usize = 3;

/// Alert components an automatic reaction - a response or a capture - may
/// name.
///
/// Both act on the address the alert carries, so only components whose alerts
/// name a source belong here. DLP and ML anomalies are process-level, and DNS
/// and routing alerts describe a name or a gateway rather than a peer: a
/// filter on those would match alerts and contain nothing.
pub const AUTO_REACTION_COMPONENTS: [&str; 8] = [
    "ai-security",
    "ddos",
    "firewall",
    "ids",
    "ips",
    "l7",
    "ratelimit",
    "threatintel",
];

// ── Agent info ─────────────────────────────────────────────────────

/// An operator's explicit acceptance of a risk the agent would otherwise
/// refuse to take.
///
/// It is `true` or `false` in the file, because that is what an operator
/// writes and what every chart, compose file and rendered config already
/// carries. It is two named variants in Rust because these flags lower a
/// security fence, and `if !flags.something` at a call site reads the wrong
/// way round often enough to be worth the type.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(from = "bool", into = "bool")]
pub enum RiskAcceptance {
    /// The agent refuses, which is what an absent setting means.
    #[default]
    Refused,
    /// The operator said so in the configuration file.
    Accepted,
}

impl RiskAcceptance {
    /// Whether the operator accepted the risk.
    #[must_use]
    pub fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

impl From<bool> for RiskAcceptance {
    fn from(accepted: bool) -> Self {
        if accepted {
            Self::Accepted
        } else {
            Self::Refused
        }
    }
}

impl From<RiskAcceptance> for bool {
    fn from(acceptance: RiskAcceptance) -> Self {
        acceptance.is_accepted()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentInfo {
    /// The node's uplinks under the `node` profile; empty under `pod`, which
    /// attaches inside each selected pod instead.
    #[serde(default)]
    pub interfaces: Vec<String>,

    /// Where this agent attaches: `node` (the default) or `pod`, which runs
    /// beside a node agent inside the pods `pod_selector` names.
    #[serde(default)]
    pub profile: AgentProfile,

    /// The pods a `pod` profile agent attaches inside. Required with that
    /// profile and refused with the other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_selector: Option<PodSelectorConfig>,

    /// A node directory shared by every agent on the node, through which a
    /// `pod` profile agent says which pods it inspects inside and a `node`
    /// profile agent reads it, to stand back from those pods' links rather
    /// than inspect their traffic a second time. Unset, neither looks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_claims_dir: Option<String>,

    #[serde(default = "default_log_level")]
    pub log_level: LogLevel,

    #[serde(default = "default_log_format")]
    pub log_format: LogFormat,

    #[serde(default = "default_http_port")]
    pub http_port: u16,

    #[serde(default = "default_grpc_port")]
    pub grpc_port: u16,

    #[serde(default = "default_metrics_port")]
    pub metrics_port: u16,

    #[serde(default)]
    pub tls: TlsConfig,

    /// IP address for HTTP/gRPC servers to bind to.
    /// Defaults to `127.0.0.1` (localhost only). Set to `0.0.0.0` to listen
    /// on all interfaces (required for Docker/container deployments).
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// Explicitly allow serving the control API on a non-loopback address
    /// while authentication is disabled. Off by default: binding to anything
    /// other than localhost with `auth.enabled: false` is rejected at config
    /// validation, because it exposes an unauthenticated control plane to the
    /// network. Set to `true` only when the API is fenced off by other means
    /// (a trusted network, a service mesh, an authenticating proxy).
    #[serde(default)]
    pub allow_unauthenticated_api: RiskAcceptance,

    /// Explicitly allow serving the control API without TLS on a non-loopback
    /// address. Off by default, and separate from
    /// `allow_unauthenticated_api`: one says nobody is identified, this one
    /// says the credential and the configuration cross the network in the
    /// clear, readable and alterable by anything on the path. Set it only on a
    /// fenced network segment where TLS is terminated elsewhere, and prefer
    /// `agent.tls` with a certificate, which is what actually fixes it.
    #[serde(default)]
    pub allow_plaintext_api: RiskAcceptance,

    /// Enable Swagger UI at `/swagger-ui`. Disabled by default in production.
    #[serde(default)]
    pub swagger_ui: bool,

    /// Enable gRPC reflection service. Disabled by default to prevent
    /// unauthenticated API schema enumeration in production.
    #[serde(default)]
    pub grpc_reflection: bool,

    /// Directory containing compiled eBPF program binaries.
    /// Env `EBPF_PROGRAM_DIR` takes precedence, then this field, then defaults.
    #[serde(default)]
    pub ebpf_program_dir: Option<String>,

    /// XDP attachment mode: auto, native, generic, or offloaded.
    /// `auto` (default) lets the kernel pick the best available mode.
    /// If the requested mode is unsupported, falls back to auto with a warning.
    #[serde(default)]
    pub xdp_mode: XdpMode,

    /// TC program attach mode: auto, tc, or netkit.
    /// `auto` (default) uses netkit for netkit interfaces (Kubernetes
    /// pods with Cilium), falls back to TC clsact for standard interfaces.
    #[serde(default)]
    pub attach_mode: AttachMode,

    /// Number of parallel event dispatcher workers.
    /// Each worker processes events from a deterministic subset of sources
    /// (partitioned by source address), preserving per-source ordering.
    /// Set to 1 for single-threaded dispatch. Defaults to 4.
    #[serde(default = "default_event_workers")]
    pub event_workers: usize,

    /// BPF token delegation settings (tokens need 6.9, the agent's floor is 6.18). eBPF is loaded
    /// **exclusively** through a BPF token created against the delegated
    /// bpffs at `bpffs_path`; there is no capability-based loading path.
    /// The agent's self-bootstrap mounts that bpffs after the warden has
    /// delegated it, so the path must match the one the bootstrap mounts
    /// at. The agent process itself needs no `CAP_BPF` / `CAP_SYS_ADMIN`.
    #[serde(default)]
    pub bpf_token: BpfTokenConfig,

    /// Control-plane HTTP write-API rate limit (per client IP).
    #[serde(default)]
    pub api_rate_limit: ApiRateLimitConfig,

    /// Whether the control API may rewrite this agent's own configuration
    /// file.
    #[serde(default)]
    pub config_writes: ConfigWrites,

    /// What a rule written through the control API outlives: `overlay` (the
    /// default) keeps it beside this file so a reload and a restart apply it
    /// again, `refuse` answers such writes with a conflict, for an agent
    /// whose file alone decides what it runs.
    #[serde(default)]
    pub api_writes: ApiWrites,

    /// What the agent's XDP, TC and cgroup links do when the agent exits:
    /// `keep` (the default) leaves them pinned and enforcing the last rules
    /// written, `detach` removes them on a graceful exit. A crash or a kill
    /// keeps them either way; `ebpfsentinel-agent uninstall` removes them.
    #[serde(default)]
    pub on_exit: OnExit,
}

/// What an exiting agent does with the hooks it attached.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OnExit {
    /// The links stay pinned, so the datapath keeps enforcing.
    #[default]
    Keep,
    /// The links are removed on a graceful exit.
    Detach,
}

/// Whether a configuration screen may write back to the file this agent was
/// started from.
///
/// Refused by default, and the default is the important half: where the
/// Kubernetes operator renders this file from a custom resource, a write
/// accepted here is reverted at the next reconcile and nobody is told why
/// the setting went back. Allow it only where the file on disk is what
/// decides what this agent does.
///
/// Two named states rather than a boolean, because `config_writes: allowed`
/// says in the file what a bare `true` beside a long name only implies.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfigWrites {
    #[default]
    Refused,
    Allowed,
}

/// Where a rule written through the control API is kept.
///
/// `overlay` records the write beside the configuration file, in the state
/// directory, and composes it over the file at every reload and start: the
/// rule lasts until it is dropped. `refuse` turns those writes away, which
/// is what an agent rendered by the Kubernetes operator or by a `GitOps`
/// pipeline wants, since its file is the one source of truth.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ApiWrites {
    #[default]
    Overlay,
    Refuse,
}

impl ApiWrites {
    /// The value as the configuration file writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overlay => "overlay",
            Self::Refuse => "refuse",
        }
    }
}

/// Rate limits on the control-plane HTTP endpoints, per client IP, each a
/// GCRA token bucket: one for the mutating (POST/DELETE/PATCH/PUT) routes and
/// a looser one for the reads. Tunable so operators who drive bulk
/// reconfiguration through the API can raise the write ceiling, so a
/// deployment where many callers reach the agent from one address (a node
/// address under host networking, a NAT gateway, an API server proxy) can
/// raise the read ceiling, and so the limits can be exercised in tests;
/// loopback can be exempted so local tooling and same-host bulk loads are
/// never throttled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ApiRateLimitConfig {
    /// Sustained refill rate for the write-API bucket, in requests per second
    /// per IP. Default 1 (60/minute once the burst is spent).
    pub write_per_second: u32,

    /// Burst capacity of the write-API bucket, in requests per IP. Default 60.
    pub write_burst: u32,

    /// Sustained refill rate for the read-API bucket, in requests per minute
    /// per IP. Default 200.
    pub read_per_minute: u32,

    /// Burst capacity of the read-API bucket, in requests per IP. Default 200.
    pub read_burst: u32,

    /// Exempt loopback clients (`127.0.0.0/8`, `::1`) from the write-API limit.
    /// Default `true`: local CLI tooling and same-host bulk reconfiguration are
    /// not throttled. The limit still applies to every non-loopback peer.
    pub exempt_loopback: bool,
}

impl Default for ApiRateLimitConfig {
    fn default() -> Self {
        Self {
            write_per_second: 1,
            write_burst: 60,
            read_per_minute: 200,
            read_burst: 200,
            exempt_loopback: true,
        }
    }
}

impl ApiRateLimitConfig {
    /// Reject a zero rate or burst - both would make the token bucket reject
    /// every request, locking out the write API entirely.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.write_per_second == 0 {
            return Err(ConfigError::Validation {
                field: "agent.api_rate_limit.write_per_second".to_string(),
                message: "must be at least 1".to_string(),
            });
        }
        if self.write_burst == 0 {
            return Err(ConfigError::Validation {
                field: "agent.api_rate_limit.write_burst".to_string(),
                message: "must be at least 1".to_string(),
            });
        }
        if self.read_per_minute == 0 {
            return Err(ConfigError::Validation {
                field: "agent.api_rate_limit.read_per_minute".to_string(),
                message: "must be at least 1".to_string(),
            });
        }
        if self.read_per_minute > 60_000 {
            return Err(ConfigError::Validation {
                field: "agent.api_rate_limit.read_per_minute".to_string(),
                message: "must be at most 60000 (one request a millisecond)".to_string(),
            });
        }
        if self.read_burst == 0 {
            return Err(ConfigError::Validation {
                field: "agent.api_rate_limit.read_burst".to_string(),
                message: "must be at least 1".to_string(),
            });
        }
        Ok(())
    }
}

/// BPF token delegation configuration. eBPF loading is token-only, so
/// the sole knob is where the delegated bpffs lives.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BpfTokenConfig {
    /// Filesystem path of the delegated bpffs mount. Used as the
    /// `bpffs_fd` argument of `BPF_TOKEN_CREATE`. Typically
    /// `/sys/fs/bpf/ebpfsentinel`.
    #[serde(default = "default_bpf_token_path")]
    pub bpffs_path: String,
}

impl Default for BpfTokenConfig {
    fn default() -> Self {
        Self {
            bpffs_path: default_bpf_token_path(),
        }
    }
}

fn default_bpf_token_path() -> String {
    "/sys/fs/bpf/ebpfsentinel".into()
}

/// TLS configuration for HTTP and gRPC servers.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Enable TLS on HTTP and gRPC listeners.
    #[serde(default)]
    pub enabled: bool,

    /// Path to the PEM-encoded server certificate (full chain).
    #[serde(default)]
    pub cert_path: String,

    /// Path to the PEM-encoded private key.
    #[serde(default)]
    pub key_path: String,

    /// Post-quantum key exchange mode: `prefer` (default), `require`, or `disable`.
    ///
    /// - `prefer`: offer `X25519MLKEM768` first, fall back to classical.
    /// - `require`: reject clients without PQ hybrid key exchange.
    /// - `disable`: classical-only (`X25519`, `SECP256R1`).
    #[serde(default)]
    pub pq_mode: PqMode,

    /// Allow TLS 1.2 in addition to TLS 1.3. Default: `false` (TLS 1.3 only).
    ///
    /// Enable only if clients (reverse proxies, monitoring tools) do not
    /// support TLS 1.3. Note: PQ hybrid key exchange requires TLS 1.3.
    #[serde(default)]
    pub allow_tls12: bool,

    /// Key exchange policy of the connections this agent opens: flow and
    /// SIEM collectors, threat-intel feeds, webhooks, the OIDC provider.
    ///
    /// Unset, it follows `pq_mode` except that `require` keeps the classical
    /// fallback on the way out, because `pq_mode` says who may reach this
    /// agent, not who this agent may reach. Set to `require`, every outbound
    /// client offers `X25519MLKEM768` alone, and a peer that cannot answer it
    /// is refused: at startup where the peer is configured, at the handshake
    /// otherwise.
    #[serde(default)]
    pub outbound_pq_mode: Option<PqMode>,
}

impl TlsConfig {
    /// The policy the agent's own clients dial with.
    #[must_use]
    pub fn effective_outbound_pq_mode(&self) -> PqMode {
        self.outbound_pq_mode.unwrap_or(match self.pq_mode {
            PqMode::Require => PqMode::Prefer,
            other => other,
        })
    }
}

/// XDP attachment mode for kernel programs.
///
/// Controls how XDP programs are attached to network interfaces:
/// - `auto`: let the kernel pick the best mode (native → generic fallback)
/// - `native`: force driver-mode XDP (fastest, requires driver support)
/// - `generic`: force SKB-mode XDP (universal, slower)
/// - `offloaded`: hardware offload to `SmartNIC` (requires NIC support)
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum XdpMode {
    /// Let the kernel pick the best available mode (default).
    #[default]
    Auto,
    /// Force driver-mode XDP. Falls back to best available if unsupported.
    Native,
    /// Force generic/SKB-mode XDP. Always works but slower.
    Generic,
    /// Hardware offload to `SmartNIC`. Falls back to best available if unsupported.
    Offloaded,
}

impl XdpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Native => "native",
            Self::Generic => "generic",
            Self::Offloaded => "offloaded",
        }
    }
}

/// TC program attach mode for network interfaces.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum AttachMode {
    /// Auto-detect: use netkit if the interface is a netkit device,
    /// otherwise fall back to TC clsact qdisc (default).
    #[default]
    Auto,
    /// Force TC clsact qdisc attach (legacy, always works).
    Tc,
    /// Force netkit attach. Fails if the interface is not netkit.
    Netkit,
}

/// Post-quantum TLS key exchange policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum PqMode {
    /// Prefer PQ hybrid, fall back to classical (default).
    #[default]
    Prefer,
    /// Require PQ hybrid - reject clients without support.
    Require,
    /// Classical only - no PQ key exchange offered.
    Disable,
}

impl PqMode {
    /// The name the configuration spells it with.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::Disable => "disable",
        }
    }
}

fn default_log_level() -> LogLevel {
    LogLevel::Info
}
fn default_log_format() -> LogFormat {
    LogFormat::Json
}
fn default_http_port() -> u16 {
    DEFAULT_HTTP_PORT
}
fn default_grpc_port() -> u16 {
    DEFAULT_GRPC_PORT
}
fn default_metrics_port() -> u16 {
    DEFAULT_METRICS_PORT
}
fn default_event_workers() -> usize {
    4
}
fn default_bind_address() -> String {
    "127.0.0.1".to_string()
}

// ── Log level ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    pub fn to_tracing_level(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for LogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(format!(
                "invalid log level '{s}': expected error|warn|info|debug|trace"
            )),
        }
    }
}

// ── Log format ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Json,
    Text,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
        }
    }
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" | "pretty" => Ok(Self::Text),
            _ => Err(format!("invalid log format '{s}': expected json|text")),
        }
    }
}

/// `scheme://host/***`: what a URL reaches, without the path, query or user
/// information that may carry its credential. Public so a writer of the
/// configuration can recognise a URL it served masked and restore the original.
#[must_use]
pub fn url_host_only(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "***".to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if end == rest.len() && host.len() == authority.len() {
        url.to_string()
    } else {
        format!("{scheme}://{host}/***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::alert::entity::AlertDestination;
    use domain::common::entity::{DomainMode, Protocol, Severity};
    use domain::firewall::entity::{FirewallAction, IpNetwork};
    use domain::l7::entity::L7Matcher;
    use domain::ratelimit::entity::{RateLimitAction, RateLimitAlgorithm};
    use domain::threatintel::entity::FeedFormat;

    // ── Flow export across sections ────────────────────────────────

    fn lb_services_yaml(count: usize) -> String {
        use std::fmt::Write as _;

        let mut yaml = String::from("agent:\n  interfaces: [eth0]\nloadbalancer:\n  services:\n");
        for i in 0..count {
            let _ = write!(
                yaml,
                "    - id: svc-{i}\n      name: svc-{i}\n      protocol: tcp\n      listen_port: {}\n      \
                 backends:\n        - id: be-{i}\n          addr: 10.0.0.1\n          port: 8080\n",
                10_000 + i
            );
        }
        yaml
    }

    #[test]
    fn the_load_balancer_ceiling_the_loader_checks_is_the_one_the_engine_runs() {
        let max = domain::loadbalancer::engine::MAX_SERVICES;
        let config = AgentConfig::from_yaml(&lb_services_yaml(max))
            .expect("as many services as the agent runs is a valid file");
        let mut engine = domain::loadbalancer::engine::LbEngine::new();
        engine
            .reload(config.lb_services().expect("the services convert"))
            .expect("what the loader accepts, the engine runs");

        let message = AgentConfig::from_yaml(&lb_services_yaml(max + 1))
            .expect_err("one more than the agent runs is refused at load")
            .to_string();
        assert!(message.contains("loadbalancer.services"), "{message}");
    }

    fn schedule_refusal(schedules: &str, rule_schedule: &str) -> String {
        let yaml = format!(
            "agent:\n  interfaces: [eth0]\nfirewall:\n  schedules:\n{schedules}  rules:\n    - id: fw-scheduled\n      priority: 10\n      action: deny\n      schedule: {rule_schedule}\n"
        );
        AgentConfig::from_yaml(&yaml)
            .expect_err("the schedule is not one the service can read")
            .to_string()
    }

    const OFFICE: &str = "    office:\n      entries:\n        - days: [mon, fri]\n          time: \"08:00-18:00\"\n";

    #[test]
    fn a_readable_schedule_named_by_a_rule_is_accepted() {
        let yaml = format!(
            "agent:\n  interfaces: [eth0]\nfirewall:\n  schedules:\n{OFFICE}  rules:\n    - id: fw-scheduled\n      priority: 10\n      action: deny\n      schedule: office\n"
        );
        assert!(AgentConfig::from_yaml(&yaml).is_ok());
    }

    #[test]
    fn a_rule_naming_an_undeclared_schedule_is_refused() {
        let message = schedule_refusal(OFFICE, "weekends");
        assert!(message.contains("firewall.rules[0].schedule"), "{message}");
        assert!(message.contains("weekends"), "{message}");
    }

    #[test]
    fn an_unknown_day_is_refused() {
        let message = schedule_refusal(
            "    office:\n      entries:\n        - days: [mon, funday]\n          time: \"08:00-18:00\"\n",
            "office",
        );
        assert!(
            message.contains("firewall.schedules.office.entries[0].days"),
            "{message}"
        );
        assert!(message.contains("funday"), "{message}");
    }

    #[test]
    fn an_unreadable_time_range_is_refused() {
        let message = schedule_refusal(
            "    office:\n      entries:\n        - days: [mon]\n          time: \"8h-18h\"\n",
            "office",
        );
        assert!(
            message.contains("firewall.schedules.office.entries[0].time"),
            "{message}"
        );
    }

    #[test]
    fn a_range_ending_before_it_starts_is_refused() {
        let message = schedule_refusal(
            "    office:\n      entries:\n        - days: [mon]\n          time: \"22:00-06:00\"\n",
            "office",
        );
        assert!(
            message.contains("does not end after it starts"),
            "{message}"
        );
    }

    #[test]
    fn an_entry_with_no_day_and_a_schedule_with_no_entry_are_refused() {
        let message = schedule_refusal(
            "    office:\n      entries:\n        - days: []\n          time: \"08:00-18:00\"\n",
            "office",
        );
        assert!(message.contains("entries[0].days"), "{message}");
        let message = schedule_refusal("    office:\n      entries: []\n", "office");
        assert!(
            message.contains("firewall.schedules.office.entries"),
            "{message}"
        );
    }

    #[test]
    fn otlp_flows_without_a_collector_are_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
flow_export:
  enabled: true
  otlp:
    enabled: true
";
        let error = AgentConfig::from_yaml(yaml).expect_err("there is nowhere to export to");
        let message = error.to_string();
        assert!(
            message.contains("alerting.otlp"),
            "the refusal did not name the block that holds the endpoint: {message}"
        );
    }

    #[test]
    fn otlp_flows_ride_the_collector_alerting_already_names() {
        let yaml = r"
agent:
  interfaces: [eth0]
alerting:
  otlp:
    endpoint: http://otel-collector:4318
    protocol: http
flow_export:
  enabled: true
  otlp:
    enabled: true
";
        let config = AgentConfig::from_yaml(yaml).expect("one collector is enough for both");
        assert!(config.flow_export.otlp.enabled);
        assert!(config.flow_export.any_sink_enabled());
    }

    // ── VLAN config validation ─────────────────────────────────────

    #[test]
    fn firewall_rule_vlan_id_valid() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-vlan
      priority: 10
      action: deny
      protocol: tcp
      vlan_id: 100
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.firewall_rules().unwrap();
        assert_eq!(rules[0].vlan_id, Some(100));
    }

    #[test]
    fn an_imported_suricata_ruleset_attaches_the_classifier_on_egress() {
        // Nothing else asks for egress: no L7, no container attribution.
        let mut config = AgentConfig::from_yaml(
            "agent:\n  interfaces: [eth0]\nl7:\n  enabled: false\ncontainer:\n  resolver:\n    enabled: false\n",
        )
        .unwrap();
        assert!(!config.ids_on_egress());
        let mut suricata: ids::SuricataImportConfig =
            serde_norway::from_str("rulesets: []").unwrap();
        config.ids.suricata = Some(suricata.clone());
        assert!(
            !config.ids_on_egress(),
            "an empty import reads no connection"
        );
        suricata
            .rulesets
            .push("/etc/ebpfsentinel/suricata.rules".to_owned());
        config.ids.suricata = Some(suricata);
        // The server's half of the handshake leaves through egress on the
        // host that answers, and flow:established waits for it.
        assert!(config.ids_on_egress());
    }

    #[test]
    fn firewall_rule_vlan_id_too_large() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-vlan-bad
      priority: 10
      action: deny
      protocol: tcp
      vlan_id: 4095
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn combined_enterprise_config_block_is_accepted_and_ignored() {
        // A combined agent+enterprise config file (the enterprise deployment
        // model) must parse under the OSS loader: the `enterprise:` block is
        // captured opaquely and ignored, while the OSS sections still apply.
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  enabled: true
enterprise:
  advanced_dlp:
    enabled: true
    custom_patterns:
      - id: x
        regex: 'y'
";
        let config = AgentConfig::from_yaml(yaml).expect("combined config parses");
        assert!(config.dlp.enabled);
        assert!(config.enterprise.is_some());
    }

    #[test]
    fn unknown_top_level_key_still_rejected() {
        // deny_unknown_fields stays in force for genuine typos.
        let yaml = "agent:\n  interfaces: [eth0]\nnonsense_key: true\n";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn firewall_rule_vlan_id_none_by_default() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-no-vlan
      priority: 10
      action: deny
      protocol: tcp
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.firewall_rules().unwrap();
        assert_eq!(rules[0].vlan_id, None);
    }

    // ── Minimal config loading ────────────────────────────────────

    #[test]
    fn load_minimal_config() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.interfaces, vec!["eth0"]);
        assert_eq!(config.agent.log_level, LogLevel::Info);
        assert_eq!(config.agent.http_port, DEFAULT_HTTP_PORT);
        assert!(config.firewall.enabled);
        assert_eq!(config.firewall.mode, "alert");
        assert_eq!(config.firewall.default_policy, DefaultPolicy::Pass);
        assert!(config.firewall.rules.is_empty());
        assert!(config.ids.enabled);
        assert_eq!(config.ids.mode, "alert");
        assert_eq!(config.firewall_mode().unwrap(), DomainMode::Alert);
    }

    #[test]
    fn load_missing_interfaces_fails() {
        let yaml = r"
agent:
  interfaces: []
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn load_port_conflict_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
  http_port: 8080
  grpc_port: 8080
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── Full config with firewall rules ───────────────────────────

    #[test]
    fn load_full_firewall_config() {
        let yaml = r#"
agent:
  interfaces: [eth0, wlan0]
  log_level: debug

firewall:
  enabled: true
  default_policy: drop
  rules:
    - id: fw-001
      priority: 10
      action: deny
      protocol: tcp
      src_ip: "192.168.1.0/24"
      dst_port: 22
      scope: global

    - id: fw-002
      priority: 20
      action: allow
      protocol: any
      dst_ip: "10.0.0.1"
      dst_port: "80-443"
      scope:
        interface: eth0
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.interfaces.len(), 2);
        assert_eq!(config.agent.log_level, LogLevel::Debug);
        assert_eq!(config.firewall.default_policy, DefaultPolicy::Drop);
        assert_eq!(config.firewall.rules.len(), 2);

        // Convert to domain rules
        let rules = config.firewall_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id.0, "fw-001");
        assert_eq!(rules[0].action, FirewallAction::Deny);
        assert_eq!(rules[0].protocol, Protocol::Tcp);
        assert!(rules[0].src_ip.is_some());
        assert!(matches!(
            rules[0].src_ip,
            Some(IpNetwork::V4 { prefix_len: 24, .. })
        ));
        assert!(rules[0].dst_port.is_some());
        assert_eq!(rules[0].dst_port.unwrap().start, 22);
        assert_eq!(rules[0].dst_port.unwrap().end, 22);

        assert_eq!(rules[1].id.0, "fw-002");
        assert_eq!(rules[1].action, FirewallAction::Allow);
        assert_eq!(rules[1].protocol, Protocol::Any);
        assert!(rules[1].dst_ip.is_some());
        assert_eq!(rules[1].dst_port.unwrap().start, 80);
        assert_eq!(rules[1].dst_port.unwrap().end, 443);
        matches!(
            rules[1].scope,
            domain::firewall::entity::Scope::Interface(_)
        );
    }

    #[test]
    fn invalid_rule_action_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: bad
      priority: 1
      action: invalid_action
      protocol: tcp
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn invalid_rule_cidr_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: bad
      priority: 1
      action: deny
      src_ip: "not-a-cidr"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── LogLevel ──────────────────────────────────────────────────

    #[test]
    fn log_level_as_str() {
        assert_eq!(LogLevel::Info.as_str(), "info");
        assert_eq!(LogLevel::Error.as_str(), "error");
        assert_eq!(LogLevel::Debug.as_str(), "debug");
    }

    #[test]
    fn log_level_to_tracing() {
        assert_eq!(LogLevel::Info.to_tracing_level(), tracing::Level::INFO);
        assert_eq!(LogLevel::Error.to_tracing_level(), tracing::Level::ERROR);
    }

    // ── LogFormat ─────────────────────────────────────────────────

    #[test]
    fn log_format_as_str() {
        assert_eq!(LogFormat::Json.as_str(), "json");
        assert_eq!(LogFormat::Text.as_str(), "text");
    }

    #[test]
    fn log_format_from_str() {
        assert_eq!("json".parse::<LogFormat>().unwrap(), LogFormat::Json);
        assert_eq!("text".parse::<LogFormat>().unwrap(), LogFormat::Text);
        assert_eq!("pretty".parse::<LogFormat>().unwrap(), LogFormat::Text);
        assert_eq!("JSON".parse::<LogFormat>().unwrap(), LogFormat::Json);
        assert!("invalid".parse::<LogFormat>().is_err());
    }

    #[test]
    fn log_format_default_is_json() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.log_format, LogFormat::Json);
    }

    #[test]
    fn log_format_from_yaml() {
        let yaml = r"
agent:
  interfaces: [eth0]
  log_format: text
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.log_format, LogFormat::Text);
    }

    // ── DomainMode parsing ───────────────────────────────────────

    #[test]
    fn firewall_mode_from_config() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  mode: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.firewall.mode, "block");
        assert_eq!(config.firewall_mode().unwrap(), DomainMode::Block);
    }

    // ── Alerting config ──────────────────────────────────────────

    #[test]
    fn default_alerting_config_backward_compat() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.alerting.enabled);
        assert_eq!(config.alerting.dedup_window_secs, 60);
        assert_eq!(config.alerting.throttle_window_secs, 300);
        assert_eq!(config.alerting.throttle_max, 100);
        assert_eq!(config.alerting.routes.len(), 1);
        assert_eq!(config.alerting.routes[0].name, "default-log");

        let routes = config.alerting_routes().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].name, "default-log");
        assert!(routes[0].event_types.is_none());
    }

    #[test]
    fn full_alerting_config() {
        let yaml = r#"
agent:
  interfaces: [eth0]
alerting:
  enabled: true
  dedup_window_secs: 120
  throttle_window_secs: 600
  throttle_max: 50
  otlp:
    endpoint: "http://otel-collector:4317"
  routes:
    - name: all-to-log
      destination: log
      min_severity: low
    - name: critical-collector
      destination: otlp
      min_severity: critical
      event_types: [ids]
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.alerting.enabled);
        assert_eq!(config.alerting.dedup_window_secs, 120);
        assert_eq!(config.alerting.throttle_window_secs, 600);
        assert_eq!(config.alerting.throttle_max, 50);
        assert!(config.alerting.smtp.is_none());
        assert_eq!(config.alerting.routes.len(), 2);

        let routes = config.alerting_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].name, "all-to-log");
        assert!(routes[0].event_types.is_none());
        assert_eq!(routes[1].name, "critical-collector");
        assert_eq!(
            routes[1].event_types.as_ref().unwrap(),
            &vec!["ids".to_string()]
        );
        assert_eq!(routes[1].destination, AlertDestination::Otlp);
    }

    #[test]
    fn notification_destinations_are_refused_naming_the_licence_feature() {
        for alerting in [
            "  routes:\n    - name: mail\n      destination: email\n      min_severity: critical\n      email_to: admin@example.com\n",
            "  routes:\n    - name: hook\n      destination: webhook\n      min_severity: high\n      webhook_url: \"https://hooks.example.com/alerts\"\n",
            "  smtp:\n    host: smtp.example.com\n    from_address: alerts@example.com\n",
        ] {
            let yaml = format!("agent:\n  interfaces: [eth0]\nalerting:\n{alerting}");
            let err = AgentConfig::from_yaml(&yaml).unwrap_err();
            assert!(
                err.to_string().contains(ALERT_NOTIFICATIONS_FEATURE),
                "the refusal did not name the licence feature: {err}"
            );
        }
    }

    #[test]
    fn alerting_route_invalid_destination() {
        let yaml = r"
agent:
  interfaces: [eth0]
alerting:
  routes:
    - name: bad
      destination: carrier_pigeon
      min_severity: low
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn alerting_route_invalid_severity() {
        let yaml = r"
agent:
  interfaces: [eth0]
alerting:
  routes:
    - name: bad
      destination: log
      min_severity: extreme
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn alerting_route_empty_name() {
        let yaml = r#"
agent:
  interfaces: [eth0]
alerting:
  routes:
    - name: ""
      destination: log
      min_severity: low
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── IPS config ──────────────────────────────────────────────

    #[test]
    fn default_ips_config_backward_compat() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.ips.enabled);
        assert_eq!(config.ips.mode, "alert");
        assert_eq!(config.ips.max_blacklist_duration_secs, 3600);
        assert_eq!(config.ips.auto_blacklist_threshold, 3);
        assert_eq!(config.ips.max_blacklist_size, 10_000);
        assert!(config.ips.rules.is_empty());
    }

    #[test]
    fn full_ips_config() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ips:
  enabled: true
  mode: block
  max_blacklist_duration_secs: 7200
  auto_blacklist_threshold: 5
  max_blacklist_size: 50000
  rules:
    - id: ips-001
      description: "Block SSH brute force"
      severity: high
      mode: block
      protocol: tcp
      dst_port: 22
      enabled: true
    - id: ips-002
      severity: critical
      protocol: any
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.ips.enabled);
        assert_eq!(config.ips.mode, "block");
        assert_eq!(config.ips.max_blacklist_duration_secs, 7200);
        assert_eq!(config.ips.auto_blacklist_threshold, 5);
        assert_eq!(config.ips.max_blacklist_size, 50000);
        assert_eq!(config.ips.rules.len(), 2);

        let rules = config.ips_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id.0, "ips-001");
        assert_eq!(rules[0].mode, DomainMode::Block);
        assert_eq!(rules[0].dst_port, Some(22));
        assert_eq!(rules[1].id.0, "ips-002");
        assert_eq!(rules[1].mode, DomainMode::Block); // inherits global
    }

    #[test]
    fn ips_policy_extraction() {
        let yaml = r"
agent:
  interfaces: [eth0]
ips:
  max_blacklist_duration_secs: 1800
  auto_blacklist_threshold: 10
  max_blacklist_size: 5000
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policy = config.ips_policy();
        assert_eq!(
            policy.max_blacklist_duration,
            std::time::Duration::from_mins(30)
        );
        assert_eq!(policy.auto_blacklist_threshold, 10);
        assert_eq!(policy.max_blacklist_size, 5000);
    }

    #[test]
    fn ips_mode_parsing() {
        let yaml = r"
agent:
  interfaces: [eth0]
ips:
  mode: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.ips_mode().unwrap(), DomainMode::Block);
    }

    #[test]
    fn ips_rule_invalid_severity_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
ips:
  rules:
    - id: bad
      severity: extreme
      protocol: tcp
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── IPS whitelist config ──────────────────────────────────────

    #[test]
    fn empty_whitelist_default() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.ips.whitelist.is_empty());
        let wl = config.ips_whitelist().unwrap();
        assert!(wl.is_empty());
    }

    #[test]
    fn whitelist_with_ips() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ips:
  whitelist:
    - "10.0.0.1"
    - "172.16.0.1"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.ips.whitelist.len(), 2);
        let wl = config.ips_whitelist().unwrap();
        assert_eq!(wl.len(), 2);
        assert_eq!(wl[0].cidr_prefix(), None);
    }

    #[test]
    fn whitelist_with_cidrs() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ips:
  whitelist:
    - "192.168.1.0/24"
    - "10.0.0.0/8"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let wl = config.ips_whitelist().unwrap();
        assert_eq!(wl.len(), 2);
        assert_eq!(wl[0].cidr_prefix(), Some(24));
        assert_eq!(wl[1].cidr_prefix(), Some(8));
    }

    #[test]
    fn invalid_whitelist_entry_fails_validation() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ips:
  whitelist:
    - "not-an-ip"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── L7 config ──────────────────────────────────────────────────

    #[test]
    fn default_l7_config() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(!config.l7.enabled);
        assert!(config.l7.ports.is_empty());
        assert!(config.l7.rules.is_empty());
    }

    #[test]
    fn full_l7_config() {
        let yaml = r#"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: [80, 443, 8080, 8443, 25, 21, 445]
  rules:
    - id: l7-001
      priority: 10
      action: deny
      protocol: http
      method: DELETE
      path: "/admin"
      enabled: true
    - id: l7-002
      priority: 20
      action: deny
      protocol: tls
      sni: "malware.example.com"
    - id: l7-003
      priority: 30
      action: log
      protocol: grpc
      service: "admin.AdminService"
      dst_ip: "10.0.0.0/8"
    - id: l7-004
      priority: 40
      action: deny
      protocol: smtp
      command: VRFY
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.l7.enabled);
        assert_eq!(config.l7.ports.len(), 7);
        assert_eq!(config.l7.rules.len(), 4);
    }

    #[test]
    fn l7_http_rule_conversion() {
        let yaml = r#"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: [80]
  rules:
    - id: l7-http
      priority: 10
      action: deny
      protocol: http
      method: POST
      path: "/api"
      host: "evil.com"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.l7_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id.0, "l7-http");
        assert_eq!(rules[0].priority, 10);
        assert_eq!(rules[0].action, FirewallAction::Deny);
        assert!(matches!(
            &rules[0].matcher,
            L7Matcher::Http {
                method: Some(m),
                path_pattern: Some(p),
                host_pattern: Some(h),
                content_type: None,
            } if m == "POST" && p == "/api" && h.pattern() == "evil.com"
        ));
    }

    #[test]
    fn l7_tls_rule_conversion() {
        let yaml = r#"
agent:
  interfaces: [eth0]
l7:
  rules:
    - id: l7-tls
      priority: 20
      action: deny
      protocol: tls
      sni: "malware.example.com"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.l7_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert!(matches!(
            &rules[0].matcher,
            L7Matcher::Tls { sni_pattern: Some(s) } if s.pattern() == "malware.example.com"
        ));
    }

    #[test]
    fn l7_invalid_protocol_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  rules:
    - id: bad
      priority: 1
      action: deny
      protocol: invalid_proto
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn l7_invalid_action_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  rules:
    - id: bad
      priority: 1
      action: nuke
      protocol: http
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn l7_ports_extraction() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  ports: [443, 80, 8080, 80, 443]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let ports = config.l7_ports();
        assert_eq!(ports, vec![80, 443, 8080]);
    }

    #[test]
    fn l7_enabled_without_ports_is_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: []
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation { ref field, .. } if field == "l7.ports"),
            "unexpected error variant: {err:?}"
        );
    }

    #[test]
    fn l7_disabled_without_ports_is_accepted() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn l7_ports_validate_accepts_max_capacity() {
        let ports: Vec<String> = (1..=MAX_L7_PORTS).map(|p| p.to_string()).collect();
        let yaml = format!(
            "agent:\n  interfaces: [eth0]\nl7:\n  ports: [{}]\n",
            ports.join(", ")
        );
        let config = AgentConfig::from_yaml(&yaml).unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.l7_ports().len(), MAX_L7_PORTS);
    }

    #[test]
    fn l7_ports_validate_rejects_over_capacity() {
        let ports: Vec<String> = (1..=(MAX_L7_PORTS + 1)).map(|p| p.to_string()).collect();
        let yaml = format!(
            "agent:\n  interfaces: [eth0]\nl7:\n  ports: [{}]\n",
            ports.join(", ")
        );
        let err = AgentConfig::from_yaml(&yaml).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation { ref field, .. } if field == "l7.ports"),
            "unexpected error variant: {err:?}"
        );
    }

    #[test]
    fn l7_ports_validate_dedupes_before_limit_check() {
        // Duplicate entries must not trip the cap - only unique ports count.
        let mut ports: Vec<String> = (1..=MAX_L7_PORTS).map(|p| p.to_string()).collect();
        ports.extend((1..=MAX_L7_PORTS).map(|p| p.to_string()));
        let yaml = format!(
            "agent:\n  interfaces: [eth0]\nl7:\n  ports: [{}]\n",
            ports.join(", ")
        );
        let config = AgentConfig::from_yaml(&yaml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn l7_rule_with_l3l4_fields() {
        let yaml = r#"
agent:
  interfaces: [eth0]
l7:
  rules:
    - id: l7-combined
      priority: 10
      action: deny
      protocol: http
      method: POST
      src_ip: "10.0.0.0/8"
      dst_port: 8080
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.l7_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].src_ip.is_some());
        assert!(matches!(
            rules[0].src_ip,
            Some(IpNetwork::V4 { prefix_len: 8, .. })
        ));
        assert!(rules[0].dst_port.is_some());
        assert_eq!(rules[0].dst_port.unwrap().start, 8080);
    }

    // ── Ratelimit config ──────────────────────────────────────────

    #[test]
    fn default_ratelimit_config() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(!config.ratelimit.enabled);
        assert_eq!(config.ratelimit.default_rate, 1000);
        assert_eq!(config.ratelimit.default_burst, 2000);
        assert!(config.ratelimit.rules.is_empty());
    }

    #[test]
    fn full_ratelimit_config() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
  default_rate: 500
  default_burst: 1000
  rules:
    - id: rl-001
      rate: 100
      burst: 200
      src_ip: "10.0.0.7"
      action: drop
      enabled: true
    - id: rl-002
      rate: 50
      burst: 100
      src_ip: "10.0.0.8/32"
      action: pass
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.ratelimit.enabled);
        assert_eq!(config.ratelimit.default_rate, 500);
        assert_eq!(config.ratelimit.default_burst, 1000);
        assert_eq!(config.ratelimit.rules.len(), 2);

        let policies = config.ratelimit_policies().unwrap();
        assert_eq!(policies.len(), 2);
        assert_eq!(policies[0].id.0, "rl-001");
        assert_eq!(policies[0].rate, 100);
        assert_eq!(policies[0].burst, 200);
        assert!(matches!(
            policies[0].src_ip,
            IpNetwork::V4 {
                addr: 0x0A00_0007,
                prefix_len: 32
            }
        ));
        assert_eq!(policies[0].action, RateLimitAction::Drop);

        assert_eq!(policies[1].id.0, "rl-002");
        assert_eq!(policies[1].action, RateLimitAction::Pass);
    }

    #[test]
    fn ratelimit_invalid_zero_rate_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 0
      burst: 100
      src_ip: 10.0.0.7
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn ratelimit_invalid_zero_burst_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 0
      src_ip: 10.0.0.7
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn ratelimit_invalid_action_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 200
      src_ip: 10.0.0.7
      action: nuke
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn ratelimit_invalid_cidr_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 200
      src_ip: "not-a-cidr"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn ratelimit_action_aliases() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: rl-deny
      rate: 100
      burst: 200
      src_ip: 10.0.0.1
      action: deny
    - id: rl-block
      rate: 100
      burst: 200
      src_ip: 10.0.0.2
      action: block
    - id: rl-allow
      rate: 100
      burst: 200
      src_ip: 10.0.0.3
      action: allow
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policies = config.ratelimit_policies().unwrap();
        assert_eq!(policies[0].action, RateLimitAction::Drop);
        assert_eq!(policies[1].action, RateLimitAction::Drop);
        assert_eq!(policies[2].action, RateLimitAction::Pass);
    }

    /// A prefix would be narrowed to its network address by the exact-match
    /// config map, so it is refused at load with the reason.
    #[test]
    fn ratelimit_prefix_source_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 200
      src_ip: "10.0.0.0/8"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    /// 0.0.0.0 is the entry the section defaults own.
    #[test]
    fn ratelimit_default_entry_source_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 200
      src_ip: "0.0.0.0"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    /// One source carries one bucket, so a second rule on the same host
    /// would replace the first instead of adding to it.
    #[test]
    fn ratelimit_duplicate_source_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: first
      rate: 100
      burst: 200
      src_ip: "10.0.0.7"
    - id: second
      rate: 50
      burst: 100
      src_ip: "10.0.0.7/32"
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── Ratelimit algorithm config ───────────────────────────────────

    #[test]
    fn ratelimit_default_algorithm() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: rl-001
      rate: 100
      burst: 200
      src_ip: 10.0.0.7
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.ratelimit.default_algorithm, "token_bucket");
        let policies = config.ratelimit_policies().unwrap();
        assert_eq!(policies[0].algorithm, RateLimitAlgorithm::TokenBucket);
    }

    #[test]
    fn ratelimit_all_algorithms() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: rl-tb
      rate: 100
      burst: 200
      src_ip: 10.0.0.1
      algorithm: token_bucket
    - id: rl-fw
      rate: 100
      burst: 200
      src_ip: 10.0.0.2
      algorithm: fixed_window
    - id: rl-sw
      rate: 100
      burst: 200
      src_ip: 10.0.0.3
      algorithm: sliding_window
    - id: rl-lb
      rate: 100
      burst: 200
      src_ip: 10.0.0.4
      algorithm: leaky_bucket
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policies = config.ratelimit_policies().unwrap();
        assert_eq!(policies[0].algorithm, RateLimitAlgorithm::TokenBucket);
        assert_eq!(policies[1].algorithm, RateLimitAlgorithm::FixedWindow);
        assert_eq!(policies[2].algorithm, RateLimitAlgorithm::SlidingWindow);
        assert_eq!(policies[3].algorithm, RateLimitAlgorithm::LeakyBucket);
    }

    #[test]
    fn ratelimit_algorithm_aliases() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: rl-tb
      rate: 100
      burst: 200
      src_ip: 10.0.0.1
      algorithm: tokenbucket
    - id: rl-fw
      rate: 100
      burst: 200
      src_ip: 10.0.0.2
      algorithm: fixedwindow
    - id: rl-sw
      rate: 100
      burst: 200
      src_ip: 10.0.0.3
      algorithm: slidingwindow
    - id: rl-lb
      rate: 100
      burst: 200
      src_ip: 10.0.0.4
      algorithm: leakybucket
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policies = config.ratelimit_policies().unwrap();
        assert_eq!(policies[0].algorithm, RateLimitAlgorithm::TokenBucket);
        assert_eq!(policies[1].algorithm, RateLimitAlgorithm::FixedWindow);
        assert_eq!(policies[2].algorithm, RateLimitAlgorithm::SlidingWindow);
        assert_eq!(policies[3].algorithm, RateLimitAlgorithm::LeakyBucket);
    }

    #[test]
    fn ratelimit_invalid_algorithm_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  rules:
    - id: bad
      rate: 100
      burst: 200
      src_ip: 10.0.0.7
      algorithm: random_algo
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    // ── DLP config tests ────────────────────────────────────────────

    #[test]
    fn dlp_defaults_when_absent() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.dlp.enabled);
        assert_eq!(config.dlp.mode, "alert");
        assert!(config.dlp.patterns.is_empty());
    }

    #[test]
    fn dlp_restated_builtin_parsed() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  enabled: true
  patterns:
    - id: dlp-pii-ssn
      name: US SSN
      regex: '\b\d{3}-\d{2}-\d{4}\b'
      severity: high
      data_type: pii
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.dlp.patterns.len(), 1);
        assert_eq!(config.dlp.patterns[0].id, "dlp-pii-ssn");
        assert!(config.dlp.patterns[0].enabled);
    }

    #[test]
    fn dlp_custom_pattern_refused_whatever_its_prefix() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-pci-001
      name: Internal ID
      regex: 'INT-\d{6}'
      severity: high
      data_type: custom
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("Professional"), "{err}");
    }

    #[test]
    fn dlp_builtin_with_a_changed_regex_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-pii-ssn
      name: Widened
      regex: '\d{9}'
      severity: high
      data_type: pii
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_patterns_to_domain() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  mode: alert
  patterns:
    - id: dlp-pii-ssn
      name: Test
      regex: '\b\d{3}-\d{2}-\d{4}\b'
      severity: medium
      data_type: custom
      description: A test pattern
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let patterns = config.dlp_patterns().unwrap();
        let added = patterns
            .iter()
            .find(|p| p.id.0 == "dlp-pii-ssn")
            .expect("the restated built-in is loaded with the rest of the set");
        assert_eq!(added.severity, Severity::Medium);
        assert_eq!(added.mode, DomainMode::Alert);
        assert_eq!(added.data_type, "custom");
        assert_eq!(added.description, "A test pattern");
        assert!(
            patterns.len() > 1,
            "the built-in patterns are kept alongside it"
        );
    }

    #[test]
    fn dlp_pattern_with_builtin_id_overrides_the_builtin() {
        let builtin = domain::dlp::entity::default_patterns();
        let target = &builtin[0];
        let yaml = format!(
            r"
agent:
  interfaces: [eth0]
dlp:
  mode: alert
  patterns:
    - id: {}
      name: Retuned
      regex: '{}'
      severity: low
      data_type: custom
      enabled: false
",
            target.id.0, target.regex
        );
        let config = AgentConfig::from_yaml(&yaml).unwrap();
        let patterns = config.dlp_patterns().unwrap();
        assert_eq!(
            patterns.len(),
            builtin.len(),
            "restating a built-in replaces it rather than adding a second entry"
        );
        let overridden = patterns
            .iter()
            .find(|p| p.id == target.id)
            .expect("the built-in id is still present");
        assert_eq!(overridden.severity, Severity::Low);
        assert!(!overridden.enabled);
    }

    #[test]
    fn dlp_pattern_mode_block_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dlp:
  mode: alert
  patterns:
    - id: dlp-pci-block
      name: Blocked Pattern
      regex: "\\d+"
      severity: critical
      data_type: pci
      mode: block
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_block_mode_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  mode: block
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_pattern_empty_id_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: ""
      name: Bad
      regex: "\\d+"
      severity: high
      data_type: custom
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_pattern_empty_regex_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-bad
      name: Bad
      regex: ""
      severity: high
      data_type: custom
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_pattern_invalid_regex_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-bad
      name: Bad
      regex: "[invalid"
      severity: high
      data_type: custom
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_pattern_invalid_severity_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-bad
      name: Bad
      regex: "\\d+"
      severity: extreme
      data_type: custom
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn dlp_pattern_disabled() {
        let yaml = r"
agent:
  interfaces: [eth0]
dlp:
  patterns:
    - id: dlp-pci-amex
      name: Disabled
      regex: '\b3[47][0-9]{13}\b'
      severity: low
      data_type: custom
      enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let patterns = config.dlp_patterns().unwrap();
        let configured = patterns
            .iter()
            .find(|p| p.id.0 == "dlp-pci-amex")
            .expect("the configured pattern is loaded");
        assert!(!configured.enabled);
    }

    // ── Threat Intel config tests ───────────────────────────────────

    #[test]
    fn threatintel_defaults_when_absent() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.threatintel.enabled);
        assert_eq!(config.threatintel.mode, "alert");
        assert!(config.threatintel.feeds.is_empty());
    }

    #[test]
    fn threatintel_feed_parsed() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  mode: block
  feeds:
    - id: spamhaus-drop
      name: Spamhaus DROP
      url: https://www.spamhaus.org/drop/drop.txt
      format: plaintext
      comment_prefix: ";"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.threatintel.feeds.len(), 1);
        assert_eq!(config.threatintel.feeds[0].id, "spamhaus-drop");
    }

    #[test]
    fn threatintel_feeds_to_domain() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  mode: alert
  feeds:
    - id: test-feed
      name: Test
      url: https://example.com/iocs.csv
      format: csv
      ip_field: ip_address
      confidence_field: score
      separator: ","
      skip_header: true
      min_confidence: 50
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let feeds = config.threatintel_feeds().unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].id, "test-feed");
        assert_eq!(feeds[0].format, FeedFormat::Csv);
        assert_eq!(feeds[0].min_confidence, 50);
        let mapping = feeds[0].field_mapping.as_ref().unwrap();
        assert_eq!(mapping.ip_field, "ip_address");
        assert_eq!(mapping.confidence_field.as_deref(), Some("score"));
        assert!(mapping.skip_header);
    }

    #[test]
    fn threatintel_mode_parsed() {
        let yaml = r"
agent:
  interfaces: [eth0]
threatintel:
  mode: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.threatintel_mode().unwrap(), DomainMode::Block);
    }

    #[test]
    fn threatintel_feed_empty_id_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  feeds:
    - id: ""
      name: Bad
      url: https://example.com
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn threatintel_feed_empty_url_fails() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  feeds:
    - id: bad
      name: Bad
      url: ""
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn threatintel_feed_invalid_format_fails() {
        let yaml = r"
agent:
  interfaces: [eth0]
threatintel:
  feeds:
    - id: bad
      name: Bad
      url: https://example.com
      format: xml
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn threatintel_multiple_feeds() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  feeds:
    - id: feed-a
      name: Feed A
      url: https://a.com/feed.txt
    - id: feed-b
      name: Feed B
      url: https://b.com/feed.json
      format: json
      ip_field: indicator
      auth_header: "X-API-KEY: secret"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.threatintel.feeds.len(), 2);
        let feeds = config.threatintel_feeds().unwrap();
        assert_eq!(feeds[1].format, FeedFormat::Json);
        assert_eq!(feeds[1].auth_header.as_deref(), Some("X-API-KEY: secret"));
    }

    #[test]
    fn threatintel_feed_action_override() {
        let yaml = r"
agent:
  interfaces: [eth0]
threatintel:
  mode: alert
  feeds:
    - id: blocked-feed
      name: Blocked
      url: https://example.com/block.txt
      default_action: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let feeds = config.threatintel_feeds().unwrap();
        assert_eq!(feeds[0].default_action.as_deref(), Some("block"));
    }

    // ── Auth config ──────────────────────────────────────────────────

    #[test]
    fn auth_defaults_when_absent() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(
            config.auth.enabled,
            "a file that says nothing about authentication gets it"
        );
        assert_eq!(
            config.auth.bootstrap_key_path,
            "/var/lib/ebpfsentinel/auth/api-key"
        );
        assert!(config.auth.jwt.public_key_path.is_empty());
        assert!(config.auth.metrics_auth_required);
        assert!(config.auth.jwt.issuer.is_none());
        assert!(config.auth.jwt.audience.is_none());
    }

    #[test]
    fn auth_enabled_requires_some_method() {
        // Naming no method is fine, because the agent draws a key for itself.
        // Refusing that key as well leaves nothing to authenticate with.
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  bootstrap_key_path: ""
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no auth method configured"), "error: {msg}");
    }

    #[test]
    fn auth_enabled_with_no_method_falls_back_to_the_generated_key() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: true
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.auth.api_keys.is_empty());
        assert!(!config.auth.bootstrap_key_path.is_empty());
    }

    #[test]
    fn auth_enabled_with_key_path_ok() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  jwt:
    public_key_path: /etc/ebpfsentinel/jwt-pub.pem
    issuer: https://idp.example.com
    audience: ebpfsentinel
  metrics_auth_required: true
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.auth.enabled);
        assert_eq!(
            config.auth.jwt.public_key_path,
            "/etc/ebpfsentinel/jwt-pub.pem"
        );
        assert_eq!(
            config.auth.jwt.issuer.as_deref(),
            Some("https://idp.example.com")
        );
        assert_eq!(config.auth.jwt.audience.as_deref(), Some("ebpfsentinel"));
        assert!(config.auth.metrics_auth_required);
    }

    #[test]
    fn auth_disabled_no_key_path_ok() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(!config.auth.enabled);
    }

    #[test]
    fn nonloopback_bind_without_auth_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "0.0.0.0"
auth:
  enabled: false
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unauthenticated control plane"),
            "error: {msg}"
        );
    }

    #[test]
    fn nonloopback_bind_without_auth_allowed_with_optout() {
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "0.0.0.0"
  allow_unauthenticated_api: true
  allow_plaintext_api: true
auth:
  enabled: false
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.agent.allow_unauthenticated_api.is_accepted());
    }

    #[test]
    fn nonloopback_bind_with_auth_enabled_ok() {
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "0.0.0.0"
  tls:
    enabled: true
    cert_path: /etc/ebpfsentinel/tls/server.crt
    key_path: /etc/ebpfsentinel/tls/server.key
auth:
  enabled: true
  jwt:
    public_key_path: /etc/ebpfsentinel/jwt-pub.pem
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.bind_address, "0.0.0.0");
    }

    #[test]
    fn nonloopback_bind_without_tls_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "0.0.0.0"
auth:
  enabled: true
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("in the clear on non-loopback address"),
            "error: {msg}"
        );
        assert!(msg.contains("agent.tls.enabled=true"), "error: {msg}");
        assert!(
            msg.contains("agent.allow_plaintext_api=true"),
            "error: {msg}"
        );
    }

    #[test]
    fn nonloopback_bind_without_tls_allowed_with_optout() {
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "0.0.0.0"
  allow_plaintext_api: true
auth:
  enabled: true
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.agent.allow_plaintext_api.is_accepted());
        assert!(!config.agent.allow_unauthenticated_api.is_accepted());
    }

    #[test]
    fn loopback_bind_without_tls_ok() {
        // The packet never leaves the host, so the clear text has no path to
        // travel on. This is the default shape of a fresh install.
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.bind_address, "127.0.0.1");
        assert!(!config.agent.tls.enabled);
    }

    #[test]
    fn loopback_bind_without_auth_ok() {
        // Explicit ::1 loopback with auth disabled must pass.
        let yaml = r#"
agent:
  interfaces: [eth0]
  bind_address: "::1"
auth:
  enabled: false
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(!config.agent.allow_unauthenticated_api.is_accepted());
    }

    #[test]
    fn auth_oidc_config_parsing() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  oidc:
    jwks_url: https://kubernetes.default.svc/openid/v1/jwks
    issuer: https://kubernetes.default.svc
    audience: ebpfsentinel
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.auth.enabled);
        let oidc = config.auth.oidc.unwrap();
        assert_eq!(
            oidc.jwks_url,
            "https://kubernetes.default.svc/openid/v1/jwks"
        );
        assert_eq!(
            oidc.issuer.as_deref(),
            Some("https://kubernetes.default.svc")
        );
        assert_eq!(oidc.audience.as_deref(), Some("ebpfsentinel"));
    }

    #[test]
    fn auth_both_jwt_and_oidc_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  jwt:
    public_key_path: /etc/ebpfsentinel/key.pem
  oidc:
    jwks_url: https://kubernetes.default.svc/openid/v1/jwks
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("both"), "error: {msg}");
    }

    #[test]
    fn auth_pq_tokens_require_needs_a_key_to_verify_against() {
        let base = "agent:\n  interfaces: [eth0]\nauth:\n  enabled: true\n  pq_tokens: require\n";
        let pem_only = format!("{base}  jwt:\n    public_key_path: /etc/ebpfsentinel/k.pem\n");
        let msg = AgentConfig::from_yaml(&pem_only).unwrap_err().to_string();
        assert!(msg.contains("ml_dsa_public_key_path"), "error: {msg}");
        let pem_and_key =
            format!("{pem_only}    ml_dsa_public_key_path: /etc/ebpfsentinel/k.mldsa\n");
        assert!(AgentConfig::from_yaml(&pem_and_key).is_ok());
        let jwks = format!(
            "{base}  jwt:\n    algorithm: EdDSA\n    jwks_url: https://dashboard:3000/.well-known/jwks.json\n"
        );
        let config = AgentConfig::from_yaml(&jwks).unwrap();
        assert_eq!(config.auth.pq_tokens, PqMode::Require);
        let keys_only =
            format!("{base}  api_keys:\n    - name: a\n      key: sk-a\n      role: admin\n");
        let msg = AgentConfig::from_yaml(&keys_only).unwrap_err().to_string();
        assert!(msg.contains("auth.jwt"), "error: {msg}");
    }

    #[test]
    fn auth_pq_tokens_defaults_to_prefer() {
        let config: AuthConfig = serde_norway::from_str("enabled: false\n").unwrap();
        assert_eq!(config.pq_tokens, PqMode::Prefer);
    }

    #[test]
    fn auth_oidc_defaults() {
        let config: AuthConfig = serde_norway::from_str("enabled: false\n").unwrap();
        assert!(config.oidc.is_none());
    }

    #[test]
    fn auth_api_keys_only() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: admin
      key: "sk-admin-secret"
      role: admin
    - name: monitoring
      key: "sk-monitoring"
      role: viewer
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.auth.enabled);
        assert_eq!(config.auth.api_keys.len(), 2);
        assert_eq!(config.auth.api_keys[0].name, "admin");
        assert_eq!(config.auth.api_keys[0].key, "sk-admin-secret");
        assert_eq!(config.auth.api_keys[0].role, "admin");
        assert!(config.auth.api_keys[0].namespaces.is_empty());
        assert_eq!(config.auth.api_keys[1].role, "viewer");
    }

    #[test]
    fn auth_api_keys_with_namespaces() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: ops
      key: "sk-ops"
      role: operator
      namespaces: [prod, staging]
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auth.api_keys[0].namespaces, vec!["prod", "staging"]);
    }

    #[test]
    fn auth_api_key_default_role_is_viewer() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: default-role
      key: "sk-default"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auth.api_keys[0].role, "viewer");
    }

    #[test]
    fn auth_api_key_empty_name_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: ""
      key: "sk-test"
      role: admin
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("name"), "error: {err}");
    }

    #[test]
    fn auth_api_key_empty_key_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: test
      key: ""
      role: admin
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("key"), "error: {err}");
    }

    #[test]
    fn auth_api_key_invalid_role_rejected() {
        let yaml = r#"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_keys:
    - name: test
      key: "sk-test"
      role: superadmin
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("invalid role"), "error: {err}");
    }

    // ── TLS config ────────────────────────────────────────────────

    #[test]
    fn tls_disabled_by_default() {
        let yaml = "agent:\n  interfaces: [eth0]\n";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(!config.agent.tls.enabled);
        assert!(config.agent.tls.cert_path.is_empty());
        assert!(config.agent.tls.key_path.is_empty());
    }

    #[test]
    fn tls_enabled_requires_cert_path() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    key_path: /etc/tls/key.pem
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("cert_path"), "error: {err}");
    }

    #[test]
    fn tls_enabled_requires_key_path() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("key_path"), "error: {err}");
    }

    #[test]
    fn tls_enabled_with_both_paths_ok() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
    key_path: /etc/tls/key.pem
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.agent.tls.enabled);
        assert_eq!(config.agent.tls.cert_path, "/etc/tls/cert.pem");
        assert_eq!(config.agent.tls.key_path, "/etc/tls/key.pem");
        assert_eq!(config.agent.tls.pq_mode, PqMode::Prefer);
    }

    #[test]
    fn tls_pq_mode_require() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
    key_path: /etc/tls/key.pem
    pq_mode: require
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.tls.pq_mode, PqMode::Require);
    }

    #[test]
    fn tls_pq_mode_disable() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
    key_path: /etc/tls/key.pem
    pq_mode: disable
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.tls.pq_mode, PqMode::Disable);
    }

    #[test]
    fn tls12_is_refused_alongside_a_required_hybrid_key_exchange() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
    key_path: /etc/tls/key.pem
    pq_mode: require
    allow_tls12: true
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        let ConfigError::Validation { field, message } = err else {
            panic!("expected a validation error, got: {err:?}");
        };
        assert_eq!(field, "agent.tls.allow_tls12");
        assert!(message.contains("TLS 1.3 only"), "message: {message}");
    }

    #[test]
    fn tls12_is_accepted_when_the_hybrid_key_exchange_is_only_preferred() {
        // `prefer` and `disable` both leave a classical group on the wire,
        // which a TLS 1.2 client can still negotiate.
        for mode in ["prefer", "disable"] {
            let yaml = format!(
                "
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/tls/cert.pem
    key_path: /etc/tls/key.pem
    pq_mode: {mode}
    allow_tls12: true
"
            );
            let config = AgentConfig::from_yaml(&yaml)
                .unwrap_or_else(|e| panic!("pq_mode {mode} should accept TLS 1.2: {e}"));
            assert!(config.agent.tls.allow_tls12);
        }
    }

    #[test]
    fn the_outbound_policy_follows_the_listener_unless_written_out() {
        let tls = |pq_mode, outbound_pq_mode| TlsConfig {
            pq_mode,
            outbound_pq_mode,
            ..TlsConfig::default()
        };
        assert_eq!(
            tls(PqMode::Prefer, None).effective_outbound_pq_mode(),
            PqMode::Prefer
        );
        assert_eq!(
            tls(PqMode::Require, None).effective_outbound_pq_mode(),
            PqMode::Prefer
        );
        assert_eq!(
            tls(PqMode::Disable, None).effective_outbound_pq_mode(),
            PqMode::Disable
        );
        assert_eq!(
            tls(PqMode::Prefer, Some(PqMode::Require)).effective_outbound_pq_mode(),
            PqMode::Require
        );

        let config = AgentConfig::from_yaml(
            "
agent:
  interfaces: [eth0]
  tls:
    outbound_pq_mode: require
",
        )
        .expect("outbound_pq_mode parses");
        assert_eq!(config.agent.tls.outbound_pq_mode, Some(PqMode::Require));
    }

    #[test]
    fn tls12_is_ignored_while_the_listener_is_off() {
        // The pair only describes a listener, so it cannot be contradictory
        // while there is no listener to reach.
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: false
    pq_mode: require
    allow_tls12: true
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.tls.pq_mode, PqMode::Require);
    }

    #[test]
    fn tls_pq_mode_defaults_to_prefer() {
        let yaml = r"
agent:
  interfaces: [eth0]
  tls:
    enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.agent.tls.pq_mode, PqMode::Prefer);
    }

    #[test]
    fn sanitized_masks_smtp_password() {
        let yaml = r"
agent:
  interfaces: [eth0]
alerting:
  smtp:
    host: smtp.example.com
    from_address: alerts@example.com
    password: super-secret-password
    username: admin
";
        // Parsed without validation: the open source agent refuses these
        // blocks, but a binary that delivers them loads the same structure
        // and the view it serves must still hide their secrets.
        let config: AgentConfig = serde_norway::from_str(yaml).unwrap();
        let sanitized = config.sanitized();
        let smtp = sanitized.alerting.smtp.as_ref().unwrap();
        assert_eq!(smtp.password.as_deref(), Some("***"));
        // username is NOT masked
        assert_eq!(smtp.username.as_deref(), Some("admin"));
        assert_eq!(smtp.host, "smtp.example.com");
    }

    #[test]
    fn sanitized_masks_webhook_headers() {
        let yaml = r#"
agent:
  interfaces: [eth0]
alerting:
  routes:
    - name: hook
      destination: webhook
      min_severity: high
      webhook_url: "https://hooks.example.com/alert"
      webhook_headers:
        Authorization: "Bearer super-secret-token"
        X-Api-Key: "topsecret"
"#;
        // Parsed without validation: the open source agent refuses these
        // blocks, but a binary that delivers them loads the same structure
        // and the view it serves must still hide their secrets.
        let config: AgentConfig = serde_norway::from_str(yaml).unwrap();
        let sanitized = config.sanitized();
        let headers = sanitized.alerting.routes[0]
            .webhook_headers
            .as_ref()
            .unwrap();
        // Values masked, header names preserved.
        assert_eq!(
            headers.get("Authorization").map(String::as_str),
            Some("***")
        );
        assert_eq!(headers.get("X-Api-Key").map(String::as_str), Some("***"));
        // The host stays visible; the path may be the credential.
        assert_eq!(
            sanitized.alerting.routes[0].webhook_url.as_deref(),
            Some("https://hooks.example.com/***")
        );
    }

    #[test]
    fn sanitized_masks_api_key_salt() {
        let yaml = r"
agent:
  interfaces: [eth0]
auth:
  enabled: true
  api_key_salt: a-very-secret-salt-value
  api_keys:
    - name: svc
      key: sk-secret
      role: admin
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let sanitized = config.sanitized();
        assert_eq!(sanitized.auth.api_key_salt.as_deref(), Some("***"));
        assert_eq!(sanitized.auth.api_keys[0].key, "***");
    }

    #[test]
    fn sanitized_masks_feed_auth_header() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  enabled: true
  feeds:
    - id: feed-1
      name: test-feed
      url: "https://example.com/feed.txt?token=secret-in-query"
      auth_header: "X-API-KEY: secret-token-123"
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let sanitized = config.sanitized();
        assert_eq!(
            sanitized.threatintel.feeds[0].auth_header.as_deref(),
            Some("***")
        );
        // The host stays visible; the path and query may carry the token.
        assert_eq!(
            sanitized.threatintel.feeds[0].url,
            "https://example.com/***"
        );
    }

    #[test]
    fn sanitized_masks_the_proxy_credentials() {
        let yaml = r"
agent:
  interfaces: [eth0]
egress:
  proxy: http://agent:proxy-secret@proxy.corp:3128
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let served = serde_json::to_string(&config.sanitized()).unwrap();
        assert!(!served.contains("proxy-secret"), "{served}");
        assert_eq!(
            config.sanitized().egress.proxy.as_deref(),
            Some("http://proxy.corp:3128/***")
        );
    }

    #[test]
    fn a_feed_on_a_private_address_loads_only_when_egress_lists_it() {
        let feeds = r"
threatintel:
  enabled: true
  feeds:
    - id: misp
      name: misp
      url: https://10.20.0.5/feed.txt
dns:
  blocklist:
    feeds:
      - name: internal
        url: https://lists.corp/hosts.txt
";
        let refused = format!("agent:\n  interfaces: [eth0]\n{feeds}");
        let err = AgentConfig::from_yaml(&refused).unwrap_err();
        assert!(
            err.to_string().contains("threatintel.feeds[0].url"),
            "{err}"
        );

        let admitted = format!(
            "agent:\n  interfaces: [eth0]\negress:\n  allow_private: ['10.20.0.0/16', '*.corp']\n{feeds}"
        );
        AgentConfig::from_yaml(&admitted).unwrap();

        let metadata = format!(
            "agent:\n  interfaces: [eth0]\negress:\n  allow_private: ['169.254.0.0/16']\n{feeds}"
        );
        let err = AgentConfig::from_yaml(&metadata).unwrap_err();
        assert!(err.to_string().contains("egress.allow_private"), "{err}");
    }

    #[test]
    fn sanitized_masks_blocklist_feed_and_alias_urls() {
        let yaml = r#"
agent:
  interfaces: [eth0]
dns:
  blocklist:
    feeds:
      - name: paid
        url: "https://lists.example.com/dl?key=blocklist-secret"
aliases:
  shared:
    type: url_table
    url: "https://user:alias-secret@tables.example.com/list.txt"
    refresh_interval: 300
firewall:
  aliases:
    local:
      type: url_table
      url: "https://tables.example.com/local.txt?token=fw-secret"
      refresh_interval: 300
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let served = serde_json::to_string(&config.sanitized()).unwrap();
        for secret in ["blocklist-secret", "alias-secret", "fw-secret"] {
            assert!(!served.contains(secret), "{secret} is served: {served}");
        }
        let sanitized = config.sanitized();
        assert_eq!(
            sanitized.dns.blocklist.feeds[0].url,
            "https://lists.example.com/***"
        );
        assert_eq!(
            sanitized.aliases["shared"].url.as_deref(),
            Some("https://tables.example.com/***")
        );
        assert_eq!(
            sanitized.firewall.aliases["local"].url.as_deref(),
            Some("https://tables.example.com/***")
        );
    }

    #[test]
    fn crowdsec_block_loads_validates_and_is_masked() {
        let yaml = r#"
agent:
  interfaces: [eth0]
threatintel:
  enabled: true
  crowdsec:
    enabled: true
    lapi_url: "http://127.0.0.1:8080"
    bouncer_key: "bouncer-secret"
    report:
      enabled: true
      machine_id: agent-1
      password: "machine-secret"
      decision_duration: 4h
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let feeds = config.threatintel_feeds().unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].format, FeedFormat::Crowdsec);
        let sanitized = config.sanitized();
        assert_eq!(sanitized.threatintel.crowdsec.bouncer_key, "***");
        assert_eq!(sanitized.threatintel.crowdsec.report.password, "***");

        let bad = yaml.replace("http://127.0.0.1:8080", "ftp://127.0.0.1");
        assert!(AgentConfig::from_yaml(&bad).is_err());
    }

    /// Every value the sanitized view must hide, set to a sentinel the
    /// serialized view is then searched for.
    const EVERY_SECRET_SET: &str = r#"
agent:
  interfaces: [eth0]
  tls:
    enabled: true
    cert_path: /etc/ebpfsentinel/tls.crt
    key_path: /etc/ebpfsentinel/SENTINEL-tls-key-path.pem
auth:
  enabled: true
  api_key_salt: SENTINEL-salt
  api_keys:
    - name: svc
      key: SENTINEL-api-key
      role: admin
alerting:
  smtp:
    host: smtp.example.com
    from_address: alerts@example.com
    username: admin
    password: SENTINEL-smtp-password
  otlp:
    endpoint: "https://collector.example.com:4318"
    protocol: http
    headers:
      Authorization: "Bearer SENTINEL-otlp-header"
  routes:
    - name: slack
      destination: webhook
      min_severity: high
      webhook_url: "https://hooks.slack.com/services/T000/B000/SENTINEL-slack-path"
    - name: teams
      destination: webhook
      min_severity: high
      webhook_url: "https://user:SENTINEL-userinfo@example.webhook.office.com/hook?sig=SENTINEL-teams-query"
      webhook_headers:
        X-Api-Key: SENTINEL-webhook-header
threatintel:
  enabled: true
  feeds:
    - id: feed-1
      name: test-feed
      url: "https://example.com/feed.txt"
      auth_header: "X-API-KEY: SENTINEL-feed-header"
  crowdsec:
    enabled: true
    lapi_url: "http://127.0.0.1:8080"
    bouncer_key: SENTINEL-bouncer-key
    report:
      enabled: true
      machine_id: agent-1
      password: SENTINEL-crowdsec-password
geoip:
  enabled: true
  source:
    mode: maxmind_account
    account_id: "1"
    license_key: SENTINEL-geoip-licence
"#;

    #[test]
    fn the_config_view_shows_no_secret_it_was_given() {
        // Parsed without validation, so the smtp and webhook blocks a binary
        // delivering them would accept are part of what is searched.
        let config: AgentConfig = serde_norway::from_str(EVERY_SECRET_SET).unwrap();
        let shown = serde_json::to_string(&config.sanitized()).unwrap();
        assert!(!shown.contains("SENTINEL"), "{shown}");
        // What a reader needs to recognise a route survives.
        assert!(shown.contains("https://hooks.slack.com/***"));
        assert!(shown.contains("https://example.webhook.office.com/***"));
        assert!(shown.contains("\"Authorization\""));
    }

    /// Every configuration field named like a secret is either masked by
    /// `sanitized` and set in `EVERY_SECRET_SET`, or written down here as not
    /// a secret with the reason. A field added under such a name fails this
    /// test until someone has decided which.
    #[test]
    #[allow(clippy::too_many_lines)] // the two tables are the test
    fn every_field_named_like_a_secret_is_masked_or_explained() {
        const MASKED: &[&str] = &[
            "alerting.rs:headers",
            "alerting.rs:password",
            "alerting.rs:webhook_url",
            "alerting.rs:webhook_headers",
            "auth.rs:api_key_salt",
            "auth.rs:key",
            "mod.rs:key_path",
            "threatintel.rs:bouncer_key",
            "threatintel.rs:password",
            "threatintel.rs:auth_header",
            "geoip.rs:license_key",
        ];
        const NOT_SECRET: &[(&str, &str)] = &[
            (
                "auth.rs:bootstrap_key_path",
                "where the bootstrap key file is, readable by root alone",
            ),
            (
                "auth.rs:public_key_path",
                "a public key verifies, it grants nothing",
            ),
            (
                "auth.rs:ml_dsa_public_key_path",
                "a public key verifies, it grants nothing",
            ),
            (
                "loadbalancer.rs:password_file",
                "the path of the file, never its content",
            ),
        ];
        const SOURCES: &[(&str, &str)] = &[
            ("alerting.rs", include_str!("alerting.rs")),
            ("alias.rs", include_str!("alias.rs")),
            ("attribution.rs", include_str!("attribution.rs")),
            ("audit.rs", include_str!("audit.rs")),
            ("auth.rs", include_str!("auth.rs")),
            ("capture.rs", include_str!("capture.rs")),
            ("common.rs", include_str!("common.rs")),
            ("conntrack.rs", include_str!("conntrack.rs")),
            ("container.rs", include_str!("container.rs")),
            ("ddos.rs", include_str!("ddos.rs")),
            ("dlp.rs", include_str!("dlp.rs")),
            ("dns.rs", include_str!("dns.rs")),
            ("file_watch.rs", include_str!("file_watch.rs")),
            ("firewall.rs", include_str!("firewall.rs")),
            ("flow_export.rs", include_str!("flow_export.rs")),
            ("geoip.rs", include_str!("geoip.rs")),
            ("hidden_checks.rs", include_str!("hidden_checks.rs")),
            ("host_rules.rs", include_str!("host_rules.rs")),
            ("ids.rs", include_str!("ids.rs")),
            ("ips.rs", include_str!("ips.rs")),
            ("kernel_drops.rs", include_str!("kernel_drops.rs")),
            ("l7.rs", include_str!("l7.rs")),
            ("learning.rs", include_str!("learning.rs")),
            ("loadbalancer.rs", include_str!("loadbalancer.rs")),
            ("management.rs", include_str!("management.rs")),
            ("mod.rs", include_str!("mod.rs")),
            ("nat.rs", include_str!("nat.rs")),
            ("network_inventory.rs", include_str!("network_inventory.rs")),
            ("package_inventory.rs", include_str!("package_inventory.rs")),
            ("process_table.rs", include_str!("process_table.rs")),
            ("profile.rs", include_str!("profile.rs")),
            ("provenance.rs", include_str!("provenance.rs")),
            ("qos.rs", include_str!("qos.rs")),
            ("ratelimit.rs", include_str!("ratelimit.rs")),
            ("response.rs", include_str!("response.rs")),
            ("routing.rs", include_str!("routing.rs")),
            ("share_writes.rs", include_str!("share_writes.rs")),
            ("tcp_health.rs", include_str!("tcp_health.rs")),
            ("telemetry.rs", include_str!("telemetry.rs")),
            ("egress.rs", include_str!("egress.rs")),
            ("threatintel.rs", include_str!("threatintel.rs")),
            ("zone.rs", include_str!("zone.rs")),
        ];
        const SECRET_WORDS: &[&str] = &[
            "password",
            "secret",
            "token",
            "key",
            "auth",
            "header",
            "salt",
            "credential",
            "webhook_url",
            "license",
            "licence",
            "cookie",
            "bearer",
        ];
        let mut found = Vec::new();
        for (file, source) in SOURCES {
            for line in source.lines() {
                let line = line.trim_start();
                let line = line
                    .strip_prefix("pub(crate) ")
                    .or_else(|| line.strip_prefix("pub "))
                    .unwrap_or(line);
                let Some((name, ty)) = line.split_once(':') else {
                    continue;
                };
                let is_ident =
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
                let ty = ty.trim();
                let holds_text = ty.trim_end_matches(',').ends_with("String")
                    || ty.contains("String>")
                    || ty.contains("HashMap<String, String>");
                if is_ident
                    && holds_text
                    && ty.ends_with(',')
                    && SECRET_WORDS.iter().any(|w| name.contains(w))
                {
                    found.push(format!("{file}:{name}"));
                }
            }
        }
        found.sort();
        found.dedup();
        let unexplained: Vec<_> = found
            .iter()
            .filter(|f| !MASKED.contains(&f.as_str()) && !NOT_SECRET.iter().any(|(n, _)| n == f))
            .collect();
        assert!(
            unexplained.is_empty(),
            "named like a secret, neither masked nor explained: {unexplained:?}"
        );
        for listed in MASKED.iter().chain(NOT_SECRET.iter().map(|(n, _)| n)) {
            assert!(
                found.iter().any(|f| f == listed),
                "{listed} is listed but no longer declared"
            );
        }
    }

    #[test]
    fn a_url_keeps_its_host_and_loses_what_may_be_its_credential() {
        assert_eq!(
            url_host_only("https://a.example/x/y?z=1"),
            "https://a.example/***"
        );
        assert_eq!(
            url_host_only("https://u:p@a.example:8443"),
            "https://a.example:8443/***"
        );
        assert_eq!(
            url_host_only("https://a.example:8443"),
            "https://a.example:8443"
        );
        assert_eq!(url_host_only("not a url"), "***");
    }

    #[test]
    fn sanitized_no_smtp_no_panic() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let sanitized = config.sanitized();
        assert!(sanitized.alerting.smtp.is_none());
    }

    // ── YAML → domain round-trip integration tests ────────────────

    #[test]
    fn ddos_yaml_to_domain_policies() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
ddos:
  enabled: true
  syn_protection:
    enabled: true
  policies:
    - id: syn-1
      attack_type: syn_flood
      detection_threshold_pps: 5000
      mitigation_action: block
      auto_block_duration_secs: 600
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let policies = config.ddos_policies().unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].id.0, "syn-1");
        assert_eq!(
            policies[0].attack_type,
            domain::ddos::entity::DdosAttackType::SynFlood
        );
        assert_eq!(policies[0].detection_threshold_pps, 5000);
        assert_eq!(
            policies[0].mitigation_action,
            domain::ddos::entity::DdosMitigationAction::Block
        );
        assert_eq!(policies[0].auto_block_duration_secs, 600);
    }

    #[test]
    fn ddos_without_ratelimit_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
ddos:
  enabled: true
  syn_protection:
    enabled: true
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("ratelimit.enabled"),
            "expected the error to name the section that must be enabled, got: {err}"
        );
    }

    #[test]
    fn a_tcp_amplification_port_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
ddos:
  enabled: true
  amplification_protection:
    enabled: true
    ports:
      - port: 53
        protocol: tcp
        max_pps: 500
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("protocol"),
            "expected the error to name the protocol, got: {err}"
        );
    }

    #[test]
    fn a_udp_amplification_port_is_accepted() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
ddos:
  enabled: true
  amplification_protection:
    enabled: true
    ports:
      - port: 53
        max_pps: 500
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(
            config.ddos.amplification_protection.ports[0].protocol,
            "udp"
        );
    }

    #[test]
    fn a_misspelt_ddos_guard_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
ddos:
  enabled: true
  syn_flood:
    enabled: true
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("syn_flood"),
            "expected the error to name the unknown key, got: {err}"
        );
    }

    #[test]
    fn ddos_without_a_single_guard_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
ratelimit:
  enabled: true
ddos:
  enabled: true
  policies:
    - id: vol-1
      attack_type: volumetric
      detection_threshold_pps: 5000
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("guards"),
            "expected the error to point at the guards, got: {err}"
        );
    }

    #[test]
    fn lb_yaml_to_domain_services() {
        let yaml = r"
agent:
  interfaces: [eth0]
loadbalancer:
  enabled: true
  services:
    - id: lb-web
      name: web
      listen_port: 80
      algorithm: round_robin
      backends:
        - id: be-1
          addr: 10.0.1.1
          port: 8080
          weight: 1
        - id: be-2
          addr: 10.0.1.2
          port: 8080
          weight: 2
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let services = config.lb_services().unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "web");
        assert_eq!(services[0].backends.len(), 2);
        assert_eq!(services[0].backends[1].weight, 2);
    }

    #[test]
    fn zone_yaml_to_domain_config() {
        let yaml = r"
agent:
  interfaces: [eth0]
zones:
  enabled: true
  zones:
    - id: internal
      interfaces: [eth1, eth2]
    - id: external
      interfaces: [eth0]
  policies:
    - from: external
      to: internal
      policy: deny
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let zone_cfg = config.zone_config().unwrap();
        assert_eq!(zone_cfg.zones.len(), 2);
        assert_eq!(zone_cfg.zones[0].id, "internal");
        assert_eq!(zone_cfg.zones[0].interfaces.len(), 2);
        assert_eq!(zone_cfg.zone_policies.len(), 1);
        assert_eq!(zone_cfg.zone_policies[0].from, "external");
        assert_eq!(zone_cfg.zone_policies[0].to, "internal");
    }

    #[test]
    fn conntrack_yaml_to_settings() {
        let yaml = r"
agent:
  interfaces: [eth0]
conntrack:
  enabled: true
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let settings = config.conntrack_settings();
        assert!(settings.enabled);
        assert_eq!(settings.max_src_states, 0);
        assert_eq!(settings.conn_rate_window_secs, 5);
        assert_eq!(settings.overload_ttl_secs, 3600);
    }

    #[test]
    fn a_reader_of_flow_bytes_turns_byte_accounting_on() {
        let base = "agent:\n  interfaces: [eth0]\nconntrack:\n  enabled: true\n";
        let off = AgentConfig::from_yaml(base).unwrap();
        assert!(!off.conntrack_settings().byte_accounting);
        let shares =
            AgentConfig::from_yaml(&format!("{base}share_writes:\n  enabled: true\n")).unwrap();
        assert!(shares.conntrack_settings().byte_accounting);
        let export =
            AgentConfig::from_yaml(&format!(
            "{base}flow_export:\n  enabled: true\n  json_lines:\n    enabled: true\n    path: /var/log/flows.jsonl\n"
        )).unwrap();
        assert!(export.conntrack_settings().byte_accounting);
    }

    #[test]
    fn conntrack_per_source_guard_reaches_the_settings() {
        let yaml = r"
agent:
  interfaces: [eth0]
conntrack:
  enabled: true
  max_src_states: 200
  max_src_conn_rate: 50
  conn_rate_window_secs: 10
  overload_ttl_secs: 600
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        config.validate().expect("guard settings are valid");
        let settings = config.conntrack_settings();
        assert_eq!(settings.max_src_states, 200);
        assert_eq!(settings.max_src_conn_rate, 50);
        assert_eq!(settings.conn_rate_window_secs, 10);
        assert_eq!(settings.overload_ttl_secs, 600);
    }

    #[test]
    fn conntrack_rate_ceiling_without_a_window_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
conntrack:
  enabled: true
  max_src_conn_rate: 50
  conn_rate_window_secs: 0
";
        // from_yaml validates, so the refusal lands before anything holds a
        // configuration carrying a ceiling nothing is measured against.
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn conntrack_section_refuses_a_table_capacity_it_does_not_size() {
        // The kernel connection table belongs to the DDoS guard: the same key
        // under ddos.connection_tracking sizes it, under conntrack it would
        // be read by nothing.
        let refused = r"
agent:
  interfaces: [eth0]
conntrack:
  enabled: true
  max_entries: 8192
";
        let err = AgentConfig::from_yaml(refused).unwrap_err().to_string();
        assert!(err.contains("max_entries"), "{err}");

        let sized = r"
agent:
  interfaces: [eth0]
ddos:
  connection_tracking:
    max_entries: 8192
";
        let cfg = AgentConfig::from_yaml(sized).unwrap();
        assert_eq!(cfg.ddos.connection_tracking.capacity(), 8_192);
    }

    #[test]
    fn a_flood_threshold_under_conntrack_fails_to_load() {
        // The flood thresholds are the DDoS guard's: under the top-level
        // section they would parse and change nothing.
        let misplaced = r"
agent:
  interfaces: [eth0]
conntrack:
  enabled: true
  half_open_threshold: 128
";
        let err = AgentConfig::from_yaml(misplaced).unwrap_err().to_string();
        assert!(err.contains("half_open_threshold"), "{err}");
    }

    #[test]
    fn a_per_source_ceiling_under_ddos_connection_tracking_fails_to_load() {
        // The per-source ceilings are the connection tracker's: under the
        // DDoS guard they would parse and change nothing.
        let misplaced = r"
agent:
  interfaces: [eth0]
ddos:
  connection_tracking:
    enabled: true
    max_src_states: 512
";
        let err = AgentConfig::from_yaml(misplaced).unwrap_err().to_string();
        assert!(err.contains("max_src_states"), "{err}");
    }

    #[test]
    fn dns_yaml_to_domain_configs() {
        let yaml = r"
agent:
  interfaces: [eth0]
dns:
  cache:
    max_entries: 5000
  blocklist:
    action: block
    inject_target: threatintel
    domains:
      - '*.malware.example.com'
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let cache_cfg = config.dns_cache_config();
        assert_eq!(cache_cfg.max_entries, 5000);

        let blocklist_cfg = config.dns_blocklist_config().unwrap();
        assert_eq!(blocklist_cfg.patterns.len(), 1);
    }

    #[test]
    fn nat_yaml_to_domain_rules() {
        let yaml = r"
agent:
  interfaces: [eth0]
nat:
  enabled: true
  dnat_rules:
    - id: dnat-web
      type: dnat
      translated_addr: 192.168.1.10
      translated_port: 8080
  snat_rules:
    - id: snat-out
      type: snat
      translated_addr: 10.0.0.1
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let dnat = config.nat_dnat_rules().unwrap();
        assert_eq!(dnat.len(), 1);
        assert_eq!(dnat[0].id.0, "dnat-web");

        let snat = config.nat_snat_rules().unwrap();
        assert_eq!(snat.len(), 1);
        assert_eq!(snat[0].id.0, "snat-out");
    }

    // ── Interface groups ────────────────────────────────────────────

    #[test]
    fn api_rate_limit_defaults_when_absent() {
        let config = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        let rl = config.agent.api_rate_limit;
        assert_eq!(rl.write_per_second, 1);
        assert_eq!(rl.write_burst, 60);
        assert_eq!(rl.read_per_minute, 200);
        assert_eq!(rl.read_burst, 200);
        assert!(rl.exempt_loopback);
    }

    #[test]
    fn api_rate_limit_parses_overrides() {
        let yaml = "agent:\n  interfaces: [eth0]\n  api_rate_limit:\n    write_per_second: 50\n    write_burst: 500\n    read_per_minute: 1200\n    read_burst: 600\n    exempt_loopback: false\n";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rl = config.agent.api_rate_limit;
        assert_eq!(rl.write_per_second, 50);
        assert_eq!(rl.write_burst, 500);
        assert_eq!(rl.read_per_minute, 1200);
        assert_eq!(rl.read_burst, 600);
        assert!(!rl.exempt_loopback);
        config.validate().unwrap();
    }

    #[test]
    fn api_rate_limit_rejects_zero() {
        let yaml = "agent:\n  interfaces: [eth0]\n  api_rate_limit:\n    write_per_second: 0\n";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(matches!(err, ConfigError::Validation { ref field, .. }
            if field == "agent.api_rate_limit.write_per_second"));
    }

    #[test]
    fn api_rate_limit_rejects_a_read_rate_finer_than_a_millisecond() {
        let yaml = "agent:\n  interfaces: [eth0]\n  api_rate_limit:\n    read_per_minute: 60001\n";
        let err = AgentConfig::from_yaml(yaml).unwrap_err();
        assert!(matches!(err, ConfigError::Validation { ref field, .. }
            if field == "agent.api_rate_limit.read_per_minute"));
    }

    #[test]
    fn a_namespace_is_read_with_its_cidrs() {
        let yaml = r#"
agent:
  interfaces: [eth0]
namespaces:
  prod:
    cidrs: ["10.1.0.0/16", "fd00:1::/64"]
"#;
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let networks = config.namespace_networks().unwrap();
        let prod = &networks["prod"];
        assert_eq!(prod.len(), 2);
        assert!(matches!(prod[0], IpNetwork::V4 { prefix_len: 16, .. }));
        assert!(prod[1].is_v6());
    }

    #[test]
    fn a_namespace_that_cannot_bind_anything_is_refused() {
        for (yaml, field) in [
            (
                "agent:\n  interfaces: [eth0]\nnamespaces:\n  prod:\n    cidrs: []\n",
                "namespaces.prod.cidrs",
            ),
            (
                "agent:\n  interfaces: [eth0]\nnamespaces:\n  prod:\n    cidrs: [\"10.1.0.0/40\"]\n",
                "namespaces.prod.cidrs",
            ),
            (
                "agent:\n  interfaces: [eth0]\nnamespaces:\n  Prod:\n    cidrs: [\"10.1.0.0/16\"]\n",
                "namespaces.Prod",
            ),
        ] {
            let err = AgentConfig::from_yaml(yaml).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation { field: ref f, .. } if f == field),
                "{yaml}: {err:?}"
            );
        }
    }

    #[test]
    fn an_anti_lockout_block_is_read_and_checked_against_the_agent() {
        let yaml = "agent:\n  interfaces: [eth0, eth1]\nfirewall:\n  anti_lockout:\n    interfaces: [eth1]\n    ports: [2222]\n";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.firewall.anti_lockout.enabled);
        assert_eq!(config.firewall.anti_lockout.interfaces, ["eth1"]);
        assert_eq!(config.firewall.anti_lockout.ports, [2222]);

        for (yaml, field) in [
            (
                "agent:\n  interfaces: [eth0]\nfirewall:\n  anti_lockout:\n    interfaces: [eth9]\n",
                "firewall.anti_lockout.interfaces",
            ),
            (
                "agent:\n  interfaces: [eth0]\nfirewall:\n  anti_lockout:\n    ports: [0]\n",
                "firewall.anti_lockout.ports",
            ),
        ] {
            let err = AgentConfig::from_yaml(yaml).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation { field: ref f, .. } if f == field),
                "{yaml}: {err:?}"
            );
        }
    }

    #[test]
    fn interface_groups_empty_by_default() {
        let yaml = r"
agent:
  interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.interface_groups.is_empty());
        assert!(config.interface_group_bitmasks().is_empty());
        assert!(config.interface_membership().is_empty());
    }

    /// A rule read back through the API names the groups its file named, so
    /// the two directions are one another's inverse.
    #[test]
    fn group_mask_words_are_the_words_the_mask_was_parsed_from() {
        let bits: HashMap<String, u32> = [
            ("dmz".to_string(), 1),
            ("lan".to_string(), 2),
            ("wan".to_string(), 4),
        ]
        .into_iter()
        .collect();

        for written in [
            vec![],
            vec!["wan".to_string()],
            vec!["dmz".to_string(), "wan".to_string()],
            vec!["!wan".to_string()],
            vec!["!dmz".to_string(), "!wan".to_string()],
        ] {
            let mask = parse_group_mask(&written, &bits).unwrap();
            assert_eq!(group_mask_words(mask, &bits), written);
            assert_eq!(
                parse_group_mask(&group_mask_words(mask, &bits), &bits),
                Ok(mask)
            );
        }
    }

    /// A bit nothing names is still a narrowing, so it is named by position
    /// rather than dropped: a scope short of one group reads as a wider rule.
    #[test]
    fn group_mask_words_name_a_bit_no_group_holds() {
        let bits: HashMap<String, u32> = [("wan".to_string(), 4)].into_iter().collect();

        assert_eq!(group_mask_words(0b1_0100, &bits), ["wan", "bit-4"]);
    }

    #[test]
    fn interface_groups_bitmask_assignment() {
        let yaml = r"
agent:
  interfaces: [eth0, eth1, eth2]
interface_groups:
  dmz:
    interfaces: [eth2]
  lan:
    interfaces: [eth0, eth1]
  wan:
    interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let bits = config.interface_group_bitmasks();
        // Sorted alphabetically: dmz=0, lan=1, wan=2
        assert_eq!(bits["dmz"], 1);
        assert_eq!(bits["lan"], 2);
        assert_eq!(bits["wan"], 4);
    }

    #[test]
    fn every_monitored_interface_gets_a_scope_bit_after_the_named_groups() {
        let yaml = r"
agent:
  interfaces: [eth0, eth1, eth2]
interface_groups:
  dmz:
    interfaces: [eth2]
  lan:
    interfaces: [eth0, eth1]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let bits = config.interface_scope_bits();
        // dmz and lan hold bits 0 and 1, so the interfaces take 2, 3 and 4.
        assert_eq!(bits["eth0"], 1 << 2);
        assert_eq!(bits["eth1"], 1 << 3);
        assert_eq!(bits["eth2"], 1 << 4);

        let membership = config.kernel_interface_membership();
        let groups = config.interface_group_bitmasks();
        assert_eq!(membership["eth0"], groups["lan"] | 1 << 2);
        assert_eq!(membership["eth2"], groups["dmz"] | 1 << 4);
        // The named-group view is unchanged.
        assert_eq!(config.interface_membership()["eth0"], groups["lan"]);
    }

    #[test]
    fn an_interface_past_the_last_free_bit_gets_no_scope_bit() {
        let interfaces: Vec<String> = (0..33).map(|i| format!("veth{i}")).collect();
        let yaml = format!("agent:\n  interfaces: [{}]\n", interfaces.join(", "));
        let config = AgentConfig::from_yaml(&yaml).unwrap();
        let bits = config.interface_scope_bits();
        assert_eq!(bits.len(), 31);
        assert_eq!(bits["veth30"], 1 << 30);
        assert!(!bits.contains_key("veth31"));
    }

    #[test]
    fn a_rule_scoped_to_an_interface_the_agent_does_not_watch_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: deny-eth9
      priority: 10
      action: deny
      scope: { interface: eth9 }
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let err = config.firewall_rules().unwrap_err().to_string();
        assert!(err.contains("eth9"), "{err}");

        let ok = AgentConfig::from_yaml(&yaml.replace("eth9", "eth0")).unwrap();
        assert_eq!(ok.firewall_rules().unwrap().len(), 1);
    }

    #[test]
    fn interface_membership_computed_correctly() {
        let yaml = r"
agent:
  interfaces: [eth0, eth1, eth2]
interface_groups:
  dmz:
    interfaces: [eth2]
  lan:
    interfaces: [eth0, eth1]
  wan:
    interfaces: [eth0]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let membership = config.interface_membership();
        let bits = config.interface_group_bitmasks();
        // eth0 is in lan + wan
        assert_eq!(membership["eth0"], bits["lan"] | bits["wan"]);
        // eth1 is in lan only
        assert_eq!(membership["eth1"], bits["lan"]);
        // eth2 is in dmz only
        assert_eq!(membership["eth2"], bits["dmz"]);
    }

    #[test]
    fn interface_group_validation_unknown_interface() {
        let yaml = r"
agent:
  interfaces: [eth0]
interface_groups:
  lan:
    interfaces: [eth0, eth1]
";
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn a_qos_pipe_naming_no_declared_group_is_refused_at_load() {
        let yaml = r#"
agent:
  interfaces: [eth0]
interface_groups:
  lan:
    interfaces: [eth0]
qos:
  enabled: true
  pipes:
    - id: pipe-wan
      bandwidth: "100mbps"
      interfaces: [wan]
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("qos.pipes[0].interfaces"), "{err}");
        assert!(err.contains("unknown interface group: 'wan'"), "{err}");
        assert!(AgentConfig::from_yaml(&yaml.replace("[wan]", "[lan]")).is_ok());
    }

    #[test]
    fn a_nat_rule_naming_no_declared_group_is_refused_at_load() {
        let yaml = r#"
agent:
  interfaces: [eth0]
nat:
  enabled: true
  snat_rules:
    - id: snat-out
      type: masquerade
      interfaces: ["!wan"]
"#;
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("nat.snat_rules[0].interfaces"), "{err}");
    }

    #[test]
    fn interface_group_validation_empty_name() {
        let yaml = r#"
agent:
  interfaces: [eth0]
interface_groups:
  "":
    interfaces: [eth0]
"#;
        assert!(AgentConfig::from_yaml(yaml).is_err());
    }

    #[test]
    fn parse_group_mask_empty() {
        let bits = HashMap::new();
        assert_eq!(parse_group_mask(&[], &bits).unwrap(), 0);
    }

    #[test]
    fn parse_group_mask_single_group() {
        let mut bits = HashMap::new();
        bits.insert("lan".to_string(), 1u32);
        bits.insert("wan".to_string(), 2u32);
        let mask = parse_group_mask(&["lan".to_string()], &bits).unwrap();
        assert_eq!(mask, 1);
    }

    #[test]
    fn parse_group_mask_multiple_groups() {
        let mut bits = HashMap::new();
        bits.insert("lan".to_string(), 1u32);
        bits.insert("wan".to_string(), 2u32);
        let mask = parse_group_mask(&["lan".to_string(), "wan".to_string()], &bits).unwrap();
        assert_eq!(mask, 3); // 1 | 2
    }

    #[test]
    fn parse_group_mask_inverted() {
        let mut bits = HashMap::new();
        bits.insert("lan".to_string(), 1u32);
        bits.insert("wan".to_string(), 2u32);
        let mask = parse_group_mask(&["!lan".to_string()], &bits).unwrap();
        assert_eq!(mask, 1 | GROUP_FLAG_INVERT);
    }

    #[test]
    fn parse_group_mask_unknown_group() {
        let bits = HashMap::new();
        assert!(parse_group_mask(&["unknown".to_string()], &bits).is_err());
    }

    #[test]
    fn parse_group_mask_unknown_inverted_group() {
        let bits = HashMap::new();
        assert!(parse_group_mask(&["!unknown".to_string()], &bits).is_err());
    }

    // ── Auto-response policies ─────────────────────────────────────

    #[test]
    fn auto_response_throttle_requires_a_rate() {
        // Without a rate there is no bucket to install, so the policy would
        // match alerts and enforce nothing.
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: throttle-noisy
      min_severity: high
      action: throttle
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("rate_pps"), "unexpected error: {err}");
    }

    #[test]
    fn auto_response_throttle_with_a_rate_is_accepted() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: throttle-noisy
      min_severity: high
      action: throttle
      rate_pps: 500
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auto_response.policies[0].rate_pps, Some(500));
    }

    #[test]
    fn auto_response_block_needs_no_rate() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: block-critical
      min_severity: critical
      action: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auto_response.policies[0].rate_pps, None);
    }

    #[test]
    fn auto_response_rejects_a_component_that_names_no_source() {
        // DLP alerts are process-level, so this policy would match and
        // contain nothing.
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: block-leaks
      min_severity: high
      components: [dlp]
      action: block
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("names no source"), "unexpected error: {err}");
    }

    #[test]
    fn auto_response_accepts_a_component_written_in_any_case() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: block-scanners
      min_severity: high
      components: [IDS, DDoS]
      action: block
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auto_response.policies[0].components.len(), 2);
    }

    #[test]
    fn auto_capture_rejects_a_severity_no_alert_carries() {
        // Startup reads this word with a match whose fallback is "high", so a
        // typo here would quietly widen or narrow what starts a capture.
        let yaml = r"
agent:
  interfaces: [eth0]
auto_capture:
  enabled: true
  min_severity: sever
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("invalid severity"), "unexpected error: {err}");
    }

    #[test]
    fn auto_capture_rejects_a_component_that_names_no_source() {
        // The BPF filter is built from the alert's source address, so a DNS
        // alert names a domain and there is nothing to capture on.
        let yaml = r"
agent:
  interfaces: [eth0]
auto_capture:
  enabled: true
  components: [dns]
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("names no source"), "unexpected error: {err}");
    }

    #[test]
    fn auto_capture_accepts_a_component_written_in_any_case() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_capture:
  enabled: true
  min_severity: critical
  components: [IDS, ThreatIntel]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.auto_capture.components.len(), 2);
    }

    #[test]
    fn auto_response_rejects_an_unnamed_policy() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: '  '
      min_severity: high
      action: block
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("needs a name"), "unexpected error: {err}");
    }

    #[test]
    fn auto_response_rejects_two_policies_sharing_a_name() {
        let yaml = r"
agent:
  interfaces: [eth0]
auto_response:
  enabled: true
  policies:
    - name: contain
      min_severity: critical
      action: block
    - name: contain
      min_severity: high
      action: throttle
      rate_pps: 500
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("already taken"), "unexpected error: {err}");
    }

    // ── Content patterns and payload capture ───────────────────────

    #[test]
    fn a_content_rule_adds_the_ports_it_names_to_the_capture_set() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: [80]
ids:
  enabled: true
  rules:
    - id: ids-shell
      severity: high
      protocol: tcp
      dst_port: 2222
      src_port: 22
      pattern: 'uname -a'
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        // 853 rides along: L7 inspection is on and the DNS engine with it.
        assert_eq!(config.l7_ports(), vec![22, 80, 853, 2222]);
    }

    /// A ruleset written to a file of its own, removed when dropped.
    struct RulesetFile(std::path::PathBuf);

    impl RulesetFile {
        fn new(name: &str, text: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("ebpfsentinel-{}-{name}.rules", std::process::id()));
            std::fs::write(&path, text).unwrap();
            Self(path)
        }

        fn path(&self) -> String {
            self.0.display().to_string()
        }
    }

    impl Drop for RulesetFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    const SMTP_EXPN: &str = r#"alert tcp $EXTERNAL_NET any -> $SMTP_SERVERS 25 (msg:"GPL SMTP expn root"; flow:to_server,established; content:"expn"; nocase; content:"root"; distance:1; nocase; classtype:attempted-recon; sid:2100660; rev:9;)"#;
    const LUA: &str = r#"alert tcp any any -> any 80 (msg:"needs a script"; lua:check.lua; content:"abc"; sid:9000001; rev:1;)"#;

    fn suricata_yaml(paths: &[String], share: &str) -> String {
        let list: Vec<String> = paths.iter().map(|p| format!("      - {p}")).collect();
        format!(
            "agent:\n  interfaces: [eth0]\nids:\n  suricata:\n    rulesets:\n{}\n    max_refused_share: {share}\n    vars:\n      addresses:\n        HOME_NET: 10.0.0.0/8\n",
            list.join("\n")
        )
    }

    #[test]
    fn a_suricata_ruleset_loads_its_rules_and_its_report() {
        let file = RulesetFile::new("load", &format!("{SMTP_EXPN}\n{LUA}\n"));
        let config = AgentConfig::from_yaml(&suricata_yaml(&[file.path()], "0.5")).unwrap();
        let rules = config.ids_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id.0, "suricata-2100660");
        let reports = config.ids_suricata_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].source, file.path());
        assert_eq!(reports[0].report.compiled, 1);
        assert_eq!(reports[0].report.refused[0].keyword, "lua");
        // The content rule is decided on the payload, so its port is captured.
        assert!(config.l7_ports().contains(&25));
    }

    #[test]
    fn a_ruleset_refusing_more_than_the_share_fails_the_load() {
        let file = RulesetFile::new("share", &format!("{SMTP_EXPN}\n{LUA}\n"));
        let err = AgentConfig::from_yaml(&suricata_yaml(&[file.path()], "0.4")).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("ids.suricata.max_refused_share"),
            "{message}"
        );
        assert!(message.contains("refuses 1 of 2 rules"), "{message}");
        assert!(message.contains("lua 1"), "{message}");
    }

    #[test]
    fn a_ruleset_that_cannot_be_read_fails_the_load() {
        let missing = std::env::temp_dir()
            .join("ebpfsentinel-no-such-ruleset.rules")
            .display()
            .to_string();
        let err = AgentConfig::from_yaml(&suricata_yaml(&[missing], "0.5")).unwrap_err();
        assert!(
            err.to_string().contains("ids.suricata.rulesets[0]"),
            "{err}"
        );
    }

    #[test]
    fn the_refused_share_is_a_fraction() {
        let file = RulesetFile::new("fraction", SMTP_EXPN);
        let err = AgentConfig::from_yaml(&suricata_yaml(&[file.path()], "1.5")).unwrap_err();
        assert!(err.to_string().contains("not between 0 and 1"), "{err}");
    }

    #[test]
    fn a_sid_in_two_rulesets_loads_once() {
        let first = RulesetFile::new("first", SMTP_EXPN);
        let second = RulesetFile::new("second", SMTP_EXPN);
        let config =
            AgentConfig::from_yaml(&suricata_yaml(&[first.path(), second.path()], "1")).unwrap();
        assert_eq!(config.ids_rules().unwrap().len(), 1);
        let reports = config.ids_suricata_reports();
        assert_eq!(reports[1].report.refused[0].keyword, "sid");
    }

    #[test]
    fn no_suricata_block_imports_nothing() {
        let config = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        assert!(config.ids_suricata_reports().is_empty());
        assert!(config.ids_rules().unwrap().is_empty());
    }

    fn added_rule(id: &str, imported: bool) -> IdsRule {
        IdsRule {
            id: domain::common::entity::RuleId(id.to_string()),
            description: id.to_string(),
            severity: domain::common::entity::Severity::High,
            mode: DomainMode::Alert,
            protocol: domain::common::entity::Protocol::Tcp,
            dst_port: Some(4444),
            src_port: None,
            pattern: String::new(),
            enabled: true,
            threshold: None,
            domain_pattern: None,
            domain_match_mode: None,
            country_thresholds: None,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            kill_process: false,
            imported: imported.then(Box::default),
        }
    }

    #[test]
    fn added_imported_rules_reach_the_rule_list() {
        let mut config = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        config
            .add_imported_rules(vec![added_rule("sigma-a", true)])
            .unwrap();
        let rules = config.ids_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id.0, "sigma-a");
    }

    #[test]
    fn a_rule_added_without_its_imported_half_is_refused_and_nothing_is_added() {
        let mut config = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        let err = config
            .add_imported_rules(vec![added_rule("a", true), added_rule("b", false)])
            .unwrap_err();
        assert!(err.to_string().contains("b is added as imported"));
        assert!(config.ids_rules().unwrap().is_empty());
    }

    #[test]
    fn l7_inspection_captures_the_dot_port_for_the_dns_engine() {
        // A TLS session to 853 is the whole of the DoT detection, so the
        // classifier has to ship that payload or the method never fires.
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: [443]
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.l7_ports(), vec![443, 853]);
    }

    #[test]
    fn a_disabled_dns_engine_asks_for_no_dot_capture() {
        let yaml = r"
agent:
  interfaces: [eth0]
l7:
  enabled: true
  ports: [443]
dns:
  enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.l7_ports(), vec![443]);
    }

    #[test]
    fn an_ips_content_rule_adds_its_port_to_the_capture_set() {
        let yaml = r"
agent:
  interfaces: [eth0]
ips:
  enabled: true
  rules:
    - id: ips-shell
      severity: high
      protocol: tcp
      dst_port: 8080
      pattern: '/etc/passwd'
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.l7_ports(), vec![8080]);
    }

    #[test]
    fn a_disabled_content_rule_asks_for_no_capture() {
        let yaml = r"
agent:
  interfaces: [eth0]
ids:
  enabled: true
  rules:
    - id: ids-shell
      severity: high
      protocol: tcp
      dst_port: 2222
      pattern: 'uname -a'
      enabled: false
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.l7_ports().is_empty());
    }

    #[test]
    fn a_rule_without_a_pattern_asks_for_no_capture() {
        let yaml = r"
agent:
  interfaces: [eth0]
ids:
  enabled: true
  rules:
    - id: ids-port
      severity: high
      protocol: tcp
      dst_port: 2222
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert!(config.l7_ports().is_empty());
    }

    #[test]
    fn a_content_rule_on_udp_is_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
ids:
  enabled: true
  rules:
    - id: ids-udp
      severity: high
      protocol: udp
      dst_port: 53
      pattern: 'example'
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(
            err.contains("only TCP traffic provides"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn an_ips_content_rule_without_a_port_is_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
ips:
  enabled: true
  rules:
    - id: ips-noport
      severity: high
      protocol: tcp
      pattern: 'example'
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("dst_port"), "unexpected error: {err}");
    }

    #[test]
    fn a_content_rule_accepts_a_raw_byte_pattern() {
        let yaml = r"
agent:
  interfaces: [eth0]
ids:
  enabled: true
  rules:
    - id: ids-bytes
      severity: high
      protocol: tcp
      dst_port: 445
      pattern: '(?-u)\xffSMB'
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        assert_eq!(config.l7_ports(), vec![445]);
    }

    #[test]
    fn a_broken_content_pattern_is_rejected() {
        let yaml = r"
agent:
  interfaces: [eth0]
ids:
  enabled: true
  rules:
    - id: ids-broken
      severity: high
      protocol: tcp
      dst_port: 445
      pattern: '(unclosed'
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("pattern"), "unexpected error: {err}");
    }

    fn ips_kill_document(ips_mode: &str, rule_mode: &str, kill_enabled: bool) -> String {
        format!(
            "agent:\n  interfaces: [eth0]\nresponse:\n  kill_process:\n    enabled: {kill_enabled}\n\
             ips:\n  mode: {ips_mode}\n  rules:\n    - id: ips-c2\n      severity: critical\n\
             {rule_mode}      protocol: tcp\n      dst_port: 4444\n      kill_process: true\n"
        )
    }

    #[test]
    fn a_blocking_rule_may_ask_for_the_process_where_process_kill_is_enabled() {
        let config = AgentConfig::from_yaml(&ips_kill_document("block", "", true)).unwrap();
        assert!(config.ips.rules[0].kill_process);
        let inherited =
            AgentConfig::from_yaml(&ips_kill_document("alert", "      mode: block\n", true));
        assert!(inherited.is_ok(), "{inherited:?}");
    }

    #[test]
    fn a_rule_asking_for_the_process_without_blocking_or_without_the_kill_is_refused() {
        for (document, needle) in [
            (ips_kill_document("alert", "", true), "block"),
            (
                ips_kill_document("block", "      mode: alert\n", true),
                "block",
            ),
            (
                ips_kill_document("block", "", false),
                "response.kill_process is not enabled",
            ),
        ] {
            let err = AgentConfig::from_yaml(&document).unwrap_err().to_string();
            assert!(err.contains("kill_process"), "unexpected error: {err}");
            assert!(err.contains(needle), "unexpected error: {err}");
        }
    }

    #[test]
    fn the_process_detections_stop_a_process_only_where_process_kill_is_enabled() {
        let document = |enabled: bool| {
            format!(
                "agent:\n  interfaces: [eth0]\nresponse:\n  kill_process:\n    enabled: {enabled}\n\
                 process_table:\n  detections:\n    kill_process: true\n"
            )
        };
        assert!(AgentConfig::from_yaml(&document(true)).is_ok());
        let err = AgentConfig::from_yaml(&document(false))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("process_table.detections.kill_process"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_mass_encryption_run_is_stopped_only_in_force_with_process_kill_and_the_table() {
        let document = |mode: &str, kill: bool, table: bool| {
            format!(
                "agent:\n  interfaces: [eth0]\nresponse:\n  kill_process:\n    enabled: {kill}\n\
                 process_table:\n  enabled: {table}\n\
                 file_watch:\n  enabled: true\n  filesystems: [/srv]\n  mass_encryption:\n    mode: {mode}\n    stop: true\n"
            )
        };
        assert!(AgentConfig::from_yaml(&document("enforce", true, true)).is_ok());
        for (doc, needle) in [
            (document("shadow", true, true), "mode is not enforce"),
            (document("enforce", false, true), "response.kill_process"),
            (document("enforce", true, false), "process_table.enabled"),
        ] {
            let err = AgentConfig::from_yaml(&doc).unwrap_err().to_string();
            assert!(
                err.contains("file_watch.mass_encryption.stop"),
                "unexpected error: {err}"
            );
            assert!(err.contains(needle), "unexpected error: {err}");
        }
    }

    #[test]
    fn a_host_rule_stops_a_process_only_where_process_kill_is_enabled() {
        let document = |enabled: bool| {
            format!(
                "agent:\n  interfaces: [eth0]\nresponse:\n  kill_process:\n    enabled: {enabled}\n\
                 host_rules:\n  rules:\n    - id: tmp-exec\n      then: [alert, kill_process]\n\
                 \x20     when:\n        process.starts:\n          exe_matches: '/tmp/*'\n"
            )
        };
        assert!(AgentConfig::from_yaml(&document(true)).is_ok());
        let err = AgentConfig::from_yaml(&document(false))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host rule `tmp-exec`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn host_rules_need_the_process_table() {
        let document = "agent:\n  interfaces: [eth0]\nprocess_table:\n  enabled: false\n\
                        host_rules:\n  rules:\n    - id: any-start\n      when:\n        process.starts: {}\n";
        let err = AgentConfig::from_yaml(document).unwrap_err().to_string();
        assert!(
            err.contains("process_table.enabled"),
            "unexpected error: {err}"
        );
        assert!(
            AgentConfig::from_yaml(
                "agent:\n  interfaces: [eth0]\nprocess_table:\n  enabled: false\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn the_dns_clients_block_expands_into_workload_rules_once_enabled() {
        let off = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        assert!(off.dns_clients_rules().unwrap().is_empty());

        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: allow-web
      priority: 10
      action: allow
      dst_port: 443
  dns_clients:
    enabled: true
    resolvers: [127.0.0.53, 10.96.0.10/32]
    clients:
      - exe: /usr/lib/systemd/systemd-resolved
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let rules = config.firewall_rules().unwrap();
        assert_eq!(rules[0].id.0, "allow-web");
        let generated: Vec<&str> = rules[1..].iter().map(|r| r.id.0.as_str()).collect();
        assert!(generated.contains(&"dns-clients-resolver-1-53"));
        assert!(generated.contains(&"dns-clients-client-0-853"));
        assert!(generated.contains(&"dns-clients-agent-53"));
        assert_eq!(generated.last(), Some(&"dns-clients-rest-853"));
        assert!(rules[1..].iter().all(|r| {
            r.workload
                .as_ref()
                .is_some_and(|w| w.mode == domain::firewall::workload::WorkloadMode::Observe)
        }));
        // The kernel holds it as a policy of its own.
        assert!(domain::firewall::workload::WorkloadPolicy::from_rules(&rules).is_ok());
    }

    #[test]
    fn a_dns_clients_block_that_cannot_be_applied_refuses_the_document() {
        for (body, needle) in [
            ("enabled: true", "firewall.dns_clients"),
            ("enabled: true\n    resolvers: [nope]", "resolvers[0]"),
            (
                "enabled: true\n    mode: block\n    resolvers: [127.0.0.53]",
                "mode",
            ),
            (
                "enabled: true\n    priority: 0\n    resolvers: [127.0.0.53]",
                "priority",
            ),
            (
                "enabled: true\n    clients:\n      - exe: relative/path",
                "clients[0]",
            ),
            (
                "enabled: true\n    clients:\n      - exe: /usr/bin/dig\n        mode: enforce",
                "clients[0]",
            ),
            ("enabled: true\n    resolver: [127.0.0.53]", "resolver"),
        ] {
            let document =
                format!("agent:\n  interfaces: [eth0]\nfirewall:\n  dns_clients:\n    {body}\n");
            let err = AgentConfig::from_yaml(&document).unwrap_err().to_string();
            assert!(err.contains(needle), "{body}: unexpected error: {err}");
        }
    }

    #[test]
    fn an_operator_rule_may_not_take_an_id_the_dns_clients_block_writes() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: dns-clients-rest-53
      priority: 10
      action: allow
      dst_port: 53
  dns_clients:
    enabled: true
    resolvers: [127.0.0.53]
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(
            err.contains("firewall.rules[0].id"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn the_network_executables_list_is_off_until_enabled_and_observes_once_on() {
        let off = AgentConfig::from_yaml("agent:\n  interfaces: [eth0]\n").unwrap();
        assert!(off.network_executables().unwrap().is_none());

        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  network_executables:
    enabled: true
    executables: [/usr/sbin/sshd, /usr/bin/curl]
";
        let list = AgentConfig::from_yaml(yaml)
            .unwrap()
            .network_executables()
            .unwrap()
            .unwrap();
        assert_eq!(list.mode, domain::firewall::workload::WorkloadMode::Observe);
        assert_eq!(list.executables.len(), 2);
    }

    #[test]
    fn a_network_executables_list_that_cannot_be_applied_refuses_the_document() {
        for (body, needle) in [
            ("enabled: true\n    executables: []", "empty"),
            ("enabled: true\n    executables: [bin/curl]", "absolute"),
            (
                "enabled: true\n    mode: block\n    executables: [/bin/curl]",
                "observe, enforce",
            ),
            (
                "enabled: true\n    executable: [/bin/curl]",
                "unknown field",
            ),
        ] {
            let yaml = format!(
                "agent:\n  interfaces: [eth0]\nfirewall:\n  network_executables:\n    {body}\n"
            );
            let err = AgentConfig::from_yaml(&yaml).unwrap_err().to_string();
            assert!(err.contains(needle), "{body}: {err}");
        }
    }

    #[test]
    fn a_rule_naming_a_destination_by_name_is_read_with_its_resolvers() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [10.96.0.10, fd00::a]
    grace_secs: 45
  rules:
    - id: fw-api
      priority: 10
      action: allow
      protocol: tcp
      dst_port: 443
      workload:
        container: payments
        fqdn: [api.example.com, '*.storage.example.net']
";
        let config = AgentConfig::from_yaml(yaml).unwrap();
        let dns = config.workload_dns().unwrap();
        assert_eq!(dns.resolvers.len(), 2);
        assert_eq!(dns.grace_secs, 45);
        let rules = config.firewall_rules().unwrap();
        let workload = rules[0].workload.as_ref().unwrap();
        assert_eq!(workload.fqdn.len(), 2);
        assert_eq!(workload.fqdn[1].to_string(), "*.storage.example.net");
    }

    #[test]
    fn a_rule_naming_a_destination_by_name_with_no_resolver_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-api
      priority: 10
      action: allow
      workload:
        container: payments
        fqdn: [api.example.com]
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(
            err.contains("workload_dns.resolvers"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_wildcard_that_cannot_be_enforced_precisely_is_refused_with_its_reason() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [10.96.0.10]
  rules:
    - id: fw-api
      priority: 10
      action: allow
      workload:
        container: payments
        fqdn: ['api.*.example.com']
";
        let err = AgentConfig::from_yaml(yaml).unwrap_err().to_string();
        assert!(err.contains("workload.fqdn[0]"), "unexpected error: {err}");
    }

    #[test]
    fn a_grace_past_the_ceiling_and_a_resolver_that_is_no_address_are_refused() {
        let grace = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [10.96.0.10]
    grace_secs: 301
";
        assert!(AgentConfig::from_yaml(grace).is_err());
        let resolver = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [kube-dns]
";
        let err = AgentConfig::from_yaml(resolver).unwrap_err().to_string();
        assert!(err.contains("resolvers[0]"), "unexpected error: {err}");
    }

    #[test]
    fn a_rule_naming_a_destination_by_name_and_by_address_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [10.96.0.10]
  rules:
    - id: fw-api
      priority: 10
      action: allow
      dst_ip: 10.0.0.0/8
      workload:
        container: payments
        fqdn: [api.example.com]
";
        assert!(
            AgentConfig::from_yaml(yaml)
                .and_then(|config| config.firewall_rules())
                .is_err()
        );
    }

    #[test]
    fn a_rule_names_the_parent_or_the_ancestor_its_tasks_were_started_under() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-nginx-children
      priority: 10
      action: deny
      workload:
        ancestor: /usr/sbin/nginx
    - id: fw-shell-curl
      priority: 20
      action: deny
      workload:
        exe: /usr/bin/curl
        parent: /usr/bin/bash
";
        let rules = AgentConfig::from_yaml(yaml)
            .and_then(|config| config.firewall_rules())
            .unwrap();
        let first = &rules[0].workload.as_ref().unwrap().selector;
        assert_eq!(first.ancestor.as_deref(), Some("/usr/sbin/nginx"));
        assert!(first.lineage_only());
        let second = &rules[1].workload.as_ref().unwrap().selector;
        assert_eq!(second.parent.as_deref(), Some("/usr/bin/bash"));
        assert_eq!(second.exe.as_deref(), Some("/usr/bin/curl"));
    }

    #[test]
    fn a_selector_naming_both_a_parent_and_an_ancestor_is_refused() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  rules:
    - id: fw-both
      priority: 10
      action: deny
      workload:
        parent: /usr/bin/bash
        ancestor: /usr/sbin/nginx
";
        assert!(
            AgentConfig::from_yaml(yaml)
                .and_then(|config| config.firewall_rules())
                .is_err()
        );
    }

    #[test]
    fn a_rule_naming_a_destination_by_name_names_no_lineage() {
        let yaml = r"
agent:
  interfaces: [eth0]
firewall:
  workload_dns:
    resolvers: [10.96.0.10]
  rules:
    - id: fw-api
      priority: 10
      action: allow
      workload:
        container: payments
        ancestor: /usr/sbin/nginx
        fqdn: [api.example.com]
";
        let err = AgentConfig::from_yaml(yaml)
            .and_then(|config| config.firewall_rules())
            .unwrap_err()
            .to_string();
        assert!(err.contains("ancestor"), "unexpected error: {err}");
    }
}
