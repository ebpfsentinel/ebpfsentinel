//! IDS domain configuration structs and conversion logic.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use domain::common::entity::RuleId;
use domain::firewall::workload::{KubernetesMatchers, LineageMatchers, WorkloadSelector};
use domain::ids::dataset::SetKind;
use domain::ids::entity::{IdsRule, SamplingMode, ThresholdConfig, ThresholdType, TrackBy};
use domain::ids::reputation::Reputation;
use domain::ids::suricata::{ImportedRulesets, SuricataVars, compile_rulesets};
use domain::netpol::LabelSelector;
use serde::{Deserialize, Serialize};

use super::common::{
    ConfigError, default_mode, default_true, parse_domain_mode, parse_protocol, parse_severity,
    validate_bytes_regex, validate_regex,
};

/// Maximum number of country codes in sampling config (ISO 3166-1 has ~249).
const MAX_COUNTRY_CODES: usize = 250;

// ── Sampling config ───────────────────────────────────────────────

/// Event sampling configuration for IDS/IPS.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SamplingConfig {
    /// Sampling mode: "none", "random", "hash", "`country_based`".
    #[serde(default = "default_sampling_mode")]
    pub mode: String,

    /// Sampling rate (0.0-1.0). Required for "random" and "hash" modes.
    pub rate: Option<f64>,

    /// High-risk countries for `country_based` mode (ISO 3166-1 alpha-2).
    #[serde(default)]
    pub high_risk_countries: Option<Vec<String>>,

    /// Sampling rate for high-risk countries (0.0-1.0). Default 1.0.
    pub high_risk_rate: Option<f64>,

    /// Default sampling rate for non-high-risk traffic (0.0-1.0). Default 0.1.
    pub default_rate: Option<f64>,
}

fn default_sampling_mode() -> String {
    "none".to_string()
}

impl SamplingConfig {
    pub(super) fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        match self.mode.as_str() {
            "none" => Ok(()),
            "random" | "hash" => {
                let rate = self.rate.ok_or_else(|| ConfigError::Validation {
                    field: format!("{prefix}.sampling.rate"),
                    message: "rate is required for random/hash sampling".to_string(),
                })?;
                if !(0.0..=1.0).contains(&rate) {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.sampling.rate"),
                        message: "rate must be between 0.0 and 1.0".to_string(),
                    });
                }
                Ok(())
            }
            "country_based" => {
                let hr = self.high_risk_rate.unwrap_or(1.0);
                let dr = self.default_rate.unwrap_or(0.1);
                if !(0.0..=1.0).contains(&hr) || !(0.0..=1.0).contains(&dr) {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.sampling"),
                        message: "rates must be between 0.0 and 1.0".to_string(),
                    });
                }
                if let Some(ref countries) = self.high_risk_countries
                    && countries.len() > MAX_COUNTRY_CODES
                {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.sampling.high_risk_countries"),
                        message: format!(
                            "too many country codes: {} (max {MAX_COUNTRY_CODES})",
                            countries.len()
                        ),
                    });
                }
                Ok(())
            }
            _ => Err(ConfigError::InvalidValue {
                field: format!("{prefix}.sampling.mode"),
                value: self.mode.clone(),
                expected: "none, random, hash, country_based".to_string(),
            }),
        }
    }

    /// Convert to the domain `SamplingMode` enum.
    pub fn to_domain_sampling(&self) -> Result<SamplingMode, ConfigError> {
        match self.mode.as_str() {
            "none" => Ok(SamplingMode::None),
            "random" => Ok(SamplingMode::Random {
                rate: self.rate.unwrap_or(0.0),
            }),
            "hash" => Ok(SamplingMode::Hash {
                rate: self.rate.unwrap_or(0.0),
            }),
            "country_based" => Ok(SamplingMode::CountryBased {
                high_risk_countries: self.high_risk_countries.clone().unwrap_or_default(),
                high_risk_rate: self.high_risk_rate.unwrap_or(1.0),
                default_rate: self.default_rate.unwrap_or(0.1),
            }),
            _ => Err(ConfigError::InvalidValue {
                field: "sampling.mode".to_string(),
                value: self.mode.clone(),
                expected: "none, random, hash, country_based".to_string(),
            }),
        }
    }
}

// ── Threshold config ──────────────────────────────────────────────

/// Per-rule threshold/rate detection configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThresholdRuleConfig {
    /// Threshold type: "limit", "threshold", "both".
    #[serde(rename = "type")]
    pub threshold_type: String,

    /// Number of occurrences for the threshold logic.
    pub count: u32,

    /// Time window in seconds for counting occurrences.
    pub window_secs: u64,

    /// IP to track: `src_ip`, `dst_ip`, `both` (default: `src_ip`).
    #[serde(default = "default_track_by")]
    pub track_by: String,
}

fn default_track_by() -> String {
    "src_ip".to_string()
}

impl ThresholdRuleConfig {
    pub(super) fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        match self.threshold_type.as_str() {
            "limit" | "threshold" | "both" => {}
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: format!("{prefix}.threshold.type"),
                    value: self.threshold_type.clone(),
                    expected: "limit, threshold, both".to_string(),
                });
            }
        }

        if self.count == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.threshold.count"),
                message: "count must be > 0".to_string(),
            });
        }

        if self.window_secs == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.threshold.window_secs"),
                message: "window_secs must be > 0".to_string(),
            });
        }

        match self.track_by.as_str() {
            "src_ip" | "dst_ip" | "both" => {}
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: format!("{prefix}.threshold.track_by"),
                    value: self.track_by.clone(),
                    expected: "src_ip, dst_ip, both".to_string(),
                });
            }
        }

        Ok(())
    }

    /// Convert to the domain `ThresholdConfig`.
    pub fn to_domain_threshold(&self) -> Result<ThresholdConfig, ConfigError> {
        let threshold_type = match self.threshold_type.as_str() {
            "limit" => ThresholdType::Limit,
            "threshold" => ThresholdType::Threshold,
            "both" => ThresholdType::Both,
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: "threshold.type".to_string(),
                    value: self.threshold_type.clone(),
                    expected: "limit, threshold, both".to_string(),
                });
            }
        };

        let track_by = match self.track_by.as_str() {
            "src_ip" => TrackBy::SrcIp,
            "dst_ip" => TrackBy::DstIp,
            "both" => TrackBy::Both,
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: "threshold.track_by".to_string(),
                    value: self.track_by.clone(),
                    expected: "src_ip, dst_ip, both".to_string(),
                });
            }
        };

        Ok(ThresholdConfig {
            threshold_type,
            count: self.count,
            window_secs: self.window_secs,
            track_by,
        })
    }
}

// ── IDS config ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default = "default_mode")]
    pub mode: String,

    #[serde(default)]
    pub sampling: Option<SamplingConfig>,

    /// Also attach the IDS classifier on the egress hook. The IDS normally
    /// inspects ingress only. The egress hook is where `bpf_skb_cgroup_id`
    /// can recover the originating socket's cgroup, so the agent already
    /// attaches egress when the container resolver is enabled (for
    /// attribution). This flag forces the egress attach independently of the
    /// resolver. Either way, an egress-attached IDS also enforces verdicts on
    /// outbound traffic.
    #[serde(default)]
    pub inspect_egress: bool,

    #[serde(default)]
    pub rules: Vec<IdsRuleConfig>,

    /// Suricata rulesets compiled into detection rules at load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suricata: Option<SuricataImportConfig>,

    /// What the rulesets compiled to, read when the configuration is loaded
    /// so that every reader of this configuration sees the same rules.
    #[serde(skip)]
    pub imported: Arc<ImportedRulesets>,
}

impl Default for IdsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "alert".to_string(),
            sampling: None,
            inspect_egress: false,
            rules: Vec::new(),
            suricata: None,
            imported: Arc::default(),
        }
    }
}

// ── Suricata import ───────────────────────────────────────────────

/// The largest ruleset file read, in bytes. The whole ET Open corpus in one
/// file is about 40 MB.
const MAX_RULESET_BYTES: u64 = 128 * 1024 * 1024;

/// The largest number of ruleset files one import names.
const MAX_RULESETS: usize = 256;

/// The largest set file read, in bytes.
const MAX_SET_BYTES: u64 = 256 * 1024 * 1024;

/// The largest number of sets one import names.
const MAX_SETS: usize = 1024;

fn default_max_refused_share() -> f64 {
    0.5
}

/// Suricata rulesets to compile into detection rules.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuricataImportConfig {
    /// Ruleset files, read in this order. A sid is one rule across all of
    /// them.
    #[serde(default)]
    pub rulesets: Vec<String>,

    /// Address and port variables laid over the stock `suricata.yaml` ones.
    #[serde(default)]
    pub vars: SuricataVarsConfig,

    /// The share of a ruleset's enabled rules that may be refused before the
    /// import fails, from 0 to 1. Above it the configuration is rejected and
    /// the one already running stays in place.
    #[serde(default = "default_max_refused_share")]
    pub max_refused_share: f64,

    /// The sets `dataset` and `datarep` rules look values up in, by name:
    /// the only set files the agent reads. A rule naming a set whose file
    /// cannot be read is refused.
    #[serde(default)]
    pub datasets: BTreeMap<String, DatasetConfig>,

    /// The reputation lists `iprep` rules read. Without them, or when one
    /// cannot be read, an `iprep` rule is refused.
    #[serde(default)]
    pub reputation: Option<ReputationConfig>,
}

/// Suricata's `reputation-categories-file` and `reputation-files`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReputationConfig {
    /// `id,short name,description` per line.
    pub categories: String,
    /// `address[/prefix],category id,score` per line, the score from 0 to
    /// 127.
    pub lists: Vec<String>,
}

/// A set, as Suricata's `datasets` section names one.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DatasetConfig {
    /// `string`, `md5` or `sha256`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The file of values, one per line: base64 for a string, hex for a
    /// digest, each optionally followed by `,` and its reputation.
    pub path: String,
}

/// Variable overrides, by name without the `$`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuricataVarsConfig {
    #[serde(default)]
    pub addresses: BTreeMap<String, String>,
    #[serde(default)]
    pub ports: BTreeMap<String, String>,
}

impl SuricataImportConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if !(0.0..=1.0).contains(&self.max_refused_share) {
            return Err(ConfigError::Validation {
                field: "ids.suricata.max_refused_share".to_string(),
                message: format!("{} is not between 0 and 1", self.max_refused_share),
            });
        }
        if self.rulesets.len() > MAX_RULESETS {
            return Err(ConfigError::Validation {
                field: "ids.suricata.rulesets".to_string(),
                message: format!(
                    "count {} exceeds maximum {MAX_RULESETS}",
                    self.rulesets.len()
                ),
            });
        }
        for (idx, path) in self.rulesets.iter().enumerate() {
            if path.trim().is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("ids.suricata.rulesets[{idx}]"),
                    message: "is empty".to_string(),
                });
            }
        }
        if self.datasets.len() > MAX_SETS {
            return Err(ConfigError::Validation {
                field: "ids.suricata.datasets".to_string(),
                message: format!("count {} exceeds maximum {MAX_SETS}", self.datasets.len()),
            });
        }
        for (name, set) in &self.datasets {
            let field = format!("ids.suricata.datasets.{name}");
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(ConfigError::Validation {
                    field,
                    message: "is not a set name".to_string(),
                });
            }
            if SetKind::from_name(&set.kind).is_none() {
                return Err(ConfigError::Validation {
                    field: format!("{field}.type"),
                    message: format!("'{}' is not string, md5 or sha256", set.kind),
                });
            }
            if set.path.trim().is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("{field}.path"),
                    message: "is empty".to_string(),
                });
            }
        }
        if let Some(reputation) = &self.reputation {
            if reputation.lists.len() > MAX_SETS {
                return Err(ConfigError::Validation {
                    field: "ids.suricata.reputation.lists".to_string(),
                    message: format!(
                        "count {} exceeds maximum {MAX_SETS}",
                        reputation.lists.len()
                    ),
                });
            }
            for (field, path) in std::iter::once(("categories".to_string(), &reputation.categories))
                .chain(
                    reputation
                        .lists
                        .iter()
                        .enumerate()
                        .map(|(idx, path)| (format!("lists[{idx}]"), path)),
                )
            {
                if path.trim().is_empty() {
                    return Err(ConfigError::Validation {
                        field: format!("ids.suricata.reputation.{field}"),
                        message: "is empty".to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Read and compile every ruleset. A file that cannot be read, or a
    /// ruleset refusing more than the allowed share, fails the import.
    pub(super) fn import(&self) -> Result<ImportedRulesets, ConfigError> {
        let mut texts = Vec::with_capacity(self.rulesets.len());
        for (idx, path) in self.rulesets.iter().enumerate() {
            texts.push(read_ruleset(idx, Path::new(path))?);
        }
        let mut vars = SuricataVars::with_overrides(&self.vars.addresses, &self.vars.ports);
        if let Some(reputation) = &self.reputation {
            let categories = read_set(Path::new(&reputation.categories));
            let lists: Vec<_> = reputation
                .lists
                .iter()
                .map(|path| (path.as_str(), read_set(Path::new(path))))
                .collect();
            let (loaded, warnings) = Reputation::load(
                (
                    reputation.categories.as_str(),
                    categories.as_deref().map_err(Clone::clone),
                ),
                &lists
                    .iter()
                    .map(|(path, text)| (*path, text.as_deref().map_err(Clone::clone)))
                    .collect::<Vec<_>>(),
            );
            for warning in warnings {
                tracing::warn!("reputation {warning}");
            }
            vars.reputation = loaded;
        }
        for (name, set) in &self.datasets {
            let Some(kind) = SetKind::from_name(&set.kind) else {
                continue;
            };
            let text = read_set(Path::new(&set.path));
            for warning in
                vars.datasets
                    .configure(name, kind, text.as_deref().map_err(Clone::clone))
            {
                tracing::warn!(set = %name, path = %set.path, "dataset file {warning}");
            }
        }
        let imported = compile_rulesets(
            self.rulesets
                .iter()
                .cloned()
                .zip(texts.iter().map(String::as_str)),
            &vars,
        );
        if let Some(over) = imported.over_share(self.max_refused_share) {
            let report = &over.report;
            let worst = report
                .refusals_by_keyword()
                .into_iter()
                .take(3)
                .map(|(keyword, count)| format!("{keyword} {count}"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ConfigError::Validation {
                field: "ids.suricata.max_refused_share".to_string(),
                message: format!(
                    "{} refuses {} of {} rules ({:.1}%, above {:.1}%); most refused keywords: {worst}",
                    over.source,
                    report.refused.len(),
                    report.total,
                    report.refused_share() * 100.0,
                    self.max_refused_share * 100.0,
                ),
            });
        }
        Ok(imported)
    }
}

fn read_ruleset(idx: usize, path: &Path) -> Result<String, ConfigError> {
    let field = format!("ids.suricata.rulesets[{idx}]");
    let unreadable = |e: std::io::Error| ConfigError::Validation {
        field: field.clone(),
        message: format!("{} cannot be read: {e}", path.display()),
    };
    let size = std::fs::metadata(path).map_err(unreadable)?.len();
    if size > MAX_RULESET_BYTES {
        return Err(ConfigError::Validation {
            field,
            message: format!(
                "{} is {size} bytes, above the {MAX_RULESET_BYTES} a ruleset may be",
                path.display()
            ),
        });
    }
    let bytes = std::fs::read(path).map_err(unreadable)?;
    // A ruleset is text, but a stray byte in a comment should not cost the
    // whole file, so it is read lossily and the rule holding it is refused.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A set or reputation file's text, or why it cannot be read.
fn read_set(path: &Path) -> Result<String, String> {
    let unreadable = |e: std::io::Error| format!("{} cannot be read: {e}", path.display());
    let size = std::fs::metadata(path).map_err(unreadable)?.len();
    if size > MAX_SET_BYTES {
        return Err(format!(
            "{} is {size} bytes, above the {MAX_SET_BYTES} a set or list file may be",
            path.display()
        ));
    }
    std::fs::read_to_string(path).map_err(unreadable)
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdsRuleConfig {
    pub id: String,

    #[serde(default)]
    pub description: Option<String>,

    pub severity: String,

    /// Per-rule mode override. If absent, inherits from the global IDS mode.
    #[serde(default)]
    pub mode: Option<String>,

    #[serde(default = "default_protocol_any")]
    pub protocol: String,

    pub dst_port: Option<u16>,

    /// Optional source-port match - fires on a reply leg (source port equal
    /// to this value). Used for ingress detection of server responses.
    #[serde(default)]
    pub src_port: Option<u16>,

    /// Payload regex pattern for deeper inspection.
    #[serde(default)]
    pub pattern: Option<String>,

    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default)]
    pub threshold: Option<ThresholdRuleConfig>,

    /// Optional domain pattern for userspace domain-aware matching.
    #[serde(default)]
    pub domain_pattern: Option<String>,

    /// How to interpret `domain_pattern`: "exact", "wildcard", or "regex".
    #[serde(default)]
    pub domain_match_mode: Option<String>,

    /// Per-country threshold overrides (ISO 3166-1 alpha-2 → threshold config).
    #[serde(default)]
    pub country_thresholds: Option<std::collections::HashMap<String, ThresholdRuleConfig>>,

    /// Interface groups this rule applies to. Empty = all (floating).
    /// Prefix with "!" for inversion (e.g., `"!lan"` = all except lan).
    #[serde(default)]
    pub interfaces: Vec<String>,

    /// Tenant this rule belongs to. 0 (the default) is global and applies to
    /// every tenant; a standalone agent resolves nothing else, so leaving it
    /// unset keeps single-tenant behaviour.
    #[serde(default)]
    pub tenant_id: u32,

    /// The workload this rule inspects, decided on the cgroup behind the
    /// container link or the sending socket. Absent, the rule inspects every
    /// workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<IdsWorkloadConfig>,
}

/// The workload an IDS rule is scoped to, as a document writes it.
///
/// The firewall's workload block without its executable, mode and names: a
/// link belongs to a cgroup rather than to one binary in it, and an IDS rule
/// has its own mode. `deny_unknown_fields` for the firewall's reason, a
/// misspelled key would otherwise widen the rule to every workload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdsWorkloadConfig {
    /// systemd unit name, such as `nginx.service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,

    /// Absolute cgroup v2 path, matching that cgroup and everything under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,

    /// Container id, an id prefix of at least twelve characters, or the name
    /// the runtime gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,

    /// Labels of the pod, with the Kubernetes meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pods: Option<LabelSelector>,

    /// Labels of the pod's namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<LabelSelector>,

    /// Name of the service account the pod runs as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,

    /// A virtual machine, by the name or the identifier its hypervisor gives
    /// it, decided on its tap or macvtap device. Named alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<String>,
}

impl IdsWorkloadConfig {
    pub(super) fn to_selector(&self, prefix: &str) -> Result<WorkloadSelector, ConfigError> {
        WorkloadSelector::with_guest(
            None,
            self.unit.clone(),
            self.cgroup.clone(),
            self.container.clone(),
            KubernetesMatchers {
                pods: self.pods.clone(),
                namespaces: self.namespaces.clone(),
                service_account: self.service_account.clone(),
            },
            LineageMatchers::default(),
            self.guest.clone(),
        )
        .map_err(|e| ConfigError::Validation {
            field: format!("{prefix}.workload"),
            message: e.to_string(),
        })
    }
}

fn default_protocol_any() -> String {
    "any".to_string()
}

impl IdsRuleConfig {
    /// A workload block names something, and stands alone: interfaces and a
    /// workload are two scopes for one rule, and a content pattern is matched
    /// in userspace, where the link a packet crossed is not known.
    fn validate_workload(&self, prefix: &str) -> Result<(), ConfigError> {
        let Some(workload) = &self.workload else {
            return Ok(());
        };
        workload.to_selector(prefix)?;
        if !self.interfaces.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.workload"),
                message: "a rule names interfaces or a workload, not both".to_string(),
            });
        }
        if self.pattern.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.workload"),
                message: "a content rule cannot be scoped to a workload: the payload is \
                          matched where the link is not known"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("ids.rules[{idx}]");

        if self.id.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.id"),
                message: "rule ID must not be empty".to_string(),
            });
        }

        parse_severity(&self.severity).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.severity"),
            value: self.severity.clone(),
            expected: "low, medium, high, critical".to_string(),
        })?;

        parse_protocol(&self.protocol).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.protocol"),
            value: self.protocol.clone(),
            expected: "tcp, udp, icmp, any".to_string(),
        })?;

        self.validate_workload(&prefix)?;

        // The classifier is the only source of IDS events and keys its
        // lookup on a port, so a rule naming neither would be loaded,
        // reported and never able to fire. Protocols without ports are
        // reached with port 0, which is what the classifier reads for them.
        if self.dst_port.is_none() && self.src_port.is_none() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.dst_port"),
                message: "a rule must set dst_port or src_port; use 0 for a \
                          protocol that carries no port, such as ICMP"
                    .to_string(),
            });
        }

        if let Some(ref mode) = self.mode {
            parse_domain_mode(mode)?;
        }

        // Validate the content pattern if present (with ReDoS prevention
        // limits). A pattern is matched against a captured TCP payload, and
        // only TCP is captured, so a rule on another protocol would carry a
        // pattern that can never run.
        if let Some(ref pattern) = self.pattern
            && !pattern.is_empty()
        {
            validate_bytes_regex(pattern, &format!("{prefix}.pattern"))?;
            if !super::is_tcp_or_any(&self.protocol) {
                return Err(ConfigError::Validation {
                    field: format!("{prefix}.protocol"),
                    message: "a rule carrying a pattern matches the captured payload, \
                              which only TCP traffic provides; use tcp or any"
                        .to_string(),
                });
            }
        }

        // Validate threshold if present
        if let Some(ref threshold) = self.threshold {
            threshold.validate(&prefix)?;
        }

        // Validate per-country thresholds if present
        if let Some(ref ct) = self.country_thresholds {
            for (cc, thresh) in ct {
                if cc.len() != 2 {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.country_thresholds.{cc}"),
                        message: "country code must be 2-letter ISO 3166-1 alpha-2".to_string(),
                    });
                }
                thresh.validate(&format!("{prefix}.country_thresholds.{cc}"))?;
            }
        }

        // Validate domain-aware fields
        match (&self.domain_pattern, &self.domain_match_mode) {
            (Some(_), None) => {
                return Err(ConfigError::Validation {
                    field: format!("{prefix}.domain_match_mode"),
                    message: "domain_match_mode is required when domain_pattern is set".to_string(),
                });
            }
            (None, Some(_)) => {
                return Err(ConfigError::Validation {
                    field: format!("{prefix}.domain_pattern"),
                    message: "domain_pattern is required when domain_match_mode is set".to_string(),
                });
            }
            (Some(pattern), Some(mode)) => {
                match mode.as_str() {
                    "exact" => {}
                    "wildcard" => {
                        // Validate it's a valid wildcard domain pattern
                        domain::dns::entity::DomainPattern::parse(pattern).map_err(|e| {
                            ConfigError::Validation {
                                field: format!("{prefix}.domain_pattern"),
                                message: format!("invalid wildcard domain pattern: {e}"),
                            }
                        })?;
                    }
                    "regex" => {
                        validate_regex(pattern, &format!("{prefix}.domain_pattern"))?;
                    }
                    other => {
                        return Err(ConfigError::InvalidValue {
                            field: format!("{prefix}.domain_match_mode"),
                            value: other.to_string(),
                            expected: "exact, wildcard, regex".to_string(),
                        });
                    }
                }
            }
            (None, None) => {}
        }

        Ok(())
    }

    /// Convert to a domain rule. `group_bits` maps every configured
    /// interface-group name to its bit, so `interfaces` can be resolved into
    /// the mask the classifier compares against the arrival interface.
    pub fn to_domain_rule(
        &self,
        global_mode: &str,
        group_bits: &HashMap<String, u32>,
    ) -> Result<IdsRule, ConfigError> {
        let severity = parse_severity(&self.severity).map_err(|()| ConfigError::InvalidValue {
            field: "severity".to_string(),
            value: self.severity.clone(),
            expected: "low, medium, high, critical".to_string(),
        })?;

        let protocol = parse_protocol(&self.protocol).map_err(|()| ConfigError::InvalidValue {
            field: "protocol".to_string(),
            value: self.protocol.clone(),
            expected: "tcp, udp, icmp, any".to_string(),
        })?;

        let mode_str = self.mode.as_deref().unwrap_or(global_mode);
        let mode = parse_domain_mode(mode_str)?;

        let threshold = self
            .threshold
            .as_ref()
            .map(ThresholdRuleConfig::to_domain_threshold)
            .transpose()?;

        let domain_match_mode = self
            .domain_match_mode
            .as_deref()
            .map(|s| match s {
                "exact" => Ok(domain::ids::entity::DomainMatchMode::Exact),
                "wildcard" => Ok(domain::ids::entity::DomainMatchMode::Wildcard),
                "regex" => Ok(domain::ids::entity::DomainMatchMode::Regex),
                other => Err(ConfigError::InvalidValue {
                    field: "domain_match_mode".to_string(),
                    value: other.to_string(),
                    expected: "exact, wildcard, regex".to_string(),
                }),
            })
            .transpose()?;

        let country_thresholds = self
            .country_thresholds
            .as_ref()
            .map(|ct| {
                ct.iter()
                    .map(|(cc, cfg)| cfg.to_domain_threshold().map(|t| (cc.clone(), t)))
                    .collect::<Result<std::collections::HashMap<_, _>, _>>()
            })
            .transpose()?;

        Ok(IdsRule {
            id: RuleId(self.id.clone()),
            description: self.description.clone().unwrap_or_default(),
            severity,
            mode,
            protocol,
            dst_port: self.dst_port,
            src_port: self.src_port,
            pattern: self.pattern.clone().unwrap_or_default(),
            enabled: self.enabled,
            threshold,
            domain_pattern: self.domain_pattern.clone(),
            domain_match_mode,
            country_thresholds,
            group_mask: super::parse_group_mask(&self.interfaces, group_bits).map_err(
                |message| ConfigError::Validation {
                    field: "ids.rules.interfaces".to_string(),
                    message,
                },
            )?,
            tenant_id: self.tenant_id,
            workload: self
                .workload
                .as_ref()
                .map(|w| w.to_selector("ids.rules"))
                .transpose()?,
            kill_process: false,
            imported: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file under the temporary directory, removed when dropped.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(name: &str, text: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "ebpfsentinel-dataset-{}-{name}",
                std::process::id()
            ));
            std::fs::write(&path, text).unwrap();
            Self(path)
        }

        fn path(&self) -> String {
            self.0.display().to_string()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn import_with_sets(rules: &str, sets: &[(&str, &str, String)]) -> ImportedRulesets {
        let ruleset = Scratch::new("rules", rules);
        let config = SuricataImportConfig {
            rulesets: vec![ruleset.path()],
            vars: SuricataVarsConfig::default(),
            max_refused_share: 1.0,
            datasets: sets
                .iter()
                .map(|(name, kind, path)| {
                    (
                        (*name).to_string(),
                        DatasetConfig {
                            kind: (*kind).to_string(),
                            path: path.clone(),
                        },
                    )
                })
                .collect(),
            reputation: None,
        };
        config.validate().unwrap();
        config.import().unwrap()
    }

    fn import_with_reputation(rules: &str, reputation: ReputationConfig) -> ImportedRulesets {
        let ruleset = Scratch::new("iprep-rules", rules);
        let config = SuricataImportConfig {
            rulesets: vec![ruleset.path()],
            vars: SuricataVarsConfig::default(),
            max_refused_share: 1.0,
            datasets: BTreeMap::new(),
            reputation: Some(reputation),
        };
        config.validate().unwrap();
        config.import().unwrap()
    }

    #[test]
    fn reputation_lists_the_configuration_names_are_read_and_a_missing_one_refuses_iprep() {
        let rule = r#"alert ip any any -> any any (msg:"bad"; iprep:src,Bad,>,30; sid:1;)"#;
        let unknown = r#"alert ip any any -> any any (msg:"who"; iprep:src,Nobody,>,30; sid:2;)"#;
        let categories = Scratch::new("categories", "1,Bad,Known bad\n");
        let list = Scratch::new("reputation", "10.0.0.1,1,50\n");
        let imported = import_with_reputation(
            &format!("{rule}\n{unknown}\n"),
            ReputationConfig {
                categories: categories.path(),
                lists: vec![list.path()],
            },
        );
        assert_eq!(imported.rules.len(), 1);
        let refused = &imported.rulesets[0].report.refused[0];
        assert!(refused.reason.contains("'Nobody'"), "{}", refused.reason);

        let missing = std::env::temp_dir()
            .join("ebpfsentinel-no-such-reputation.list")
            .display()
            .to_string();
        let imported = import_with_reputation(
            rule,
            ReputationConfig {
                categories: categories.path(),
                lists: vec![missing],
            },
        );
        assert!(imported.rules.is_empty());
        let refused = &imported.rulesets[0].report.refused[0];
        assert_eq!(refused.keyword, "iprep");
        assert!(
            refused.reason.contains("cannot be read"),
            "{}",
            refused.reason
        );
    }

    const DATASET_RULE: &str =
        r#"alert dns any any -> any any (msg:"listed"; dns.query; dataset:isset,listed; sid:1;)"#;

    #[test]
    fn a_set_the_configuration_names_is_loaded_and_a_missing_one_refuses_its_rules() {
        let values = Scratch::new("values", "ZXhhbXBsZS5jb20=\n");
        let imported = import_with_sets(DATASET_RULE, &[("listed", "string", values.path())]);
        assert_eq!(imported.rules.len(), 1);

        let missing = std::env::temp_dir()
            .join("ebpfsentinel-no-such-set.lst")
            .display()
            .to_string();
        let imported = import_with_sets(DATASET_RULE, &[("listed", "string", missing)]);
        assert!(imported.rules.is_empty());
        let refused = &imported.rulesets[0].report.refused[0];
        assert_eq!(refused.keyword, "dataset");
        assert!(
            refused.reason.contains("cannot be read"),
            "{}",
            refused.reason
        );
    }

    #[test]
    fn a_set_names_a_type_the_agent_reads() {
        let config = SuricataImportConfig {
            rulesets: Vec::new(),
            vars: SuricataVarsConfig::default(),
            max_refused_share: 0.5,
            datasets: [(
                "addresses".to_string(),
                DatasetConfig {
                    kind: "ipv4".to_string(),
                    path: "/x".to_string(),
                },
            )]
            .into(),
            reputation: None,
        };
        assert!(config.validate().unwrap_err().to_string().contains("type"));
    }

    /// The API reads a threshold back with the domain's own word, so every
    /// word it can emit has to be a word this loader accepts. Otherwise a
    /// rule copied off a screen back into the file is refused.
    #[test]
    fn every_word_the_domain_prints_is_a_word_the_file_accepts() {
        for threshold_type in [
            ThresholdType::Limit,
            ThresholdType::Threshold,
            ThresholdType::Both,
        ] {
            for track_by in [TrackBy::SrcIp, TrackBy::DstIp, TrackBy::Both] {
                let cfg = ThresholdRuleConfig {
                    threshold_type: threshold_type.as_str().to_string(),
                    count: 5,
                    window_secs: 60,
                    track_by: track_by.as_str().to_string(),
                };
                cfg.validate("ids.rules[0]").unwrap();
                let parsed = cfg.to_domain_threshold().unwrap();
                assert_eq!(parsed.threshold_type, threshold_type);
                assert_eq!(parsed.track_by, track_by);
            }
        }
    }

    fn base_rule() -> IdsRuleConfig {
        IdsRuleConfig {
            id: "ids-001".to_string(),
            description: Some("Test rule".to_string()),
            severity: "medium".to_string(),
            mode: None,
            protocol: "tcp".to_string(),
            dst_port: Some(22),
            src_port: None,
            pattern: None,
            enabled: true,
            threshold: None,
            domain_pattern: None,
            domain_match_mode: None,
            country_thresholds: None,
            interfaces: Vec::new(),
            workload: None,
            tenant_id: 0,
        }
    }

    #[test]
    fn validate_without_any_port_fails() {
        let mut rule = base_rule();
        rule.dst_port = None;
        rule.src_port = None;
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn validate_with_src_port_only_ok() {
        let mut rule = base_rule();
        rule.dst_port = None;
        rule.src_port = Some(53);
        assert!(rule.validate(0).is_ok());
    }

    #[test]
    fn validate_with_port_zero_ok() {
        let mut rule = base_rule();
        rule.protocol = "icmp".to_string();
        rule.dst_port = Some(0);
        assert!(rule.validate(0).is_ok());
    }

    #[test]
    fn validate_domain_pattern_without_mode_fails() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("evil.com".to_string());
        // domain_match_mode is None
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn validate_domain_mode_without_pattern_fails() {
        let mut rule = base_rule();
        rule.domain_match_mode = Some("exact".to_string());
        // domain_pattern is None
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn validate_domain_exact_ok() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("evil.com".to_string());
        rule.domain_match_mode = Some("exact".to_string());
        assert!(rule.validate(0).is_ok());
    }

    #[test]
    fn validate_domain_wildcard_ok() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("*.evil.com".to_string());
        rule.domain_match_mode = Some("wildcard".to_string());
        assert!(rule.validate(0).is_ok());
    }

    #[test]
    fn validate_domain_regex_ok() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("beacon\\.evil\\.(com|net)".to_string());
        rule.domain_match_mode = Some("regex".to_string());
        assert!(rule.validate(0).is_ok());
    }

    #[test]
    fn validate_domain_invalid_mode_fails() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("evil.com".to_string());
        rule.domain_match_mode = Some("fuzzy".to_string());
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn validate_domain_invalid_wildcard_pattern_fails() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("not-a-wildcard".to_string());
        rule.domain_match_mode = Some("wildcard".to_string());
        // DomainPattern::parse should fail for non-wildcard with wildcard mode
        // Actually "not-a-wildcard" will parse as Exact, which is valid for wildcard mode too
        // Let me use an obviously invalid pattern
        rule.domain_pattern = Some(String::new());
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn to_domain_rule_with_domain_fields() {
        let mut rule = base_rule();
        rule.domain_pattern = Some("*.evil.com".to_string());
        rule.domain_match_mode = Some("wildcard".to_string());
        let domain_rule = rule.to_domain_rule("alert", &HashMap::new()).unwrap();
        assert_eq!(domain_rule.domain_pattern, Some("*.evil.com".to_string()));
        assert_eq!(
            domain_rule.domain_match_mode,
            Some(domain::ids::entity::DomainMatchMode::Wildcard)
        );
    }

    #[test]
    fn to_domain_rule_without_domain_fields() {
        let rule = base_rule();
        let domain_rule = rule.to_domain_rule("alert", &HashMap::new()).unwrap();
        assert!(domain_rule.domain_pattern.is_none());
        assert!(domain_rule.domain_match_mode.is_none());
    }

    #[test]
    fn to_domain_rule_without_interfaces_is_floating() {
        let rule = base_rule();
        let domain_rule = rule.to_domain_rule("alert", &HashMap::new()).unwrap();
        assert_eq!(domain_rule.group_mask, 0);
    }

    #[test]
    fn to_domain_rule_carries_the_configured_tenant() {
        let mut rule = base_rule();
        rule.tenant_id = 12;
        let domain_rule = rule.to_domain_rule("alert", &HashMap::new()).unwrap();
        assert_eq!(domain_rule.tenant_id, 12);
        assert!(domain_rule.to_ebpf_keys().iter().all(|k| k.tenant_id == 12));
    }

    #[test]
    fn to_domain_rule_without_a_tenant_is_global() {
        let domain_rule = base_rule()
            .to_domain_rule("alert", &HashMap::new())
            .unwrap();
        assert_eq!(domain_rule.tenant_id, 0);
    }

    #[test]
    fn to_domain_rule_resolves_interface_groups() {
        let bits = HashMap::from([("lan".to_string(), 1u32), ("wan".to_string(), 2u32)]);

        let mut rule = base_rule();
        rule.interfaces = vec!["wan".to_string()];
        assert_eq!(rule.to_domain_rule("alert", &bits).unwrap().group_mask, 2);

        rule.interfaces = vec!["!lan".to_string()];
        let inverted = rule.to_domain_rule("alert", &bits).unwrap().group_mask;
        assert_eq!(inverted & 0x7FFF_FFFF, 1);
        assert_ne!(inverted & 0x8000_0000, 0);
    }

    #[test]
    fn to_domain_rule_unknown_interface_group_fails() {
        let mut rule = base_rule();
        rule.interfaces = vec!["dmz".to_string()];
        assert!(rule.to_domain_rule("alert", &HashMap::new()).is_err());
    }

    fn scoped_rule() -> IdsRuleConfig {
        let mut rule = base_rule();
        rule.workload = Some(IdsWorkloadConfig {
            container: Some("web".to_string()),
            ..IdsWorkloadConfig::default()
        });
        rule
    }

    #[test]
    fn a_rule_scoped_to_a_workload_carries_its_selector() {
        let rule = scoped_rule();
        rule.validate(0).unwrap();
        let domain = rule.to_domain_rule("alert", &HashMap::new()).unwrap();
        let selector = domain.workload.unwrap();
        assert_eq!(selector.container.as_deref(), Some("web"));
        assert!(selector.exe.is_none());
    }

    #[test]
    fn a_workload_block_names_no_executable() {
        let yaml = "id: r\nseverity: low\ndst_port: 22\nworkload:\n  exe: /usr/bin/curl\n";
        assert!(serde_norway::from_str::<IdsRuleConfig>(yaml).is_err());
    }

    #[test]
    fn an_empty_workload_block_is_refused() {
        let mut rule = base_rule();
        rule.workload = Some(IdsWorkloadConfig::default());
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn a_workload_and_interfaces_are_refused_together() {
        let mut rule = scoped_rule();
        rule.interfaces = vec!["lan".to_string()];
        assert!(rule.validate(0).is_err());
    }

    #[test]
    fn a_content_rule_cannot_be_scoped() {
        let mut rule = scoped_rule();
        rule.pattern = Some("evil".to_string());
        assert!(rule.validate(0).is_err());
    }
}
