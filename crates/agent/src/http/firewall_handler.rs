use std::sync::Arc;

use adapters::ebpf::ringbuf_observer::{boottime_now_ns, boottime_to_epoch_ns};
use application::workload_policy_service::FqdnRuleState;
use axum::Extension;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use domain::auth::entity::JwtClaims;
use domain::common::entity::{Protocol, RuleId};
use domain::firewall::entity::{
    FirewallAction, FirewallRule, IpCidr, IpNetwork, PortRange, RuleMode, Scope,
};
use domain::firewall::origin::RuleOrigin;
use domain::firewall::shadow::{ShadowFlow, ShadowReading, ShadowReport};
use domain::firewall::workload::{WorkloadMatch, WorkloadMode};
use infrastructure::config::{group_mask_words, parse_cidr};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::middleware::auth::subject;
use super::middleware::rbac::{require_namespace_traffic, require_namespace_write};
use super::state::AppState;
use super::validation::{
    MAX_ID_LENGTH, MAX_PATTERN_LENGTH, MAX_SHORT_STRING_LENGTH, validate_string_length,
};
use super::write_lifetime::{self, Lifetime};

// ── Request / Response DTOs ─────────────────────────────────────────

fn default_protocol() -> String {
    "any".to_string()
}

fn default_scope() -> String {
    "global".to_string()
}

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRuleRequest {
    pub id: String,
    pub priority: u32,
    /// `allow`, `deny`, or `log`.
    pub action: String,
    /// `tcp`, `udp`, `icmp`, or `any`. Defaults to `any`.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Source IP in CIDR notation (e.g. `192.168.1.0/24`).
    pub src_ip: Option<String>,
    /// Destination IP in CIDR notation.
    pub dst_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// `global`, `interface:<name>`, or `namespace:<name>`. Defaults to `global`.
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Optional 802.1Q VLAN ID filter.
    #[serde(default)]
    pub vlan_id: Option<u16>,
    /// Optional source MAC filter (L2), colon-separated (e.g. `aa:bb:cc:dd:ee:ff`).
    #[serde(default)]
    pub src_mac: Option<String>,
    /// Optional destination MAC filter (L2), colon-separated.
    #[serde(default)]
    pub dst_mac: Option<String>,
    /// `enforce` (the default) decides traffic; `shadow` decides nothing and
    /// counts what the rule would have done.
    #[serde(default)]
    pub mode: Option<String>,
    /// Why the rule exists, shown beside it wherever it is listed.
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuleResponse {
    pub id: String,
    pub enabled: bool,
    /// `enforce` decides traffic; `shadow` only counts what it would do.
    pub mode: &'static str,
    /// Who gave the agent the rule. `config`: the configuration file, which
    /// a reload reads again and a restart starts from. `api`: written
    /// through this API, kept by a configuration reload and gone after a
    /// restart, which reads the file alone. When the file names a rule with
    /// the same id, the reload installs the file's and the API's is dropped.
    #[schema(example = "api")]
    pub origin: &'static str,
    pub priority: u32,
    pub action: String,
    pub protocol: String,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_port_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct_states: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    #[serde(skip_serializing_if = "is_false")]
    pub negate_src: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub negate_dst: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp_match: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp_mark: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_states: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub system: bool,
    /// ISO-3166 country codes this rule matches, resolved from a `GeoIP`
    /// alias referenced by `src_alias`/`dst_alias`. Set only when the
    /// referenced alias is a `GeoIP` kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_codes: Option<Vec<String>>,
    /// The interface groups this rule is scoped to, in the words the
    /// configuration file used, `!` prefix included. Empty is a floating
    /// rule, which is the only thing a rule created through this API can be.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// The workload the rule is about, when it names one: decided at
    /// `connect()`, `sendmsg()` or `bind()` rather than on the packet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload: Option<RuleWorkloadResponse>,
    /// Why the rule exists, in the words of whoever wrote it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Packets the rule decided since the agent started, kept across
    /// reloads. Absent where the rules are not in the kernel; a rule decided
    /// in the socket hooks, or held in a prefix table, reads zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hits: Option<u64>,
    /// When it last decided one, in nanoseconds since the Unix epoch, to the
    /// second. Absent when it never has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_hit_ns: Option<u64>,
}

/// The workload half of a rule, matcher by matcher.
#[derive(Serialize, ToSchema)]
pub struct RuleWorkloadResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Whether the selector also names pod labels, namespace labels or a
    /// service account, which only a Kubernetes node can resolve.
    #[serde(skip_serializing_if = "is_false")]
    pub kubernetes: bool,
    /// Executable the task's direct parent must run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Executable some ancestor of the task must run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ancestor: Option<String>,
    /// Destinations named by DNS name in place of an address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fqdn: Vec<String>,
    /// `observe` or `enforce`.
    pub mode: &'static str,
}

impl From<&WorkloadMatch> for RuleWorkloadResponse {
    fn from(w: &WorkloadMatch) -> Self {
        let s = &w.selector;
        Self {
            exe: s.exe.clone(),
            unit: s.unit.clone(),
            cgroup: s.cgroup.clone(),
            container: s.container.clone(),
            kubernetes: s.pods.is_some() || s.namespaces.is_some() || s.service_account.is_some(),
            parent: s.parent.clone(),
            ancestor: s.ancestor.clone(),
            fqdn: w.fqdn.iter().map(ToString::to_string).collect(),
            mode: w.mode.as_str(),
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(v: &bool) -> bool {
    !v
}

// ── Conversion helpers ──────────────────────────────────────────────

fn parse_mode(s: Option<&str>) -> Result<RuleMode, ApiError> {
    match s.map(str::to_lowercase).as_deref() {
        None | Some("enforce") => Ok(RuleMode::Enforce),
        Some("shadow") => Ok(RuleMode::Shadow),
        Some(other) => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid mode '{other}': expected enforce|shadow"),
        }),
    }
}

fn parse_action(s: &str) -> Result<FirewallAction, ApiError> {
    match s.to_lowercase().as_str() {
        "allow" | "pass" => Ok(FirewallAction::Allow),
        "deny" | "drop" | "block" => Ok(FirewallAction::Deny),
        "log" => Ok(FirewallAction::Log),
        "reject" | "reset" => Ok(FirewallAction::Reject),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid action '{s}': expected allow|deny|log|reject"),
        }),
    }
}

fn parse_protocol(s: &str) -> Result<Protocol, ApiError> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "any" | "*" => Ok(Protocol::Any),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid protocol '{s}': expected tcp|udp|icmp|any"),
        }),
    }
}

fn parse_scope(s: &str) -> Result<Scope, ApiError> {
    // The length and character rules are the domain's, so a value refused
    // here is refused in a configuration file by the same code.
    Scope::parse(s).map_err(|e| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: e.to_string(),
    })
}

impl CreateRuleRequest {
    fn into_domain_rule(self) -> Result<FirewallRule, ApiError> {
        validate_string_length("id", &self.id, MAX_ID_LENGTH)?;
        validate_string_length("action", &self.action, MAX_SHORT_STRING_LENGTH)?;
        validate_string_length("protocol", &self.protocol, MAX_SHORT_STRING_LENGTH)?;
        validate_string_length("scope", &self.scope, MAX_SHORT_STRING_LENGTH)?;
        if let Some(ref s) = self.src_ip {
            validate_string_length("src_ip", s, MAX_PATTERN_LENGTH)?;
        }
        if let Some(ref s) = self.dst_ip {
            validate_string_length("dst_ip", s, MAX_PATTERN_LENGTH)?;
        }

        let action = parse_action(&self.action)?;
        let protocol = parse_protocol(&self.protocol)?;
        let mode = parse_mode(self.mode.as_deref())?;

        let src_ip = self
            .src_ip
            .as_deref()
            .map(parse_cidr)
            .transpose()
            .map_err(|e| ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("invalid src_ip: {e}"),
            })?;

        let dst_ip = self
            .dst_ip
            .as_deref()
            .map(parse_cidr)
            .transpose()
            .map_err(|e| ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("invalid dst_ip: {e}"),
            })?;

        let src_port = self.src_port.map(|p| PortRange { start: p, end: p });
        let dst_port = self.dst_port.map(|p| PortRange { start: p, end: p });
        let scope = parse_scope(&self.scope)?;

        let src_mac = self
            .src_mac
            .as_deref()
            .map(domain::firewall::entity::parse_mac_address)
            .transpose()
            .map_err(|e| ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("invalid src_mac: {e}"),
            })?;
        let dst_mac = self
            .dst_mac
            .as_deref()
            .map(domain::firewall::entity::parse_mac_address)
            .transpose()
            .map_err(|e| ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("invalid dst_mac: {e}"),
            })?;

        Ok(FirewallRule {
            mode,
            id: RuleId(self.id),
            priority: self.priority,
            action,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            scope,
            enabled: self.enabled,
            vlan_id: self.vlan_id,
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
            src_mac,
            dst_mac,
            schedule: None,
            system: false,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            description: self.description.filter(|d| !d.trim().is_empty()),
        })
    }
}

fn format_ip(cidr: IpCidr) -> String {
    match cidr {
        IpNetwork::V4 { addr, prefix_len } => {
            let a = (addr >> 24) & 0xFF;
            let b = (addr >> 16) & 0xFF;
            let c = (addr >> 8) & 0xFF;
            let d = addr & 0xFF;
            if prefix_len == 32 {
                format!("{a}.{b}.{c}.{d}")
            } else {
                format!("{a}.{b}.{c}.{d}/{prefix_len}")
            }
        }
        IpNetwork::V6 { addr, prefix_len } => {
            let ip = std::net::Ipv6Addr::from(addr);
            if prefix_len == 128 {
                format!("{ip}")
            } else {
                format!("{ip}/{prefix_len}")
            }
        }
    }
}

fn format_port(range: PortRange) -> String {
    if range.start == range.end {
        range.start.to_string()
    } else {
        format!("{}-{}", range.start, range.end)
    }
}

fn format_action(action: FirewallAction) -> &'static str {
    match action {
        FirewallAction::Allow => "allow",
        FirewallAction::Deny => "deny",
        FirewallAction::Log => "log",
        FirewallAction::Reject => "reject",
    }
}

fn format_protocol(proto: Protocol) -> &'static str {
    match proto {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Any => "any",
        Protocol::Other(_) => "other",
    }
}

fn format_conn_state(state: domain::firewall::entity::ConnState) -> String {
    match state {
        domain::firewall::entity::ConnState::New => "new".to_string(),
        domain::firewall::entity::ConnState::Established => "established".to_string(),
        domain::firewall::entity::ConnState::Related => "related".to_string(),
        domain::firewall::entity::ConnState::Invalid => "invalid".to_string(),
    }
}

fn format_tcp_flags(flags: domain::firewall::entity::TcpFlagsMatch) -> String {
    use domain::firewall::entity::{
        TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_FLAG_URG,
    };
    fn bits_to_str(bits: u8) -> String {
        let mut s = String::new();
        if bits & TCP_FLAG_FIN != 0 {
            s.push('F');
        }
        if bits & TCP_FLAG_SYN != 0 {
            s.push('S');
        }
        if bits & TCP_FLAG_RST != 0 {
            s.push('R');
        }
        if bits & TCP_FLAG_PSH != 0 {
            s.push('P');
        }
        if bits & TCP_FLAG_ACK != 0 {
            s.push('A');
        }
        if bits & TCP_FLAG_URG != 0 {
            s.push('U');
        }
        if s.is_empty() {
            s.push('0');
        }
        s
    }
    format!(
        "{}/{}",
        bits_to_str(flags.match_bits),
        bits_to_str(flags.mask_bits)
    )
}

fn format_mac(mac: domain::firewall::entity::MacAddress) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5]
    )
}

fn format_scope(scope: &Scope) -> String {
    match scope {
        Scope::Global => "global".to_string(),
        Scope::Interface(iface) => format!("interface:{iface}"),
        Scope::Namespace(ns) => format!("namespace:{ns}"),
    }
}

impl From<&FirewallRule> for RuleResponse {
    fn from(rule: &FirewallRule) -> Self {
        Self {
            id: rule.id.0.clone(),
            enabled: rule.enabled,
            mode: rule.mode.as_str(),
            origin: RuleOrigin::default().as_str(),
            priority: rule.priority,
            action: format_action(rule.action).to_string(),
            protocol: format_protocol(rule.protocol).to_string(),
            src_ip: rule.src_ip.map(format_ip),
            dst_ip: rule.dst_ip.map(format_ip),
            src_port: rule.src_port.map(format_port),
            dst_port: rule.dst_port.map(format_port),
            scope: format_scope(&rule.scope),
            vlan_id: rule.vlan_id,
            src_alias: rule.src_alias.clone(),
            dst_alias: rule.dst_alias.clone(),
            src_port_alias: rule.src_port_alias.clone(),
            dst_port_alias: rule.dst_port_alias.clone(),
            ct_states: rule
                .ct_states
                .as_ref()
                .map(|s| s.iter().copied().map(format_conn_state).collect()),
            tcp_flags: rule.tcp_flags.map(format_tcp_flags),
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            negate_src: rule.negate_src,
            negate_dst: rule.negate_dst,
            dscp_match: rule.dscp_match,
            dscp_mark: rule.dscp_mark,
            max_states: rule.max_states,
            src_mac: rule.src_mac.map(format_mac),
            dst_mac: rule.dst_mac.map(format_mac),
            schedule: rule.schedule.clone(),
            system: rule.system,
            country_codes: None,
            interfaces: Vec::new(),
            workload: rule.workload.as_ref().map(RuleWorkloadResponse::from),
            description: rule.description.clone(),
            hits: None,
            last_hit_ns: None,
        }
    }
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /api/v1/firewall/rules` - list all active rules.
#[utoipa::path(
    get, path = "/api/v1/firewall/rules",
    tag = "Firewall",
    responses(
        (status = 200, description = "List of firewall rules", body = Vec<RuleResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_rules(State(state): State<Arc<AppState>>) -> Json<Vec<RuleResponse>> {
    // A rule scoped to one interface group is not a rule on every interface,
    // so the listing names the groups rather than leaving the reader to
    // assume the widest of them.
    let group_bits = state.config.read().await.interface_group_bitmasks();
    let mut rules: Vec<RuleResponse> = {
        let svc = state.firewall_service.read().await;
        // A listing without counts is still a listing: the rules are what the
        // reader asked for, the counts are beside them.
        let hits = svc.rule_hits().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "firewall rule hits not read");
            None
        });
        svc.list_rules()
            .iter()
            .map(|rule| {
                let mut response = RuleResponse::from(rule);
                response.origin = svc.origin_of(&rule.id).as_str();
                response.interfaces = group_mask_words(rule.group_mask, &group_bits);
                if let Some(hits) = hits.as_ref() {
                    let hit = hits.get(&rule.id).copied().unwrap_or_default();
                    response.hits = Some(hit.packets);
                    response.last_hit_ns = (hit.last_ns > 0).then_some(hit.last_ns);
                }
                response
            })
            .collect()
    };

    // Surface ISO-3166 codes for rules referencing a GeoIP alias.
    if let Some(alias_service) = state.alias_service.as_ref() {
        let alias_svc = alias_service.read().await;
        for rule in &mut rules {
            let codes: Vec<String> = [rule.src_alias.as_deref(), rule.dst_alias.as_deref()]
                .into_iter()
                .flatten()
                .filter_map(|name| alias_svc.alias_country_codes(name))
                .flatten()
                .collect();
            if !codes.is_empty() {
                rule.country_codes = Some(codes);
            }
        }
    }

    Json(rules)
}

/// `POST /api/v1/firewall/rules` - create a new rule.
#[utoipa::path(
    post, path = "/api/v1/firewall/rules",
    tag = "Firewall",
    request_body = CreateRuleRequest,
    responses(
        (status = 201, description = "Rule created, with origin `api`: a configuration reload keeps it, a restart starts from the configuration file without it (header `ebpfsentinel-lifetime: until-restart`)", body = RuleResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 409, description = "Duplicate rule", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_rule(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(Extension(ref claims)) = claims {
        let scope = parse_scope(&req.scope)?;
        require_namespace_write(claims, &scope)?;
    }
    let rule = req.into_domain_rule()?;
    if let Some(Extension(ref claims)) = claims {
        let namespaces = state
            .config
            .read()
            .await
            .namespace_networks()
            .map_err(|e| ApiError::Internal {
                message: e.to_string(),
            })?;
        require_namespace_traffic(claims, &rule, &namespaces)?;
    }
    let mut response = RuleResponse::from(&rule);
    response.origin = RuleOrigin::Api.as_str();
    let rule_id = rule.id.0.clone();
    let after_json = serde_json::to_string(&rule).ok();
    state.firewall_service.write().await.add_api_rule(rule)?;

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Firewall,
        domain::audit::entity::AuditAction::RuleAdded,
        subject(claims.as_ref()),
        &rule_id,
        None,
        after_json,
    );

    Ok((StatusCode::CREATED, Json(response)))
}

/// `DELETE /api/v1/firewall/rules/:id` - delete a rule by ID.
#[utoipa::path(
    delete, path = "/api/v1/firewall/rules/{id}",
    tag = "Firewall",
    params(("id" = String, Path, description = "Rule identifier")),
    responses(
        (status = 204, description = "Rule deleted. A rule the configuration file gave comes back at the next reload (header `ebpfsentinel-lifetime: until-reload`); a rule the API wrote is gone for a reload and a restart alike (header `ebpfsentinel-lifetime: until-restart`)"),
        (status = 404, description = "Rule not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_rule(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    // RBAC: check namespace access based on the rule's scope
    if let Some(Extension(ref claims)) = claims {
        let svc = state.firewall_service.read().await;
        if let Some(rule) = svc.list_rules().iter().find(|r| r.id.0 == id) {
            require_namespace_write(claims, &rule.scope)?;
        }
    }

    // Capture before snapshot for audit trail
    let before_json = {
        let svc = state.firewall_service.read().await;
        svc.list_rules()
            .iter()
            .find(|r| r.id.0 == id)
            .and_then(|r| serde_json::to_string(r).ok())
    };

    let origin = {
        let mut svc = state.firewall_service.write().await;
        let rule_id = RuleId(id.clone());
        let origin = svc.origin_of(&rule_id);
        svc.remove_rule(&rule_id)?;
        origin
    };

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Firewall,
        domain::audit::entity::AuditAction::RuleRemoved,
        subject(claims.as_ref()),
        &id,
        before_json,
        None,
    );

    Ok((
        StatusCode::NO_CONTENT,
        [(
            HeaderName::from_static(write_lifetime::HEADER),
            HeaderValue::from_static(deletion_lifetime(origin).as_str()),
        )],
    ))
}

/// How long deleting a rule lasts, which depends on who gave the rule.
///
/// A reload installs the file's rules again, so a deleted file rule comes
/// back then. A rule the API wrote is named by no file: a reload keeps the
/// deletion, and a restart, which starts from the file, does not bring it
/// back either.
fn deletion_lifetime(origin: RuleOrigin) -> Lifetime {
    match origin {
        RuleOrigin::Config => Lifetime::UntilReload,
        RuleOrigin::Api => Lifetime::UntilRestart,
    }
}

// ── Workload reach ──────────────────────────────────────────────────

/// What a workload is asked about, when it is not a running task.
///
/// Four of the five facts a selector can be written against are typed here,
/// because the question is asked before the workload exists as often as
/// after: an operator writing a rule wants to know what the policy would do
/// to a unit that is not running yet.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct WorkloadReachQuery {
    /// Answer for the task carrying this pid, reading its facts out of the
    /// process table. Every other parameter is ignored when it is given.
    pub pid: Option<u32>,
    /// Absolute path of the executable.
    pub exe: Option<String>,
    /// systemd unit, such as `nginx.service`.
    pub unit: Option<String>,
    /// Container id, in full.
    pub container_id: Option<String>,
    /// Container name, as the runtime enricher reads it.
    pub container_name: Option<String>,
}

/// One rule naming the workload, and what it has refused.
#[derive(Serialize, ToSchema)]
pub struct WorkloadReachEntry {
    pub rule: String,
    /// Whether the rule lets the destination through.
    pub allows: bool,
    /// `enforce` when the kernel refuses, `observe` when it only counts.
    pub mode: String,
    /// The selector written out, as the rule names the workload.
    pub selector: String,
    /// The destination half of the match, written out.
    pub destination: String,
    /// How many socket operations this rule has refused since it was
    /// published, counted by the kernel.
    pub denials: u64,
    /// For a rule naming a workload on another node: `both` when the node
    /// a connection arrives at decides it too, `source` when only the node
    /// it leaves can.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    /// Why the node a connection arrives at cannot decide it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_only_reason: Option<String>,
}

/// The answer to "what may this workload reach".
#[derive(Serialize, ToSchema)]
pub struct WorkloadReachResponse {
    /// The facts the rules were matched against, after the process table
    /// filled in whatever the caller did not give.
    pub exe: Option<String>,
    pub unit: Option<String>,
    pub cgroup: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    /// Whether any rule in force has the kernel refuse rather than count.
    pub enforcing: bool,
    /// Every rule naming this workload, in the order the kernel walks them.
    /// The first one admitting the destination decides, so a rule low in
    /// this list is a rule something above it may never reach.
    pub rules: Vec<WorkloadReachEntry>,
}

/// The workload rules in force, each with what it has refused.
#[derive(Serialize, ToSchema)]
pub struct WorkloadRulesResponse {
    /// Whether any rule in force has the kernel refuse rather than count.
    pub enforcing: bool,
    /// Every rule in force, in the order the kernel walks them.
    pub rules: Vec<WorkloadReachEntry>,
}

/// One flow a shadow rule would have decided otherwise, or the same way.
#[derive(Serialize, ToSchema)]
pub struct ShadowFlowResponse {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    /// IP protocol number.
    pub protocol: u8,
    /// `allow` or `deny`: what the rules in force did to the flow.
    pub live_verdict: &'static str,
    /// Packets of this flow the rule matched while it was sampled.
    pub packets: u64,
    /// First packet seen, nanoseconds since the Unix epoch.
    pub first_seen_ns: u64,
    /// Last packet seen, nanoseconds since the Unix epoch.
    pub last_seen_ns: u64,
}

impl From<&ShadowFlow> for ShadowFlowResponse {
    fn from(flow: &ShadowFlow) -> Self {
        Self {
            src_ip: flow.src_ip.to_string(),
            dst_ip: flow.dst_ip.to_string(),
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            protocol: flow.protocol,
            live_verdict: verdict_str(flow.verdict),
            packets: flow.packets,
            first_seen_ns: flow.first_seen_ns,
            last_seen_ns: flow.last_seen_ns,
        }
    }
}

/// What one shadow rule would have done since counting started.
#[derive(Serialize, ToSchema)]
pub struct ShadowRuleResponse {
    pub rule_id: String,
    /// The rule's own action.
    pub action: &'static str,
    /// `allow` or `deny`: what the action amounts to on the wire.
    pub would: &'static str,
    /// Whether the rule is in the kernel. A rule past the per-family limit,
    /// disabled or outside its schedule counts nothing.
    pub installed: bool,
    /// Packets the rule matched.
    pub packets: u64,
    /// Distinct flows the rule matched. A floor: a flow forgotten by the
    /// bounded flow table is counted again when it returns.
    pub flows: u64,
    /// Packets the rules in force decided otherwise than this rule would.
    pub changed_packets: u64,
    /// Flows the rules in force decided otherwise than this rule would.
    pub changed_flows: u64,
    /// Most recent flows matched, newest first.
    pub sample: Vec<ShadowFlowResponse>,
}

impl From<&ShadowReading> for ShadowRuleResponse {
    fn from(reading: &ShadowReading) -> Self {
        Self {
            rule_id: reading.rule_id.0.clone(),
            action: format_action(reading.action),
            would: verdict_str(reading.would),
            installed: reading.installed,
            packets: reading.counters.packets,
            flows: reading.counters.flows,
            changed_packets: reading.counters.changed_packets,
            changed_flows: reading.counters.changed_flows,
            sample: reading
                .sample
                .iter()
                .map(ShadowFlowResponse::from)
                .collect(),
        }
    }
}

/// What every shadow rule would have done.
#[derive(Serialize, ToSchema)]
pub struct ShadowReportResponse {
    /// When the counters were last reset, nanoseconds since the Unix epoch:
    /// every change to the set of shadow rules starts them again. Zero when
    /// no shadow rule was ever loaded.
    pub counting_since_ns: u64,
    pub rules: Vec<ShadowRuleResponse>,
}

impl From<&ShadowReport> for ShadowReportResponse {
    fn from(report: &ShadowReport) -> Self {
        Self {
            counting_since_ns: report.counting_since_ns,
            rules: report.rules.iter().map(ShadowRuleResponse::from).collect(),
        }
    }
}

fn verdict_str(verdict: domain::firewall::shadow::ShadowVerdict) -> &'static str {
    match verdict {
        domain::firewall::shadow::ShadowVerdict::Allow => "allow",
        domain::firewall::shadow::ShadowVerdict::Deny => "deny",
    }
}

/// `GET /api/v1/firewall/shadow` - what each shadow rule would have done.
#[utoipa::path(
    get, path = "/api/v1/firewall/shadow",
    tag = "Firewall",
    responses(
        (status = 200, description = "Shadow rules and what each would have done", body = ShadowReportResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 500, description = "The kernel counters could not be read", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn shadow_report(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ShadowReportResponse>, ApiError> {
    let report = state
        .firewall_service
        .read()
        .await
        .shadow_report()
        .map_err(|e| ApiError::Internal {
            message: format!("the shadow counters could not be read: {e}"),
        })?;
    Ok(Json(ShadowReportResponse::from(&report)))
}

/// `GET /api/v1/firewall/workload/rules` - the workload rules in force and
/// what each has refused.
#[utoipa::path(
    get, path = "/api/v1/firewall/workload/rules",
    tag = "Firewall",
    responses(
        (status = 200, description = "The workload rules in force, in kernel order", body = WorkloadRulesResponse),
        (status = 500, description = "Internal error", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 503, description = "The workload firewall is not loaded", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_workload_rules(
    State(state): State<Arc<AppState>>,
) -> Result<Json<WorkloadRulesResponse>, ApiError> {
    let Some(service) = state.workload_policy_service.load_full() else {
        return Err(ApiError::ServiceUnavailable {
            message: "the workload firewall is not loaded, so no rule is in force".to_string(),
        });
    };

    let rules = service
        .rules_in_force()
        .map_err(|e| ApiError::Internal {
            message: format!("the refusal counters could not be read: {e}"),
        })?
        .into_iter()
        .map(entry_of)
        .collect();

    Ok(Json(WorkloadRulesResponse {
        enforcing: service.enforces(),
        rules,
    }))
}

/// A label of a container that could not be put in force.
#[derive(Serialize, ToSchema)]
pub struct ContainerLabelProblem {
    /// The label key, or the label prefix when the problem is the
    /// container as a whole.
    pub label: String,
    /// Why it was refused.
    pub reason: String,
}

/// One container carrying policy labels, and what came of them.
#[derive(Serialize, ToSchema)]
pub struct ContainerLabelEntry {
    /// Container id, in full.
    pub container_id: String,
    /// Container name, when the runtime gave one.
    pub container_name: String,
    /// `observe` or `enforce`, as the mode label says.
    pub mode: String,
    /// Identifiers of the workload rules its labels produced, in kernel
    /// order. Empty whenever a problem is listed: a container is policed by
    /// every one of its labels or by none.
    pub rules: Vec<String>,
    /// What kept its labels out of force.
    pub problems: Vec<ContainerLabelProblem>,
}

/// Every container whose labels carry policy.
#[derive(Serialize, ToSchema)]
pub struct ContainerLabelsResponse {
    pub containers: Vec<ContainerLabelEntry>,
}

/// `GET /api/v1/firewall/workload/labels` - the containers whose labels
/// carry policy, the rules each produced and any label refused.
#[utoipa::path(
    get, path = "/api/v1/firewall/workload/labels",
    tag = "Firewall",
    responses(
        (status = 200, description = "Containers carrying policy labels, by id", body = ContainerLabelsResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 503, description = "The workload firewall is not loaded", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn workload_labels(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ContainerLabelsResponse>, ApiError> {
    let Some(service) = state.workload_policy_service.load_full() else {
        return Err(ApiError::ServiceUnavailable {
            message: "the workload firewall is not loaded, so no container label is in force"
                .to_string(),
        });
    };
    let containers = service
        .label_policies()
        .into_iter()
        .map(|policy| ContainerLabelEntry {
            container_id: policy.container_id,
            container_name: policy.container_name,
            mode: policy.mode.as_str().to_string(),
            rules: policy.rules.into_iter().map(|rule| rule.id.0).collect(),
            problems: policy
                .problems
                .into_iter()
                .map(|problem| ContainerLabelProblem {
                    label: problem.label,
                    reason: problem.reason,
                })
                .collect(),
        })
        .collect();
    Ok(Json(ContainerLabelsResponse { containers }))
}

/// One name a pattern matched, and what it currently opens.
#[derive(Serialize, ToSchema)]
pub struct FqdnNameEntry {
    /// The name the workload asked for.
    pub name: String,
    /// Distinct addresses currently open for it.
    pub addresses: usize,
    /// Distinct workloads (cgroups) it is currently open for.
    pub workloads: usize,
    /// Unix seconds of the last answer naming it.
    pub refreshed_at: u64,
    /// Unix seconds its last open address lapses at, absent once every
    /// address it opened has lapsed.
    pub expires_at: Option<u64>,
}

/// One pattern of a rule and the names it has resolved.
#[derive(Serialize, ToSchema)]
pub struct FqdnPatternEntry {
    /// The pattern as the rule wrote it.
    pub pattern: String,
    /// Every name it matched that is still remembered, the most recently
    /// refreshed first. Empty means it never resolved on this node since the
    /// policy was published.
    pub names: Vec<FqdnNameEntry>,
}

/// One rule naming its destinations by name.
#[derive(Serialize, ToSchema)]
pub struct FqdnRuleEntry {
    pub rule: String,
    /// One entry per pattern, in the rule's order.
    pub patterns: Vec<FqdnPatternEntry>,
}

/// What every rule naming a destination by name has resolved on this node.
#[derive(Serialize, ToSchema)]
pub struct WorkloadFqdnResponse {
    pub rules: Vec<FqdnRuleEntry>,
}

/// `GET /api/v1/firewall/workload/fqdn` - what the rules naming destinations
/// by name have resolved, and what is still open.
#[utoipa::path(
    get, path = "/api/v1/firewall/workload/fqdn",
    tag = "Firewall",
    responses(
        (status = 200, description = "Each rule naming a destination by name, with the names resolved per pattern", body = WorkloadFqdnResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 503, description = "The workload firewall is not loaded", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn workload_fqdn(
    State(state): State<Arc<AppState>>,
) -> Result<Json<WorkloadFqdnResponse>, ApiError> {
    let Some(service) = state.workload_policy_service.load_full() else {
        return Err(ApiError::ServiceUnavailable {
            message: "the workload firewall is not loaded, so no rule is in force".to_string(),
        });
    };
    let rules = service
        .fqdn_state(boottime_now_ns())
        .into_iter()
        .map(fqdn_rule_of)
        .collect();
    Ok(Json(WorkloadFqdnResponse { rules }))
}

/// One rule's resolved names as the API writes them, on the wall clock.
fn fqdn_rule_of(state: FqdnRuleState) -> FqdnRuleEntry {
    let seconds = |boot_ns: u64| boottime_to_epoch_ns(boot_ns) / 1_000_000_000;
    FqdnRuleEntry {
        rule: state.rule.0,
        patterns: state
            .patterns
            .into_iter()
            .map(|report| FqdnPatternEntry {
                pattern: report.pattern.to_string(),
                names: report
                    .names
                    .into_iter()
                    .map(|name| FqdnNameEntry {
                        name: name.name,
                        addresses: name.addresses,
                        workloads: name.workloads,
                        refreshed_at: seconds(name.refreshed_ns),
                        expires_at: name.expires_ns.map(seconds),
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// One rule as the API writes it, with the mode spelled out.
fn entry_of(reach: domain::firewall::workload::WorkloadReach) -> WorkloadReachEntry {
    WorkloadReachEntry {
        rule: reach.rule.0,
        allows: reach.allows,
        mode: if reach.mode == WorkloadMode::Enforce {
            "enforce"
        } else {
            "observe"
        }
        .to_string(),
        selector: reach.selector,
        destination: reach.destination,
        denials: reach.denials,
        decided_at: reach.peer_ends.map(|ends| ends.as_str().to_string()),
        source_only_reason: reach.peer_reason,
    }
}

/// `GET /api/v1/firewall/workload/reach` - what the workload policy lets a
/// workload reach.
#[utoipa::path(
    get, path = "/api/v1/firewall/workload/reach",
    tag = "Firewall",
    params(WorkloadReachQuery),
    responses(
        (status = 200, description = "Rules naming the workload, in kernel order", body = WorkloadReachResponse),
        (status = 400, description = "No workload named", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "No such task in the process table", body = ErrorBody),
        (status = 503, description = "The workload firewall is not loaded", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn workload_reach(
    State(state): State<Arc<AppState>>,
    Query(query): Query<WorkloadReachQuery>,
) -> Result<Json<WorkloadReachResponse>, ApiError> {
    let Some(service) = state.workload_policy_service.load_full() else {
        return Err(ApiError::ServiceUnavailable {
            message: "the workload firewall is not loaded, so no rule names any workload"
                .to_string(),
        });
    };

    let resolved = resolve_workload(&state, &service, &query)?;
    let facts = resolved.facts();
    let rules = service
        .reach_for(&facts)
        .map_err(|e| ApiError::Internal {
            message: format!("the refusal counters could not be read: {e}"),
        })?
        .into_iter()
        .map(entry_of)
        .collect();

    Ok(Json(WorkloadReachResponse {
        exe: resolved.exe.clone(),
        unit: resolved.unit.clone(),
        cgroup: resolved.cgroup.clone(),
        container_id: resolved.container_id.clone(),
        container_name: resolved.container_name.clone(),
        enforcing: service.enforces(),
        rules,
    }))
}

/// Turn the query into the facts a selector is matched against.
///
/// A pid is read out of the process table rather than trusted, because the
/// unit and the container of a running task are what the kernel matched it
/// against and a caller retyping them is a caller asking about a workload
/// that does not exist.
fn resolve_workload(
    state: &AppState,
    service: &application::workload_policy_service::WorkloadPolicyService,
    query: &WorkloadReachQuery,
) -> Result<application::workload_policy_service::ResolvedWorkload, ApiError> {
    if let Some(pid) = query.pid {
        let Some(table) = state.process_table_service.load_full() else {
            return Err(ApiError::ServiceUnavailable {
                message: "the process table is not running, so a pid names no workload".to_string(),
            });
        };
        let Some(entry) = table.get(pid) else {
            return Err(ApiError::NotFound {
                code: domain::error_code::PROCESS_NOT_FOUND,
                message: format!("no task {pid} in the process table"),
            });
        };
        return Ok(service.resolve(&entry).with_ancestry(&table.lineage(pid)));
    }

    facts_from_query(query)
}

/// The facts a caller typed, refused when they named no workload at all.
///
/// An empty query is the shape that would otherwise answer with every rule
/// carrying a selector nothing constrains, which reads like a policy about
/// this workload rather than a question nobody asked.
fn facts_from_query(
    query: &WorkloadReachQuery,
) -> Result<application::workload_policy_service::ResolvedWorkload, ApiError> {
    let resolved = application::workload_policy_service::ResolvedWorkload {
        exe: query.exe.clone(),
        unit: query.unit.clone(),
        cgroup: None,
        container_id: query.container_id.clone(),
        container_name: query.container_name.clone(),
        // A pod is asked about by pid, whose entry carries its labels: a
        // caller retyping them would be asking about a pod that is not here.
        ..Default::default()
    };
    if resolved.exe.is_none()
        && resolved.unit.is_none()
        && resolved.container_id.is_none()
        && resolved.container_name.is_none()
    {
        return Err(ApiError::BadRequest {
            code: domain::error_code::WORKLOAD_NOT_NAMED,
            message: "name the workload with pid, exe, unit, container_id or container_name"
                .to_string(),
        });
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_a_file_rule_lasts_until_a_reload_and_an_api_rule_for_good() {
        assert_eq!(deletion_lifetime(RuleOrigin::Config), Lifetime::UntilReload);
        assert_eq!(deletion_lifetime(RuleOrigin::Api), Lifetime::UntilRestart);
    }

    #[test]
    fn a_resolved_name_is_written_on_the_wall_clock_and_a_lapsed_one_carries_no_expiry() {
        use domain::firewall::fqdn::{FqdnNameReport, FqdnPattern, FqdnPatternReport};
        let pattern = FqdnPattern::parse("*.cdn.example.com").expect("a valid pattern");
        let entry = fqdn_rule_of(FqdnRuleState {
            rule: RuleId("psp".to_string()),
            patterns: vec![
                FqdnPatternReport {
                    pattern: pattern.clone(),
                    names: vec![FqdnNameReport {
                        name: "a.cdn.example.com".to_string(),
                        addresses: 2,
                        workloads: 1,
                        refreshed_ns: 5_000_000_000,
                        expires_ns: None,
                    }],
                },
                FqdnPatternReport {
                    pattern,
                    names: Vec::new(),
                },
            ],
        });
        assert_eq!(entry.rule, "psp");
        assert_eq!(entry.patterns[0].pattern, "*.cdn.example.com");
        let name = &entry.patterns[0].names[0];
        assert_eq!(name.addresses, 2);
        assert!(
            name.refreshed_at > 1_000_000_000,
            "seconds since 1970, not since boot"
        );
        assert!(name.expires_at.is_none());
        assert!(entry.patterns[1].names.is_empty());
    }

    #[test]
    fn parse_action_valid() {
        assert!(matches!(parse_action("allow"), Ok(FirewallAction::Allow)));
        assert!(matches!(parse_action("deny"), Ok(FirewallAction::Deny)));
        assert!(matches!(parse_action("log"), Ok(FirewallAction::Log)));
        assert!(matches!(parse_action("reject"), Ok(FirewallAction::Reject)));
        assert!(matches!(parse_action("reset"), Ok(FirewallAction::Reject)));
        assert!(matches!(parse_action("PASS"), Ok(FirewallAction::Allow)));
        assert!(matches!(parse_action("DROP"), Ok(FirewallAction::Deny)));
    }

    #[test]
    fn parse_action_invalid() {
        assert!(parse_action("invalid").is_err());
    }

    #[test]
    fn parse_protocol_valid() {
        assert!(matches!(parse_protocol("tcp"), Ok(Protocol::Tcp)));
        assert!(matches!(parse_protocol("udp"), Ok(Protocol::Udp)));
        assert!(matches!(parse_protocol("any"), Ok(Protocol::Any)));
    }

    #[test]
    fn parse_protocol_invalid() {
        assert!(parse_protocol("invalid").is_err());
    }

    #[test]
    fn parse_scope_variants() {
        assert!(matches!(parse_scope("global"), Ok(Scope::Global)));
        assert!(matches!(
            parse_scope("interface:eth0"),
            Ok(Scope::Interface(_))
        ));
        assert!(matches!(
            parse_scope("namespace:prod"),
            Ok(Scope::Namespace(_))
        ));
        // Bare name → Interface
        assert!(matches!(parse_scope("wlan0"), Ok(Scope::Interface(_))));
    }

    #[test]
    fn parse_scope_rejects_path_traversal() {
        assert!(parse_scope("interface:../../../etc").is_err());
        assert!(parse_scope("namespace:../../etc").is_err());
        assert!(parse_scope("../etc").is_err());
    }

    #[test]
    fn parse_scope_rejects_overlong_interface() {
        assert!(parse_scope("interface:this_is_way_too_long_name").is_err());
    }

    #[test]
    fn parse_scope_rejects_invalid_namespace_chars() {
        assert!(parse_scope("namespace:UPPER").is_err());
        assert!(parse_scope("namespace:has space").is_err());
        assert!(parse_scope("namespace:has_underscore").is_err());
    }

    #[test]
    fn format_ip_host() {
        let cidr = IpNetwork::V4 {
            addr: 0xC0A8_0001,
            prefix_len: 32,
        };
        assert_eq!(format_ip(cidr), "192.168.0.1");
    }

    #[test]
    fn format_ip_subnet() {
        let cidr = IpNetwork::V4 {
            addr: 0xC0A8_0100,
            prefix_len: 24,
        };
        assert_eq!(format_ip(cidr), "192.168.1.0/24");
    }

    #[test]
    fn format_port_single() {
        let range = PortRange { start: 80, end: 80 };
        assert_eq!(format_port(range), "80");
    }

    #[test]
    fn format_port_range() {
        let range = PortRange {
            start: 80,
            end: 443,
        };
        assert_eq!(format_port(range), "80-443");
    }

    #[test]
    fn create_request_to_domain_valid() {
        let req = CreateRuleRequest {
            id: "fw-001".to_string(),
            priority: 100,
            action: "deny".to_string(),
            protocol: "tcp".to_string(),
            src_ip: Some("192.168.1.0/24".to_string()),
            dst_ip: None,
            src_port: None,
            dst_port: Some(22),
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: None,
            description: Some("SSH only from the office".to_string()),
        };
        let rule = req.into_domain_rule().unwrap();
        assert_eq!(
            rule.description.as_deref(),
            Some("SSH only from the office")
        );
        assert_eq!(
            RuleResponse::from(&rule).description.as_deref(),
            Some("SSH only from the office")
        );
        assert_eq!(rule.id.0, "fw-001");
        assert_eq!(rule.priority, 100);
        assert_eq!(rule.action, FirewallAction::Deny);
        assert_eq!(rule.protocol, Protocol::Tcp);
        assert!(rule.src_ip.is_some());
        assert_eq!(rule.dst_port.unwrap().start, 22);
    }

    #[test]
    fn create_request_mac_filter() {
        let req = CreateRuleRequest {
            id: "fw-mac".to_string(),
            priority: 100,
            action: "deny".to_string(),
            protocol: "any".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            dst_mac: None,
            mode: None,
            description: None,
        };
        let rule = req.into_domain_rule().unwrap();
        assert_eq!(
            rule.src_mac.unwrap().0,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
        assert!(rule.dst_mac.is_none());
    }

    #[test]
    fn create_request_invalid_mac() {
        let req = CreateRuleRequest {
            id: "fw-mac".to_string(),
            priority: 100,
            action: "deny".to_string(),
            protocol: "any".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: Some("not-a-mac".to_string()),
            dst_mac: None,
            mode: None,
            description: None,
        };
        assert!(req.into_domain_rule().is_err());
    }

    fn shadow_request(mode: &str) -> CreateRuleRequest {
        CreateRuleRequest {
            id: "fw-watch".to_string(),
            priority: 10,
            action: "deny".to_string(),
            protocol: "tcp".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: Some(22),
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: Some(mode.to_string()),
            description: None,
        }
    }

    #[test]
    fn a_rule_created_in_shadow_mode_reads_back_in_that_mode() {
        let rule = shadow_request("shadow").into_domain_rule().unwrap();
        assert_eq!(rule.mode, RuleMode::Shadow);
        assert_eq!(RuleResponse::from(&rule).mode, "shadow");
        assert!(shadow_request("audit").into_domain_rule().is_err());
    }

    #[test]
    fn the_shadow_report_names_both_verdicts_in_words() {
        let report = ShadowReport {
            counting_since_ns: 7,
            rules: vec![ShadowReading {
                rule_id: RuleId("fw-watch".to_string()),
                action: FirewallAction::Reject,
                would: domain::firewall::shadow::ShadowVerdict::Deny,
                installed: true,
                counters: domain::firewall::shadow::ShadowCounters {
                    packets: 4,
                    flows: 2,
                    changed_packets: 3,
                    changed_flows: 1,
                },
                sample: vec![ShadowFlow {
                    src_ip: "10.0.0.1".parse().unwrap(),
                    dst_ip: "10.0.0.2".parse().unwrap(),
                    src_port: 40000,
                    dst_port: 22,
                    protocol: 6,
                    verdict: domain::firewall::shadow::ShadowVerdict::Allow,
                    packets: 3,
                    first_seen_ns: 1,
                    last_seen_ns: 2,
                }],
            }],
        };
        let body = serde_json::to_value(ShadowReportResponse::from(&report)).unwrap();
        assert_eq!(body["counting_since_ns"], 7);
        assert_eq!(body["rules"][0]["action"], "reject");
        assert_eq!(body["rules"][0]["would"], "deny");
        assert_eq!(body["rules"][0]["changed_packets"], 3);
        assert_eq!(body["rules"][0]["sample"][0]["live_verdict"], "allow");
        assert_eq!(body["rules"][0]["sample"][0]["dst_ip"], "10.0.0.2");
    }

    #[test]
    fn create_request_invalid_action() {
        let req = CreateRuleRequest {
            id: "fw-001".to_string(),
            priority: 100,
            action: "nope".to_string(),
            protocol: "tcp".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: None,
            description: None,
        };
        assert!(req.into_domain_rule().is_err());
    }

    #[test]
    fn create_request_invalid_cidr() {
        let req = CreateRuleRequest {
            id: "fw-001".to_string(),
            priority: 100,
            action: "deny".to_string(),
            protocol: "tcp".to_string(),
            src_ip: Some("not-a-cidr".to_string()),
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: None,
            description: None,
        };
        assert!(req.into_domain_rule().is_err());
    }

    #[test]
    fn rule_response_from_domain() {
        let rule = FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId("fw-001".to_string()),
            priority: 100,
            action: FirewallAction::Deny,
            protocol: Protocol::Tcp,
            src_ip: Some(IpNetwork::V4 {
                addr: 0xC0A8_0100,
                prefix_len: 24,
            }),
            dst_ip: None,
            src_port: None,
            dst_port: Some(PortRange { start: 22, end: 22 }),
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
        };
        let resp = RuleResponse::from(&rule);
        assert_eq!(resp.id, "fw-001");
        assert_eq!(resp.action, "deny");
        assert_eq!(resp.protocol, "tcp");
        assert_eq!(resp.src_ip.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(resp.dst_port.as_deref(), Some("22"));
        assert_eq!(resp.scope, "global");
        assert!(resp.workload.is_none());
    }

    #[test]
    fn a_workload_rule_names_its_matchers_and_its_mode() {
        let req = CreateRuleRequest {
            id: "w-1".to_string(),
            priority: 10,
            action: "allow".to_string(),
            protocol: "tcp".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: Some(6379),
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: None,
            description: None,
        };
        let mut rule = req.into_domain_rule().unwrap();
        rule.workload = Some(WorkloadMatch {
            peer: None,
            selector: domain::firewall::workload::WorkloadSelector {
                container: Some("storefront".to_string()),
                ..Default::default()
            },
            mode: WorkloadMode::Enforce,
            fqdn: Vec::new(),
            outbound_only: false,
        });
        let value = serde_json::to_value(RuleResponse::from(&rule)).unwrap();
        assert_eq!(
            value["workload"],
            serde_json::json!({"container": "storefront", "mode": "enforce"})
        );
    }

    /// A floating rule and a rule scoped to a group have to read differently,
    /// so the field is absent rather than empty when there is no scope: an
    /// empty list beside a named one reads as a rule nothing applies to.
    #[test]
    fn interface_scope_is_absent_on_a_floating_rule_and_named_otherwise() {
        let req = CreateRuleRequest {
            id: "fw-001".to_string(),
            priority: 100,
            action: "deny".to_string(),
            protocol: "tcp".to_string(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: Some(22),
            scope: "global".to_string(),
            enabled: true,
            vlan_id: None,
            src_mac: None,
            dst_mac: None,
            mode: None,
            description: None,
        };
        let rule = req.into_domain_rule().unwrap();
        let mut resp = RuleResponse::from(&rule);
        assert!(
            serde_json::to_value(&resp)
                .unwrap()
                .get("interfaces")
                .is_none()
        );

        resp.interfaces = vec!["!wan".to_string()];
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["interfaces"], serde_json::json!(["!wan"]));
    }

    #[test]
    fn a_question_naming_no_workload_is_refused_rather_than_answered_about_every_rule() {
        let refused = facts_from_query(&WorkloadReachQuery::default());

        assert!(matches!(
            refused,
            Err(ApiError::BadRequest {
                code: domain::error_code::WORKLOAD_NOT_NAMED,
                ..
            })
        ));
    }

    #[test]
    fn a_workload_named_by_one_fact_is_asked_about_on_that_fact_alone() {
        // The cgroup is deliberately not typeable: it is what the kernel
        // matched a running task against, and a caller writing one by hand
        // is describing a task that does not exist.
        let resolved = facts_from_query(&WorkloadReachQuery {
            unit: Some("nginx.service".to_string()),
            ..WorkloadReachQuery::default()
        })
        .expect("a unit names a workload");

        assert_eq!(resolved.unit.as_deref(), Some("nginx.service"));
        assert!(resolved.exe.is_none());
        assert!(resolved.cgroup.is_none());
    }
}
