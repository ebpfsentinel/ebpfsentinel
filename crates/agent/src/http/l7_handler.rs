use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::common::entity::RuleId;
use domain::firewall::entity::{FirewallAction, IpCidr, IpNetwork, PortRange};
use domain::l7::domain_matcher::DomainMatcher;
use domain::l7::edge::{EdgePlan, EnforcedAt};
use domain::l7::entity::{L7Matcher, L7Rule};
use domain::overlay::OverlaySection;
use infrastructure::config::parse_cidr;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::middleware::auth::subject;
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::validation::{
    MAX_ID_LENGTH, MAX_PATTERN_LENGTH, MAX_SHORT_STRING_LENGTH, validate_string_length,
};

// ── Request / Response DTOs ─────────────────────────────────────────

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateL7RuleRequest {
    pub id: String,
    pub priority: u32,
    pub action: String,
    pub protocol: String,

    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub grpc_method: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub smb_command: Option<u16>,
    #[serde(default)]
    pub is_smb2: Option<bool>,

    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub dst_port: Option<u16>,

    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Serialize, ToSchema)]
pub struct L7RuleResponse {
    pub id: String,
    pub priority: u32,
    pub action: String,
    pub matcher: serde_json::Value,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<String>,
    /// ISO-3166 country codes the rule narrows its source to. A rule scoped
    /// to a handful of countries and served without them reads as a rule
    /// acting on every source there is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_country_codes: Option<Vec<String>>,
    /// The same, on the destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_country_codes: Option<Vec<String>>,
    /// The alias the rule was declared against, in the words the
    /// configuration file used, so a reader can find the line that wrote it.
    /// A rule created through this API names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip_alias: Option<String>,
    /// The same, on the destination address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip_alias: Option<String>,
    /// The same, on the destination port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port_alias: Option<String>,
    pub enabled: bool,
    /// Where a refusal by this rule happens first: `before_server` when the
    /// classifier judges it on the request's first segment and refuses a
    /// match before the server receives it, `after_request` when the agent
    /// judges the captured request and refuses the rest of the connection.
    /// A rule enforced before the server is still judged by the agent on
    /// every request the classifier let through.
    #[schema(example = "before_server")]
    pub enforced_at: String,
}

// ── Conversion helpers ──────────────────────────────────────────────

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

fn build_domain_matcher(
    field: &str,
    pattern: Option<&str>,
) -> Result<Option<DomainMatcher>, ApiError> {
    pattern
        .map(DomainMatcher::new)
        .transpose()
        .map_err(|e| ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid {field} pattern: {e}"),
        })
}

fn build_matcher(req: &CreateL7RuleRequest) -> Result<L7Matcher, ApiError> {
    match req.protocol.to_lowercase().as_str() {
        "http" => Ok(L7Matcher::Http {
            method: req.method.clone(),
            path_pattern: req.path.clone(),
            host_pattern: build_domain_matcher("host", req.host.as_deref())?,
            content_type: req.content_type.clone(),
        }),
        "tls" => Ok(L7Matcher::Tls {
            sni_pattern: build_domain_matcher("sni", req.sni.as_deref())?,
        }),
        "grpc" => Ok(L7Matcher::Grpc {
            service_pattern: req.service.clone(),
            method_pattern: req.grpc_method.clone(),
        }),
        "smtp" => Ok(L7Matcher::Smtp {
            command: req.command.clone(),
        }),
        "ftp" => Ok(L7Matcher::Ftp {
            command: req.command.clone(),
        }),
        "smb" => Ok(L7Matcher::Smb {
            command: req.smb_command,
            is_smb2: req.is_smb2,
        }),
        other => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid protocol '{other}': expected http|tls|grpc|smtp|ftp|smb"),
        }),
    }
}

impl CreateL7RuleRequest {
    fn into_domain_rule(self) -> Result<L7Rule, ApiError> {
        validate_string_length("id", &self.id, MAX_ID_LENGTH)?;
        validate_string_length("action", &self.action, MAX_SHORT_STRING_LENGTH)?;
        validate_string_length("protocol", &self.protocol, MAX_SHORT_STRING_LENGTH)?;
        if let Some(ref s) = self.host {
            validate_string_length("host", s, MAX_PATTERN_LENGTH)?;
        }
        if let Some(ref s) = self.sni {
            validate_string_length("sni", s, MAX_PATTERN_LENGTH)?;
        }
        if let Some(ref s) = self.path {
            validate_string_length("path", s, MAX_PATTERN_LENGTH)?;
        }
        if let Some(ref s) = self.src_ip {
            validate_string_length("src_ip", s, MAX_PATTERN_LENGTH)?;
        }
        if let Some(ref s) = self.dst_ip {
            validate_string_length("dst_ip", s, MAX_PATTERN_LENGTH)?;
        }

        let action = parse_action(&self.action)?;
        let matcher = build_matcher(&self)?;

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

        let dst_port = self.dst_port.map(|p| PortRange { start: p, end: p });

        Ok(L7Rule {
            id: RuleId(self.id),
            priority: self.priority,
            action,
            matcher,
            src_ip,
            dst_ip,
            dst_port,
            enabled: self.enabled,
            src_country_codes: None,
            dst_country_codes: None,
            src_ip_alias: None,
            dst_ip_alias: None,
            dst_port_alias: None,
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

impl From<&L7Rule> for L7RuleResponse {
    fn from(rule: &L7Rule) -> Self {
        Self {
            id: rule.id.0.clone(),
            priority: rule.priority,
            action: format_action(rule.action).to_string(),
            matcher: serde_json::to_value(&rule.matcher).unwrap_or_default(),
            src_ip: rule.src_ip.map(format_ip),
            dst_ip: rule.dst_ip.map(format_ip),
            dst_port: rule.dst_port.map(format_port),
            src_country_codes: rule.src_country_codes.clone(),
            dst_country_codes: rule.dst_country_codes.clone(),
            src_ip_alias: rule.src_ip_alias.clone(),
            dst_ip_alias: rule.dst_ip_alias.clone(),
            dst_port_alias: rule.dst_port_alias.clone(),
            enabled: rule.enabled,
            enforced_at: EnforcedAt::AfterRequest.as_str().to_string(),
        }
    }
}

impl L7RuleResponse {
    /// The rule as served, saying where the plan enforces it.
    fn in_plan(rule: &L7Rule, plan: &EdgePlan) -> Self {
        Self {
            enforced_at: plan.enforced_at(&rule.id).as_str().to_string(),
            ..Self::from(rule)
        }
    }
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /api/v1/firewall/l7-rules` - list all L7 rules.
#[utoipa::path(
    get, path = "/api/v1/firewall/l7-rules",
    tag = "L7 Firewall",
    responses((status = 200, description = "List of L7 rules", body = Vec<L7RuleResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_l7_rules(State(state): State<Arc<AppState>>) -> Json<Vec<L7RuleResponse>> {
    let svc = state.l7_service.load();
    let plan = svc.edge_plan();
    let rules: Vec<L7RuleResponse> = svc
        .rules()
        .iter()
        .map(|rule| L7RuleResponse::in_plan(rule, &plan))
        .collect();
    Json(rules)
}

/// `POST /api/v1/firewall/l7-rules` - create a new L7 rule.
#[utoipa::path(
    post, path = "/api/v1/firewall/l7-rules",
    tag = "L7 Firewall",
    request_body = CreateL7RuleRequest,
    responses(
        (status = 201, description = "L7 rule created", body = L7RuleResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 409, description = "Duplicate rule", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_l7_rule(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateL7RuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let file_entry = rule_file_entry(&req);
    let rule = req.into_domain_rule()?;
    let rule_id = rule.id.0.clone();
    let after_json = serde_json::to_string(&rule).ok();
    refuse_if_file_only(&state, OverlaySection::L7Rules).await?;
    let response = {
        let _serial = state.swap_writes.lock().await;
        let mut svc = (**state.l7_service.load()).clone();
        svc.add_rule(rule.clone())?;
        let response = L7RuleResponse::in_plan(&rule, &svc.edge_plan());
        state.l7_service.store(Arc::new(svc));
        response
    };

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::L7,
        domain::audit::entity::AuditAction::RuleAdded,
        subject(claims.as_ref()),
        &rule_id,
        None,
        after_json,
    );
    let lifetime = keep_put(
        OverlaySection::L7Rules,
        &rule_id,
        &file_entry,
        claims.as_ref(),
    );

    Ok(said(lifetime, (StatusCode::CREATED, Json(response))))
}

/// A rule as the configuration file carries it: the request's keys are the
/// file's, so every one of them is written down as it came.
fn rule_file_entry(req: &CreateL7RuleRequest) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "id": req.id,
        "priority": req.priority,
        "action": req.action,
        "protocol": req.protocol,
        "enabled": req.enabled,
    });
    let optional = [
        ("method", req.method.clone().map(serde_json::Value::from)),
        ("path", req.path.clone().map(serde_json::Value::from)),
        ("host", req.host.clone().map(serde_json::Value::from)),
        (
            "content_type",
            req.content_type.clone().map(serde_json::Value::from),
        ),
        ("sni", req.sni.clone().map(serde_json::Value::from)),
        ("service", req.service.clone().map(serde_json::Value::from)),
        (
            "grpc_method",
            req.grpc_method.clone().map(serde_json::Value::from),
        ),
        ("command", req.command.clone().map(serde_json::Value::from)),
        ("smb_command", req.smb_command.map(serde_json::Value::from)),
        ("is_smb2", req.is_smb2.map(serde_json::Value::from)),
        ("src_ip", req.src_ip.clone().map(serde_json::Value::from)),
        ("dst_ip", req.dst_ip.clone().map(serde_json::Value::from)),
        ("dst_port", req.dst_port.map(serde_json::Value::from)),
    ];
    if let Some(map) = entry.as_object_mut() {
        for (key, value) in optional {
            if let Some(value) = value {
                map.insert(key.to_string(), value);
            }
        }
    }
    entry
}

/// `DELETE /api/v1/firewall/l7-rules/:id` - delete an L7 rule by ID.
#[utoipa::path(
    delete, path = "/api/v1/firewall/l7-rules/{id}",
    tag = "L7 Firewall",
    params(("id" = String, Path, description = "Rule identifier")),
    responses(
        (status = 204, description = "Rule deleted"),
        (status = 404, description = "Rule not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_l7_rule(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    refuse_if_file_only(&state, OverlaySection::L7Rules).await?;
    // The before snapshot is read off the same clone the removal changes.
    let before_json = {
        let _serial = state.swap_writes.lock().await;
        let mut svc = (**state.l7_service.load()).clone();
        let before_json = svc
            .rules()
            .iter()
            .find(|r| r.id.0 == id)
            .and_then(|r| serde_json::to_string(r).ok());
        svc.remove_rule(&RuleId(id.clone()))?;
        state.l7_service.store(Arc::new(svc));
        before_json
    };

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::L7,
        domain::audit::entity::AuditAction::RuleRemoved,
        subject(claims.as_ref()),
        &id,
        before_json,
        None,
    );
    let lifetime = keep_remove(OverlaySection::L7Rules, &id, claims.as_ref());

    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopSink;

    impl ports::secondary::audit_sink::AuditSink for NoopSink {
        fn write_entry(
            &self,
            _entry: &domain::audit::entity::AuditEntry,
        ) -> Result<(), domain::audit::error::AuditError> {
            Ok(())
        }
    }

    fn state() -> AppState {
        let noop = Arc::new(adapters::metrics::AgentMetrics::new());
        let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
        AppState::new(
            Arc::clone(&noop),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            Arc::new(tokio::sync::RwLock::new(
                application::firewall_service_impl::FirewallAppService::new(
                    domain::firewall::engine::FirewallEngine::new(),
                    None,
                    Arc::clone(&noop) as Arc<dyn ports::secondary::metrics_port::MetricsPort>,
                ),
            )),
            Arc::new(arc_swap::ArcSwap::from_pointee(
                application::ips_service_impl::IpsAppService::new(
                    domain::ips::engine::IpsEngine::new(domain::ips::entity::IpsPolicy::default()),
                    Arc::clone(&noop) as Arc<dyn ports::secondary::metrics_port::MetricsPort>,
                ),
            )),
            Arc::new(arc_swap::ArcSwap::from_pointee(
                application::l7_service_impl::L7AppService::new(
                    domain::l7::engine::L7Engine::new(),
                    Arc::clone(&noop) as Arc<dyn ports::secondary::metrics_port::MetricsPort>,
                ),
            )),
            Arc::new(tokio::sync::RwLock::new(
                application::ratelimit_service_impl::RateLimitAppService::new(
                    domain::ratelimit::engine::RateLimitEngine::new(),
                    Arc::clone(&noop) as Arc<dyn ports::secondary::metrics_port::MetricsPort>,
                ),
            )),
            Arc::new(arc_swap::ArcSwap::from_pointee(
                application::threatintel_service_impl::ThreatIntelAppService::new(
                    domain::threatintel::engine::ThreatIntelEngine::new(1_000),
                    Arc::clone(&noop) as Arc<dyn ports::secondary::metrics_port::MetricsPort>,
                    vec![],
                ),
            )),
            Arc::new(application::audit_service_impl::AuditAppService::new(
                Arc::new(NoopSink) as Arc<dyn ports::secondary::audit_sink::AuditSink>,
            )),
            Arc::new(tokio::sync::RwLock::new(
                infrastructure::config::AgentConfig::from_yaml("agent:\n  interfaces: [eth0]")
                    .expect("a minimal configuration"),
            )),
            reload_tx,
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        )
    }

    fn http_rule(id: String) -> CreateL7RuleRequest {
        CreateL7RuleRequest {
            id,
            priority: 10,
            action: "deny".to_string(),
            protocol: "http".to_string(),
            method: Some("DELETE".to_string()),
            path: Some("/admin".to_string()),
            host: None,
            content_type: None,
            sni: None,
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
        }
    }

    /// Each write clones the rule set, changes the clone and stores it. Two
    /// writes in flight at once used to clone the same set, and the second
    /// store dropped the rule the first had added while both answered 201.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_creates_all_keep_their_rule() {
        let state = Arc::new(state());
        let writes: Vec<_> = (0..32)
            .map(|n| {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    create_l7_rule(State(state), None, Json(http_rule(format!("l7-{n:02}"))))
                        .await
                        .map(|_| ())
                })
            })
            .collect();
        for write in writes {
            assert!(write.await.expect("the write ran").is_ok());
        }
        assert_eq!(state.l7_service.load().rule_count(), 32);

        let deletes: Vec<_> = (0..16)
            .map(|n| {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    delete_l7_rule(State(state), None, Path(format!("l7-{n:02}")))
                        .await
                        .map(|_| ())
                })
            })
            .collect();
        for delete in deletes {
            assert!(delete.await.expect("the delete ran").is_ok());
        }
        assert_eq!(state.l7_service.load().rule_count(), 16);
    }

    #[test]
    fn parse_action_valid() {
        assert!(matches!(parse_action("allow"), Ok(FirewallAction::Allow)));
        assert!(matches!(parse_action("deny"), Ok(FirewallAction::Deny)));
        assert!(matches!(parse_action("log"), Ok(FirewallAction::Log)));
        assert!(matches!(parse_action("reject"), Ok(FirewallAction::Reject)));
        assert!(matches!(parse_action("reset"), Ok(FirewallAction::Reject)));
        assert!(matches!(parse_action("BLOCK"), Ok(FirewallAction::Deny)));
    }

    #[test]
    fn parse_action_invalid() {
        assert!(parse_action("nope").is_err());
    }

    #[test]
    fn build_http_matcher() {
        let req = CreateL7RuleRequest {
            id: "l7-001".to_string(),
            priority: 10,
            action: "deny".to_string(),
            protocol: "http".to_string(),
            method: Some("DELETE".to_string()),
            path: Some("/admin".to_string()),
            host: None,
            content_type: None,
            sni: None,
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
        };
        let matcher = build_matcher(&req).unwrap();
        assert!(matches!(
            matcher,
            L7Matcher::Http {
                method: Some(_),
                path_pattern: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn build_tls_matcher() {
        let req = CreateL7RuleRequest {
            id: "l7-tls".to_string(),
            priority: 10,
            action: "deny".to_string(),
            protocol: "tls".to_string(),
            method: None,
            path: None,
            host: None,
            content_type: None,
            sni: Some("evil.com".to_string()),
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
        };
        let matcher = build_matcher(&req).unwrap();
        assert!(matches!(
            matcher,
            L7Matcher::Tls {
                sni_pattern: Some(_)
            }
        ));
    }

    #[test]
    fn build_invalid_protocol() {
        let req = CreateL7RuleRequest {
            id: "bad".to_string(),
            priority: 10,
            action: "deny".to_string(),
            protocol: "invalid".to_string(),
            method: None,
            path: None,
            host: None,
            content_type: None,
            sni: None,
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
        };
        assert!(build_matcher(&req).is_err());
    }

    #[test]
    fn create_request_to_domain_valid() {
        let req = CreateL7RuleRequest {
            id: "l7-001".to_string(),
            priority: 10,
            action: "deny".to_string(),
            protocol: "http".to_string(),
            method: Some("POST".to_string()),
            path: Some("/api".to_string()),
            host: None,
            content_type: None,
            sni: None,
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: Some("10.0.0.0/8".to_string()),
            dst_ip: None,
            dst_port: Some(8080),
            enabled: true,
        };
        let rule = req.into_domain_rule().unwrap();
        assert_eq!(rule.id.0, "l7-001");
        assert_eq!(rule.action, FirewallAction::Deny);
        assert!(rule.src_ip.is_some());
        match rule.src_ip.unwrap() {
            IpNetwork::V4 { prefix_len, .. } => assert_eq!(prefix_len, 8),
            IpNetwork::V6 { .. } => panic!("expected V4"),
        }
        assert_eq!(rule.dst_port.unwrap().start, 8080);
    }

    #[test]
    fn create_request_invalid_action() {
        let req = CreateL7RuleRequest {
            id: "l7-001".to_string(),
            priority: 10,
            action: "nuke".to_string(),
            protocol: "http".to_string(),
            method: None,
            path: None,
            host: None,
            content_type: None,
            sni: None,
            service: None,
            grpc_method: None,
            command: None,
            smb_command: None,
            is_smb2: None,
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
        };
        assert!(req.into_domain_rule().is_err());
    }

    #[test]
    fn l7_rule_response_from_domain() {
        let rule = L7Rule {
            id: RuleId("l7-001".to_string()),
            priority: 10,
            action: FirewallAction::Deny,
            matcher: L7Matcher::Http {
                method: Some("DELETE".to_string()),
                path_pattern: Some("/admin".to_string()),
                host_pattern: None,
                content_type: None,
            },
            src_ip: Some(IpNetwork::V4 {
                addr: 0x0A00_0000,
                prefix_len: 8,
            }),
            dst_ip: None,
            dst_port: Some(PortRange {
                start: 8080,
                end: 8080,
            }),
            enabled: true,
            src_country_codes: None,
            dst_country_codes: None,
            src_ip_alias: None,
            dst_ip_alias: None,
            dst_port_alias: None,
        };
        let resp = L7RuleResponse::from(&rule);
        assert_eq!(resp.id, "l7-001");
        assert_eq!(resp.action, "deny");
        assert_eq!(resp.src_ip.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(resp.dst_port.as_deref(), Some("8080"));
        assert!(resp.matcher.is_object());
        assert!(resp.src_country_codes.is_none());
        assert!(resp.src_ip_alias.is_none());
        assert_eq!(resp.enforced_at, "after_request");

        let plan = domain::l7::edge::compile(std::slice::from_ref(&rule));
        assert_eq!(
            L7RuleResponse::in_plan(&rule, &plan).enforced_at,
            "before_server",
            "a DELETE on a path prefix is judged on the first segment"
        );
    }

    /// A rule the configuration file narrowed to three countries and an
    /// alias must say so on the wire: served without them it reads as a
    /// rule denying the protocol outright.
    #[test]
    fn response_carries_what_a_rule_is_narrowed_to() {
        let rule = L7Rule {
            id: RuleId("block-http-sanctioned".to_string()),
            priority: 10,
            action: FirewallAction::Deny,
            matcher: L7Matcher::Http {
                method: None,
                path_pattern: None,
                host_pattern: None,
                content_type: None,
            },
            src_ip: None,
            dst_ip: None,
            dst_port: None,
            enabled: true,
            src_country_codes: Some(vec!["KP".to_string(), "IR".to_string()]),
            dst_country_codes: None,
            src_ip_alias: Some("sanctioned-nets".to_string()),
            dst_ip_alias: None,
            dst_port_alias: Some("web-ports".to_string()),
        };
        let resp = L7RuleResponse::from(&rule);
        assert_eq!(
            resp.src_country_codes.as_deref(),
            Some(["KP".to_string(), "IR".to_string()].as_slice())
        );
        assert_eq!(resp.src_ip_alias.as_deref(), Some("sanctioned-nets"));
        assert_eq!(resp.dst_port_alias.as_deref(), Some("web-ports"));
        assert!(resp.dst_country_codes.is_none());
        assert!(resp.dst_ip_alias.is_none());
    }
}
