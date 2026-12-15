use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::ips::error::IpsError;
use infrastructure::config::{group_mask_words, parse_domain_mode};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::ids_handler::{
    SlotContentionResponse, format_domain_match_mode, format_protocol, format_severity,
};
use super::middleware::auth::subject;
use super::state::AppState;

// ── Request / Response DTOs ─────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct IpsRuleResponse {
    pub id: String,
    pub description: String,
    pub severity: String,
    pub mode: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub pattern: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_match_mode: Option<String>,
    /// The interface groups this rule is scoped to, in the words the
    /// configuration file used, `!` prefix included. Empty is a floating
    /// rule, which enforces on every interface the classifier is on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Present only when another rule holds a kernel map slot this rule also
    /// claims. A prevention rule that lost its slot is never replayed in
    /// userspace, so it blocks nothing until the conflict is resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_slot: Option<SlotContentionResponse>,
    /// The rule also stops the process behind a flow it blocks. Present only
    /// when it does.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kill_process: bool,
}

#[derive(Serialize, ToSchema)]
pub struct BlacklistEntryResponse {
    pub ip: String,
    pub reason: String,
    pub auto_generated: bool,
    pub ttl_remaining_secs: u64,
}

#[derive(Serialize, ToSchema)]
pub struct DomainBlockResponse {
    pub ip: String,
    pub domain: String,
    pub source: String,
    pub reason: String,
    pub ttl_remaining_secs: u64,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchRuleModeRequest {
    /// `alert` or `block`.
    pub mode: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddBlacklistRequest {
    /// IP address to blacklist (IPv4 or IPv6).
    pub ip: String,
    /// Optional human-readable reason. Defaults to `manual-api`.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional TTL in seconds. Defaults to - and is capped at - the policy's
    /// maximum blacklist duration.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct BlacklistMutationResponse {
    pub ip: String,
    pub reason: String,
    pub ttl_remaining_secs: u64,
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /api/v1/ips/rules` - list all IPS rules.
#[utoipa::path(
    get, path = "/api/v1/ips/rules",
    tag = "IPS",
    responses((status = 200, description = "List of IPS rules", body = Vec<IpsRuleResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_ips_rules(State(state): State<Arc<AppState>>) -> Json<Vec<IpsRuleResponse>> {
    // The same rule array the detection listing answers, so it names what a
    // rule is scoped to in the same words.
    let group_bits = state.config.read().await.interface_group_bitmasks();
    let svc = state.ips_service.load();
    // The IDS service owns the kernel pattern maps for both halves of the rule
    // array, so it is the only place that knows which rule holds a slot.
    let shadows = state
        .ids_service
        .as_ref()
        .map_or_default(|ids| ids.load().slot_shadows());
    let rules: Vec<IpsRuleResponse> = svc
        .list_rules()
        .iter()
        .map(|r| IpsRuleResponse {
            id: r.id.0.clone(),
            description: r.description.clone(),
            severity: format_severity(r.severity),
            mode: r.mode.as_str().to_string(),
            protocol: format_protocol(r.protocol),
            dst_port: r.dst_port,
            pattern: r.pattern.clone(),
            enabled: r.enabled,
            domain_pattern: r.domain_pattern.clone(),
            domain_match_mode: r.domain_match_mode.as_ref().map(format_domain_match_mode),
            interfaces: group_mask_words(r.group_mask, &group_bits),
            kernel_slot: shadows.get(&r.id.0).map(SlotContentionResponse::from),
            kill_process: r.kill_process,
        })
        .collect();
    Json(rules)
}

/// `PATCH /api/v1/ips/rules/{id}` - toggle a rule's mode.
#[utoipa::path(
    patch, path = "/api/v1/ips/rules/{id}",
    tag = "IPS",
    params(("id" = String, Path, description = "Rule identifier")),
    request_body = PatchRuleModeRequest,
    responses(
        (status = 200, description = "Rule updated", body = IpsRuleResponse),
        (status = 400, description = "Invalid mode", body = ErrorBody),
        (status = 404, description = "Rule not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn patch_ips_rule_mode(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
    Json(req): Json<PatchRuleModeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let new_mode = parse_domain_mode(&req.mode).map_err(|e| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: format!("invalid mode: {e}"),
    })?;

    // Held until the kernel array is rebuilt, so two mode changes are applied
    // and installed in the order they were answered.
    let group_bits = state.config.read().await.interface_group_bitmasks();
    let _serial = state.swap_writes.lock().await;
    // Capture before snapshot for audit trail
    let before_json = {
        let svc = state.ips_service.load();
        svc.list_rules()
            .iter()
            .find(|r| r.id.0 == id)
            .and_then(|r| serde_json::to_string(r).ok())
    };

    let mut svc = (**state.ips_service.load()).clone();
    let old_mode = svc.update_rule_mode(&id, new_mode)?;

    if old_mode != new_mode {
        tracing::info!(
            component = "ips",
            rule_id = %id,
            old_mode = old_mode.as_str(),
            new_mode = new_mode.as_str(),
            "rule mode toggled via API"
        );
    }

    // Return the updated rule
    let mut rule = svc
        .list_rules()
        .iter()
        .find(|r| r.id.0 == id)
        .map(|r| IpsRuleResponse {
            id: r.id.0.clone(),
            description: r.description.clone(),
            severity: format_severity(r.severity),
            mode: r.mode.as_str().to_string(),
            protocol: format_protocol(r.protocol),
            dst_port: r.dst_port,
            pattern: r.pattern.clone(),
            enabled: r.enabled,
            domain_pattern: r.domain_pattern.clone(),
            domain_match_mode: r.domain_match_mode.as_ref().map(format_domain_match_mode),
            interfaces: group_mask_words(r.group_mask, &group_bits),
            // Filled after the reinstall below: slot ownership is only settled
            // once the prevention rules are back in the array the IDS owns.
            kernel_slot: None,
            kill_process: r.kill_process,
        });

    // Capture after snapshot and record rule change
    let after_json = svc
        .list_rules()
        .iter()
        .find(|r| r.id.0 == id)
        .and_then(|r| serde_json::to_string(r).ok());
    // The kernel matches IPS rules out of the array the IDS service owns, so
    // the new mode only takes effect once that array is rebuilt.
    let prevention_rules = svc.list_rules().to_vec();
    state.ips_service.store(Arc::new(svc));
    if let Some(ref ids_service) = state.ids_service {
        application::ids_service_impl::install_prevention_rules(ids_service, prevention_rules)?;
        if let Some(ref mut resp) = rule {
            resp.kernel_slot = ids_service
                .load()
                .slot_shadows()
                .get(&id)
                .map(SlotContentionResponse::from);
        }
    }

    if old_mode != new_mode {
        state.audit_service.record_api_rule_change(
            domain::audit::entity::AuditComponent::Ips,
            domain::audit::entity::AuditAction::RuleUpdated,
            subject(claims.as_ref()),
            &id,
            before_json,
            after_json,
        );
    }

    match rule {
        Some(resp) => Ok((StatusCode::OK, Json(resp))),
        None => Err(ApiError::NotFound {
            code: domain::error_code::IPS_RULE_NOT_FOUND,
            message: format!("Rule {id} not found"),
        }),
    }
}

/// `GET /api/v1/ips/blacklist` - list current IPS blacklist entries.
#[utoipa::path(
    get, path = "/api/v1/ips/blacklist",
    tag = "IPS",
    responses((status = 200, description = "Current blacklist entries", body = Vec<BlacklistEntryResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_ips_blacklist(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<BlacklistEntryResponse>> {
    let svc = state.ips_service.load();
    let entries: Vec<BlacklistEntryResponse> = svc
        .list_blacklist()
        .iter()
        .map(|e| {
            let elapsed = e.added_at.elapsed();
            let remaining = e.ttl.saturating_sub(elapsed);
            BlacklistEntryResponse {
                ip: e.ip.to_string(),
                reason: e.reason.clone(),
                auto_generated: e.auto_generated,
                ttl_remaining_secs: remaining.as_secs(),
            }
        })
        .collect();
    Json(entries)
}

/// `POST /api/v1/ips/blacklist` - manually add an IP to the IPS blacklist.
///
/// Drives the same `add_to_blacklist` path the DNS-blocklist and reputation
/// auto-block features already use, so the entry is visible via `GET` and
/// subject to the policy's TTL cap + expiry sweeper.
#[utoipa::path(
    post, path = "/api/v1/ips/blacklist",
    tag = "IPS",
    request_body = AddBlacklistRequest,
    responses(
        (status = 201, description = "IP added to blacklist", body = BlacklistMutationResponse),
        (status = 400, description = "Invalid IP address or blacklist full", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 507, description = "The datapath refused the host route; the entry was not added", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn add_ips_blacklist(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<AddBlacklistRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = IpAddr::from_str(req.ip.trim()).map_err(|_| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: format!("invalid IP address: {}", req.ip),
    })?;
    let reason = req
        .reason
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "manual-api".to_string());

    let svc = state.ips_service.load();
    let max_ttl = svc.policy().max_blacklist_duration;
    let ttl = req
        .ttl_secs
        .map_or(max_ttl, |s| Duration::from_secs(s).min(max_ttl));

    svc.add_to_blacklist(ip, reason.clone(), ttl)
        .map_err(|e| blacklist_refusal(&e))?;

    tracing::info!(component = "ips", %ip, %reason, "IPS blacklist entry added via API");
    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Ips,
        domain::audit::entity::AuditAction::RuleAdded,
        subject(claims.as_ref()),
        &ip.to_string(),
        None,
        serde_json::to_string(&serde_json::json!({ "ip": ip.to_string(), "reason": reason })).ok(),
    );

    Ok((
        StatusCode::CREATED,
        Json(BlacklistMutationResponse {
            ip: ip.to_string(),
            reason,
            ttl_remaining_secs: ttl.as_secs(),
        }),
    ))
}

/// The answer to a blacklist entry that was not taken. An entry the datapath
/// refused is not in the blacklist either: the service took it back.
fn blacklist_refusal(err: &IpsError) -> ApiError {
    match err {
        IpsError::EnforcementFailed(_) => ApiError::InsufficientStorage {
            code: domain::error_code::BLACKLIST_NOT_INSTALLED,
            message: err.to_string(),
        },
        _ => ApiError::BadRequest {
            code: domain::error_code::IPS_BLACKLIST_ERROR,
            message: err.to_string(),
        },
    }
}

/// `DELETE /api/v1/ips/blacklist/{ip}` - remove an IP from the IPS blacklist.
#[utoipa::path(
    delete, path = "/api/v1/ips/blacklist/{ip}",
    tag = "IPS",
    params(("ip" = String, Path, description = "IP address to remove")),
    responses(
        (status = 204, description = "IP removed from blacklist"),
        (status = 400, description = "Invalid IP address", body = ErrorBody),
        (status = 404, description = "IP not in blacklist", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_ips_blacklist(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(ip_str): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = IpAddr::from_str(ip_str.trim()).map_err(|_| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: format!("invalid IP address: {ip_str}"),
    })?;

    state
        .ips_service
        .load()
        .remove_from_blacklist(ip)
        .map_err(|e| ApiError::NotFound {
            code: domain::error_code::IPS_BLACKLIST_ENTRY_NOT_FOUND,
            message: e.to_string(),
        })?;

    tracing::info!(component = "ips", %ip, "IPS blacklist entry removed via API");
    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Ips,
        domain::audit::entity::AuditAction::RuleRemoved,
        subject(claims.as_ref()),
        &ip.to_string(),
        None,
        None,
    );

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/ips/domain-blocks` - list IPS blacklist entries originating from domain mechanisms.
#[utoipa::path(
    get, path = "/api/v1/ips/domain-blocks",
    tag = "IPS",
    responses((status = 200, description = "Domain-based IPS blocks", body = Vec<DomainBlockResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_ips_domain_blocks(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<DomainBlockResponse>> {
    let svc = state.ips_service.load();
    let entries: Vec<DomainBlockResponse> = svc
        .list_blacklist()
        .iter()
        .filter_map(|e| {
            let (source, domain) = e
                .reason
                .strip_prefix("dns-blocklist: ")
                .map(|d| ("dns-blocklist".to_string(), d.to_string()))
                .or_else(|| {
                    e.reason
                        .strip_prefix("reputation: ")
                        .map(|d| ("reputation".to_string(), d.to_string()))
                })?;

            let elapsed = e.added_at.elapsed();
            let remaining = e.ttl.saturating_sub(elapsed);
            Some(DomainBlockResponse {
                ip: e.ip.to_string(),
                domain,
                source,
                reason: e.reason.clone(),
                ttl_remaining_secs: remaining.as_secs(),
            })
        })
        .collect();
    Json(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::common::entity::{Protocol, Severity};

    #[test]
    fn a_blacklist_entry_the_datapath_refused_answers_507() {
        let refused = blacklist_refusal(&IpsError::EnforcementFailed(
            "the datapath refused the host route for 203.0.113.9: map full".to_string(),
        ));
        assert!(matches!(
            refused,
            ApiError::InsufficientStorage {
                code: domain::error_code::BLACKLIST_NOT_INSTALLED,
                ..
            }
        ));
        assert_eq!(
            refused.into_response().status(),
            StatusCode::INSUFFICIENT_STORAGE
        );

        let full = blacklist_refusal(&IpsError::BlacklistFull);
        assert_eq!(full.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn format_severity_variants() {
        assert_eq!(format_severity(Severity::Low), "low");
        assert_eq!(format_severity(Severity::Medium), "medium");
        assert_eq!(format_severity(Severity::High), "high");
        assert_eq!(format_severity(Severity::Critical), "critical");
    }

    #[test]
    fn format_protocol_variants() {
        assert_eq!(format_protocol(Protocol::Tcp), "tcp");
        assert_eq!(format_protocol(Protocol::Udp), "udp");
        assert_eq!(format_protocol(Protocol::Icmp), "icmp");
        assert_eq!(format_protocol(Protocol::Any), "any");
    }

    #[test]
    fn parse_patch_request() {
        let json = r#"{"mode":"block"}"#;
        let req: PatchRuleModeRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.mode, "block");
    }

    #[test]
    fn ips_rule_response_serialization() {
        let resp = IpsRuleResponse {
            id: "ips-001".to_string(),
            description: "Test".to_string(),
            severity: "high".to_string(),
            mode: "block".to_string(),
            protocol: "tcp".to_string(),
            dst_port: Some(22),
            pattern: String::new(),
            enabled: true,
            domain_pattern: None,
            domain_match_mode: None,
            kernel_slot: None,
            interfaces: Vec::new(),
            kill_process: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "ips-001");
        assert_eq!(json["mode"], "block");
        assert_eq!(json["dst_port"], 22);
        // domain fields should be absent when None
        assert!(json.get("domain_pattern").is_none());
        // An uncontested rule carries no slot block at all, so the field only
        // ever appears when there is something to report.
        assert!(json.get("kernel_slot").is_none());
    }

    #[test]
    fn ips_rule_response_reports_a_lost_kernel_slot() {
        let resp = IpsRuleResponse {
            id: "ips-003".to_string(),
            description: "Shadowed".to_string(),
            severity: "high".to_string(),
            mode: "block".to_string(),
            protocol: "tcp".to_string(),
            dst_port: Some(22),
            pattern: String::new(),
            enabled: true,
            domain_pattern: None,
            domain_match_mode: None,
            kernel_slot: Some(SlotContentionResponse {
                shadowed_by: vec!["ips-004".to_string()],
                evaluated_in_userspace: false,
            }),
            interfaces: Vec::new(),
            kill_process: true,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["kill_process"], true);
        assert_eq!(json["kernel_slot"]["shadowed_by"][0], "ips-004");
        assert_eq!(json["kernel_slot"]["evaluated_in_userspace"], false);
    }

    #[test]
    fn ips_rule_response_with_domain_fields() {
        let resp = IpsRuleResponse {
            id: "ips-002".to_string(),
            description: "Domain rule".to_string(),
            severity: "critical".to_string(),
            mode: "alert".to_string(),
            protocol: "tcp".to_string(),
            dst_port: Some(443),
            pattern: String::new(),
            enabled: true,
            domain_pattern: Some("*.evil.com".to_string()),
            domain_match_mode: Some("wildcard".to_string()),
            kernel_slot: None,
            interfaces: Vec::new(),
            kill_process: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["domain_pattern"], "*.evil.com");
        assert_eq!(json["domain_match_mode"], "wildcard");
    }

    #[test]
    fn domain_block_response_serialization() {
        let resp = DomainBlockResponse {
            ip: "10.0.0.1".to_string(),
            domain: "evil.com".to_string(),
            source: "dns-blocklist".to_string(),
            reason: "dns-blocklist: evil.com".to_string(),
            ttl_remaining_secs: 120,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["ip"], "10.0.0.1");
        assert_eq!(json["domain"], "evil.com");
        assert_eq!(json["source"], "dns-blocklist");
    }

    #[test]
    fn blacklist_entry_response_serialization() {
        let resp = BlacklistEntryResponse {
            ip: "10.0.0.1".to_string(),
            reason: "auto-blacklisted".to_string(),
            auto_generated: true,
            ttl_remaining_secs: 3500,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["ip"], "10.0.0.1");
        assert_eq!(json["ttl_remaining_secs"], 3500);
        assert_eq!(json["auto_generated"], true);
    }

    #[test]
    fn parse_invalid_mode_is_caught() {
        let result = parse_domain_mode("banana");
        assert!(result.is_err());
    }

    /// A floating rule and a rule scoped to a group have to read differently,
    /// so the field is absent rather than empty when there is no scope: an
    /// empty list beside a named one reads as a rule nothing applies to.
    #[test]
    fn interface_scope_is_absent_on_a_floating_rule_and_named_otherwise() {
        let mut resp = IpsRuleResponse {
            id: "ips-001".to_string(),
            description: "Test".to_string(),
            severity: "high".to_string(),
            mode: "block".to_string(),
            protocol: "tcp".to_string(),
            dst_port: Some(22),
            pattern: String::new(),
            enabled: true,
            domain_pattern: None,
            domain_match_mode: None,
            kernel_slot: None,
            interfaces: Vec::new(),
            kill_process: false,
        };
        assert!(
            serde_json::to_value(&resp)
                .unwrap()
                .get("interfaces")
                .is_none()
        );

        resp.interfaces = vec!["wan".to_string()];
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["interfaces"], serde_json::json!(["wan"]));
    }
}
