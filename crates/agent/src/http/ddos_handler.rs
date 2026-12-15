use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::common::entity::RuleId;
use domain::ddos::entity::{
    DdosAttackType, DdosMitigationAction, DdosMitigationStatus, DdosPolicy,
};
use domain::overlay::OverlaySection;
use infrastructure::config::DdosPolicyConfig;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::{ApiError, ErrorBody};
use super::middleware::auth::subject;
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::validation::{MAX_ID_LENGTH, MAX_SHORT_STRING_LENGTH, validate_string_length};

// ── Response DTOs ─────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct DdosStatusResponse {
    pub enabled: bool,
    pub active_attacks: usize,
    pub total_mitigated: u64,
    pub policy_count: usize,
}

/// One flood the detector is tracking, or tracked until it expired.
#[derive(Serialize, ToSchema)]
pub struct DdosAttackResponse {
    pub id: String,
    /// `syn_flood`, `udp_amplification`, `icmp_flood`, `rst_flood`,
    /// `fin_flood`, `ack_flood` or `volumetric`: the same spelling the
    /// configuration file uses and `POST /api/v1/ddos/policies` accepts.
    pub attack_type: String,
    /// `detecting`, `active`, `mitigated` or `expired`.
    pub status: String,
    pub start_time_ns: u64,
    /// When the detector last counted a packet against this attack. On the
    /// history route this is where the flood stopped, which a start alone
    /// cannot say.
    pub last_seen_ns: u64,
    pub peak_pps: u64,
    pub current_pps: u64,
    pub total_packets: u64,
    pub source_count: u64,
    /// Source country, `null` where `GeoIP` resolved none. A policy carrying
    /// `country_thresholds` is judged against this, and a `block` policy
    /// injects this country's CIDRs into the firewall, so an attack with no
    /// country here is one no country rule acted on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_country: Option<String>,
}

impl DdosAttackResponse {
    fn from_attack(a: &domain::ddos::entity::DdosAttack) -> Self {
        Self {
            id: a.id.clone(),
            attack_type: format_attack_type(a.attack_type),
            status: format_status(a.mitigation_status),
            start_time_ns: a.start_time_ns,
            last_seen_ns: a.last_seen_ns,
            peak_pps: a.peak_pps,
            current_pps: a.current_pps,
            total_packets: a.total_packets,
            source_count: a.source_count,
            src_country: a.src_country.clone(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct DdosPolicyResponse {
    pub id: String,
    /// Spelled the way the configuration file and the create route spell it.
    pub attack_type: String,
    pub detection_threshold_pps: u64,
    /// `alert`, `throttle` or `block`.
    pub mitigation_action: String,
    pub auto_block_duration_secs: u64,
    pub enabled: bool,
    /// Per-country thresholds that replace `detection_threshold_pps` for
    /// traffic from those countries, absent where the policy carries none.
    /// Reading it back is the only way to explain a policy that fired well
    /// under the threshold beside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_thresholds: Option<std::collections::HashMap<String, u64>>,
}

impl DdosPolicyResponse {
    fn from_policy(p: &DdosPolicy) -> Self {
        Self {
            id: p.id.0.clone(),
            attack_type: format_attack_type(p.attack_type),
            mitigation_action: format_action(p.mitigation_action),
            detection_threshold_pps: p.detection_threshold_pps,
            auto_block_duration_secs: p.auto_block_duration_secs,
            enabled: p.enabled,
            country_thresholds: p.country_thresholds.clone(),
        }
    }
}

// ── Request DTOs ──────────────────────────────────────────────────

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDdosPolicyRequest {
    pub id: String,
    pub attack_type: String,
    pub detection_threshold_pps: u64,
    #[serde(default = "default_mitigation_action")]
    pub mitigation_action: String,
    #[serde(default)]
    pub auto_block_duration_secs: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub country_thresholds: Option<std::collections::HashMap<String, u64>>,
}

fn default_mitigation_action() -> String {
    "alert".to_string()
}
fn default_enabled() -> bool {
    true
}

#[derive(Deserialize, IntoParams)]
pub struct HistoryQuery {
    /// How many past attacks to return, 100 when absent.
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    100
}

// ── Handlers ──────────────────────────────────────────────────────

/// `GET /api/v1/ddos/status` - `DDoS` protection status.
#[utoipa::path(
    get, path = "/api/v1/ddos/status",
    tag = "DDoS",
    responses((status = 200, description = "DDoS status", body = DdosStatusResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn ddos_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<DdosStatusResponse>, ApiError> {
    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;
    let svc = ddos.load();
    Ok(Json(DdosStatusResponse {
        enabled: svc.enabled(),
        active_attacks: svc.active_attack_count(),
        total_mitigated: svc.total_mitigated(),
        policy_count: svc.policy_count(),
    }))
}

/// `GET /api/v1/ddos/attacks` - list active `DDoS` attacks.
#[utoipa::path(
    get, path = "/api/v1/ddos/attacks",
    tag = "DDoS",
    responses((status = 200, description = "Active attacks", body = Vec<DdosAttackResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn ddos_attacks(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DdosAttackResponse>>, ApiError> {
    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;
    let svc = ddos.load();
    let attacks: Vec<DdosAttackResponse> = svc
        .active_attacks()
        .iter()
        .map(DdosAttackResponse::from_attack)
        .collect();
    Ok(Json(attacks))
}

/// `GET /api/v1/ddos/attacks/history` - attack history.
#[utoipa::path(
    get, path = "/api/v1/ddos/attacks/history",
    tag = "DDoS",
    params(HistoryQuery),
    responses((status = 200, description = "Attack history", body = Vec<DdosAttackResponse>),
        (status = 404, description = "DDoS protection not enabled", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn ddos_history(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Vec<DdosAttackResponse>>, ApiError> {
    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;
    let svc = ddos.load();
    let attacks: Vec<DdosAttackResponse> = svc
        .attack_history(query.limit)
        .iter()
        .map(DdosAttackResponse::from_attack)
        .collect();
    Ok(Json(attacks))
}

/// `GET /api/v1/ddos/policies` - list `DDoS` policies.
#[utoipa::path(
    get, path = "/api/v1/ddos/policies",
    tag = "DDoS",
    responses((status = 200, description = "DDoS policies", body = Vec<DdosPolicyResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_ddos_policies(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DdosPolicyResponse>>, ApiError> {
    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;
    let svc = ddos.load();
    let policies: Vec<DdosPolicyResponse> = svc
        .policies()
        .iter()
        .map(DdosPolicyResponse::from_policy)
        .collect();
    Ok(Json(policies))
}

/// `POST /api/v1/ddos/policies` - create a `DDoS` policy.
#[utoipa::path(
    post, path = "/api/v1/ddos/policies",
    tag = "DDoS",
    request_body = CreateDdosPolicyRequest,
    responses(
        (status = 201, description = "Policy created", body = DdosPolicyResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_ddos_policy(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateDdosPolicyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let file_entry = DdosPolicyConfig {
        id: req.id.clone(),
        attack_type: req.attack_type.clone(),
        detection_threshold_pps: req.detection_threshold_pps,
        mitigation_action: req.mitigation_action.clone(),
        auto_block_duration_secs: req.auto_block_duration_secs,
        enabled: req.enabled,
        country_thresholds: req.country_thresholds.clone(),
    };
    let policy = parse_create_request(req)?;
    let rule_id = policy.id.0.clone();
    let after_json = serde_json::to_string(&policy).ok();

    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::DdosPolicies).await?;
    {
        let _serial = state.swap_writes.lock().await;
        let mut svc = (**ddos.load()).clone();
        svc.add_policy(policy.clone())?;
        ddos.store(Arc::new(svc));
    }

    tracing::info!(rule_id = %rule_id, "DDoS policy created via API");
    let lifetime = keep_put(
        OverlaySection::DdosPolicies,
        &rule_id,
        &file_entry,
        claims.as_ref(),
    );

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Ddos,
        domain::audit::entity::AuditAction::RuleAdded,
        subject(claims.as_ref()),
        &rule_id,
        None,
        after_json,
    );

    Ok(said(
        lifetime,
        (
            StatusCode::CREATED,
            Json(DdosPolicyResponse::from_policy(&policy)),
        ),
    ))
}

/// `DELETE /api/v1/ddos/policies/{id}` - delete a `DDoS` policy.
#[utoipa::path(
    delete, path = "/api/v1/ddos/policies/{id}",
    tag = "DDoS",
    params(("id" = String, Path, description = "Policy identifier")),
    responses(
        (status = 204, description = "Policy deleted"),
        (status = 404, description = "Policy not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_ddos_policy(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let ddos = state.ddos_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "DDoS protection not enabled".to_string(),
    })?;

    refuse_if_file_only(&state, OverlaySection::DdosPolicies).await?;
    // The before snapshot is read off the same clone the removal changes.
    let before_json = {
        let _serial = state.swap_writes.lock().await;
        let mut svc = (**ddos.load()).clone();
        let before_json = svc
            .policies()
            .iter()
            .find(|p| p.id.0 == id)
            .and_then(|p| serde_json::to_string(p).ok());
        svc.remove_policy(&RuleId(id.clone()))?;
        ddos.store(Arc::new(svc));
        before_json
    };

    tracing::info!(rule_id = %id, "DDoS policy deleted via API");
    let lifetime = keep_remove(OverlaySection::DdosPolicies, &id, claims.as_ref());

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Ddos,
        domain::audit::entity::AuditAction::RuleRemoved,
        subject(claims.as_ref()),
        &id,
        before_json,
        None,
    );

    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

// ── Helpers ───────────────────────────────────────────────────────

fn format_status(status: DdosMitigationStatus) -> String {
    match status {
        DdosMitigationStatus::Detecting => "detecting".to_string(),
        DdosMitigationStatus::Active => "active".to_string(),
        DdosMitigationStatus::Mitigated => "mitigated".to_string(),
        DdosMitigationStatus::Expired => "expired".to_string(),
    }
}

/// Spell an attack type the way the configuration file and the create route
/// spell it.
///
/// `{:?}` would print `SynFlood`, whose lower-case form is `synflood` - a
/// word no configuration file, no error message and no other reading of this
/// product uses, and one the reader would then have to translate back before
/// posting it to the create route.
fn format_attack_type(attack_type: DdosAttackType) -> String {
    match attack_type {
        DdosAttackType::SynFlood => "syn_flood",
        DdosAttackType::UdpAmplification => "udp_amplification",
        DdosAttackType::IcmpFlood => "icmp_flood",
        DdosAttackType::RstFlood => "rst_flood",
        DdosAttackType::FinFlood => "fin_flood",
        DdosAttackType::AckFlood => "ack_flood",
        DdosAttackType::Volumetric => "volumetric",
    }
    .to_string()
}

fn format_action(action: DdosMitigationAction) -> String {
    match action {
        DdosMitigationAction::Alert => "alert",
        DdosMitigationAction::Throttle => "throttle",
        DdosMitigationAction::Block => "block",
    }
    .to_string()
}

fn parse_attack_type(s: &str) -> Result<DdosAttackType, ApiError> {
    match s.to_lowercase().as_str() {
        "syn_flood" | "synflood" => Ok(DdosAttackType::SynFlood),
        "udp_amplification" | "udpamplification" => Ok(DdosAttackType::UdpAmplification),
        "icmp_flood" | "icmpflood" => Ok(DdosAttackType::IcmpFlood),
        "rst_flood" | "rstflood" => Ok(DdosAttackType::RstFlood),
        "fin_flood" | "finflood" => Ok(DdosAttackType::FinFlood),
        "ack_flood" | "ackflood" => Ok(DdosAttackType::AckFlood),
        "volumetric" => Ok(DdosAttackType::Volumetric),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!(
                "invalid attack_type '{s}': expected syn_flood, udp_amplification, icmp_flood, \
                 rst_flood, fin_flood, ack_flood, or volumetric"
            ),
        }),
    }
}

fn parse_mitigation_action(s: &str) -> Result<DdosMitigationAction, ApiError> {
    match s.to_lowercase().as_str() {
        "alert" => Ok(DdosMitigationAction::Alert),
        "throttle" => Ok(DdosMitigationAction::Throttle),
        "block" => Ok(DdosMitigationAction::Block),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid mitigation_action '{s}': expected alert, throttle, or block"),
        }),
    }
}

fn parse_create_request(req: CreateDdosPolicyRequest) -> Result<DdosPolicy, ApiError> {
    validate_string_length("id", &req.id, MAX_ID_LENGTH)?;
    validate_string_length("attack_type", &req.attack_type, MAX_SHORT_STRING_LENGTH)?;
    validate_string_length(
        "mitigation_action",
        &req.mitigation_action,
        MAX_SHORT_STRING_LENGTH,
    )?;

    let attack_type = parse_attack_type(&req.attack_type)?;
    let mitigation_action = parse_mitigation_action(&req.mitigation_action)?;

    if req.detection_threshold_pps == 0 {
        return Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: "detection_threshold_pps must be > 0".to_string(),
        });
    }

    Ok(DdosPolicy {
        id: RuleId(req.id),
        attack_type,
        detection_threshold_pps: req.detection_threshold_pps,
        mitigation_action,
        auto_block_duration_secs: req.auto_block_duration_secs,
        enabled: req.enabled,
        country_thresholds: req.country_thresholds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_create_request() {
        let req = CreateDdosPolicyRequest {
            id: "ddos-001".to_string(),
            attack_type: "syn_flood".to_string(),
            detection_threshold_pps: 5000,
            mitigation_action: "block".to_string(),
            auto_block_duration_secs: 300,
            enabled: true,
            country_thresholds: None,
        };
        let policy = parse_create_request(req).unwrap();
        assert_eq!(policy.id.0, "ddos-001");
        assert_eq!(policy.attack_type, DdosAttackType::SynFlood);
        assert_eq!(policy.detection_threshold_pps, 5000);
        assert_eq!(policy.mitigation_action, DdosMitigationAction::Block);
    }

    #[test]
    fn parse_invalid_attack_type() {
        let req = CreateDdosPolicyRequest {
            id: "ddos-002".to_string(),
            attack_type: "invalid".to_string(),
            detection_threshold_pps: 5000,
            mitigation_action: "alert".to_string(),
            auto_block_duration_secs: 0,
            enabled: true,
            country_thresholds: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_zero_threshold() {
        let req = CreateDdosPolicyRequest {
            id: "ddos-003".to_string(),
            attack_type: "icmp_flood".to_string(),
            detection_threshold_pps: 0,
            mitigation_action: "alert".to_string(),
            auto_block_duration_secs: 0,
            enabled: true,
            country_thresholds: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_all_attack_types() {
        for ty in &[
            "syn_flood",
            "udp_amplification",
            "icmp_flood",
            "rst_flood",
            "fin_flood",
            "ack_flood",
            "volumetric",
        ] {
            assert!(parse_attack_type(ty).is_ok(), "failed for {ty}");
        }
    }

    #[test]
    fn parse_all_mitigation_actions() {
        for action in &["alert", "throttle", "block"] {
            assert!(
                parse_mitigation_action(action).is_ok(),
                "failed for {action}"
            );
        }
    }

    #[test]
    fn policy_response_from_domain() {
        let policy = DdosPolicy {
            id: RuleId("ddos-001".to_string()),
            attack_type: DdosAttackType::SynFlood,
            detection_threshold_pps: 5000,
            mitigation_action: DdosMitigationAction::Block,
            auto_block_duration_secs: 300,
            enabled: true,
            country_thresholds: None,
        };
        let resp = DdosPolicyResponse::from_policy(&policy);
        assert_eq!(resp.id, "ddos-001");
        assert_eq!(resp.detection_threshold_pps, 5000);
        assert!(resp.enabled);
    }

    /// Every type reads back in the spelling the create route takes, so a
    /// policy listed here can be posted straight back.
    #[test]
    fn every_attack_type_reads_back_in_the_spelling_it_is_written_in() {
        for ty in [
            DdosAttackType::SynFlood,
            DdosAttackType::UdpAmplification,
            DdosAttackType::IcmpFlood,
            DdosAttackType::RstFlood,
            DdosAttackType::FinFlood,
            DdosAttackType::AckFlood,
            DdosAttackType::Volumetric,
        ] {
            let word = format_attack_type(ty);
            assert_eq!(
                parse_attack_type(&word).expect("round trip"),
                ty,
                "failed for {word}"
            );
        }
        assert_eq!(format_attack_type(DdosAttackType::SynFlood), "syn_flood");
    }

    #[test]
    fn a_policy_says_which_countries_carry_their_own_threshold() {
        let policy = DdosPolicy {
            id: RuleId("ddos-geo".to_string()),
            attack_type: DdosAttackType::SynFlood,
            detection_threshold_pps: 5000,
            mitigation_action: DdosMitigationAction::Block,
            auto_block_duration_secs: 300,
            enabled: true,
            country_thresholds: Some(std::collections::HashMap::from([("KP".to_string(), 500)])),
        };
        let resp = DdosPolicyResponse::from_policy(&policy);
        assert_eq!(resp.country_thresholds.expect("thresholds")["KP"], 500);
    }

    #[test]
    fn an_attack_carries_the_country_a_block_policy_acts_on() {
        let mut attack = domain::ddos::entity::DdosAttack::new(
            "atk-1".to_string(),
            DdosAttackType::SynFlood,
            1_000_000_000,
        );
        attack.src_country = Some("KP".to_string());
        attack.last_seen_ns = 9_000_000_000;

        let resp = DdosAttackResponse::from_attack(&attack);
        assert_eq!(resp.attack_type, "syn_flood");
        assert_eq!(resp.src_country.as_deref(), Some("KP"));
        assert_eq!(resp.last_seen_ns, 9_000_000_000);
    }

    #[test]
    fn an_attack_no_country_was_resolved_for_carries_none() {
        let attack = domain::ddos::entity::DdosAttack::new(
            "atk-2".to_string(),
            DdosAttackType::Volumetric,
            1_000_000_000,
        );
        let resp = DdosAttackResponse::from_attack(&attack);
        assert!(resp.src_country.is_none());
        assert_eq!(resp.attack_type, "volumetric");
    }
}
