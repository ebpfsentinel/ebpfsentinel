use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::Response;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::overlay::{OverlaySection, pair_id};
use domain::zone::entity::{Zone, ZonePair, ZonePolicy};
use domain::zone::error::ZoneError;
use infrastructure::config::{ZoneEntryConfig, ZonePairConfig};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::write_lifetime::Lifetime;

// ── Response DTOs ─────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct ZoneStatusResponse {
    pub enabled: bool,
    pub zone_count: usize,
    pub policy_count: usize,
}

#[derive(Serialize, ToSchema)]
pub struct ZoneResponse {
    pub id: String,
    pub interfaces: Vec<String>,
    pub default_policy: String,
}

#[derive(Serialize, ToSchema)]
pub struct ZonePolicyResponse {
    /// Stable identifier `{from}__{to}` for API addressing.
    pub id: String,
    pub from: String,
    pub to: String,
    pub policy: String,
    /// Alias of `policy`, exposed under the `action` field name.
    pub action: String,
}

impl ZonePolicyResponse {
    fn from_pair(p: &ZonePair) -> Self {
        let policy = format_zone_policy(p.policy).to_string();
        Self {
            id: format!("{}__{}", p.from, p.to),
            from: p.from.clone(),
            to: p.to.clone(),
            action: policy.clone(),
            policy,
        }
    }
}

fn format_zone_policy(policy: ZonePolicy) -> &'static str {
    match policy {
        ZonePolicy::Allow => "allow",
        ZonePolicy::Deny => "deny",
    }
}

/// Read a policy word in the vocabulary the configuration file reads, so a
/// zone written in a file and the same zone posted here mean the same thing.
/// A word outside it is refused rather than turned into a deny: `permit` used
/// to be read as `deny`, which is the opposite of what the caller asked for.
fn parse_zone_action(action: &str) -> Result<ZonePolicy, ApiError> {
    ZonePolicy::parse(action).ok_or(ApiError::BadRequest {
        code: domain::error_code::ZONE_INVALID,
        message: format!(
            "unknown policy '{action}', expected one of: {}",
            ZonePolicy::WORDS
        ),
    })
}

fn map_zone_error(err: &ZoneError) -> ApiError {
    match err {
        ZoneError::NotFound { id } => ApiError::NotFound {
            code: domain::error_code::ZONE_NOT_FOUND,
            message: format!("zone not found: {id}"),
        },
        ZoneError::PairNotFound { from, to } => ApiError::NotFound {
            code: domain::error_code::ZONE_POLICY_NOT_FOUND,
            message: format!("zone policy not found: {from} -> {to}"),
        },
        ZoneError::Duplicate { id } => ApiError::Conflict {
            code: domain::error_code::ZONE_CONFLICT,
            message: format!("duplicate zone: {id}"),
        },
        ZoneError::Invalid { reason } => ApiError::BadRequest {
            code: domain::error_code::ZONE_INVALID,
            message: reason.clone(),
        },
    }
}

// ── Request DTOs ──────────────────────────────────────────────────

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateZoneRequest {
    /// Zone name; used as the zone identifier.
    pub name: String,
    /// Network interfaces grouped into this zone. A zone with no interface
    /// carries no traffic: the datapath matches on the ingress interface.
    #[serde(default)]
    pub interfaces: Option<Vec<String>>,
    /// Policy applied when no rule and no inter-zone policy decided the
    /// packet. `allow`, `permit` and `accept` permit; `deny`, `drop` and
    /// `reject` deny, as does an absent value. Any other word is refused.
    #[serde(default)]
    pub default_policy: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateZonePolicyRequest {
    /// Source zone identifier.
    pub source_zone: String,
    /// Destination zone identifier.
    pub dest_zone: String,
    /// `allow`, `permit` or `accept` to permit traffic; `deny`, `drop` or
    /// `reject` to deny it. Any other word is refused.
    pub action: String,
}

// ── Handlers ──────────────────────────────────────────────────────

/// `GET /api/v1/zones/status` - zone service status.
#[utoipa::path(
    get, path = "/api/v1/zones/status",
    tag = "Zones",
    responses((status = 200, description = "Zone status", body = ZoneStatusResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn zone_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ZoneStatusResponse>, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    let svc = zone.read().await;
    Ok(Json(ZoneStatusResponse {
        enabled: svc.enabled(),
        zone_count: svc.zone_count(),
        policy_count: svc.policy_count(),
    }))
}

/// `GET /api/v1/zones` - list security zones.
#[utoipa::path(
    get, path = "/api/v1/zones",
    tag = "Zones",
    responses((status = 200, description = "Zone list", body = Vec<ZoneResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_zones(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ZoneResponse>>, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    let svc = zone.read().await;
    let zones: Vec<ZoneResponse> = svc
        .zones()
        .iter()
        .map(|z| ZoneResponse {
            id: z.id.clone(),
            interfaces: z.interfaces.clone(),
            default_policy: format_zone_policy(z.default_policy).to_string(),
        })
        .collect();
    Ok(Json(zones))
}

/// `GET /api/v1/zones/policies` - list inter-zone policies.
#[utoipa::path(
    get, path = "/api/v1/zones/policies",
    tag = "Zones",
    responses((status = 200, description = "Zone policies", body = Vec<ZonePolicyResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_zone_policies(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ZonePolicyResponse>>, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    let svc = zone.read().await;
    let policies: Vec<ZonePolicyResponse> = svc
        .zone_policies()
        .iter()
        .map(ZonePolicyResponse::from_pair)
        .collect();
    Ok(Json(policies))
}

/// `POST /api/v1/zones` - create a security zone.
#[utoipa::path(
    post, path = "/api/v1/zones",
    tag = "Zones",
    request_body = CreateZoneRequest,
    responses((status = 201, description = "Zone created", body = ZoneResponse),
        (status = 400, description = "Invalid zone", body = ErrorBody),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 409, description = "Zone conflict", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_zone(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateZoneRequest>,
) -> Result<Response, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::Zones).await?;
    let new_zone = Zone {
        id: req.name,
        interfaces: req.interfaces.unwrap_or_default(),
        default_policy: req
            .default_policy
            .as_deref()
            .map_or(Ok(ZonePolicy::Deny), parse_zone_action)?,
    };
    let mut svc = zone.write().await;
    svc.add_zone(new_zone.clone())
        .map_err(|e| map_zone_error(&e))?;
    drop(svc);
    let default_policy = format_zone_policy(new_zone.default_policy).to_string();
    // A zone with no interface is one the file refuses: it runs, and the
    // answer says it lasts until the next reload.
    let lifetime = if new_zone.interfaces.is_empty() {
        Lifetime::UntilReload
    } else {
        keep_put(
            OverlaySection::Zones,
            &new_zone.id,
            &ZoneEntryConfig {
                id: new_zone.id.clone(),
                interfaces: new_zone.interfaces.clone(),
                default_policy: default_policy.clone(),
            },
            claims.as_ref(),
        )
    };
    Ok(said(
        lifetime,
        (
            axum::http::StatusCode::CREATED,
            Json(ZoneResponse {
                id: new_zone.id,
                interfaces: new_zone.interfaces,
                default_policy,
            }),
        ),
    ))
}

/// `DELETE /api/v1/zones/{id}` - remove a security zone.
#[utoipa::path(
    delete, path = "/api/v1/zones/{id}",
    tag = "Zones",
    params(("id" = String, Path, description = "Zone identifier")),
    responses((status = 204, description = "Zone deleted"),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "Zone not found", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_zone(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::Zones).await?;
    let mut svc = zone.write().await;
    svc.remove_zone(&id).map_err(|e| map_zone_error(&e))?;
    drop(svc);
    let lifetime = keep_remove(OverlaySection::Zones, &id, claims.as_ref());
    Ok(said(lifetime, axum::http::StatusCode::NO_CONTENT))
}

/// `POST /api/v1/zones/policies` - create an inter-zone policy.
#[utoipa::path(
    post, path = "/api/v1/zones/policies",
    tag = "Zones",
    request_body = CreateZonePolicyRequest,
    responses((status = 201, description = "Zone policy created", body = ZonePolicyResponse),
        (status = 400, description = "Invalid policy", body = ErrorBody),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_zone_policy(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateZonePolicyRequest>,
) -> Result<Response, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::ZonePolicies).await?;
    let pair = ZonePair {
        from: req.source_zone,
        to: req.dest_zone,
        policy: parse_zone_action(&req.action)?,
    };
    let mut svc = zone.write().await;
    svc.add_policy(pair.clone())
        .map_err(|e| map_zone_error(&e))?;
    drop(svc);
    let lifetime = keep_put(
        OverlaySection::ZonePolicies,
        &pair_id(&pair.from, &pair.to),
        &ZonePairConfig {
            from: pair.from.clone(),
            to: pair.to.clone(),
            policy: format_zone_policy(pair.policy).to_string(),
        },
        claims.as_ref(),
    );
    Ok(said(
        lifetime,
        (
            axum::http::StatusCode::CREATED,
            Json(ZonePolicyResponse::from_pair(&pair)),
        ),
    ))
}

/// `DELETE /api/v1/zones/policies/{id}` - remove an inter-zone policy.
#[utoipa::path(
    delete, path = "/api/v1/zones/policies/{id}",
    tag = "Zones",
    params(("id" = String, Path, description = "Policy identifier `{from}__{to}`")),
    responses((status = 204, description = "Zone policy deleted"),
        (status = 400, description = "Invalid policy id", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "Zone policy not found", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_zone_policy(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let zone = state.zone_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Zone service not enabled".to_string(),
    })?;
    let (from, to) = id.split_once("__").ok_or(ApiError::BadRequest {
        code: domain::error_code::INVALID_POLICY_ID,
        message: "policy id must be of the form '{from}__{to}'".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::ZonePolicies).await?;
    let mut svc = zone.write().await;
    svc.remove_policy(from, to)
        .map_err(|e| map_zone_error(&e))?;
    drop(svc);
    let lifetime = keep_remove(
        OverlaySection::ZonePolicies,
        &pair_id(from, to),
        claims.as_ref(),
    );
    Ok(said(lifetime, axum::http::StatusCode::NO_CONTENT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_permitting_word_the_config_file_takes_permits_here_too() {
        for word in ["allow", "permit", "accept", "ALLOW", "Permit"] {
            assert_eq!(parse_zone_action(word).unwrap(), ZonePolicy::Allow);
        }
    }

    #[test]
    fn every_denying_word_the_config_file_takes_denies_here_too() {
        for word in ["deny", "drop", "reject", "DENY", "Reject"] {
            assert_eq!(parse_zone_action(word).unwrap(), ZonePolicy::Deny);
        }
    }

    #[test]
    fn a_word_outside_the_vocabulary_is_refused_rather_than_denied() {
        let err = parse_zone_action("pass").unwrap_err();
        match err {
            ApiError::BadRequest { code, ref message } => {
                assert_eq!(code, domain::error_code::ZONE_INVALID);
                assert!(message.contains("pass"), "{message}");
                assert!(message.contains("permit"), "{message}");
            }
            other => panic!("expected a bad request, got {other:?}"),
        }
    }
}
