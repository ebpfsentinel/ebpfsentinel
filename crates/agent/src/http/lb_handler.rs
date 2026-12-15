use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::loadbalancer::entity::{
    LbAlgorithm, LbBackend, LbForwardingMode, LbProtocol, LbService,
};
use domain::loadbalancer::vip::{AnnounceRole, Vip, VipAnnounceConfig};
use domain::overlay::{OverlaySection, WHOLE_SECTION_ID};
use domain::routing::entity::{HealthCheck, HealthCheckProto};
use infrastructure::config::{LbBackendConfig, LbHealthCheckConfig, LbServiceCfg, VipConfig};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::middleware::auth::subject;
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::validation::{MAX_ID_LENGTH, MAX_SHORT_STRING_LENGTH, validate_string_length};

// ── Response DTOs ─────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct LbStatusResponse {
    pub enabled: bool,
    pub service_count: usize,
}

#[derive(Serialize, ToSchema)]
pub struct LbServiceResponse {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// Destination address the service answers on, omitted when it answers
    /// on every address on its port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    pub listen_port: u16,
    pub algorithm: String,
    pub mode: String,
    pub backend_count: usize,
    /// Whether the service carries a health check at all. A backend of a
    /// service that carries none starts healthy and is never probed, so its
    /// status is a default rather than a measurement.
    pub health_checked: bool,
    pub enabled: bool,
}

impl LbServiceResponse {
    fn from_service(s: &LbService) -> Self {
        Self {
            id: s.id.0.clone(),
            name: s.name.clone(),
            protocol: s.protocol.as_str().to_string(),
            listen_addr: s.listen_addr.map(|a| a.to_string()),
            listen_port: s.listen_port,
            algorithm: s.algorithm.as_str().to_string(),
            mode: s.mode.as_str().to_string(),
            backend_count: s.backends.len(),
            health_checked: s.health_check.is_some(),
            enabled: s.enabled,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct LbServiceDetailResponse {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// Destination address the service answers on, omitted when it answers
    /// on every address on its port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    pub listen_port: u16,
    pub algorithm: String,
    pub mode: String,
    pub enabled: bool,
    /// The probe behind the backend statuses below, omitted where the service
    /// carries none and nothing is ever measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check: Option<LbHealthCheckResponse>,
    pub backends: Vec<LbBackendResponse>,
}

/// What a service is probed with, in the words the configuration file used.
///
/// The probe carries no target of its own: every enabled backend is reached on
/// the address and port it serves on.
#[derive(Serialize, ToSchema)]
pub struct LbHealthCheckResponse {
    pub protocol: String,
    pub interval_secs: u32,
    pub timeout_secs: u32,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
}

impl From<&HealthCheck> for LbHealthCheckResponse {
    fn from(hc: &HealthCheck) -> Self {
        Self {
            protocol: match hc.protocol {
                HealthCheckProto::Icmp => "icmp".to_string(),
                HealthCheckProto::Tcp { .. } => "tcp".to_string(),
            },
            interval_secs: hc.interval_secs,
            timeout_secs: hc.timeout_secs,
            failure_threshold: hc.failure_threshold,
            recovery_threshold: hc.recovery_threshold,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct LbBackendResponse {
    pub id: String,
    pub addr: String,
    pub port: u16,
    pub weight: u32,
    pub enabled: bool,
    pub same_segment: bool,
    pub status: String,
    /// Whether anything ever measured the status above. A backend of a service
    /// with no health check, a disabled backend and a backend of a disabled
    /// service are never probed, and each of them reads `healthy` for ever.
    pub probed: bool,
    pub active_connections: u64,
}

// ── Request DTOs ──────────────────────────────────────────────────

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateLbServiceRequest {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// Destination address the service answers on, a virtual address.
    /// Omitted, the service answers on every address on its port.
    #[serde(default)]
    pub listen_addr: Option<String>,
    pub listen_port: u16,
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    pub backends: Vec<CreateLbBackendRequest>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Probe run against every enabled backend, which leaves the balancing
    /// set past `failure_threshold` failures and comes back after
    /// `recovery_threshold` successes. Omitted, nothing probes the backends.
    #[serde(default)]
    pub health_check: Option<CreateLbHealthCheckRequest>,
}

/// A backend probe, with the defaults the configuration file uses.
///
/// It carries no target of its own: every enabled backend is reached on the
/// address and port it serves on.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateLbHealthCheckRequest {
    /// `tcp` (connect to the backend's port) or `icmp` (echo).
    #[serde(default = "default_hc_protocol")]
    pub protocol: String,
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u32,
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u32,
    #[serde(default = "default_hc_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_hc_threshold")]
    pub recovery_threshold: u32,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateLbBackendRequest {
    pub id: String,
    pub addr: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub same_segment: bool,
}

fn default_algorithm() -> String {
    "round_robin".to_string()
}
fn default_mode() -> String {
    "dnat".to_string()
}
fn default_weight() -> u32 {
    1
}
fn default_hc_protocol() -> String {
    "tcp".to_string()
}
fn default_hc_interval() -> u32 {
    10
}
fn default_hc_timeout() -> u32 {
    5
}
fn default_hc_threshold() -> u32 {
    3
}
fn default_enabled() -> bool {
    true
}

// ── Handlers ──────────────────────────────────────────────────────

/// `GET /api/v1/lb/status` - load balancer status.
#[utoipa::path(
    get, path = "/api/v1/lb/status",
    tag = "Load Balancer",
    responses((status = 200, description = "LB status", body = LbStatusResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn lb_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<LbStatusResponse>, ApiError> {
    let lb = state
        .loadbalancer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "Load balancer not enabled".to_string(),
        })?;
    let svc = lb.read().await;
    Ok(Json(LbStatusResponse {
        enabled: svc.enabled(),
        service_count: svc.service_count(),
    }))
}

/// `GET /api/v1/lb/services` - list LB services.
#[utoipa::path(
    get, path = "/api/v1/lb/services",
    tag = "Load Balancer",
    responses((status = 200, description = "LB services", body = Vec<LbServiceResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_lb_services(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<LbServiceResponse>>, ApiError> {
    let lb = state
        .loadbalancer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "Load balancer not enabled".to_string(),
        })?;
    let svc = lb.read().await;
    let services: Vec<LbServiceResponse> = svc
        .services()
        .iter()
        .map(|s| LbServiceResponse::from_service(s))
        .collect();
    Ok(Json(services))
}

/// `GET /api/v1/lb/services/{id}` - get LB service detail.
#[utoipa::path(
    get, path = "/api/v1/lb/services/{id}",
    tag = "Load Balancer",
    params(("id" = String, Path, description = "Service identifier")),
    responses(
        (status = 200, description = "Service detail", body = LbServiceDetailResponse),
        (status = 404, description = "Not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_lb_service(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<LbServiceDetailResponse>, ApiError> {
    let lb = state
        .loadbalancer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "Load balancer not enabled".to_string(),
        })?;
    let svc = lb.read().await;
    let services = svc.services();
    let service = services
        .iter()
        .find(|s| s.id.0 == id)
        .ok_or(ApiError::NotFound {
            code: domain::error_code::NOT_FOUND,
            message: format!("service '{id}' not found"),
        })?;

    let probing = probes_backends(service);
    let backends: Vec<LbBackendResponse> = match svc.backend_states(&id) {
        Some(states) => states
            .iter()
            .map(|bs| LbBackendResponse {
                id: bs.backend.id.clone(),
                addr: bs.backend.addr.to_string(),
                port: bs.backend.port,
                weight: bs.backend.weight,
                enabled: bs.backend.enabled,
                same_segment: bs.backend.same_segment,
                status: bs.status.as_str().to_string(),
                probed: probing && bs.backend.enabled,
                active_connections: bs.active_connections,
            })
            .collect(),
        None => service
            .backends
            .iter()
            .map(|b| LbBackendResponse {
                id: b.id.clone(),
                addr: b.addr.to_string(),
                port: b.port,
                weight: b.weight,
                enabled: b.enabled,
                same_segment: b.same_segment,
                status: "healthy".to_string(),
                probed: false,
                active_connections: 0,
            })
            .collect(),
    };

    Ok(Json(LbServiceDetailResponse {
        id: service.id.0.clone(),
        name: service.name.clone(),
        protocol: service.protocol.as_str().to_string(),
        listen_addr: service.listen_addr.map(|a| a.to_string()),
        listen_port: service.listen_port,
        algorithm: service.algorithm.as_str().to_string(),
        mode: service.mode.as_str().to_string(),
        enabled: service.enabled,
        health_check: service
            .health_check
            .as_ref()
            .map(LbHealthCheckResponse::from),
        backends,
    }))
}

/// `POST /api/v1/lb/services` - create an LB service.
#[utoipa::path(
    post, path = "/api/v1/lb/services",
    tag = "Load Balancer",
    request_body = CreateLbServiceRequest,
    responses(
        (status = 201, description = "Service created", body = LbServiceResponse),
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
pub async fn create_lb_service(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateLbServiceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let file_entry = service_file_entry(&req);
    let service = parse_create_request(req)?;
    let rule_id = service.id.0.clone();
    let after_json = serde_json::to_string(&service).ok();

    let lb = state
        .loadbalancer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "Load balancer not enabled".to_string(),
        })?;
    refuse_if_file_only(&state, OverlaySection::LbServices).await?;
    let mut svc = lb.write().await;
    svc.add_service(service.clone())?;
    drop(svc);

    tracing::info!(rule_id = %rule_id, "LB service created via API");
    let lifetime = keep_put(
        OverlaySection::LbServices,
        &rule_id,
        &file_entry,
        claims.as_ref(),
    );

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Loadbalancer,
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
            Json(LbServiceResponse::from_service(&service)),
        ),
    ))
}

/// `DELETE /api/v1/lb/services/{id}` - delete an LB service.
#[utoipa::path(
    delete, path = "/api/v1/lb/services/{id}",
    tag = "Load Balancer",
    params(("id" = String, Path, description = "Service identifier")),
    responses(
        (status = 204, description = "Service deleted"),
        (status = 404, description = "Not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_lb_service(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let lb = state
        .loadbalancer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "Load balancer not enabled".to_string(),
        })?;

    refuse_if_file_only(&state, OverlaySection::LbServices).await?;
    let before_json = {
        let svc = lb.read().await;
        svc.services()
            .iter()
            .find(|s| s.id.0 == id)
            .and_then(|s| serde_json::to_string(s).ok())
    };

    let mut svc = lb.write().await;
    svc.remove_service(&domain::common::entity::RuleId(id.clone()))?;
    drop(svc);

    tracing::info!(rule_id = %id, "LB service deleted via API");
    let lifetime = keep_remove(OverlaySection::LbServices, &id, claims.as_ref());

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Loadbalancer,
        domain::audit::entity::AuditAction::RuleRemoved,
        subject(claims.as_ref()),
        &id,
        before_json,
        None,
    );

    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

// ── VIP announcer DTOs ────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct LbVipStatusResponse {
    /// `disabled`, `primary`, `standby`, or `elected`.
    pub role: String,
    /// L2 interface VIPs egress on (empty when role is disabled).
    pub interface: String,
    /// Whether this node currently answers ARP / sends gratuitous ARP.
    pub is_speaker: bool,
    /// Milliseconds left on the speaker grant of an `elected` node, absent
    /// when it holds none. The node falls silent when this reaches zero
    /// without a renewal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_remaining_ms: Option<u64>,
    /// Number of self-owned bindings registered in the kernel
    /// `SELF_OWNED_BINDINGS` map.
    pub bindings_count: usize,
    /// Whether the kernel ARP responder is loaded and answers ARP requests
    /// for the VIPs while this node speaks.
    pub arp_responder: bool,
    /// Why the ARP responder is not running while a role is set (the
    /// firewall is off, or the program did not load). Gratuitous ARP on
    /// takeover and the BGP export run without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arp_responder_reason: Option<String>,
    pub vips: Vec<LbVipResponse>,
}

#[derive(Serialize, ToSchema)]
pub struct LbVipResponse {
    pub name: String,
    pub addr: String,
    /// Forged ARP replies emitted for this VIP since program load
    /// (per-CPU summed kernel counter).
    pub arp_replies: u64,
    /// Whether this VIP is currently in the self-whitelist (true when
    /// the node is speaker and the binding has been written).
    pub self_announced: bool,
}

#[derive(Serialize, ToSchema)]
pub struct LbVipBgpResponse {
    /// Whether BGP announcement is on.
    pub enabled: bool,
    /// Whether this node exports a route for its VIPs right now.
    pub exporting: bool,
    /// Why the last push to, or read of, the BGP daemon failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub sessions: Vec<LbVipBgpSessionResponse>,
}

#[derive(Serialize, ToSchema)]
pub struct LbVipBgpSessionResponse {
    pub peer: String,
    /// `Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm`,
    /// `Established`, or `Down` when the daemon holds it switched off.
    pub state: String,
    /// When the session entered that state, as the daemon reports it.
    pub since: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LbVipAnnounceRequest {
    /// `disabled`, `primary`, `standby`, or `elected`.
    #[serde(default = "default_vip_role")]
    pub role: String,
    /// L2 interface VIPs egress on. Required unless role is disabled.
    #[serde(default)]
    pub interface: String,
    /// VIPs this node owns. Must be non-empty unless role is disabled,
    /// and ignored when it is.
    #[serde(default)]
    pub vips: Vec<LbVipRequest>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LbVipRequest {
    pub name: String,
    pub addr: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LbVipGrantRequest {
    /// How long this node speaks for its VIPs unless renewed, in seconds,
    /// at most 300. Zero releases the role at once.
    pub seconds: u32,
}

fn default_vip_role() -> String {
    "disabled".to_string()
}

// ── VIP announcer handlers ────────────────────────────────────────

/// `GET /api/v1/lb/vips` - VIP announcer status.
#[utoipa::path(
    get, path = "/api/v1/lb/vips",
    tag = "Load Balancer",
    responses(
        (status = 200, description = "VIP announcer status", body = LbVipStatusResponse),
        (status = 404, description = "VIP announcer not enabled", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_lb_vips(
    State(state): State<Arc<AppState>>,
) -> Result<Json<LbVipStatusResponse>, ApiError> {
    let svc = state
        .vip_announcer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "VIP announcer not enabled".to_string(),
        })?;
    let svc = svc.read().await;
    Ok(Json(snapshot_status(&svc)?))
}

/// `GET /api/v1/lb/vips/bgp` - BGP sessions announcing the VIPs.
#[utoipa::path(
    get, path = "/api/v1/lb/vips/bgp",
    tag = "Load Balancer",
    responses(
        (status = 200, description = "BGP announcement status", body = LbVipBgpResponse),
        (status = 404, description = "VIP announcer not enabled", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_lb_vip_bgp(
    State(state): State<Arc<AppState>>,
) -> Result<Json<LbVipBgpResponse>, ApiError> {
    let svc = state
        .vip_announcer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "VIP announcer not enabled".to_string(),
        })?;
    let svc = svc.read().await;
    Ok(Json(LbVipBgpResponse {
        enabled: svc.bgp_enabled(),
        exporting: svc.bgp_enabled() && svc.is_speaker(),
        error: svc.bgp_error().map(str::to_string),
        sessions: svc
            .bgp_sessions()
            .iter()
            .map(|s| LbVipBgpSessionResponse {
                peer: s.peer.clone(),
                state: s.state.clone(),
                since: s.since.clone(),
                last_error: s.last_error.clone(),
            })
            .collect(),
    }))
}

/// `POST /api/v1/lb/vips` - apply a new VIP announce configuration.
#[utoipa::path(
    post, path = "/api/v1/lb/vips",
    tag = "Load Balancer",
    request_body = LbVipAnnounceRequest,
    responses(
        (status = 200, description = "Configuration applied", body = LbVipStatusResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 404, description = "VIP announcer not enabled", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn apply_lb_announce(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<LbVipAnnounceRequest>,
) -> Result<Response, ApiError> {
    let cfg = parse_vip_announce_request(req)?;
    let after_role = cfg.role.as_str().to_string();
    let after_json = serde_json::to_string(&cfg).ok();
    // The announce block as the file carries it, without the BGP block:
    // that one stays as the file has it.
    let file_entry = serde_json::json!({
        "role": cfg.role.as_str(),
        "interface": cfg.interface,
        "vips": cfg
            .vips
            .iter()
            .map(|v| VipConfig {
                name: v.name.clone(),
                addr: v.addr.to_string(),
            })
            .collect::<Vec<_>>(),
    });

    let svc = state
        .vip_announcer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "VIP announcer not enabled".to_string(),
        })?;
    refuse_if_file_only(&state, OverlaySection::LbAnnounce).await?;
    let mut guard = svc.write().await;
    guard.configure(cfg).map_err(|e| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: e.to_string(),
    })?;
    let status = snapshot_status(&guard)?;
    drop(guard);

    tracing::info!(role = %after_role, "VIP announce configuration applied via API");
    let lifetime = keep_put(
        OverlaySection::LbAnnounce,
        WHOLE_SECTION_ID,
        &file_entry,
        claims.as_ref(),
    );

    state.audit_service.record_api_rule_change(
        domain::audit::entity::AuditComponent::Loadbalancer,
        domain::audit::entity::AuditAction::RuleAdded,
        subject(claims.as_ref()),
        "lb-announce",
        None,
        after_json,
    );

    Ok(said(lifetime, Json(status)))
}

/// `POST /api/v1/lb/vips/grant` - grant or release the speaker role of an
/// `elected` node.
///
/// The elector calls it again before the grant runs out; a node that hears
/// nothing falls silent on its own clock. Only a change of speaker is
/// audited, never a renewal, so the trail records who answered for the
/// address and not every heartbeat.
#[utoipa::path(
    post, path = "/api/v1/lb/vips/grant",
    tag = "Load Balancer",
    request_body = LbVipGrantRequest,
    responses(
        (status = 200, description = "Grant applied", body = LbVipStatusResponse),
        (status = 400, description = "Node is not elected, or the grant is too long", body = ErrorBody),
        (status = 404, description = "VIP announcer not enabled", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn grant_lb_vip_speaker(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<LbVipGrantRequest>,
) -> Result<Json<LbVipStatusResponse>, ApiError> {
    let svc = state
        .vip_announcer_service
        .as_ref()
        .ok_or(ApiError::NotFound {
            code: domain::error_code::SERVICE_NOT_AVAILABLE,
            message: "VIP announcer not enabled".to_string(),
        })?;
    let mut guard = svc.write().await;
    let was_speaking = guard.is_speaker();
    guard
        .grant(req.seconds, Instant::now())
        .map_err(|e| ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: e.to_string(),
        })?;
    let speaking = guard.is_speaker();
    let status = snapshot_status(&guard)?;
    drop(guard);

    if speaking != was_speaking {
        let (action, before, after) = if speaking {
            (
                domain::audit::entity::AuditAction::RuleAdded,
                None,
                Some(serde_json::json!({"speaker": true, "seconds": req.seconds}).to_string()),
            )
        } else {
            (
                domain::audit::entity::AuditAction::RuleRemoved,
                Some(serde_json::json!({"speaker": true}).to_string()),
                None,
            )
        };
        state.audit_service.record_api_rule_change(
            domain::audit::entity::AuditComponent::Loadbalancer,
            action,
            subject(claims.as_ref()),
            "lb-speaker",
            before,
            after,
        );
    }

    Ok(Json(status))
}

fn snapshot_status(
    svc: &application::vip_announcer_service_impl::VipAnnouncerService,
) -> Result<LbVipStatusResponse, ApiError> {
    let mut vips = Vec::with_capacity(svc.vips().len());
    for vip in svc.vips() {
        let arp_replies = svc.arp_replies(vip.addr).map_err(|e| ApiError::Internal {
            message: e.to_string(),
        })?;
        vips.push(LbVipResponse {
            name: vip.name.clone(),
            addr: vip.addr.to_string(),
            arp_replies,
            self_announced: svc.vip_is_self_announced(vip.addr),
        });
    }
    Ok(LbVipStatusResponse {
        role: svc.role().to_string(),
        interface: svc.interface().to_string(),
        is_speaker: svc.is_speaker(),
        grant_remaining_ms: svc
            .grant_remaining(Instant::now())
            .map(|left| u64::try_from(left.as_millis()).unwrap_or(u64::MAX)),
        bindings_count: svc.bindings_count(),
        arp_responder: svc.responder_loaded(),
        arp_responder_reason: svc.responder_absent().map(str::to_string),
        vips,
    })
}

fn parse_announce_role(s: &str) -> Result<AnnounceRole, ApiError> {
    match s.trim().to_lowercase().as_str() {
        "" | "disabled" | "off" | "none" => Ok(AnnounceRole::Disabled),
        "primary" | "speaker" | "active" => Ok(AnnounceRole::Primary),
        "standby" | "passive" | "backup" => Ok(AnnounceRole::Standby),
        "elected" => Ok(AnnounceRole::Elected),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!(
                "invalid announce role '{s}': expected disabled, primary, standby, or elected"
            ),
        }),
    }
}

fn parse_vip_announce_request(req: LbVipAnnounceRequest) -> Result<VipAnnounceConfig, ApiError> {
    validate_string_length("role", &req.role, MAX_SHORT_STRING_LENGTH)?;
    validate_string_length("interface", &req.interface, MAX_SHORT_STRING_LENGTH)?;
    let role = parse_announce_role(&req.role)?;
    let mut vips = Vec::with_capacity(req.vips.len());
    for v in req.vips {
        validate_string_length("vip.name", &v.name, MAX_SHORT_STRING_LENGTH)?;
        validate_string_length("vip.addr", &v.addr, MAX_SHORT_STRING_LENGTH)?;
        let addr: std::net::IpAddr = v.addr.parse().map_err(|_| ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid vip address '{}'", v.addr),
        })?;
        vips.push(Vip { name: v.name, addr });
    }
    let cfg = VipAnnounceConfig {
        role,
        interface: req.interface,
        vips,
    };
    cfg.validate().map_err(|e| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: e.to_string(),
    })?;
    Ok(cfg)
}

// ── Helpers ───────────────────────────────────────────────────────

fn parse_protocol(s: &str) -> Result<LbProtocol, ApiError> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(LbProtocol::Tcp),
        "udp" => Ok(LbProtocol::Udp),
        "tls_passthrough" | "tls" => Ok(LbProtocol::TlsPassthrough),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid protocol '{s}': expected tcp, udp, or tls_passthrough"),
        }),
    }
}

fn parse_algorithm(s: &str) -> Result<LbAlgorithm, ApiError> {
    match s.to_lowercase().as_str() {
        "round_robin" | "roundrobin" => Ok(LbAlgorithm::RoundRobin),
        "weighted" => Ok(LbAlgorithm::Weighted),
        "ip_hash" | "iphash" => Ok(LbAlgorithm::IpHash),
        "least_conn" | "leastconn" => Ok(LbAlgorithm::LeastConn),
        "maglev" => Ok(LbAlgorithm::Maglev),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!(
                "invalid algorithm '{s}': expected round_robin, weighted, ip_hash, least_conn, or maglev"
            ),
        }),
    }
}

fn parse_mode(s: &str) -> Result<LbForwardingMode, ApiError> {
    match s.to_lowercase().as_str() {
        "dnat" => Ok(LbForwardingMode::Dnat),
        "l2dsr" | "l2_dsr" | "dsr" => Ok(LbForwardingMode::L2Dsr),
        _ => Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid mode '{s}': expected dnat or l2dsr"),
        }),
    }
}

/// A service as the configuration file carries it, health check included.
fn service_file_entry(req: &CreateLbServiceRequest) -> LbServiceCfg {
    LbServiceCfg {
        id: req.id.clone(),
        name: req.name.clone(),
        protocol: req.protocol.clone(),
        listen_addr: req.listen_addr.clone(),
        listen_port: req.listen_port,
        algorithm: req.algorithm.clone(),
        mode: req.mode.clone(),
        backends: req
            .backends
            .iter()
            .map(|be| LbBackendConfig {
                id: be.id.clone(),
                addr: be.addr.clone(),
                port: be.port,
                weight: be.weight,
                enabled: be.enabled,
                same_segment: be.same_segment,
            })
            .collect(),
        enabled: req.enabled,
        health_check: req.health_check.as_ref().map(|hc| LbHealthCheckConfig {
            protocol: hc.protocol.clone(),
            interval_secs: u64::from(hc.interval_secs),
            timeout_secs: u64::from(hc.timeout_secs),
            unhealthy_threshold: hc.failure_threshold,
            healthy_threshold: hc.recovery_threshold,
        }),
    }
}

fn parse_create_request(req: CreateLbServiceRequest) -> Result<LbService, ApiError> {
    validate_string_length("id", &req.id, MAX_ID_LENGTH)?;
    validate_string_length("name", &req.name, MAX_SHORT_STRING_LENGTH)?;
    validate_string_length("protocol", &req.protocol, MAX_SHORT_STRING_LENGTH)?;
    validate_string_length("algorithm", &req.algorithm, MAX_SHORT_STRING_LENGTH)?;
    validate_string_length("mode", &req.mode, MAX_SHORT_STRING_LENGTH)?;

    let protocol = parse_protocol(&req.protocol)?;
    let algorithm = parse_algorithm(&req.algorithm)?;
    let mode = parse_mode(&req.mode)?;

    if req.listen_port == 0 {
        return Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: "listen_port must be > 0".to_string(),
        });
    }

    let listen_addr = match req.listen_addr.as_deref() {
        None => None,
        Some(addr) => {
            validate_string_length("listen_addr", addr, MAX_SHORT_STRING_LENGTH)?;
            Some(addr.parse().map_err(|_| ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("invalid listen_addr: {addr}"),
            })?)
        }
    };

    if req.backends.is_empty() {
        return Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: "at least one backend is required".to_string(),
        });
    }

    let mut backends = Vec::with_capacity(req.backends.len());
    for be in req.backends {
        validate_string_length("backend.id", &be.id, MAX_ID_LENGTH)?;
        validate_string_length("backend.addr", &be.addr, MAX_SHORT_STRING_LENGTH)?;

        let addr: std::net::IpAddr = be.addr.parse().map_err(|_| ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid backend address '{}'", be.addr),
        })?;

        if be.port == 0 {
            return Err(ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("backend '{}' port must be > 0", be.id),
            });
        }
        if be.weight == 0 {
            return Err(ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("backend '{}' weight must be > 0", be.id),
            });
        }

        backends.push(LbBackend {
            id: be.id,
            addr,
            port: be.port,
            weight: be.weight,
            enabled: be.enabled,
            same_segment: be.same_segment,
        });
    }

    let service = LbService {
        id: domain::common::entity::RuleId(req.id),
        name: req.name,
        protocol,
        listen_addr,
        listen_port: req.listen_port,
        algorithm,
        mode,
        backends,
        enabled: req.enabled,
        health_check: req
            .health_check
            .as_ref()
            .map(parse_health_check)
            .transpose()?,
    };
    // Enforce the l2dsr same-segment invariant before the engine sees it.
    service.validate().map_err(|e| ApiError::BadRequest {
        code: domain::error_code::VALIDATION_ERROR,
        message: e.to_string(),
    })?;
    Ok(service)
}

/// The probe a request asks for, refused where the probe loop could not run it.
///
/// A zero interval would spin the loop, a zero timeout fail every probe on the
/// spot, a zero threshold never let a backend change state, and a timeout
/// longer than the interval a probe that never settles: the same rules the
/// configuration file is held to.
fn parse_health_check(req: &CreateLbHealthCheckRequest) -> Result<HealthCheck, ApiError> {
    validate_string_length(
        "health_check.protocol",
        &req.protocol,
        MAX_SHORT_STRING_LENGTH,
    )?;
    let protocol = match req.protocol.to_lowercase().as_str() {
        // Port 0: the probe loop dials each backend's own port.
        "tcp" => HealthCheckProto::Tcp { port: 0 },
        "icmp" => HealthCheckProto::Icmp,
        other => {
            return Err(ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("health_check.protocol '{other}' is not one of: tcp, icmp"),
            });
        }
    };
    for (field, value) in [
        ("interval_secs", req.interval_secs),
        ("timeout_secs", req.timeout_secs),
        ("failure_threshold", req.failure_threshold),
        ("recovery_threshold", req.recovery_threshold),
    ] {
        if value == 0 {
            return Err(ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!("health_check.{field} must be > 0"),
            });
        }
    }
    if req.timeout_secs > req.interval_secs {
        return Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!(
                "health_check.timeout_secs ({}) must not exceed interval_secs ({})",
                req.timeout_secs, req.interval_secs
            ),
        });
    }
    Ok(HealthCheck {
        target: String::new(),
        protocol,
        interval_secs: req.interval_secs,
        timeout_secs: req.timeout_secs,
        failure_threshold: req.failure_threshold,
        recovery_threshold: req.recovery_threshold,
    })
}

/// Whether anything ever probes this service's backends.
///
/// The probe loop reads the services afresh every second and probes every
/// enabled service carrying a health check, over its enabled backends.
/// Everything outside that set keeps the status it was created with, which is
/// `healthy`, so a status read off an unprobed backend is a default rather
/// than a measurement.
fn probes_backends(service: &LbService) -> bool {
    service.enabled && service.health_check.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service as `parse_create_request` builds one from a request asking for
    /// no health check.
    fn a_service(enabled: bool) -> LbService {
        parse_create_request(a_request(enabled)).expect("valid service")
    }

    fn a_request(enabled: bool) -> CreateLbServiceRequest {
        CreateLbServiceRequest {
            id: "lb-probe".to_string(),
            name: "web".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled,
            health_check: None,
        }
    }

    fn a_probe() -> CreateLbHealthCheckRequest {
        CreateLbHealthCheckRequest {
            protocol: default_hc_protocol(),
            interval_secs: default_hc_interval(),
            timeout_secs: default_hc_timeout(),
            failure_threshold: default_hc_threshold(),
            recovery_threshold: default_hc_threshold(),
        }
    }

    #[test]
    fn a_service_created_without_a_health_check_is_not_probed() {
        let svc = a_service(true);
        assert!(svc.health_check.is_none());
        assert!(!LbServiceResponse::from_service(&svc).health_checked);
        assert!(!probes_backends(&svc));
    }

    #[test]
    fn a_service_created_over_http_with_a_health_check_is_probed() {
        let mut req = a_request(true);
        req.health_check = Some(CreateLbHealthCheckRequest {
            protocol: "ICMP".to_string(),
            interval_secs: 4,
            timeout_secs: 2,
            failure_threshold: 5,
            recovery_threshold: 1,
        });
        let svc = parse_create_request(req).expect("valid service");
        let hc = svc.health_check.as_ref().expect("health check kept");
        assert!(matches!(hc.protocol, HealthCheckProto::Icmp));
        assert_eq!(
            (
                hc.interval_secs,
                hc.timeout_secs,
                hc.failure_threshold,
                hc.recovery_threshold
            ),
            (4, 2, 5, 1)
        );
        assert!(hc.target.is_empty());
        assert!(LbServiceResponse::from_service(&svc).health_checked);
        assert!(probes_backends(&svc));
    }

    #[test]
    fn the_request_probe_defaults_are_the_configuration_file_ones() {
        let req: CreateLbServiceRequest = serde_json::from_value(serde_json::json!({
            "id": "lb-1", "name": "web", "protocol": "tcp", "listen_port": 443,
            "backends": [{"id": "be-1", "addr": "10.0.0.1", "port": 8080}],
            "health_check": {}
        }))
        .expect("request parses");
        let hc = parse_create_request(req)
            .expect("valid service")
            .health_check
            .expect("health check kept");
        assert!(matches!(hc.protocol, HealthCheckProto::Tcp { port: 0 }));
        assert_eq!(
            (
                hc.interval_secs,
                hc.timeout_secs,
                hc.failure_threshold,
                hc.recovery_threshold
            ),
            (10, 5, 3, 3)
        );
    }

    #[test]
    fn a_probe_the_loop_could_not_run_is_refused() {
        let cases: [fn(&mut CreateLbHealthCheckRequest); 6] = [
            |p| p.protocol = "http".to_string(),
            |p| p.interval_secs = 0,
            |p| p.timeout_secs = 0,
            |p| p.failure_threshold = 0,
            |p| p.recovery_threshold = 0,
            |p| p.timeout_secs = p.interval_secs + 1,
        ];
        for break_it in cases {
            let mut probe = a_probe();
            break_it(&mut probe);
            let mut req = a_request(true);
            req.health_check = Some(probe);
            assert!(
                matches!(parse_create_request(req), Err(ApiError::BadRequest { .. })),
                "a probe the loop cannot run is accepted"
            );
        }
    }

    #[test]
    fn a_service_carrying_a_health_check_is_probed_only_while_enabled() {
        let mut svc = a_service(true);
        svc.health_check = Some(HealthCheck::default());
        assert!(LbServiceResponse::from_service(&svc).health_checked);
        assert!(probes_backends(&svc));

        svc.enabled = false;
        // The listing still says the service carries a probe, because it does,
        // while nothing runs it.
        assert!(LbServiceResponse::from_service(&svc).health_checked);
        assert!(!probes_backends(&svc));
    }

    #[test]
    fn the_probe_reads_back_in_the_words_the_file_used() {
        let hc = HealthCheck {
            protocol: HealthCheckProto::Tcp { port: 8080 },
            interval_secs: 7,
            timeout_secs: 2,
            failure_threshold: 4,
            recovery_threshold: 1,
            ..HealthCheck::default()
        };
        let resp = LbHealthCheckResponse::from(&hc);
        assert_eq!(resp.protocol, "tcp");
        assert_eq!(resp.interval_secs, 7);
        assert_eq!(resp.timeout_secs, 2);
        assert_eq!(resp.failure_threshold, 4);
        assert_eq!(resp.recovery_threshold, 1);
        assert_eq!(
            LbHealthCheckResponse::from(&HealthCheck::default()).protocol,
            "icmp"
        );
    }

    #[test]
    fn parse_valid_create_request() {
        let req = CreateLbServiceRequest {
            id: "lb-001".to_string(),
            name: "web-service".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        let svc = parse_create_request(req).unwrap();
        assert_eq!(svc.id.0, "lb-001");
        assert_eq!(svc.protocol, LbProtocol::Tcp);
        assert_eq!(svc.algorithm, LbAlgorithm::RoundRobin);
        assert_eq!(svc.backends.len(), 1);
    }

    #[test]
    fn parse_invalid_protocol() {
        let req = CreateLbServiceRequest {
            id: "lb-002".to_string(),
            name: "test".to_string(),
            protocol: "invalid".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_invalid_algorithm() {
        let req = CreateLbServiceRequest {
            id: "lb-003".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "unknown".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_listen_addr() {
        let req = |addr: &str| CreateLbServiceRequest {
            id: "lb-vip".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: Some(addr.to_string()),
            listen_port: 80,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        let svc = parse_create_request(req("192.0.2.10")).unwrap();
        assert_eq!(svc.listen_addr, Some("192.0.2.10".parse().unwrap()));
        assert!(parse_create_request(req("not-an-ip")).is_err());
    }

    #[test]
    fn parse_zero_listen_port() {
        let req = CreateLbServiceRequest {
            id: "lb-004".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 0,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_empty_backends() {
        let req = CreateLbServiceRequest {
            id: "lb-005".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_invalid_backend_addr() {
        let req = CreateLbServiceRequest {
            id: "lb-006".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "not-an-ip".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_all_protocols() {
        for p in &["tcp", "udp", "tls_passthrough", "tls"] {
            assert!(parse_protocol(p).is_ok(), "failed for {p}");
        }
    }

    #[test]
    fn parse_all_algorithms() {
        for a in &[
            "round_robin",
            "weighted",
            "ip_hash",
            "least_conn",
            "roundrobin",
            "iphash",
            "leastconn",
        ] {
            assert!(parse_algorithm(a).is_ok(), "failed for {a}");
        }
    }

    #[test]
    fn service_response_from_domain() {
        let svc = LbService {
            id: domain::common::entity::RuleId("lb-001".to_string()),
            name: "web".to_string(),
            protocol: LbProtocol::Tcp,
            listen_addr: None,
            listen_port: 443,
            algorithm: LbAlgorithm::RoundRobin,
            mode: LbForwardingMode::Dnat,
            backends: vec![LbBackend {
                id: "be-1".to_string(),
                addr: "10.0.0.1".parse().unwrap(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        let resp = LbServiceResponse::from_service(&svc);
        assert_eq!(resp.id, "lb-001");
        assert_eq!(resp.protocol, "tcp");
        assert_eq!(resp.algorithm, "round_robin");
        assert_eq!(resp.backend_count, 1);
    }

    #[test]
    fn parse_zero_backend_weight() {
        let req = CreateLbServiceRequest {
            id: "lb-007".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 0,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn parse_mode_values() {
        assert_eq!(parse_mode("dnat").unwrap(), LbForwardingMode::Dnat);
        assert_eq!(parse_mode("l2dsr").unwrap(), LbForwardingMode::L2Dsr);
        assert_eq!(parse_mode("DSR").unwrap(), LbForwardingMode::L2Dsr);
        assert!(parse_mode("bogus").is_err());
    }

    #[test]
    fn default_mode_request_is_dnat() {
        let req = CreateLbServiceRequest {
            id: "lb-mode".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: default_mode(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        let svc = parse_create_request(req).unwrap();
        assert_eq!(svc.mode, LbForwardingMode::Dnat);
    }

    #[test]
    fn l2dsr_request_rejected_without_same_segment() {
        let req = CreateLbServiceRequest {
            id: "lb-dsr".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "l2dsr".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: false,
            }],
            enabled: true,
            health_check: None,
        };
        assert!(parse_create_request(req).is_err());
    }

    #[test]
    fn l2dsr_request_accepted_with_same_segment() {
        let req = CreateLbServiceRequest {
            id: "lb-dsr".to_string(),
            name: "test".to_string(),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "l2dsr".to_string(),
            backends: vec![CreateLbBackendRequest {
                id: "be-1".to_string(),
                addr: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
                enabled: true,
                same_segment: true,
            }],
            enabled: true,
            health_check: None,
        };
        let svc = parse_create_request(req).unwrap();
        assert_eq!(svc.mode, LbForwardingMode::L2Dsr);
        assert!(svc.backends[0].same_segment);
    }
}
