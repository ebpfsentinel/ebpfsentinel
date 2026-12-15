use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::Response;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::overlay::OverlaySection;
use domain::routing::entity::{Gateway, GatewayState, HealthCheck, HealthCheckProto};
use domain::routing::error::RoutingError;
use infrastructure::config::{GatewayConfig, HealthCheckConfig};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::brokered::brokered;

use super::error::{ApiError, ErrorBody};
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::write_lifetime::Lifetime;

// ── Response DTOs ─────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct RoutingStatusResponse {
    pub enabled: bool,
    pub gateway_count: usize,
}

#[derive(Serialize, ToSchema)]
pub struct GatewayResponse {
    /// Gateway identifier, rendered as a string for stable API addressing.
    pub id: String,
    pub name: String,
    pub interface: String,
    pub gateway_ip: String,
    /// Failover priority (lower = preferred).
    pub priority: u32,
    /// Alias of `priority`, exposed as a routing weight.
    pub weight: u32,
    pub enabled: bool,
    /// Health-check observed status (`healthy` / `down`).
    pub status: String,
    /// Alias of `status` for clients expecting a `health_status` field.
    pub health_status: String,
}

impl GatewayResponse {
    fn from_state(gs: &GatewayState) -> Self {
        let status = format!("{:?}", gs.status).to_lowercase();
        Self {
            id: gs.gateway.id.to_string(),
            name: gs.gateway.name.clone(),
            interface: gs.gateway.interface.clone(),
            gateway_ip: gs.gateway.gateway_ip.clone(),
            priority: gs.gateway.priority,
            weight: gs.gateway.priority,
            enabled: gs.gateway.enabled,
            health_status: status.clone(),
            status,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGatewayRequest {
    pub name: String,
    /// Gateway IPv4 address.
    pub ip: String,
    /// Egress interface; defaults to empty (inherits the agent's primary).
    #[serde(default)]
    pub interface: Option<String>,
    /// Routing weight; maps to failover priority (lower = preferred).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Health-check probe interval in seconds. When set, an ICMP probe is configured.
    #[serde(default)]
    pub health_check_interval_secs: Option<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_weight() -> u32 {
    100
}

fn default_true() -> bool {
    true
}

/// A resolved default route derived from the active gateway selection.
#[derive(Serialize, ToSchema)]
pub struct RouteResponse {
    /// Destination CIDR served by this route.
    pub destination: String,
    /// Identifier of the gateway this route egresses through.
    pub gateway_id: String,
    pub gateway_ip: String,
}

fn map_routing_error(err: &RoutingError) -> ApiError {
    match err {
        RoutingError::GatewayNotFound { id } => ApiError::NotFound {
            code: domain::error_code::GATEWAY_NOT_FOUND,
            message: format!("gateway {id} not found"),
        },
        RoutingError::DuplicateGateway { .. } | RoutingError::Full { .. } => ApiError::Conflict {
            code: domain::error_code::GATEWAY_CONFLICT,
            message: err.to_string(),
        },
        RoutingError::NoHealthyGateway => ApiError::ServiceUnavailable {
            message: err.to_string(),
        },
        RoutingError::InvalidPolicy { .. } => ApiError::BadRequest {
            code: domain::error_code::INVALID_ROUTE_POLICY,
            message: err.to_string(),
        },
    }
}

// ── Handlers ──────────────────────────────────────────────────────

/// `GET /api/v1/routing/status` - routing status.
#[utoipa::path(
    get, path = "/api/v1/routing/status",
    tag = "Routing",
    responses((status = 200, description = "Routing status", body = RoutingStatusResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn routing_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<RoutingStatusResponse>, ApiError> {
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    let svc = routing.read().await;
    Ok(Json(RoutingStatusResponse {
        enabled: svc.enabled(),
        gateway_count: svc.gateway_count(),
    }))
}

/// `GET /api/v1/routing/gateways` - list routing gateways.
#[utoipa::path(
    get, path = "/api/v1/routing/gateways",
    tag = "Routing",
    responses((status = 200, description = "Gateway list", body = Vec<GatewayResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_gateways(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<GatewayResponse>>, ApiError> {
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    let svc = routing.read().await;
    let gateways: Vec<GatewayResponse> = svc
        .list_gateways()
        .iter()
        .map(|gs| GatewayResponse::from_state(gs))
        .collect();
    Ok(Json(gateways))
}

/// `POST /api/v1/routing/gateways` - add a routing gateway.
#[utoipa::path(
    post, path = "/api/v1/routing/gateways",
    tag = "Routing",
    request_body = CreateGatewayRequest,
    responses((status = 201, description = "Gateway created", body = GatewayResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 409, description = "Gateway conflict", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_gateway(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateGatewayRequest>,
) -> Result<Response, ApiError> {
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    refuse_if_file_only(&state, OverlaySection::RoutingGateways).await?;
    let gateway = Gateway {
        id: 0, // reassigned by the service
        name: req.name,
        interface: req.interface.unwrap_or_default(),
        gateway_ip: req.ip,
        priority: req.weight,
        enabled: req.enabled,
        health_check: req
            .health_check_interval_secs
            .map(|interval_secs| HealthCheck {
                interval_secs,
                ..HealthCheck::default()
            }),
    };
    // Adding a gateway can re-elect the default route, which is a route write
    // through the warden in a rootless deployment: blocking, so it runs off the
    // async worker and under a bound. The response is read under the same lock
    // the insert took, or a second request could answer for this one.
    let routing = Arc::clone(routing);
    let inserted = brokered("gateway create", move || {
        let mut svc = routing.blocking_write();
        let id = svc.add_gateway(gateway)?;
        Ok::<Option<(GatewayResponse, Gateway)>, RoutingError>(
            svc.list_gateways()
                .iter()
                .find(|gs| gs.gateway.id == id)
                .map(|gs| (GatewayResponse::from_state(gs), gs.gateway.clone())),
        )
    })
    .await
    .map_err(|message| ApiError::Internal { message })?;
    let (resp, gateway) =
        inserted
            .map_err(|e| map_routing_error(&e))?
            .ok_or(ApiError::Internal {
                message: "gateway vanished after insert".to_string(),
            })?;
    // A gateway with no egress interface is one the file refuses: it runs,
    // and the answer says it lasts until the next reload.
    let lifetime = if gateway.interface.trim().is_empty() {
        Lifetime::UntilReload
    } else {
        keep_put(
            OverlaySection::RoutingGateways,
            &gateway.id.to_string(),
            &gateway_file_entry(&gateway),
            claims.as_ref(),
        )
    };
    Ok(said(
        lifetime,
        (axum::http::StatusCode::CREATED, Json(resp)),
    ))
}

/// A gateway as the configuration file carries it.
fn gateway_file_entry(gateway: &Gateway) -> GatewayConfig {
    GatewayConfig {
        id: gateway.id,
        name: gateway.name.clone(),
        interface: gateway.interface.clone(),
        gateway_ip: gateway.gateway_ip.clone(),
        priority: gateway.priority,
        enabled: gateway.enabled,
        health_check: gateway.health_check.as_ref().map(|hc| HealthCheckConfig {
            target: hc.target.clone(),
            protocol: match hc.protocol {
                HealthCheckProto::Icmp => "icmp".to_string(),
                HealthCheckProto::Tcp { port } => format!("tcp:{port}"),
            },
            interval_secs: hc.interval_secs,
            timeout_secs: hc.timeout_secs,
            failure_threshold: hc.failure_threshold,
            recovery_threshold: hc.recovery_threshold,
        }),
    }
}

/// `DELETE /api/v1/routing/gateways/{id}` - remove a routing gateway.
#[utoipa::path(
    delete, path = "/api/v1/routing/gateways/{id}",
    tag = "Routing",
    params(("id" = String, Path, description = "Gateway identifier")),
    responses((status = 204, description = "Gateway deleted"),
        (status = 400, description = "Invalid request", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "Gateway not found", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_gateway(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    let gateway_id: u8 = id.parse().map_err(|_| ApiError::BadRequest {
        code: domain::error_code::INVALID_GATEWAY_ID,
        message: format!("invalid gateway id: {id}"),
    })?;
    refuse_if_file_only(&state, OverlaySection::RoutingGateways).await?;
    // Removing the elected gateway re-elects another, so this writes a route
    // too and is bounded the same way.
    let routing = Arc::clone(routing);
    brokered("gateway delete", move || {
        routing.blocking_write().remove_gateway(gateway_id)
    })
    .await
    .map_err(|message| ApiError::Internal { message })?
    .map_err(|e| map_routing_error(&e))?;
    let lifetime = keep_remove(
        OverlaySection::RoutingGateways,
        &gateway_id.to_string(),
        claims.as_ref(),
    );
    Ok(said(lifetime, axum::http::StatusCode::NO_CONTENT))
}

/// `GET /api/v1/routing/routes` - effective default route(s) from gateway selection.
#[utoipa::path(
    get, path = "/api/v1/routing/routes",
    tag = "Routing",
    responses((status = 200, description = "Active routes", body = Vec<RouteResponse>),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_routes(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<RouteResponse>>, ApiError> {
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    let svc = routing.read().await;
    // The effective routing table is the default route via the currently
    // selected (lowest-priority usable) gateway; empty when none is usable.
    let routes: Vec<RouteResponse> = svc
        .select_gateway()
        .map(|gs| RouteResponse {
            destination: "0.0.0.0/0".to_string(),
            gateway_id: gs.gateway.id.to_string(),
            gateway_ip: gs.gateway.gateway_ip.clone(),
        })
        .into_iter()
        .collect();
    Ok(Json(routes))
}

/// One routing policy and what it holds in the kernel right now.
#[derive(Serialize, ToSchema)]
pub struct RoutePolicyResponse {
    pub id: String,
    /// Lower is consulted first.
    pub priority: u32,
    /// Source IPv4 prefix selected, if any.
    pub source: Option<String>,
    /// Zone the selected traffic arrives from, if any.
    pub zone: Option<String>,
    /// Firewall mark selected, if any.
    pub fwmark: Option<u32>,
    /// DSCP code point selected, if any.
    pub dscp: Option<u8>,
    /// Gateway the traffic leaves through, when the action is a gateway.
    pub gateway_id: Option<String>,
    /// Table the traffic is looked up in, when the action is a table.
    pub table: Option<u32>,
    pub enabled: bool,
    /// `in_force`, `withdrawn` (its gateway is down, or its zone holds no
    /// interface: the traffic follows the default route) or `disabled`.
    pub state: String,
    /// Kernel rules the policy compiles into.
    pub rules: usize,
}

/// The routing policies and whether the kernel holds what they compile into.
#[derive(Serialize, ToSchema)]
pub struct RoutePoliciesResponse {
    pub policies: Vec<RoutePolicyResponse>,
    /// Whether the rules the kernel holds are the ones listed here.
    pub written: bool,
    /// Why the last write failed, until one succeeds.
    pub error: Option<String>,
}

/// `GET /api/v1/routing/policies` - routing policies and their state.
#[utoipa::path(
    get, path = "/api/v1/routing/policies",
    tag = "Routing",
    responses((status = 200, description = "Routing policies", body = RoutePoliciesResponse),
        (status = 404, description = "Feature not enabled on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_route_policies(
    State(state): State<Arc<AppState>>,
) -> Result<Json<RoutePoliciesResponse>, ApiError> {
    use domain::routing::policy::RouteAction;
    let routing = state.routing_service.as_ref().ok_or(ApiError::NotFound {
        code: domain::error_code::SERVICE_NOT_AVAILABLE,
        message: "Routing not enabled".to_string(),
    })?;
    let svc = routing.read().await;
    let plan = svc.policy_plan();
    let policies = svc
        .list_policies()
        .iter()
        .map(|p| {
            let rules = plan.rules.iter().filter(|r| r.policy_id == p.id).count();
            let state = if !p.enabled {
                "disabled"
            } else if plan.withdrawn.contains(&p.id) {
                "withdrawn"
            } else {
                "in_force"
            };
            let (gateway_id, table) = match p.action {
                RouteAction::Gateway(id) => (Some(id.to_string()), None),
                RouteAction::Table(table) => (None, Some(table)),
            };
            RoutePolicyResponse {
                id: p.id.clone(),
                priority: p.priority,
                source: p.selector.source.map(|s| s.to_string()),
                zone: p.selector.zone.clone(),
                fwmark: p.selector.fwmark,
                dscp: p.selector.dscp,
                gateway_id,
                table,
                enabled: p.enabled,
                state: state.to_string(),
                rules,
            }
        })
        .collect();
    let written = svc
        .applied_policy_plan()
        .map_or(plan.rules.is_empty(), |applied| applied == &plan);
    Ok(Json(RoutePoliciesResponse {
        policies,
        written,
        error: svc.policy_error().map(str::to_string),
    }))
}
