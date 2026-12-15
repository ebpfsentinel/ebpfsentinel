use std::sync::Arc;

use application::qos_cgroup_shaping_service::CgroupShapingReport;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use domain::auth::entity::JwtClaims;
use domain::overlay::OverlaySection;
use domain::qos::entity::{QosClassifier, QosDirection, QosMatchRule, QosMode, QosPipe, QosQueue};
use infrastructure::config::{
    QosClassifierConfig, QosMatchConfig, QosPipeConfig, QosQueueConfig, group_mask_words,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::overlay_write::{keep_put, keep_remove, refuse_if_file_only, said};
use super::state::AppState;
use super::validation::{MAX_ID_LENGTH, validate_string_length};
use super::write_lifetime::Lifetime;

// ── Request / Response DTOs ─────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct QosStatusResponse {
    pub enabled: bool,
    pub pipe_count: usize,
    pub queue_count: usize,
    pub classifier_count: usize,
}

#[derive(Serialize, ToSchema)]
pub struct QosPipeResponse {
    pub id: String,
    pub rate_bps: u64,
    pub burst_bytes: u64,
    /// Which hook the pipe shapes: `ingress`, `egress` or `both`.
    pub direction: String,
    pub delay_ms: u32,
    pub loss_pct: f32,
    pub enabled: bool,
    /// `shape` holds traffic above the rate back with a departure time where
    /// the interface's qdisc honours one, `police` drops it.
    pub mode: String,
    /// How far ahead a shaped packet may be scheduled before it is dropped.
    pub horizon_ms: u32,
    /// The interface groups this rule is scoped to, in the words the
    /// configuration file used, `!` prefix included. Empty is a floating
    /// rule, which shapes every interface the programs are on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct QosQueueResponse {
    pub id: String,
    pub pipe_id: String,
    pub enabled: bool,
    /// Relative share of the pipe when it is saturated.
    pub weight: u16,
}

#[derive(Serialize, ToSchema)]
pub struct QosClassifierResponse {
    pub id: String,
    pub queue_id: String,
    pub priority: u32,
    pub match_rule: QosMatchRuleResponse,
    /// DSCP code point written into every matched packet, absent when the
    /// packet keeps its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_dscp: Option<u8>,
    /// The interface groups this rule is scoped to, in the words the
    /// configuration file used, `!` prefix included. Empty is a floating
    /// rule, which shapes every interface the programs are on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct QosMatchRuleResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub dscp: u8,
    /// 802.1Q VLAN ID: absent = any VLAN, 0 = untagged only, 1-4094 = exact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQosPipeRequest {
    pub id: String,
    /// Bandwidth limit in bits per second; `0` leaves the pipe unlimited.
    pub rate_bps: u64,
    /// Token bucket depth in bytes. Must be above 0 on a rate-limited pipe.
    #[serde(default = "default_burst_bytes")]
    pub burst_bytes: u64,
    /// Which hook the pipe shapes: `ingress`, `egress` or `both`.
    #[serde(default = "default_direction")]
    pub direction: String,
    /// Added latency in milliseconds, paced on egress via the fq qdisc.
    #[serde(default)]
    pub delay_ms: u32,
    /// Random packet loss, 0.0 to 100.0.
    #[serde(default)]
    pub loss_pct: f32,
    /// `shape` (the default) holds traffic above the rate back, `police`
    /// drops it.
    #[serde(default)]
    #[schema(value_type = String)]
    pub mode: QosMode,
    /// How far ahead a shaped packet may be scheduled, 1 to 60000 ms.
    #[serde(default = "domain::qos::entity::default_pipe_horizon_ms")]
    pub horizon_ms: u32,
}

/// Same 64 KiB default as the `burst` key of the configuration file.
fn default_burst_bytes() -> u64 {
    65_536
}

fn default_direction() -> String {
    "egress".to_string()
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQosQueueRequest {
    pub id: String,
    pub pipe_id: String,
    /// Relative share of the pipe when it is saturated, at least 1.
    #[serde(default = "domain::qos::entity::default_weight")]
    pub weight: u16,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQosClassifierRequest {
    pub id: String,
    pub queue_id: String,
    #[serde(default = "default_priority")]
    pub priority: u32,
    #[serde(default)]
    pub match_rule: Option<CreateQosMatchRuleRequest>,
    /// DSCP code point, 0 to 63, written into every matched packet.
    #[serde(default)]
    pub set_dscp: Option<u8>,
}

fn default_priority() -> u32 {
    100
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQosMatchRuleRequest {
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub dscp: u8,
    /// 802.1Q VLAN ID: omit for any VLAN, 0 for untagged only, 1-4094 exact.
    #[serde(default)]
    pub vlan_id: Option<u16>,
}

// ── Response builders ───────────────────────────────────────────────

impl QosPipeResponse {
    fn from_domain(pipe: &QosPipe) -> Self {
        Self {
            id: pipe.id.clone(),
            rate_bps: pipe.rate_bps,
            burst_bytes: pipe.burst_bytes,
            direction: pipe.direction.as_str().to_string(),
            delay_ms: pipe.delay_ms,
            loss_pct: pipe.loss_pct,
            enabled: pipe.enabled,
            mode: pipe.mode.as_str().to_string(),
            horizon_ms: pipe.horizon_ms,
            interfaces: Vec::new(),
        }
    }
}

impl QosQueueResponse {
    fn from_domain(queue: &QosQueue) -> Self {
        Self {
            id: queue.id.clone(),
            pipe_id: queue.pipe_id.clone(),
            enabled: queue.enabled,
            weight: queue.weight,
        }
    }
}

impl QosClassifierResponse {
    fn from_domain(cls: &QosClassifier) -> Self {
        Self {
            id: cls.id.clone(),
            queue_id: cls.queue_id.clone(),
            priority: cls.priority,
            match_rule: QosMatchRuleResponse {
                src_ip: cls.match_rule.src_ip.clone(),
                dst_ip: cls.match_rule.dst_ip.clone(),
                src_port: cls.match_rule.src_port,
                dst_port: cls.match_rule.dst_port,
                protocol: cls.match_rule.protocol,
                dscp: cls.match_rule.dscp,
                vlan_id: cls.match_rule.vlan_id,
            },
            set_dscp: cls.set_dscp,
            interfaces: Vec::new(),
        }
    }
}

/// What per-workload shaping holds, where it acts, and what it achieved.
#[derive(Serialize, ToSchema)]
pub struct QosShapingResponse {
    /// Whether the loaded tc-qos object carries the shaping tables.
    pub supported: bool,
    /// Whether a rule is in force on at least one interface. False with
    /// rules configured means no attached interface honours a departure
    /// time, and nothing is shaped.
    pub active: bool,
    pub rules: Vec<QosShapingRuleResponse>,
    pub interfaces: Vec<QosShapingInterfaceResponse>,
    pub cgroups: Vec<QosShapedCgroupResponse>,
    /// Why the last read of the kernel counters failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
}

/// One per-workload shaping rule.
#[derive(Serialize, ToSchema)]
pub struct QosShapingRuleResponse {
    pub id: String,
    pub rate_bps: u64,
    pub horizon_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Whether the selector also names pod labels, namespace labels or a
    /// service account.
    pub kubernetes: bool,
}

/// One interface the agent attaches to, and whether shaping acts there.
#[derive(Serialize, ToSchema)]
pub struct QosShapingInterfaceResponse {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    /// The root qdisc's kind, `none` when the interface has no root qdisc.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_qdisc: Option<String>,
    /// Whether the qdiscs honour a departure time: `fq` at the root, or
    /// `mq` with `fq` under every queue. Shaping acts only where this holds.
    pub honoured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One cgroup held to a rate.
#[derive(Serialize, ToSchema)]
pub struct QosShapedCgroupResponse {
    pub cgroup_id: u64,
    pub rule_id: String,
    pub rate_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    /// Packets dropped because their departure time fell past the horizon.
    pub dropped_horizon: u64,
    /// Bits per second sent over the last read interval; absent until two
    /// reads exist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub achieved_bps: Option<u64>,
}

impl QosShapingResponse {
    fn from_report(report: CgroupShapingReport) -> Self {
        Self {
            supported: report.supported,
            active: report.active,
            rules: report
                .rules
                .into_iter()
                .map(|rule| {
                    let s = rule.selector;
                    QosShapingRuleResponse {
                        id: rule.id,
                        rate_bps: rule.rate_bps,
                        horizon_ms: rule.horizon_ms,
                        kubernetes: s.pods.is_some()
                            || s.namespaces.is_some()
                            || s.service_account.is_some(),
                        unit: s.unit,
                        cgroup: s.cgroup,
                        container: s.container,
                    }
                })
                .collect(),
            interfaces: report
                .interfaces
                .into_iter()
                .map(|iface| QosShapingInterfaceResponse {
                    name: iface.name,
                    ifindex: iface.ifindex,
                    root_qdisc: iface.root_qdisc,
                    honoured: iface.honoured,
                    error: iface.error,
                })
                .collect(),
            cgroups: report
                .cgroups
                .into_iter()
                .map(|shaped| QosShapedCgroupResponse {
                    cgroup_id: shaped.cgroup_id,
                    rule_id: shaped.rule_id,
                    rate_bps: shaped.rate_bps,
                    cgroup: shaped.cgroup,
                    container: shaped.container,
                    bytes: shaped.counters.bytes,
                    packets: shaped.counters.packets,
                    dropped_horizon: shaped.counters.dropped_horizon,
                    achieved_bps: shaped.achieved_bps,
                })
                .collect(),
            read_error: report.read_error,
        }
    }
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /api/v1/qos/status` -- `QoS` service status.
#[utoipa::path(
    get, path = "/api/v1/qos/status",
    tag = "QoS",
    responses((status = 200, description = "QoS status", body = QosStatusResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_qos_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<QosStatusResponse>, ApiError> {
    let svc = state.qos_service()?;
    let svc = svc.read().await;
    Ok(Json(QosStatusResponse {
        enabled: svc.enabled(),
        pipe_count: svc.pipes().len(),
        queue_count: svc.queues().len(),
        classifier_count: svc.classifiers().len(),
    }))
}

/// `GET /api/v1/qos/shaping` -- per-workload rates, where they act, and
/// what each cgroup achieved.
#[utoipa::path(
    get, path = "/api/v1/qos/shaping",
    tag = "QoS",
    responses((status = 200, description = "Per-workload shaping state", body = QosShapingResponse),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "Shaping service not available", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_qos_shaping(
    State(state): State<Arc<AppState>>,
) -> Result<Json<QosShapingResponse>, ApiError> {
    let svc = state.cgroup_shaping_service()?;
    Ok(Json(QosShapingResponse::from_report(svc.report())))
}

/// `GET /api/v1/qos/pipes` -- list all `QoS` pipes.
#[utoipa::path(
    get, path = "/api/v1/qos/pipes",
    tag = "QoS",
    responses((status = 200, description = "List of QoS pipes", body = Vec<QosPipeResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_qos_pipes(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<QosPipeResponse>>, ApiError> {
    // A pipe scoped to one interface group does not shape everywhere, so the
    // listing names the groups rather than leaving the reader to assume the
    // widest of them.
    let group_bits = state.config.read().await.interface_group_bitmasks();
    let svc = state.qos_service()?;
    let svc = svc.read().await;
    let pipes: Vec<QosPipeResponse> = svc
        .pipes()
        .iter()
        .map(|pipe| {
            let mut response = QosPipeResponse::from_domain(pipe);
            response.interfaces = group_mask_words(pipe.group_mask, &group_bits);
            response
        })
        .collect();
    Ok(Json(pipes))
}

/// `POST /api/v1/qos/pipes` -- create a new `QoS` pipe.
#[utoipa::path(
    post, path = "/api/v1/qos/pipes",
    tag = "QoS",
    request_body = CreateQosPipeRequest,
    responses(
        (status = 201, description = "Pipe created", body = QosPipeResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 409, description = "Duplicate pipe", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_qos_pipe(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateQosPipeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_string_length("id", &req.id, MAX_ID_LENGTH)?;

    let direction = match req.direction.to_lowercase().as_str() {
        "ingress" | "in" => QosDirection::Ingress,
        "egress" | "out" => QosDirection::Egress,
        "both" | "all" => QosDirection::Both,
        _ => {
            return Err(ApiError::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: format!(
                    "invalid direction '{}': expected ingress, egress, or both",
                    req.direction
                ),
            });
        }
    };

    if !(0.0..=100.0).contains(&req.loss_pct) {
        return Err(ApiError::BadRequest {
            code: domain::error_code::VALIDATION_ERROR,
            message: format!("invalid loss_pct '{}': expected 0.0 to 100.0", req.loss_pct),
        });
    }

    let pipe = QosPipe {
        id: req.id,
        rate_bps: req.rate_bps,
        burst_bytes: req.burst_bytes,
        delay_ms: req.delay_ms,
        loss_pct: req.loss_pct,
        direction,
        enabled: true,
        group_mask: 0,
        tenant_id: 0,
        mode: req.mode,
        horizon_ms: req.horizon_ms,
    };

    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosPipes).await?;
    let mut svc = svc.write().await;
    svc.add_pipe(pipe.clone())?;
    drop(svc);

    tracing::info!(pipe_id = %pipe.id, "qos pipe created via API");
    let lifetime = keep_put(
        OverlaySection::QosPipes,
        &pipe.id,
        &pipe_file_entry(&pipe),
        claims.as_ref(),
    );

    Ok(said(
        lifetime,
        (
            StatusCode::CREATED,
            Json(QosPipeResponse::from_domain(&pipe)),
        ),
    ))
}

/// `DELETE /api/v1/qos/pipes/{id}` -- delete a `QoS` pipe.
#[utoipa::path(
    delete, path = "/api/v1/qos/pipes/{id}",
    tag = "QoS",
    params(("id" = String, Path, description = "Pipe identifier")),
    responses(
        (status = 204, description = "Pipe deleted"),
        (status = 404, description = "Pipe not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_qos_pipe(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosPipes).await?;
    let mut svc = svc.write().await;
    svc.remove_pipe(&id)?;
    drop(svc);

    tracing::info!(pipe_id = %id, "qos pipe deleted via API");
    let lifetime = keep_remove(OverlaySection::QosPipes, &id, claims.as_ref());
    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

/// `GET /api/v1/qos/queues` -- list all `QoS` queues.
#[utoipa::path(
    get, path = "/api/v1/qos/queues",
    tag = "QoS",
    responses((status = 200, description = "List of QoS queues", body = Vec<QosQueueResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_qos_queues(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<QosQueueResponse>>, ApiError> {
    let svc = state.qos_service()?;
    let svc = svc.read().await;
    let queues: Vec<QosQueueResponse> = svc
        .queues()
        .iter()
        .map(QosQueueResponse::from_domain)
        .collect();
    Ok(Json(queues))
}

/// `POST /api/v1/qos/queues` -- create a new `QoS` queue.
#[utoipa::path(
    post, path = "/api/v1/qos/queues",
    tag = "QoS",
    request_body = CreateQosQueueRequest,
    responses(
        (status = 201, description = "Queue created", body = QosQueueResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 409, description = "Duplicate queue", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_qos_queue(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateQosQueueRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_string_length("id", &req.id, MAX_ID_LENGTH)?;
    validate_string_length("pipe_id", &req.pipe_id, MAX_ID_LENGTH)?;

    let queue = QosQueue {
        id: req.id,
        pipe_id: req.pipe_id,
        enabled: true,
        weight: req.weight,
    };

    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosQueues).await?;
    let mut svc = svc.write().await;
    svc.add_queue(queue.clone())?;
    drop(svc);

    tracing::info!(queue_id = %queue.id, "qos queue created via API");
    let lifetime = keep_put(
        OverlaySection::QosQueues,
        &queue.id,
        &QosQueueConfig {
            id: queue.id.clone(),
            pipe_id: queue.pipe_id.clone(),
            enabled: queue.enabled,
            weight: queue.weight,
        },
        claims.as_ref(),
    );

    Ok(said(
        lifetime,
        (
            StatusCode::CREATED,
            Json(QosQueueResponse::from_domain(&queue)),
        ),
    ))
}

/// `DELETE /api/v1/qos/queues/{id}` -- delete a `QoS` queue.
#[utoipa::path(
    delete, path = "/api/v1/qos/queues/{id}",
    tag = "QoS",
    params(("id" = String, Path, description = "Queue identifier")),
    responses(
        (status = 204, description = "Queue deleted"),
        (status = 404, description = "Queue not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_qos_queue(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosQueues).await?;
    let mut svc = svc.write().await;
    svc.remove_queue(&id)?;
    drop(svc);

    tracing::info!(queue_id = %id, "qos queue deleted via API");
    let lifetime = keep_remove(OverlaySection::QosQueues, &id, claims.as_ref());
    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

/// `GET /api/v1/qos/classifiers` -- list all `QoS` classifiers.
#[utoipa::path(
    get, path = "/api/v1/qos/classifiers",
    tag = "QoS",
    responses((status = 200, description = "List of QoS classifiers", body = Vec<QosClassifierResponse>),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_qos_classifiers(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<QosClassifierResponse>>, ApiError> {
    // Same for a classifier: the group it was declared in decides which
    // interfaces it can ever match on.
    let group_bits = state.config.read().await.interface_group_bitmasks();
    let svc = state.qos_service()?;
    let svc = svc.read().await;
    let classifiers: Vec<QosClassifierResponse> = svc
        .classifiers()
        .iter()
        .map(|cls| {
            let mut response = QosClassifierResponse::from_domain(cls);
            response.interfaces = group_mask_words(cls.group_mask, &group_bits);
            response
        })
        .collect();
    Ok(Json(classifiers))
}

/// `POST /api/v1/qos/classifiers` -- create a new `QoS` classifier.
#[utoipa::path(
    post, path = "/api/v1/qos/classifiers",
    tag = "QoS",
    request_body = CreateQosClassifierRequest,
    responses(
        (status = 201, description = "Classifier created", body = QosClassifierResponse),
        (status = 400, description = "Validation error", body = ErrorBody),
        (status = 409, description = "Duplicate classifier", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_qos_classifier(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Json(req): Json<CreateQosClassifierRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_string_length("id", &req.id, MAX_ID_LENGTH)?;
    validate_string_length("queue_id", &req.queue_id, MAX_ID_LENGTH)?;

    let match_rule = if let Some(mr) = req.match_rule {
        QosMatchRule {
            src_ip: mr.src_ip,
            dst_ip: mr.dst_ip,
            src_port: mr.src_port,
            dst_port: mr.dst_port,
            protocol: mr.protocol,
            dscp: mr.dscp,
            vlan_id: mr.vlan_id,
        }
    } else {
        QosMatchRule::default()
    };

    let classifier = QosClassifier {
        id: req.id,
        queue_id: req.queue_id,
        match_rule,
        priority: req.priority,
        group_mask: 0,
        tenant_id: 0,
        set_dscp: req.set_dscp,
    };

    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosClassifiers).await?;
    let mut svc = svc.write().await;
    svc.add_classifier(classifier.clone())?;
    drop(svc);

    tracing::info!(classifier_id = %classifier.id, "qos classifier created via API");
    // A priority above what the file can carry stays in the running agent
    // only, and the answer says so.
    let lifetime = match classifier_file_entry(&classifier) {
        Some(entry) => keep_put(
            OverlaySection::QosClassifiers,
            &classifier.id,
            &entry,
            claims.as_ref(),
        ),
        None => Lifetime::UntilReload,
    };

    Ok(said(
        lifetime,
        (
            StatusCode::CREATED,
            Json(QosClassifierResponse::from_domain(&classifier)),
        ),
    ))
}

/// `DELETE /api/v1/qos/classifiers/{id}` -- delete a `QoS` classifier.
#[utoipa::path(
    delete, path = "/api/v1/qos/classifiers/{id}",
    tag = "QoS",
    params(("id" = String, Path, description = "Classifier identifier")),
    responses(
        (status = 204, description = "Classifier deleted"),
        (status = 404, description = "Classifier not found", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn delete_qos_classifier(
    State(state): State<Arc<AppState>>,
    claims: Option<Extension<JwtClaims>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let svc = state.qos_service()?;
    refuse_if_file_only(&state, OverlaySection::QosClassifiers).await?;
    let mut svc = svc.write().await;
    svc.remove_classifier(&id)?;
    drop(svc);

    tracing::info!(classifier_id = %id, "qos classifier deleted via API");
    let lifetime = keep_remove(OverlaySection::QosClassifiers, &id, claims.as_ref());
    Ok(said(lifetime, StatusCode::NO_CONTENT))
}

// ── The shape the configuration file gives a write ──────────────────

/// A pipe as the configuration file carries it.
fn pipe_file_entry(pipe: &QosPipe) -> QosPipeConfig {
    QosPipeConfig {
        id: pipe.id.clone(),
        bandwidth: format!("{}bps", pipe.rate_bps),
        delay: pipe.delay_ms,
        loss: pipe.loss_pct,
        burst: format!("{}b", pipe.burst_bytes),
        direction: match pipe.direction {
            QosDirection::Ingress => "ingress",
            QosDirection::Egress => "egress",
            QosDirection::Both => "both",
        }
        .to_string(),
        enabled: pipe.enabled,
        interfaces: Vec::new(),
        tenant_id: pipe.tenant_id,
        mode: pipe.mode.as_str().to_string(),
        horizon_ms: pipe.horizon_ms,
    }
}

/// A classifier as the configuration file carries it, or `None` when its
/// priority is above what the file's key holds.
fn classifier_file_entry(classifier: &QosClassifier) -> Option<QosClassifierConfig> {
    let m = &classifier.match_rule;
    let some = |v: u16| (v != 0).then_some(v);
    Some(QosClassifierConfig {
        id: classifier.id.clone(),
        queue_id: classifier.queue_id.clone(),
        priority: u8::try_from(classifier.priority).ok()?,
        match_rule: QosMatchConfig {
            src_ip: m.src_ip.clone(),
            dst_ip: m.dst_ip.clone(),
            src_port: some(m.src_port),
            dst_port: some(m.dst_port),
            protocol: (m.protocol != 0).then(|| m.protocol.to_string()),
            dscp: (m.dscp != 0).then_some(m.dscp),
            vlan_id: m.vlan_id,
        },
        interfaces: Vec::new(),
        tenant_id: classifier.tenant_id,
        set_dscp: classifier.set_dscp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_response_from_domain() {
        let pipe = QosPipe {
            id: "p-1".to_string(),
            rate_bps: 1_000_000,
            burst_bytes: 125_000,
            delay_ms: 0,
            loss_pct: 0.0,
            direction: QosDirection::Egress,
            enabled: true,
            group_mask: 0,
            tenant_id: 0,
            mode: QosMode::Shape,
            horizon_ms: 2_000,
        };
        let resp = QosPipeResponse::from_domain(&pipe);
        assert_eq!(resp.id, "p-1");
        assert_eq!(resp.rate_bps, 1_000_000);
        assert_eq!(resp.burst_bytes, 125_000);
        assert_eq!(resp.direction, "egress");
        assert_eq!(resp.delay_ms, 0);
        assert!(resp.enabled);
    }

    #[test]
    fn queue_response_from_domain() {
        let queue = QosQueue {
            id: "q-1".to_string(),
            pipe_id: "p-1".to_string(),
            enabled: true,
            weight: 3,
        };
        let resp = QosQueueResponse::from_domain(&queue);
        assert_eq!(resp.id, "q-1");
        assert_eq!(resp.pipe_id, "p-1");
        assert!(resp.enabled);
        assert_eq!(resp.weight, 3);
    }

    #[test]
    fn classifier_response_from_domain() {
        let cls = QosClassifier {
            id: "c-1".to_string(),
            queue_id: "q-1".to_string(),
            match_rule: QosMatchRule {
                src_ip: Some("10.0.0.0/8".to_string()),
                dst_ip: None,
                src_port: 0,
                dst_port: 80,
                protocol: 6,
                dscp: 0,
                vlan_id: None,
            },
            priority: 100,
            group_mask: 0,
            tenant_id: 0,
            set_dscp: None,
        };
        let resp = QosClassifierResponse::from_domain(&cls);
        assert_eq!(resp.id, "c-1");
        assert_eq!(resp.queue_id, "q-1");
        assert_eq!(resp.priority, 100);
        assert_eq!(resp.match_rule.src_ip.as_deref(), Some("10.0.0.0/8"));
        assert!(resp.match_rule.dst_ip.is_none());
        assert_eq!(resp.match_rule.dst_port, 80);
        assert_eq!(resp.match_rule.protocol, 6);
    }

    #[test]
    fn pipe_response_serialization() {
        let resp = QosPipeResponse {
            id: "p-1".to_string(),
            rate_bps: 1_000_000,
            burst_bytes: 125_000,
            direction: "both".to_string(),
            delay_ms: 20,
            loss_pct: 0.5,
            enabled: true,
            mode: "shape".to_string(),
            horizon_ms: 2_000,
            interfaces: Vec::new(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "p-1");
        assert_eq!(json["rate_bps"], 1_000_000);
        assert_eq!(json["direction"], "both");
        assert_eq!(json["delay_ms"], 20);
        assert!(json["enabled"].as_bool().unwrap());
    }

    #[test]
    fn queue_response_serialization() {
        let resp = QosQueueResponse {
            id: "q-1".to_string(),
            pipe_id: "p-1".to_string(),
            enabled: true,
            weight: 3,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "q-1");
        assert_eq!(json["pipe_id"], "p-1");
        assert!(json["enabled"].as_bool().unwrap());
        assert_eq!(json["weight"], 3);
    }

    #[test]
    fn classifier_response_serialization() {
        let resp = QosClassifierResponse {
            id: "c-1".to_string(),
            queue_id: "q-1".to_string(),
            priority: 100,
            match_rule: QosMatchRuleResponse {
                src_ip: None,
                dst_ip: None,
                src_port: 0,
                dst_port: 0,
                protocol: 0,
                dscp: 0,
                vlan_id: None,
            },
            set_dscp: None,
            interfaces: Vec::new(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "c-1");
        assert_eq!(json["priority"], 100);
        // src_ip/dst_ip should be absent (skip_serializing_if)
        assert!(json.get("match_rule").unwrap().get("src_ip").is_none());
    }

    #[test]
    fn status_response_serialization() {
        let resp = QosStatusResponse {
            enabled: true,
            pipe_count: 2,
            queue_count: 4,
            classifier_count: 8,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["enabled"], true);
        assert_eq!(json["pipe_count"], 2);
        assert_eq!(json["queue_count"], 4);
        assert_eq!(json["classifier_count"], 8);
    }

    /// A floating rule and a rule scoped to a group have to read differently,
    /// so the field is absent rather than empty when there is no scope: an
    /// empty list beside a named one reads as a rule nothing applies to.
    #[test]
    fn interface_scope_is_absent_on_a_floating_pipe_and_named_otherwise() {
        let pipe = QosPipe {
            id: "p-1".to_string(),
            rate_bps: 1_000_000,
            burst_bytes: 125_000,
            direction: QosDirection::Egress,
            delay_ms: 0,
            loss_pct: 0.0,
            enabled: true,
            group_mask: 0,
            tenant_id: 0,
            mode: QosMode::Shape,
            horizon_ms: 2_000,
        };
        let mut resp = QosPipeResponse::from_domain(&pipe);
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

    #[test]
    fn shaping_response_carries_the_report() {
        use application::qos_cgroup_shaping_service::{InterfaceShaping, ShapedCgroup};
        use domain::firewall::workload::WorkloadSelector;
        use domain::qos::cgroup_shaping::{CgroupShapingCounters, CgroupShapingRule};

        let report = CgroupShapingReport {
            supported: true,
            active: true,
            rules: vec![CgroupShapingRule {
                id: "batch".to_string(),
                selector: WorkloadSelector::new(
                    None,
                    Some("batch.service".to_string()),
                    None,
                    None,
                )
                .unwrap(),
                rate_bps: 8_000_000,
                horizon_ms: 2_000,
            }],
            interfaces: vec![InterfaceShaping {
                name: "eth0".to_string(),
                ifindex: Some(2),
                root_qdisc: Some("fq".to_string()),
                honoured: true,
                error: None,
            }],
            cgroups: vec![ShapedCgroup {
                cgroup_id: 100,
                rule_id: "batch".to_string(),
                rate_bps: 8_000_000,
                cgroup: Some("/system.slice/batch.service".to_string()),
                container: None,
                counters: CgroupShapingCounters {
                    bytes: 1_000,
                    packets: 2,
                    dropped_horizon: 1,
                },
                achieved_bps: Some(7_900_000),
            }],
            read_error: None,
        };
        let json = serde_json::to_value(QosShapingResponse::from_report(report)).unwrap();
        assert_eq!(json["rules"][0]["unit"], "batch.service");
        assert_eq!(json["rules"][0]["kubernetes"], false);
        assert_eq!(json["interfaces"][0]["honoured"], true);
        assert_eq!(json["cgroups"][0]["dropped_horizon"], 1);
        assert_eq!(json["cgroups"][0]["achieved_bps"], 7_900_000);
        assert!(json.get("read_error").is_none());
    }
}
