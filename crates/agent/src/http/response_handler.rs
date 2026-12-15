use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use application::ips_service_impl::IpsAppService;
use application::ratelimit_service_impl::RateLimitAppService;
use arc_swap::ArcSwap;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use domain::audit::entity::AuditAction;
use domain::common::entity::RuleId;
use domain::firewall::entity::IpCidr;
use domain::ratelimit::entity::{RateLimitAction, RateLimitAlgorithm, RateLimitPolicy};
use domain::response::engine::ResponseEngine;
use domain::response::entity::{ResponseAction, ResponseActionType};
use ports::secondary::mitigation_store::MitigationStore;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use utoipa::ToSchema;

use super::error::{ApiError, ErrorBody};
use super::state::AppState;

// ── Request/Response DTOs ────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateResponseRequest {
    /// Action type: `block_ip` or `throttle_ip`.
    pub action: String,
    /// Target host address (e.g. `1.2.3.4` or `2001:db8::1`). The blacklist
    /// and the rate limiter are both keyed by a single address, so a prefix
    /// is refused rather than silently narrowed.
    pub target: String,
    /// TTL duration string (e.g. "1h", "30m", "86400s").
    pub ttl: String,
    /// Rate limit in packets per second (required for `throttle_ip`).
    #[serde(default)]
    pub rate_pps: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct ResponseActionResponse {
    pub id: String,
    pub action_type: String,
    pub target: String,
    pub ttl_secs: u64,
    pub remaining_secs: u64,
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_pps: Option<u64>,
    pub revoked: bool,
}

#[derive(Serialize, ToSchema)]
pub struct ResponseListResponse {
    pub actions: Vec<ResponseActionResponse>,
    pub active_count: usize,
}

// ── Handlers ─────────────────────────────────────────────────────────

/// `POST /api/v1/responses/manual` - create a time-bounded response action.
#[utoipa::path(
    post, path = "/api/v1/responses/manual",
    tag = "Responses",
    request_body = CreateResponseRequest,
    responses(
        (status = 201, description = "Response action created", body = ResponseActionResponse),
        (status = 400, description = "Invalid request", body = ErrorBody),
        (status = 503, description = "Service not available on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn create_response_action(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateResponseRequest>,
) -> Result<(StatusCode, Json<ResponseActionResponse>), ApiError> {
    let action_type =
        ResponseActionType::parse(&req.action).ok_or_else(|| ApiError::BadRequest {
            code: domain::error_code::INVALID_REQUEST,
            message: format!(
                "unknown action type: '{}'. Expected block_ip or throttle_ip",
                req.action
            ),
        })?;

    let target: IpAddr = req
        .target
        .trim()
        .parse()
        .map_err(|_| ApiError::BadRequest {
            code: domain::error_code::INVALID_REQUEST,
            message: format!(
                "invalid target: '{}'. Expected a single host address, e.g. '1.2.3.4'",
                req.target
            ),
        })?;

    let ttl_secs = parse_ttl(&req.ttl).ok_or_else(|| ApiError::BadRequest {
        code: domain::error_code::INVALID_REQUEST,
        message: format!(
            "invalid TTL format: '{}'. Expected e.g. '1h', '30m', '3600s'",
            req.ttl
        ),
    })?;

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX);

    let id = response_id();
    let rule_id = format!("response-{id}");

    let action = ResponseAction {
        id: id.clone(),
        action_type,
        target: req.target.clone(),
        ttl_secs,
        created_at_ns: now_ns,
        expires_at_ns: now_ns + ttl_secs * 1_000_000_000,
        rule_id: rule_id.clone(),
        rate_pps: req.rate_pps,
        revoked: false,
    };

    let response_engine = state
        .response_engine
        .as_ref()
        .ok_or(ApiError::ServiceUnavailable {
            message: "response engine not configured".to_string(),
        })?;

    // The TTL cap is checked before the data plane is touched, so a refused
    // action leaves nothing installed behind it.
    let max_ttl_secs = response_engine.read().await.max_ttl_secs();
    if ttl_secs > max_ttl_secs {
        return Err(ApiError::BadRequest {
            code: domain::error_code::INVALID_REQUEST,
            message: format!("TTL {ttl_secs}s exceeds maximum {max_ttl_secs}s"),
        });
    }

    record_then_enforce(
        response_engine,
        state.mitigation_store.as_ref(),
        &state.ips_service,
        &state.ratelimit_service,
        &action,
        target,
    )
    .await?;

    state.audit_service.record_response_action(
        AuditAction::RuleAdded,
        &action.target,
        &action.rule_id,
        &format!(
            "created {} response on {} (ttl {}s)",
            action.action_type.as_str(),
            action.target,
            action.ttl_secs
        ),
    );

    let resp = to_response(&action, now_ns);
    Ok((StatusCode::CREATED, Json(resp)))
}

/// `GET /api/v1/responses` - list active response actions.
#[utoipa::path(
    get, path = "/api/v1/responses",
    tag = "Responses",
    responses(
        (status = 200, description = "Active response actions", body = ResponseListResponse),
        (status = 503, description = "Service not available on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_response_actions(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ResponseListResponse>, ApiError> {
    let response_engine = state
        .response_engine
        .as_ref()
        .ok_or(ApiError::ServiceUnavailable {
            message: "response engine not configured".to_string(),
        })?;

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX);

    let engine = response_engine.read().await;
    let active = engine.list_active(now_ns);
    let active_count = active.len();
    let actions: Vec<ResponseActionResponse> =
        active.into_iter().map(|a| to_response(a, now_ns)).collect();

    Ok(Json(ResponseListResponse {
        actions,
        active_count,
    }))
}

/// `DELETE /api/v1/responses/{id}` - revoke a response action early.
#[utoipa::path(
    delete, path = "/api/v1/responses/{id}",
    tag = "Responses",
    params(("id" = String, Path, description = "Response action ID")),
    responses(
        (status = 200, description = "Action revoked", body = ResponseActionResponse),
        (status = 404, description = "Action not found", body = ErrorBody),
        (status = 503, description = "Service not available on this agent", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn revoke_response_action(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<ResponseActionResponse>, ApiError> {
    let response_engine = state
        .response_engine
        .as_ref()
        .ok_or(ApiError::ServiceUnavailable {
            message: "response engine not configured".to_string(),
        })?;

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX);

    let action = {
        let mut engine = response_engine.write().await;
        engine.revoke(&id).ok_or(ApiError::NotFound {
            code: domain::error_code::RESPONSE_NOT_FOUND,
            message: format!("response action '{id}' not found or already revoked"),
        })?
    };

    withdraw(&state.ips_service, &state.ratelimit_service, &action).await;
    forget(state.mitigation_store.as_ref(), &action.id);

    state.audit_service.record_response_action(
        AuditAction::RuleRemoved,
        &action.target,
        &action.rule_id,
        &format!("revoked response on {} before ttl", action.target),
    );

    Ok(Json(to_response(&action, now_ns)))
}

// ── Helpers ──────────────────────────────────────────────────────────

/// A response identifier: time-ordered, so a list sorts by creation, and
/// random below the millisecond, so two writes in the same millisecond never
/// share one.
fn response_id() -> String {
    format!("resp-{}", uuid::Uuid::now_v7())
}

/// Record a response, write it down, then install its effect.
///
/// The record comes first so that a datapath effect never exists without
/// one: a crash between the two leaves a record the restart reinstates or
/// the sweeper lifts, never a block or a bucket nobody lists. When the
/// datapath refuses, the record is taken back out and the refusal returned,
/// because a response the kernel does not hold did not happen.
async fn record_then_enforce(
    response_engine: &RwLock<ResponseEngine>,
    store: Option<&Arc<dyn MitigationStore>>,
    ips_service: &ArcSwap<IpsAppService>,
    ratelimit_service: &RwLock<RateLimitAppService>,
    action: &ResponseAction,
    target: IpAddr,
) -> Result<(), ApiError> {
    response_engine
        .write()
        .await
        .add(action.clone())
        .map_err(|e| ApiError::BadRequest {
            code: domain::error_code::INVALID_REQUEST,
            message: e,
        })?;
    write_down(store, action);
    if let Err(e) = enforce(ips_service, ratelimit_service, action, target).await {
        response_engine.write().await.remove(&action.id);
        forget(store, &action.id);
        return Err(e);
    }
    Ok(())
}

/// Apply a response to the data plane.
///
/// A block goes to the IPS blacklist, which drops the source and expires the
/// entry on its own clock. A throttle installs a per-source token bucket in
/// the XDP rate limiter, keyed by the target host in either family, which
/// holds no expiry of its own: the sweeper lifts it when the TTL elapses.
/// The bucket is a containment, so a configuration reload keeps it.
async fn enforce(
    ips_service: &ArcSwap<IpsAppService>,
    ratelimit_service: &RwLock<RateLimitAppService>,
    action: &ResponseAction,
    target: IpAddr,
) -> Result<(), ApiError> {
    match action.action_type {
        ResponseActionType::BlockIp => ips_service
            .load()
            .add_to_blacklist(
                target,
                format!("manual response {}", action.id),
                Duration::from_secs(action.ttl_secs),
            )
            .map_err(|e| ApiError::BadRequest {
                code: domain::error_code::ENFORCEMENT_FAILED,
                message: format!("blacklisting {target} failed: {e}"),
            }),
        ResponseActionType::ThrottleIp => {
            let policy =
                throttle_policy(action, target).map_err(|message| ApiError::BadRequest {
                    code: domain::error_code::INVALID_REQUEST,
                    message,
                })?;
            let mut rl = ratelimit_service.write().await;
            rl.add_containment(policy)
                .map_err(|e| ApiError::BadRequest {
                    code: domain::error_code::ENFORCEMENT_FAILED,
                    message: format!("throttling {target} failed: {e}"),
                })
        }
    }
}

/// The bucket a throttle installs, which is the same whether the action is
/// being taken now or put back in force after a restart.
fn throttle_policy(action: &ResponseAction, target: IpAddr) -> Result<RateLimitPolicy, String> {
    let rate = action.rate_pps.unwrap_or(0);
    if rate == 0 {
        return Err(
            "throttle_ip needs rate_pps above zero: it is the bucket to install".to_string(),
        );
    }
    let src_ip = match target {
        IpAddr::V4(v4) => IpCidr::V4 {
            addr: v4.to_bits(),
            prefix_len: 32,
        },
        IpAddr::V6(v6) => IpCidr::V6 {
            addr: v6.octets(),
            prefix_len: 128,
        },
    };
    Ok(RateLimitPolicy {
        id: RuleId(action.rule_id.clone()),
        rate,
        // One second of build-up, the same bucket shape the automatic
        // throttle installs.
        burst: rate,
        action: RateLimitAction::Drop,
        src_ip,
        enabled: true,
        algorithm: RateLimitAlgorithm::TokenBucket,
        group_mask: 0,
        tenant_id: 0,
    })
}

/// Put a response action that was written down before the restart back in
/// force, for `remaining` rather than for its original TTL.
///
/// A block whose address the IPS store already restored is left as it is: both
/// records describe one decision, and the IPS record is the one carrying the
/// address's own remaining time. A throttle's bucket starts full, because the
/// token state it had accumulated was in a kernel map that went with the old
/// process: the rate it is held to is restored, the credit it had spent is not.
pub(crate) async fn restore(
    ips_service: &ArcSwap<IpsAppService>,
    ratelimit_service: &RwLock<RateLimitAppService>,
    action: &ResponseAction,
    remaining: Duration,
) -> Result<(), String> {
    let target = action
        .target
        .parse::<IpAddr>()
        .map_err(|_| format!("'{}' is not an address", action.target))?;
    match action.action_type {
        ResponseActionType::BlockIp => {
            let ips = ips_service.load();
            if ips.is_blacklisted(target) {
                return Ok(());
            }
            ips.add_to_blacklist(target, format!("manual response {}", action.id), remaining)
                .map_err(|e| format!("blacklisting {target} failed: {e}"))
        }
        ResponseActionType::ThrottleIp => {
            let policy = throttle_policy(action, target)?;
            let mut rl = ratelimit_service.write().await;
            rl.add_containment(policy)
                .map_err(|e| format!("throttling {target} failed: {e}"))
        }
    }
}

/// Write a response action down, so it is still in force after a restart.
fn write_down(store: Option<&Arc<dyn MitigationStore>>, action: &ResponseAction) {
    let Some(store) = store else {
        return;
    };
    if let Err(e) = store.save_action(action) {
        tracing::warn!(
            id = %action.id,
            error = %e,
            "response action not written down, it will not survive a restart"
        );
    }
}

/// Forget a written-down response action, because it was revoked or expired.
///
/// Takes the store rather than the state, because the sweeper that lifts an
/// elapsed action runs beside the HTTP surface rather than inside it.
pub(crate) fn forget(store: Option<&Arc<dyn MitigationStore>>, id: &str) {
    let Some(store) = store else {
        return;
    };
    if let Err(e) = store.remove_action(id) {
        tracing::warn!(
            id = %id,
            error = %e,
            "lifted response action still written down, a restart would reinstate it"
        );
    }
}

/// Lift a response from the data plane, best-effort.
///
/// Called on an early revoke and when the sweeper finds an elapsed TTL. A
/// blacklist entry may already have expired itself, and a throttle may have
/// been deleted through the rate-limit API or replaced by a configuration
/// policy carrying its identifier, which is left in place, so a missing
/// entry is not an error.
pub(crate) async fn withdraw(
    ips_service: &ArcSwap<IpsAppService>,
    ratelimit_service: &RwLock<RateLimitAppService>,
    action: &ResponseAction,
) {
    match action.action_type {
        ResponseActionType::BlockIp => {
            let Ok(target) = action.target.parse::<IpAddr>() else {
                return;
            };
            if let Err(e) = ips_service.load().remove_from_blacklist(target) {
                tracing::debug!(target = %action.target, error = %e, "response: blacklist entry already gone");
            }
        }
        ResponseActionType::ThrottleIp => {
            let mut rl = ratelimit_service.write().await;
            match rl.remove_containment(&RuleId(action.rule_id.clone())) {
                Ok(true) => {}
                Ok(false) => {
                    tracing::debug!(rule_id = %action.rule_id, "response: throttle entry already gone");
                }
                Err(e) => {
                    tracing::warn!(rule_id = %action.rule_id, error = %e, "response: throttle entry not lifted");
                }
            }
        }
    }
}

fn to_response(action: &ResponseAction, now_ns: u64) -> ResponseActionResponse {
    ResponseActionResponse {
        id: action.id.clone(),
        // The word the request carried, not the variant's own name: lowering
        // `BlockIp` spelled it `blockip`, which no caller can send back and
        // no other surface of this product prints.
        action_type: action.action_type.as_str().to_string(),
        target: action.target.clone(),
        ttl_secs: action.ttl_secs,
        remaining_secs: action.remaining_secs(now_ns),
        rule_id: action.rule_id.clone(),
        rate_pps: action.rate_pps,
        revoked: action.revoked,
    }
}

/// Parse a human-readable TTL string into seconds.
/// Supports: `30s`, `5m`, `1h`, `1d`, or bare number (seconds).
fn parse_ttl(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86400)
    } else {
        (s, 1)
    };
    let num: u64 = num_str.parse().ok()?;
    Some(num * multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ttl_seconds() {
        assert_eq!(parse_ttl("30s"), Some(30));
        assert_eq!(parse_ttl("3600"), Some(3600));
    }

    #[test]
    fn parse_ttl_minutes() {
        assert_eq!(parse_ttl("5m"), Some(300));
    }

    #[test]
    fn parse_ttl_hours() {
        assert_eq!(parse_ttl("1h"), Some(3600));
        assert_eq!(parse_ttl("24h"), Some(86400));
    }

    #[test]
    fn parse_ttl_days() {
        assert_eq!(parse_ttl("1d"), Some(86400));
    }

    #[test]
    fn parse_ttl_invalid() {
        assert_eq!(parse_ttl(""), None);
        assert_eq!(parse_ttl("abc"), None);
    }

    #[test]
    fn to_response_spells_the_action_as_the_request_did() {
        let now = 1_000_000_000_000u64;
        for (action_type, expected) in [
            (ResponseActionType::BlockIp, "block_ip"),
            (ResponseActionType::ThrottleIp, "throttle_ip"),
        ] {
            let action = ResponseAction {
                id: "resp-001".to_string(),
                action_type,
                target: "1.2.3.4".to_string(),
                ttl_secs: 3600,
                created_at_ns: now,
                expires_at_ns: now + 3600 * 1_000_000_000,
                rule_id: "response-resp-001".to_string(),
                rate_pps: None,
                revoked: false,
            };
            assert_eq!(to_response(&action, now).action_type, expected);
        }
    }

    #[test]
    fn response_serialization() {
        let resp = ResponseActionResponse {
            id: "resp-001".to_string(),
            action_type: "block_ip".to_string(),
            target: "1.2.3.4".to_string(),
            ttl_secs: 3600,
            remaining_secs: 1800,
            rule_id: "response-resp-001".to_string(),
            rate_pps: None,
            revoked: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "resp-001");
        assert_eq!(json["action_type"], "block_ip");
        assert_eq!(json["remaining_secs"], 1800);
        assert!(json.get("rate_pps").is_none());
    }

    // ── Data-plane enforcement ───────────────────────────────────────

    fn services() -> (ArcSwap<IpsAppService>, RwLock<RateLimitAppService>) {
        let noop: Arc<dyn ports::secondary::metrics_port::MetricsPort> =
            Arc::new(ports::test_utils::NoopMetrics);
        (
            ArcSwap::from_pointee(IpsAppService::new(
                domain::ips::engine::IpsEngine::default(),
                Arc::clone(&noop),
            )),
            RwLock::new(RateLimitAppService::new(
                domain::ratelimit::engine::RateLimitEngine::new(),
                noop,
            )),
        )
    }

    fn action(
        action_type: ResponseActionType,
        target: &str,
        rate_pps: Option<u64>,
    ) -> ResponseAction {
        ResponseAction {
            id: "resp-001".to_string(),
            action_type,
            target: target.to_string(),
            ttl_secs: 60,
            created_at_ns: 0,
            expires_at_ns: 60_000_000_000,
            rule_id: "response-resp-001".to_string(),
            rate_pps,
            revoked: false,
        }
    }

    #[tokio::test]
    async fn a_block_reaches_the_blacklist_and_withdraw_lifts_it() {
        let (ips, rl) = services();
        let action = action(ResponseActionType::BlockIp, "1.2.3.4", None);
        let target: IpAddr = "1.2.3.4".parse().unwrap();

        enforce(&ips, &rl, &action, target).await.unwrap();
        assert!(ips.load().is_blacklisted(target));

        withdraw(&ips, &rl, &action).await;
        assert!(!ips.load().is_blacklisted(target));
    }

    #[tokio::test]
    async fn a_throttle_installs_a_host_bucket_and_withdraw_lifts_it() {
        let (ips, rl) = services();
        let action = action(ResponseActionType::ThrottleIp, "1.2.3.4", Some(500));
        let target: IpAddr = "1.2.3.4".parse().unwrap();

        enforce(&ips, &rl, &action, target).await.unwrap();
        {
            let guard = rl.read().await;
            let policies = guard.policies();
            assert_eq!(policies.len(), 1);
            assert_eq!(policies[0].rate, 500);
            assert_eq!(policies[0].burst, 500);
            assert_eq!(
                policies[0].src_ip,
                IpCidr::V4 {
                    addr: u32::from(std::net::Ipv4Addr::new(1, 2, 3, 4)),
                    prefix_len: 32,
                }
            );
        }

        withdraw(&ips, &rl, &action).await;
        assert_eq!(rl.read().await.policies().len(), 0);
    }

    #[test]
    fn two_responses_in_one_millisecond_never_share_an_id() {
        let ids: std::collections::HashSet<String> = (0..2048).map(|_| response_id()).collect();
        assert_eq!(ids.len(), 2048);
        assert!(ids.iter().all(|id| id.starts_with("resp-")));
    }

    #[tokio::test]
    async fn a_manual_throttle_survives_a_configuration_reload_until_withdrawn() {
        let (ips, rl) = services();
        let action = action(ResponseActionType::ThrottleIp, "1.2.3.4", Some(500));

        enforce(&ips, &rl, &action, "1.2.3.4".parse().unwrap())
            .await
            .unwrap();
        rl.write().await.reload_policies(Vec::new()).unwrap();
        {
            let guard = rl.read().await;
            assert_eq!(guard.policies().len(), 1);
            assert_eq!(guard.policies()[0].id.0, action.rule_id);
        }

        withdraw(&ips, &rl, &action).await;
        assert_eq!(rl.read().await.policies().len(), 0);
    }

    /// Keeps what was written down, so a test reads the store as a restart
    /// would.
    #[derive(Default)]
    struct WrittenDown(std::sync::Mutex<Vec<String>>);

    impl MitigationStore for WrittenDown {
        fn save_block(
            &self,
            _block: &domain::ips::entity::PersistedBlock,
        ) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }
        fn remove_block(&self, _ip: IpAddr) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }
        fn clear_blocks(&self) -> Result<(), domain::common::error::DomainError> {
            Ok(())
        }
        fn load_blocks(
            &self,
        ) -> Result<Vec<domain::ips::entity::PersistedBlock>, domain::common::error::DomainError>
        {
            Ok(Vec::new())
        }
        fn save_action(
            &self,
            action: &ResponseAction,
        ) -> Result<(), domain::common::error::DomainError> {
            self.0.lock().expect("lock").push(action.id.clone());
            Ok(())
        }
        fn remove_action(&self, id: &str) -> Result<(), domain::common::error::DomainError> {
            self.0.lock().expect("lock").retain(|kept| kept != id);
            Ok(())
        }
        fn load_actions(&self) -> Result<Vec<ResponseAction>, domain::common::error::DomainError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn a_response_is_recorded_and_written_down_with_its_effect() {
        let (ips, rl) = services();
        let engine = RwLock::new(ResponseEngine::new(86_400));
        let written = Arc::new(WrittenDown::default());
        let store: Arc<dyn MitigationStore> = written.clone();
        let action = action(ResponseActionType::ThrottleIp, "1.2.3.4", Some(500));

        record_then_enforce(
            &engine,
            Some(&store),
            &ips,
            &rl,
            &action,
            "1.2.3.4".parse().unwrap(),
        )
        .await
        .unwrap();

        assert!(engine.read().await.get(&action.id).is_some());
        assert_eq!(*written.0.lock().expect("lock"), vec![action.id.clone()]);
        assert!(
            rl.read()
                .await
                .is_containment(&RuleId(action.rule_id.clone()))
        );
    }

    #[tokio::test]
    async fn a_refused_effect_leaves_no_record_behind() {
        let (ips, rl) = services();
        let engine = RwLock::new(ResponseEngine::new(86_400));
        let written = Arc::new(WrittenDown::default());
        let store: Arc<dyn MitigationStore> = written.clone();
        // No rate: the rate limiter refuses the bucket after the record exists.
        let action = action(ResponseActionType::ThrottleIp, "1.2.3.4", None);

        let err = record_then_enforce(
            &engine,
            Some(&store),
            &ips,
            &rl,
            &action,
            "1.2.3.4".parse().unwrap(),
        )
        .await
        .unwrap_err();

        assert!(format!("{err:?}").contains("rate_pps"));
        assert!(engine.read().await.get(&action.id).is_none());
        assert!(written.0.lock().expect("lock").is_empty());
        assert_eq!(rl.read().await.policies().len(), 0);
    }

    #[tokio::test]
    async fn a_throttle_without_a_rate_installs_nothing() {
        let (ips, rl) = services();
        let action = action(ResponseActionType::ThrottleIp, "1.2.3.4", None);

        let err = enforce(&ips, &rl, &action, "1.2.3.4".parse().unwrap())
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("rate_pps"));
        assert_eq!(rl.read().await.policies().len(), 0);
    }

    #[tokio::test]
    async fn a_throttle_on_an_ipv6_target_installs_a_host_bucket() {
        let (ips, rl) = services();
        let action = action(ResponseActionType::ThrottleIp, "2001:db8::1", Some(500));

        enforce(&ips, &rl, &action, "2001:db8::1".parse().unwrap())
            .await
            .unwrap();
        let policies = rl.read().await.policies().to_vec();
        assert_eq!(policies.len(), 1);
        assert_eq!(
            policies[0].src_ip,
            IpCidr::V6 {
                addr: "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
                prefix_len: 128,
            }
        );

        withdraw(&ips, &rl, &action).await;
        assert_eq!(rl.read().await.policies().len(), 0);
    }
}
