use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request};
use axum::http::StatusCode;
use axum::http::header::HeaderValue;
use axum::middleware;
use axum::response::Response;
use axum::routing::{delete, get, patch, post, put};
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use infrastructure::config::ApiRateLimitConfig;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

/// Maximum request body size for API endpoints (64 KiB).
const MAX_BODY_SIZE: usize = 64 * 1024;

// Two rate-limiting crates are in use here on purpose, and the names they share
// do not mean the same thing.
//
// `tower_governor::GovernorConfigBuilder` configures a *replenish period*: the
// interval after which one cell of the quota comes back. Its `per_second(n)`
// therefore means "one request every n seconds", not "n requests a second".
// `governor::Quota::per_second(n)`, used by the write limiter below, means the
// opposite - n cells a second. Reading either name as a rate is what made the
// read and auth limiters 24x and 60x tighter than the doc comments beside them.
//
// Every constant here is therefore a sustained rate, with its window in the
// name, stated the way the documentation states it; the conversion into the
// period the crate wants happens in `replenish_period_ms` and nowhere else.
//
// The split between the two crates stays: `tower_governor` gives a `Layer` that
// wraps a whole router and answers `429` with a `Retry-After` on its own, which
// is what the read, auth and metrics limits need; the write limit needs a
// per-request loopback exemption and a quota built from operator configuration,
// which is a middleware over a bare `governor::RateLimiter`. Consolidating onto
// one crate would mean re-implementing one of those two shapes for no gain.

/// Auth-specific rate limit: 600 requests a minute per IP sustained, which is
/// the documented 10 a second, with a 30-request burst.
/// Applied as an extra layer when auth is enabled to mitigate brute-force attacks.
const AUTH_RATE_LIMIT_PER_MINUTE: u64 = 600;
const AUTH_RATE_LIMIT_BURST: u32 = 30;

/// Scrape-DoS guard on `/metrics`: 30 requests a minute per IP sustained, with
/// a 10-request burst. A scraper on any ordinary interval sits far below this;
/// a loop does not.
const METRICS_RATE_LIMIT_PER_MINUTE: u64 = 30;
const METRICS_RATE_LIMIT_BURST: u32 = 10;

use super::agent_handler::{agent_identity, agent_status, stop_agent};
use super::alert_handler::{
    get_alert, list_alerts, mark_false_positive, stream_alerts, triage_alert, triage_alerts,
};
use super::alias_handler::{alias_status, set_external_alias_content};
use super::attestation_handler::{activate_credential, tpm_enrolment, tpm_quote};
use super::audit_handler::{list_audit_logs, rule_history};
use super::capture_handler::{list_captures, start_capture, stop_capture};
use super::config_handler::{
    get_config_section_schema, put_config_section, validate_config_section,
};
use super::config_overlay_handler::{drop_config_overlay, list_config_overlay};
use super::conntrack_handler::{
    conntrack_events, conntrack_status, flush_connections, list_connections,
};
use super::coverage_handler::get_ebpf_coverage;
use super::crypto_handler::crypto_posture;
use super::ddos_handler::{
    create_ddos_policy, ddos_attacks, ddos_history, ddos_status, delete_ddos_policy,
    list_ddos_policies,
};
use super::dlp_handler::{dlp_scope, dlp_status, list_dlp_patterns};
use super::dns_handler::{
    dns_stats, dns_status, flush_dns_cache, list_dns_blocklist, list_dns_cache,
};
use super::domain_handler::{add_to_blocklist, list_domain_reputations, remove_from_blocklist};
use super::drop_reason_handler::get_drop_reasons;
use super::exposure_handler::get_listeners;
use super::fingerprint_handler::fingerprint_summary;
use super::firewall_handler::{
    create_rule, delete_rule, list_rules, list_workload_rules, shadow_report, workload_fqdn,
    workload_labels, workload_reach,
};
use super::flow_handler::flow_export_status;
use super::geoip_handler::{geoip_lookup, geoip_status};
use super::guest_handler::get_guests;
use super::health_handler::{healthz, readyz};
use super::hidden_port_handler::get_hidden_ports;
use super::hidden_process_handler::get_hidden_processes;
use super::host_rule_handler::{
    get_host_intents, get_host_refusals, get_host_rules, get_mass_encryption,
    get_write_refusal_shadow,
};
use super::ids_handler::{ids_status, list_ids_rules, suricata_report};
use super::ips_handler::{
    add_ips_blacklist, delete_ips_blacklist, list_ips_blacklist, list_ips_domain_blocks,
    list_ips_rules, patch_ips_rule_mode,
};
use super::l7_handler::{create_l7_rule, delete_l7_rule, list_l7_rules};
use super::lb_handler::{
    apply_lb_announce, create_lb_service, delete_lb_service, get_lb_service, get_lb_vip_bgp,
    grant_lb_vip_speaker, lb_status, list_lb_services, list_lb_vips,
};
use super::learning_handler::{
    get_learning, get_learning_edges, get_learning_policy, get_learning_segmentation,
    list_learning, start_learning, stop_learning,
};
use super::metrics_handler::metrics;
use super::middleware::auth::jwt_auth_middleware;
use super::middleware::rbac::enforce_write_roles;
use super::mitre_handler::mitre_coverage;
use super::nat_handler::{
    create_nptv6_rule, delete_nptv6_rule, list_nat_rules, list_nptv6_rules, nat_status,
};
use super::netpol_handler::replay_netpol;
use super::network_program_handler::get_foreign_programs;
use super::openapi::ApiDoc;
use super::ops_handler::{
    get_config, get_ebpf_status, get_kernel_features, get_uprobes, reload_config,
};
use super::package_inventory_handler::{get_loaded, get_packages};
use super::process_handler::{get_process, list_processes};
use super::qos_handler::{
    create_qos_classifier, create_qos_pipe, create_qos_queue, delete_qos_classifier,
    delete_qos_pipe, delete_qos_queue, get_qos_shaping, get_qos_status, list_qos_classifiers,
    list_qos_pipes, list_qos_queues,
};
use super::ratelimit_handler::{
    create_ratelimit_rule, delete_ratelimit_rule, list_ratelimit_rules,
};
use super::raw_socket_handler::get_raw_sockets;
use super::response_handler::{
    create_response_action, list_response_actions, revoke_response_action,
};
use super::routing_handler::{
    create_gateway, delete_gateway, list_gateways, list_route_policies, list_routes, routing_status,
};
use super::sbom::get_sbom;
use super::service_graph_handler::service_graph;
use super::state::AppState;
use super::surface_handler::{get_listening, get_surface};
use super::threatintel_handler::{
    list_feeds, list_iocs, list_url_iocs, refresh_feeds, threatintel_status,
};
use super::tls_handler::{tls_handshakes, tls_posture, tls_status};
use super::trace_handler::trace_packet;
use super::write_lifetime;
use super::zone_handler::{
    create_zone, create_zone_policy, delete_zone, delete_zone_policy, list_zone_policies,
    list_zones, zone_status,
};

/// Keyed GCRA limiter for the mutating control-plane endpoints, one token
/// bucket per client IP.
type WriteRateLimiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

/// The interval after which `tower_governor` replenishes one cell, for a
/// sustained rate stated in requests a minute. This is the one place a rate
/// becomes a period.
const fn replenish_period_ms(per_minute: u64) -> u64 {
    60_000 / per_minute
}

/// Build a per-IP `tower_governor` configuration from a sustained rate in
/// requests a minute and a burst size. Once the burst is spent the limiter
/// admits `per_minute` requests a minute, refilling continuously rather than
/// resetting on a window boundary.
fn build_governor(
    per_minute: u64,
    burst: u32,
) -> tower_governor::governor::GovernorConfig<
    tower_governor::key_extractor::PeerIpKeyExtractor,
    governor::middleware::NoOpMiddleware<governor::clock::QuantaInstant>,
> {
    GovernorConfigBuilder::default()
        .per_millisecond(replenish_period_ms(per_minute))
        .burst_size(burst)
        .finish()
        .expect("governor config built from non-zero period and burst")
}

/// Build the write-API rate limiter from config. `write_per_second` and
/// `write_burst` are validated `>= 1` at config load; clamp defensively so a
/// direct/in-test construction can never panic on `NonZeroU32`.
fn build_write_rate_limiter(cfg: ApiRateLimitConfig) -> WriteRateLimiter {
    let per_second = NonZeroU32::new(cfg.write_per_second.max(1)).expect("clamped >= 1");
    let burst = NonZeroU32::new(cfg.write_burst.max(1)).expect("clamped >= 1");
    RateLimiter::keyed(Quota::per_second(per_second).allow_burst(burst))
}

/// Per-IP rate limit for the mutating (POST/DELETE/PATCH/PUT) control-plane
/// endpoints. Loopback peers are exempt when `exempt_loopback` is set, so local
/// tooling and same-host bulk reconfiguration are never throttled. Non-loopback
/// peers over the burst get `429` with a `Retry-After`, matching the previous
/// `tower_governor` contract. If the peer IP can't be determined the request is
/// rate-limited under a shared key (fail closed).
async fn write_rate_limit(
    req: Request,
    next: middleware::Next,
    limiter: &WriteRateLimiter,
    exempt_loopback: bool,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    if exempt_loopback && peer_ip.is_some_and(|ip| ip.is_loopback()) {
        return next.run(req).await;
    }

    let key = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    match limiter.check_key(&key) {
        Ok(()) => next.run(req).await,
        Err(not_until) => {
            let wait = not_until.wait_time_from(DefaultClock::default().now());
            let retry_after = wait.as_secs().max(1).to_string();
            let mut response = super::error::problem(
                StatusCode::TOO_MANY_REQUESTS,
                domain::error_code::TOO_MANY_REQUESTS,
                format!("too many requests from this address, retry in {retry_after}s"),
                Vec::new(),
            );
            if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
            response
        }
    }
}

/// Build the main Axum router with all REST API routes.
///
/// Routes are split into three groups:
/// 1. **Public** (no auth): `/healthz`, `/readyz` - K8s probes
/// 2. **Metrics** (conditional auth): `/metrics` - auth only when configured
/// 3. **API** (protected): `/api/v1/*` - auth when provider is present
#[allow(clippy::too_many_lines)]
pub fn build_router(
    state: Arc<AppState>,
    swagger_ui: bool,
    tls_enabled: bool,
    rate_limit: ApiRateLimitConfig,
) -> Router {
    // Group 1: Public routes - never require auth (K8s probes)
    let public_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz));

    // Group 2: Metrics route. Also served on the dedicated metrics listener
    // bound to `agent.metrics_port` (see `build_metrics_router`) so a scraper can
    // reach metrics even when the control-API port is firewalled off.
    let metrics_routes = metrics_routes_fragment(&state);

    // Group 3: Protected API routes - split into read and write
    //
    // Write routes: configurable per-IP GCRA token bucket (default 60 burst,
    // refill 1/s = 60 req/min), with optional loopback exemption so same-host
    // tooling and bulk reconfiguration are not throttled. See `write_rate_limit`.
    let write_limiter = Arc::new(build_write_rate_limiter(rate_limit));
    let exempt_loopback = rate_limit.exempt_loopback;
    // Read routes: 200 requests a minute per IP with a 200-request burst by
    // default, raised in `agent.api_rate_limit` where many callers share one
    // address. Prevents enumeration and resource exhaustion on list queries.
    let read_governor = Arc::new(build_governor(
        u64::from(rate_limit.read_per_minute.max(1)),
        rate_limit.read_burst.max(1),
    ));

    let api_routes = {
        // Read-only routes: every route mounted here is a `GET`, throttled by
        // the lighter read limit. Anything that changes state or reaches out to
        // the network belongs in `write_routes` below, whatever it costs to
        // serve, so one authenticated caller cannot use the agent as an
        // amplifier by repeating a mutation the read limit barely notices.
        let read_routes = Router::new()
            .route("/api/v1/agent/status", get(agent_status))
            .route("/api/v1/agent/identity", get(agent_identity))
            .route("/api/v1/firewall/rules", get(list_rules))
            .route("/api/v1/firewall/l7-rules", get(list_l7_rules))
            .route("/api/v1/firewall/workload/reach", get(workload_reach))
            .route("/api/v1/firewall/workload/rules", get(list_workload_rules))
            .route("/api/v1/firewall/shadow", get(shadow_report))
            .route("/api/v1/firewall/workload/fqdn", get(workload_fqdn))
            .route("/api/v1/firewall/workload/labels", get(workload_labels))
            .route("/api/v1/learning/sessions", get(list_learning))
            .route("/api/v1/learning/sessions/{id}", get(get_learning))
            .route(
                "/api/v1/learning/sessions/{id}/edges",
                get(get_learning_edges),
            )
            .route(
                "/api/v1/learning/sessions/{id}/policy",
                get(get_learning_policy),
            )
            .route(
                "/api/v1/learning/sessions/{id}/segmentation",
                get(get_learning_segmentation),
            )
            .route("/api/v1/ips/rules", get(list_ips_rules))
            .route("/api/v1/ips/blacklist", get(list_ips_blacklist))
            .route("/api/v1/ips/domain-blocks", get(list_ips_domain_blocks))
            .route("/api/v1/ids/status", get(ids_status))
            .route("/api/v1/ids/rules", get(list_ids_rules))
            .route("/api/v1/ids/suricata/report", get(suricata_report))
            .route("/api/v1/ratelimit/rules", get(list_ratelimit_rules))
            .route("/api/v1/threatintel/status", get(threatintel_status))
            .route("/api/v1/threatintel/iocs", get(list_iocs))
            .route("/api/v1/threatintel/urls", get(list_url_iocs))
            .route("/api/v1/tls/status", get(tls_status))
            .route("/api/v1/tls/handshakes", get(tls_handshakes))
            .route("/api/v1/tls/posture", get(tls_posture))
            .route("/api/v1/crypto/posture", get(crypto_posture))
            .route("/api/v1/threatintel/feeds", get(list_feeds))
            .route("/api/v1/alerts", get(list_alerts))
            .route("/api/v1/alerts/stream", get(stream_alerts))
            .route("/api/v1/alerts/{id}", get(get_alert))
            .route("/api/v1/audit/logs", get(list_audit_logs))
            .route("/api/v1/audit/rules/{id}/history", get(rule_history))
            .route("/api/v1/config", get(get_config))
            .route("/api/v1/config/overlay", get(list_config_overlay))
            .route(
                "/api/v1/config/{section}/schema",
                get(get_config_section_schema),
            )
            .route("/api/v1/ebpf/status", get(get_ebpf_status))
            .route("/api/v1/ebpf/kernel-features", get(get_kernel_features))
            .route("/api/v1/attestation/quote", get(tpm_quote))
            .route("/api/v1/attestation/enrolment", get(tpm_enrolment))
            .route("/api/v1/ebpf/coverage", get(get_ebpf_coverage))
            .route("/api/v1/ebpf/guests", get(get_guests))
            .route("/api/v1/ebpf/uprobes", get(get_uprobes))
            .route("/api/v1/ebpf/drop-reasons", get(get_drop_reasons))
            .route("/api/v1/ebpf/raw-sockets", get(get_raw_sockets))
            .route("/api/v1/ebpf/hidden-ports", get(get_hidden_ports))
            .route("/api/v1/ebpf/hidden-processes", get(get_hidden_processes))
            .route("/api/v1/surface", get(get_surface))
            .route("/api/v1/surface/packages", get(get_packages))
            .route("/api/v1/surface/packages/{pid}/sbom", get(get_sbom))
            .route("/api/v1/surface/loaded", get(get_loaded))
            .route("/api/v1/surface/listening", get(get_listening))
            .route("/api/v1/host-rules", get(get_host_rules))
            .route("/api/v1/host-rules/intents", get(get_host_intents))
            .route("/api/v1/host-rules/refusals", get(get_host_refusals))
            .route(
                "/api/v1/host-rules/mass-encryption",
                get(get_mass_encryption),
            )
            .route(
                "/api/v1/host-rules/write-refusal",
                get(get_write_refusal_shadow),
            )
            .route("/api/v1/exposure/listeners", get(get_listeners))
            .route("/api/v1/ebpf/foreign-programs", get(get_foreign_programs))
            .route("/api/v1/dns/status", get(dns_status))
            .route("/api/v1/dns/cache", get(list_dns_cache))
            .route("/api/v1/dns/stats", get(dns_stats))
            .route("/api/v1/dns/blocklist", get(list_dns_blocklist))
            .route("/api/v1/domains/reputation", get(list_domain_reputations))
            .route("/api/v1/ddos/status", get(ddos_status))
            .route("/api/v1/ddos/attacks", get(ddos_attacks))
            .route("/api/v1/ddos/attacks/history", get(ddos_history))
            .route("/api/v1/ddos/policies", get(list_ddos_policies))
            .route("/api/v1/conntrack/status", get(conntrack_status))
            .route("/api/v1/conntrack/connections", get(list_connections))
            .route("/api/v1/conntrack/events", get(conntrack_events))
            .route("/api/v1/flows/export", get(flow_export_status))
            .route("/api/v1/services/graph", get(service_graph))
            .route("/api/v1/dlp/status", get(dlp_status))
            .route("/api/v1/dlp/patterns", get(list_dlp_patterns))
            .route("/api/v1/dlp/scope", get(dlp_scope))
            .route("/api/v1/nat/status", get(nat_status))
            .route("/api/v1/nat/rules", get(list_nat_rules))
            .route("/api/v1/nat/nptv6", get(list_nptv6_rules))
            .route("/api/v1/aliases/status", get(alias_status))
            .route("/api/v1/routing/status", get(routing_status))
            .route("/api/v1/routing/gateways", get(list_gateways))
            .route("/api/v1/routing/routes", get(list_routes))
            .route("/api/v1/routing/policies", get(list_route_policies))
            .route("/api/v1/lb/status", get(lb_status))
            .route("/api/v1/lb/services", get(list_lb_services))
            .route("/api/v1/lb/services/{id}", get(get_lb_service))
            .route("/api/v1/lb/vips", get(list_lb_vips))
            .route("/api/v1/lb/vips/bgp", get(get_lb_vip_bgp))
            .route("/api/v1/zones/status", get(zone_status))
            .route("/api/v1/zones", get(list_zones))
            .route("/api/v1/zones/policies", get(list_zone_policies))
            .route("/api/v1/geoip/status", get(geoip_status))
            .route("/api/v1/geoip/lookup", get(geoip_lookup))
            .route("/api/v1/qos/status", get(get_qos_status))
            .route("/api/v1/qos/shaping", get(get_qos_shaping))
            .route("/api/v1/qos/pipes", get(list_qos_pipes))
            .route("/api/v1/qos/queues", get(list_qos_queues))
            .route("/api/v1/qos/classifiers", get(list_qos_classifiers))
            .route("/api/v1/mitre/coverage", get(mitre_coverage))
            .route("/api/v1/processes", get(list_processes))
            .route("/api/v1/processes/{pid}", get(get_process))
            .route("/api/v1/fingerprints/summary", get(fingerprint_summary))
            .route("/api/v1/responses", get(list_response_actions))
            .route("/api/v1/captures", get(list_captures))
            .layer(GovernorLayer::new(read_governor));

        // Write routes (rate limited: 60 req/min per IP). Every non-`GET` route
        // on the surface is mounted here; the split is asserted by the tests
        // below rather than left to whoever adds the next one.
        let write_routes = Router::new()
            .route("/api/v1/firewall/rules", post(create_rule))
            .route("/api/v1/firewall/rules/{id}", delete(delete_rule))
            .route("/api/v1/firewall/l7-rules", post(create_l7_rule))
            .route("/api/v1/firewall/l7-rules/{id}", delete(delete_l7_rule))
            .route("/api/v1/learning/sessions", post(start_learning))
            .route("/api/v1/netpol/replay", post(replay_netpol))
            .route("/api/v1/trace", post(trace_packet))
            .route("/api/v1/learning/sessions/{id}/stop", post(stop_learning))
            .route("/api/v1/ips/rules/{id}", patch(patch_ips_rule_mode))
            .route("/api/v1/ips/blacklist", post(add_ips_blacklist))
            .route("/api/v1/ips/blacklist/{ip}", delete(delete_ips_blacklist))
            .route("/api/v1/ratelimit/rules", post(create_ratelimit_rule))
            .route(
                "/api/v1/ratelimit/rules/{id}",
                delete(delete_ratelimit_rule),
            )
            .route(
                "/api/v1/alerts/{id}/false-positive",
                post(mark_false_positive),
            )
            .route("/api/v1/alerts/{id}/triage", patch(triage_alert))
            .route("/api/v1/alerts/triage", post(triage_alerts))
            .route("/api/v1/threatintel/feeds/refresh", post(refresh_feeds))
            .route("/api/v1/nat/nptv6", post(create_nptv6_rule))
            .route("/api/v1/nat/nptv6/{id}", delete(delete_nptv6_rule))
            .route(
                "/api/v1/aliases/{id}/content",
                put(set_external_alias_content),
            )
            .route("/api/v1/ddos/policies", post(create_ddos_policy))
            .route("/api/v1/ddos/policies/{id}", delete(delete_ddos_policy))
            .route("/api/v1/config/reload", post(reload_config))
            .route("/api/v1/config/overlay", delete(drop_config_overlay))
            .route("/api/v1/agent/stop", post(stop_agent))
            .route("/api/v1/config/{section}", put(put_config_section))
            .route(
                "/api/v1/config/{section}/validate",
                post(validate_config_section),
            )
            .route("/api/v1/conntrack/flush", post(flush_connections))
            .route("/api/v1/dns/cache", delete(flush_dns_cache))
            .route("/api/v1/domains/blocklist", post(add_to_blocklist))
            .route(
                "/api/v1/domains/blocklist/{domain}",
                delete(remove_from_blocklist),
            )
            .route("/api/v1/routing/gateways", post(create_gateway))
            .route("/api/v1/routing/gateways/{id}", delete(delete_gateway))
            .route("/api/v1/zones", post(create_zone))
            .route("/api/v1/zones/{id}", delete(delete_zone))
            .route("/api/v1/zones/policies", post(create_zone_policy))
            .route("/api/v1/zones/policies/{id}", delete(delete_zone_policy))
            .route("/api/v1/lb/services", post(create_lb_service))
            .route("/api/v1/lb/services/{id}", delete(delete_lb_service))
            .route("/api/v1/lb/vips", post(apply_lb_announce))
            .route("/api/v1/lb/vips/grant", post(grant_lb_vip_speaker))
            .route("/api/v1/qos/pipes", post(create_qos_pipe))
            .route("/api/v1/qos/pipes/{id}", delete(delete_qos_pipe))
            .route("/api/v1/qos/queues", post(create_qos_queue))
            .route("/api/v1/qos/queues/{id}", delete(delete_qos_queue))
            .route("/api/v1/qos/classifiers", post(create_qos_classifier))
            .route(
                "/api/v1/qos/classifiers/{id}",
                delete(delete_qos_classifier),
            )
            .route("/api/v1/responses/manual", post(create_response_action))
            .route("/api/v1/responses/{id}", delete(revoke_response_action))
            .route("/api/v1/captures/manual", post(start_capture))
            .route("/api/v1/captures/{id}", delete(stop_capture))
            .route(
                "/api/v1/attestation/activate-credential",
                post(activate_credential),
            )
            .layer(middleware::from_fn(write_lifetime::stamp))
            .layer(middleware::from_fn(enforce_write_roles))
            .layer(middleware::from_fn(record_policy_write))
            .layer(middleware::from_fn(
                move |req: Request, next: middleware::Next| {
                    let limiter = Arc::clone(&write_limiter);
                    async move { write_rate_limit(req, next, &limiter, exempt_loopback).await }
                },
            ));

        let r = read_routes
            .merge(write_routes)
            .layer(DefaultBodyLimit::max(MAX_BODY_SIZE));

        if state.auth_provider.is_some() {
            // Stricter per-IP rate limit when auth is enabled to mitigate brute-force.
            let auth_governor = Arc::new(build_governor(
                AUTH_RATE_LIMIT_PER_MINUTE,
                AUTH_RATE_LIMIT_BURST,
            ));
            r.layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                jwt_auth_middleware,
            ))
            .layer(GovernorLayer::new(auth_governor))
        } else {
            r
        }
    };

    let router = public_routes
        .merge(metrics_routes)
        .merge(api_routes)
        .layer(middleware::from_fn(super::error::problem_for_bare_errors));

    let router = if swagger_ui {
        router.merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
    } else {
        router
    };

    // CORS: restrict origins to localhost variants regardless of auth state.
    // Even with token-based auth, `AllowOrigin::any()` is unnecessarily broad
    // and could facilitate CSRF-like attacks if tokens are leaked. Operators
    // who need cross-origin access from a dashboard should deploy a reverse proxy.
    //
    // Uses exact host matching (not prefix) to prevent bypass via subdomains
    // like `http://localhost.attacker.com`.
    let allow_origin = AllowOrigin::predicate(|origin, _| {
        let Ok(o) = origin.to_str() else {
            return false;
        };
        is_localhost_origin(o)
    });
    let cors = CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::PATCH,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::HeaderName::from_static("x-api-key"),
        ])
        .expose_headers([axum::http::header::CONTENT_TYPE])
        .max_age(std::time::Duration::from_hours(1));

    let router = router.layer(cors);

    // Security response headers - applied to every response.
    let router = if tls_enabled {
        router.layer(middleware::map_response(security_headers_with_hsts))
    } else {
        router.layer(middleware::map_response(security_headers))
    };

    router.with_state(state)
}

/// Writes that change no policy the document owns: triage, a feed refresh,
/// a reload of the document itself, a flush of state the datapath rebuilds,
/// a learning session or replay that only observes, a capture, and the
/// speaker grant an orchestrator renews on its own, the agent's own stop,
/// and a TPM credential activation, which only reads a secret out of the TPM.
const NOT_POLICY_WRITES: &[&str] = &[
    "/api/v1/alerts/",
    "/api/v1/threatintel/feeds/refresh",
    "/api/v1/config/reload",
    "/api/v1/agent/stop",
    "/api/v1/conntrack/flush",
    "/api/v1/dns/cache",
    "/api/v1/learning/",
    "/api/v1/netpol/replay",
    "/api/v1/trace",
    "/api/v1/captures/",
    "/api/v1/lb/vips/grant",
    "/api/v1/attestation/activate-credential",
];

/// Whether an accepted write changed the policy outside the document.
fn is_policy_write(path: &str) -> bool {
    !NOT_POLICY_WRITES
        .iter()
        .any(|prefix| path == prefix.trim_end_matches('/') || path.starts_with(prefix))
        && !is_config_check(path)
}

/// Whether `path` is the check of a configuration section, which writes
/// nothing whatever it answers.
fn is_config_check(path: &str) -> bool {
    path.strip_prefix("/api/v1/config/")
        .and_then(|rest| rest.strip_suffix("/validate"))
        .is_some_and(|section| !section.is_empty() && !section.contains('/'))
}

/// Count every policy write the API accepted, so whoever wrote the document
/// can tell a node that still runs it from one somebody changed by hand.
/// Only an accepted write counts: a refusal changed nothing, and a read
/// changes nothing either, so a router that serves both can layer this over
/// the whole of it.
///
/// The authentication layer runs before this one, so the identity that sent
/// the write is in the request when it is authenticated, and is recorded
/// with it.
pub async fn record_policy_write(req: Request, next: middleware::Next) -> Response {
    let read = req.method().is_safe();
    let method = req.method().to_string();
    let path = req.uri().path().to_owned();
    let subject = writer(&req);
    let response = next.run(req).await;
    if !read && response.status().is_success() && is_policy_write(&path) {
        infrastructure::config::provenance::record_runtime_write(
            &method,
            &path,
            subject.as_deref(),
        );
    }
    response
}

/// The identity the authentication layer found on a request, if any.
fn writer(req: &Request) -> Option<String> {
    req.extensions()
        .get::<domain::auth::entity::JwtClaims>()
        .map(|claims| claims.sub.clone())
}

/// Build the `/metrics` route group: rate-limited (scrape-DoS guard, applied
/// even without auth) and conditionally auth-protected. Shared by the main API
/// router and the dedicated metrics listener so both enforce the same policy.
fn metrics_routes_fragment(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    let metrics_governor = Arc::new(build_governor(
        METRICS_RATE_LIMIT_PER_MINUTE,
        METRICS_RATE_LIMIT_BURST,
    ));
    let r = Router::new()
        .route("/metrics", get(metrics))
        .layer(GovernorLayer::new(metrics_governor));
    if state.auth_provider.is_some() && state.metrics_auth_required {
        r.layer(middleware::from_fn_with_state(
            Arc::clone(state),
            jwt_auth_middleware,
        ))
    } else {
        r
    }
}

/// Build the standalone router for the dedicated metrics listener bound to
/// `agent.metrics_port`.
///
/// It serves only `/metrics` (same rate-limit + conditional-auth policy as the
/// API server's metrics route), so the metrics port can be exposed to a scraper
/// such as Prometheus while the control-API port stays firewalled. Security
/// response headers mirror the API server.
pub fn build_metrics_router(state: Arc<AppState>, tls_enabled: bool) -> Router {
    let router = metrics_routes_fragment(&state);
    let router = if tls_enabled {
        router.layer(middleware::map_response(security_headers_with_hsts))
    } else {
        router.layer(middleware::map_response(security_headers))
    };
    router.with_state(state)
}

/// Check whether an Origin header value refers to a localhost address.
///
/// Accepts `scheme://host` or `scheme://host:port` where host is one of
/// `127.0.0.1`, `localhost`, or `[::1]`. Rejects subdomains like
/// `localhost.attacker.com` by requiring the host to end at `:` or EOL.
fn is_localhost_origin(origin: &str) -> bool {
    // Allowed hosts - after stripping the scheme, the remainder must be
    // exactly one of these OR one of these followed by `:<port>`.
    const ALLOWED_HOSTS: &[&str] = &["127.0.0.1", "localhost", "[::1]"];

    let host_port = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");

    if host_port.is_empty() {
        return false;
    }

    // Split host from optional port. For IPv6 brackets, find `]:` as separator.
    let host = if host_port.starts_with('[') {
        // IPv6: [::1] or [::1]:8080
        host_port.find("]:").map_or(host_port, |i| &host_port[..=i])
    } else {
        host_port.rfind(':').map_or(host_port, |i| &host_port[..i])
    };

    ALLOWED_HOSTS.contains(&host)
}

/// Security headers added to every HTTP response.
async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    response
}

/// Security headers with HSTS - only when TLS is enabled.
async fn security_headers_with_hsts(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicBool;

    use adapters::metrics::AgentMetrics;
    use application::audit_service_impl::AuditAppService;
    use application::firewall_service_impl::FirewallAppService;
    use application::ips_service_impl::IpsAppService;
    use application::l7_service_impl::L7AppService;
    use application::ratelimit_service_impl::RateLimitAppService;
    use application::threatintel_service_impl::ThreatIntelAppService;
    use domain::audit::entity::AuditEntry;
    use domain::audit::error::AuditError;
    use domain::firewall::engine::FirewallEngine;
    use domain::ips::engine::IpsEngine;
    use domain::l7::engine::L7Engine;
    use domain::ratelimit::engine::RateLimitEngine;
    use domain::threatintel::engine::ThreatIntelEngine;
    use ports::secondary::audit_sink::AuditSink;
    use ports::secondary::metrics_port::MetricsPort;
    use ports::test_utils::NoopMetrics;

    struct NoopSink;
    impl AuditSink for NoopSink {
        fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
            Ok(())
        }
    }

    #[test]
    fn build_router_does_not_panic() {
        let noop: Arc<dyn MetricsPort> = Arc::new(NoopMetrics);
        let fw_svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::clone(&noop));
        let ips_svc = IpsAppService::new(IpsEngine::default(), Arc::clone(&noop));
        let l7_svc = L7AppService::new(L7Engine::new(), Arc::clone(&noop));
        let rl_svc = RateLimitAppService::new(RateLimitEngine::new(), Arc::clone(&noop));
        let ti_svc = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&noop),
            vec![],
        );
        let audit_svc = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
        let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(AppState::new(
            Arc::new(AgentMetrics::new()),
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::RwLock::new(fw_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ips_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(l7_svc)),
            Arc::new(tokio::sync::RwLock::new(rl_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ti_svc)),
            Arc::new(audit_svc),
            Arc::new(tokio::sync::RwLock::new(
                infrastructure::config::AgentConfig::from_yaml("agent:\n  interfaces: [eth0]")
                    .unwrap(),
            )),
            reload_tx,
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        ));
        let _router = build_router(state, true, false, ApiRateLimitConfig::default());
    }

    #[test]
    fn build_metrics_router_does_not_panic() {
        let _router = build_metrics_router(limiter_test_state(), false);
        let _router_tls = build_metrics_router(limiter_test_state(), true);
    }

    /// The shared shape of a state these tests drive a router with. Handed back
    /// unshared so a test can hang the optional services it needs on it.
    fn base_test_state() -> AppState {
        let noop: Arc<dyn MetricsPort> = Arc::new(NoopMetrics);
        let fw_svc = FirewallAppService::new(FirewallEngine::new(), None, Arc::clone(&noop));
        let ips_svc = IpsAppService::new(IpsEngine::default(), Arc::clone(&noop));
        let l7_svc = L7AppService::new(L7Engine::new(), Arc::clone(&noop));
        let rl_svc = RateLimitAppService::new(RateLimitEngine::new(), Arc::clone(&noop));
        let ti_svc = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&noop),
            vec![],
        );
        let audit_svc = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
        let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
        AppState::new(
            Arc::new(AgentMetrics::new()),
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::RwLock::new(fw_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ips_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(l7_svc)),
            Arc::new(tokio::sync::RwLock::new(rl_svc)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ti_svc)),
            Arc::new(audit_svc),
            Arc::new(tokio::sync::RwLock::new(
                infrastructure::config::AgentConfig::from_yaml("agent:\n  interfaces: [eth0]")
                    .unwrap(),
            )),
            reload_tx,
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        )
    }

    fn limiter_test_state() -> Arc<AppState> {
        Arc::new(base_test_state())
    }

    // POST to a write route from `peer`, returning the HTTP status. The body is
    // deliberately empty - the rate limiter runs before the handler, so any
    // non-429 status means the request passed the limiter.
    async fn write_post_status(router: &Router, peer: SocketAddr) -> StatusCode {
        use tower::ServiceExt;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/firewall/rules")
            .header("content-type", "application/json")
            .extension(ConnectInfo(peer))
            .body(axum::body::Body::from("{}"))
            .unwrap();
        router.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn write_limit_throttles_non_loopback_past_burst() {
        let cfg = ApiRateLimitConfig {
            write_per_second: 1,
            write_burst: 3,
            exempt_loopback: true,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);
        let peer: SocketAddr = "203.0.113.5:40000".parse().unwrap();

        let mut throttled = 0;
        for _ in 0..10 {
            if write_post_status(&router, peer).await == StatusCode::TOO_MANY_REQUESTS {
                throttled += 1;
            }
        }
        // 3-token burst then 1/s: 10 rapid requests must trip the limit.
        assert!(
            throttled > 0,
            "non-loopback peer should be throttled past burst"
        );
    }

    #[tokio::test]
    async fn write_limit_exempts_loopback() {
        let cfg = ApiRateLimitConfig {
            write_per_second: 1,
            write_burst: 3,
            exempt_loopback: true,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        for _ in 0..10 {
            assert_ne!(
                write_post_status(&router, peer).await,
                StatusCode::TOO_MANY_REQUESTS,
                "loopback peer must never be throttled when exempt_loopback is set"
            );
        }
    }

    #[tokio::test]
    async fn write_limit_applies_to_loopback_when_not_exempt() {
        let cfg = ApiRateLimitConfig {
            write_per_second: 1,
            write_burst: 3,
            exempt_loopback: false,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        let mut throttled = 0;
        for _ in 0..10 {
            if write_post_status(&router, peer).await == StatusCode::TOO_MANY_REQUESTS {
                throttled += 1;
            }
        }
        assert!(
            throttled > 0,
            "loopback should be throttled when exemption is off"
        );
    }

    // The read, auth and metrics limiters are `tower_governor`, whose builder
    // takes a replenish period where `governor` takes a rate. The tests below
    // pin the meaning of that period, so a crate upgrade that swaps it back
    // fails here rather than in production seven minutes into a poll loop.

    fn governor_router(per_minute: u64, burst: u32) -> Router {
        Router::new()
            .route("/", get(|| async { StatusCode::OK }))
            .layer(GovernorLayer::new(Arc::new(build_governor(
                per_minute, burst,
            ))))
    }

    async fn governor_get_status(router: &Router, peer: SocketAddr) -> StatusCode {
        use tower::ServiceExt;
        let req = Request::builder()
            .uri("/")
            .extension(ConnectInfo(peer))
            .body(axum::body::Body::empty())
            .unwrap();
        router.clone().oneshot(req).await.unwrap().status()
    }

    // Spend `burst` cells, assert the next request is refused, then assert one
    // cell comes back after the replenish period the rate implies.
    async fn assert_burst_then_replenish(per_minute: u64, burst: u32, peer: &str) {
        let router = governor_router(per_minute, burst);
        let peer: SocketAddr = peer.parse().unwrap();
        let period_ms = replenish_period_ms(per_minute);

        for i in 0..burst {
            assert_eq!(
                governor_get_status(&router, peer).await,
                StatusCode::OK,
                "request {i} of the {burst}-request burst must be admitted"
            );
        }
        assert_eq!(
            governor_get_status(&router, peer).await,
            StatusCode::TOO_MANY_REQUESTS,
            "the request past the burst must be refused"
        );

        tokio::time::sleep(std::time::Duration::from_millis(period_ms + 100)).await;
        assert_eq!(
            governor_get_status(&router, peer).await,
            StatusCode::OK,
            "one cell must replenish after {period_ms} ms; a period read as a rate would not"
        );
    }

    #[tokio::test]
    async fn governor_period_is_a_replenish_interval_not_a_rate() {
        // Three cells, 200 a minute, so one back every 300 ms. Were the
        // builder's argument a rate, the fourth request would be admitted and
        // this would fail.
        assert_burst_then_replenish(200, 3, "203.0.113.10:40000").await;
    }

    #[tokio::test]
    async fn read_limit_admits_its_documented_burst_and_rate() {
        let defaults = ApiRateLimitConfig::default();
        assert_burst_then_replenish(
            u64::from(defaults.read_per_minute),
            defaults.read_burst,
            "203.0.113.11:40000",
        )
        .await;
    }

    #[tokio::test]
    async fn the_read_limit_is_the_one_the_configuration_sets() {
        use tower::ServiceExt;

        let cfg = ApiRateLimitConfig {
            read_per_minute: 1,
            read_burst: 3,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);
        let peer: SocketAddr = "198.51.100.201:40000".parse().unwrap();

        let mut statuses = Vec::new();
        for _ in 0..4 {
            let req = Request::builder()
                .method("GET")
                .uri("/api/v1/agent/status")
                .extension(ConnectInfo(peer))
                .body(axum::body::Body::empty())
                .unwrap();
            statuses.push(router.clone().oneshot(req).await.unwrap().status());
        }
        assert!(
            statuses[..3]
                .iter()
                .all(|s| *s != StatusCode::TOO_MANY_REQUESTS),
            "the configured burst of three must be admitted ({statuses:?})"
        );
        assert_eq!(
            statuses[3],
            StatusCode::TOO_MANY_REQUESTS,
            "the read past the configured burst must be refused"
        );
    }

    #[tokio::test]
    async fn auth_limit_admits_its_documented_burst_and_rate() {
        assert_burst_then_replenish(
            AUTH_RATE_LIMIT_PER_MINUTE,
            AUTH_RATE_LIMIT_BURST,
            "203.0.113.12:40000",
        )
        .await;
    }

    #[tokio::test]
    async fn metrics_limit_admits_its_documented_burst() {
        // The replenish half is covered by the three tests above, which share
        // `build_governor`; two seconds of sleep buys nothing here.
        let router = governor_router(METRICS_RATE_LIMIT_PER_MINUTE, METRICS_RATE_LIMIT_BURST);
        let peer: SocketAddr = "203.0.113.13:40000".parse().unwrap();

        for i in 0..METRICS_RATE_LIMIT_BURST {
            assert_eq!(
                governor_get_status(&router, peer).await,
                StatusCode::OK,
                "scrape {i} of the burst must be admitted"
            );
        }
        assert_eq!(
            governor_get_status(&router, peer).await,
            StatusCode::TOO_MANY_REQUESTS,
            "a scrape loop past the burst must be refused"
        );
    }

    #[test]
    fn documented_rates_convert_to_the_periods_the_crate_wants() {
        assert_eq!(
            replenish_period_ms(u64::from(ApiRateLimitConfig::default().read_per_minute)),
            300,
            "200 read requests a minute is one cell every 300 ms"
        );
        assert_eq!(
            replenish_period_ms(AUTH_RATE_LIMIT_PER_MINUTE),
            100,
            "the documented 10 auth requests a second is one cell every 100 ms"
        );
        assert_eq!(
            replenish_period_ms(METRICS_RATE_LIMIT_PER_MINUTE),
            2_000,
            "30 scrapes a minute is one cell every 2 s"
        );
    }

    // ── Every mutating route is throttled as a write ─────────────────
    //
    // The surface is declared in two blocks and nothing but a reader stops a
    // mutating route being added to the read one, where it would be throttled
    // at the read limit and could be repeated as an amplifier. The blocks are
    // therefore not trusted: this file is parsed for every route it mounts,
    // and the mutating ones are then driven through the built router to prove
    // the write limiter really covers them.

    /// One `.route(path, method(handler))` declaration, with the byte offset it
    /// was declared at so it can be placed in the read or the write block.
    #[derive(Debug)]
    struct MountedRoute {
        path: String,
        method: &'static str,
        offset: usize,
    }

    const METHOD_VERBS: &[&str] = &["get", "post", "put", "patch", "delete"];

    /// Read the argument list of the `.route(` call starting at `open`, which is
    /// the index of its opening parenthesis, skipping over string literals so a
    /// parenthesis inside a path cannot end the scan early.
    fn route_call_args(src: &str, open: usize) -> &str {
        let bytes = src.as_bytes();
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut i = open;
        while i < bytes.len() {
            let c = bytes[i];
            if in_string {
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    in_string = false;
                }
            } else if c == b'"' {
                in_string = true;
            } else if c == b'(' {
                depth += 1;
            } else if c == b')' {
                depth -= 1;
                if depth == 0 {
                    return &src[open + 1..i];
                }
            }
            i += 1;
        }
        panic!("unbalanced .route( call at byte {open}");
    }

    /// The first string literal in a `.route(` argument list, which is the path.
    fn first_string_literal(args: &str) -> String {
        let start = args.find('"').expect("route declares a path literal");
        let rest = &args[start + 1..];
        let end = rest.find('"').expect("route path literal is closed");
        rest[..end].to_string()
    }

    /// Every method verb applied in a `.route(` argument list. `get(handler)`
    /// counts, `delete(delete_rule)` counts once, and a handler name that merely
    /// starts with a verb does not, since a verb is only a verb when a `(`
    /// follows it directly.
    fn method_verbs(args: &str) -> Vec<&'static str> {
        let bytes = args.as_bytes();
        let mut found = Vec::new();
        for verb in METHOD_VERBS {
            let mut from = 0usize;
            while let Some(rel) = args[from..].find(verb) {
                let at = from + rel;
                let after = at + verb.len();
                let preceded_by_word =
                    at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
                let followed_by_paren = args.as_bytes().get(after) == Some(&b'(');
                if !preceded_by_word && followed_by_paren {
                    found.push(*verb);
                }
                from = after;
            }
        }
        found
    }

    /// Parse every route this file mounts, ignoring the test module below so a
    /// path named in an assertion is not mistaken for a mounted route.
    fn parse_mounted_routes() -> Vec<MountedRoute> {
        let src = include_str!("router.rs");
        let shipped = &src[..src.find("#[cfg(test)]").expect("test module marker")];
        let mut routes = Vec::new();
        let mut from = 0usize;
        while let Some(rel) = shipped[from..].find(".route(") {
            let at = from + rel;
            let open = at + ".route".len();
            let args = route_call_args(shipped, open);
            let path = first_string_literal(args);
            for method in method_verbs(args) {
                routes.push(MountedRoute {
                    path: path.clone(),
                    method,
                    offset: at,
                });
            }
            from = open + 1;
        }
        routes
    }

    /// Byte range of the write-routes block, from its `Router::new()` to the
    /// line that merges it with the read block. Routes declared after that
    /// point - the metrics fragment, the probes - are their own groups and are
    /// judged by the same rule: nothing mutating outside this range.
    fn write_block_range() -> std::ops::Range<usize> {
        let src = include_str!("router.rs");
        let start = src
            .find("let write_routes = Router::new()")
            .expect("write block marker");
        let end = src[start..]
            .find("let r = read_routes")
            .expect("write block end marker")
            + start;
        start..end
    }

    #[test]
    fn a_rule_write_is_policy_and_a_reload_or_a_capture_is_not() {
        assert!(is_policy_write("/api/v1/firewall/rules"));
        assert!(is_policy_write("/api/v1/firewall/rules/r-1"));
        assert!(is_policy_write("/api/v1/config/firewall"));
        assert!(is_policy_write("/api/v1/ips/blacklist"));
        assert!(!is_policy_write("/api/v1/config/reload"));
        assert!(!is_policy_write("/api/v1/config/firewall/validate"));
        assert!(!is_policy_write("/api/v1/captures/manual"));
        assert!(!is_policy_write("/api/v1/alerts/a-1/triage"));
        assert!(!is_policy_write("/api/v1/lb/vips/grant"));
        assert!(!is_policy_write("/api/v1/learning/sessions"));
        assert!(!is_policy_write("/api/v1/attestation/activate-credential"));
    }

    #[test]
    fn every_mutating_route_is_declared_in_the_write_block() {
        let routes = parse_mounted_routes();
        let write_block = write_block_range();
        assert!(
            routes.len() > 90,
            "route parser found only {} routes, which means it stopped matching",
            routes.len()
        );

        let mutating: Vec<&MountedRoute> = routes.iter().filter(|r| r.method != "get").collect();
        assert!(
            mutating.len() > 30,
            "route parser found only {} mutating routes",
            mutating.len()
        );
        for route in mutating {
            assert!(
                write_block.contains(&route.offset),
                "{} {} is mounted outside the write block, so it is not throttled as a write",
                route.method.to_uppercase(),
                route.path
            );
        }
    }

    #[test]
    fn the_write_block_mounts_no_read() {
        let write_block = write_block_range();
        for route in parse_mounted_routes() {
            if write_block.contains(&route.offset) {
                assert_ne!(
                    route.method, "get",
                    "GET {} belongs in the read block",
                    route.path
                );
            }
        }
    }

    /// Every write the router mounts has exactly one row in the role table,
    /// and every row is a write the router mounts, so the table the
    /// documentation is held to is the router's own.
    #[test]
    fn every_write_has_one_role_and_every_role_names_a_write() {
        use super::super::middleware::rbac::WRITE_ROLES;

        let write_block = write_block_range();
        let mounted: Vec<(String, String)> = parse_mounted_routes()
            .into_iter()
            .filter(|route| write_block.contains(&route.offset))
            .map(|route| (route.method.to_uppercase(), route.path))
            .collect();
        for (method, path) in &mounted {
            let rows = WRITE_ROLES
                .iter()
                .filter(|(m, p, _)| m == method && p == path)
                .count();
            assert_eq!(rows, 1, "{method} {path} has {rows} rows in WRITE_ROLES");
        }
        for (method, path, _) in WRITE_ROLES {
            assert!(
                mounted.iter().any(|(m, p)| m == method && p == path),
                "WRITE_ROLES names {method} {path}, which the router does not mount"
            );
        }
    }

    /// Every write says how long what it changed lasts, and the table that
    /// decides it names nothing the router does not mount.
    #[test]
    fn every_write_has_one_lifetime_and_every_lifetime_names_a_write() {
        use super::super::write_lifetime::WRITE_LIFETIMES;

        let write_block = write_block_range();
        let mounted: Vec<(String, String)> = parse_mounted_routes()
            .into_iter()
            .filter(|route| write_block.contains(&route.offset))
            .map(|route| (route.method.to_uppercase(), route.path))
            .collect();
        for (method, path) in &mounted {
            let rows = WRITE_LIFETIMES
                .iter()
                .filter(|(m, p, _)| m == method && p == path)
                .count();
            assert_eq!(
                rows, 1,
                "{method} {path} has {rows} rows in WRITE_LIFETIMES"
            );
        }
        for (method, path, _) in WRITE_LIFETIMES {
            assert!(
                mounted.iter().any(|(m, p)| m == method && p == path),
                "WRITE_LIFETIMES names {method} {path}, which the router does not mount"
            );
        }
    }

    /// The answer to an accepted write carries its lifetime; a refused write
    /// changed nothing and carries none. A rule written through the API is
    /// listed as the API's.
    #[tokio::test]
    async fn an_accepted_write_answers_with_its_lifetime() {
        use super::super::write_lifetime::HEADER;
        use tower::ServiceExt;

        let router = build_router(
            Arc::new(base_test_state()),
            false,
            false,
            ApiRateLimitConfig::default(),
        );
        let post = |body: &'static str| {
            let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            Request::builder()
                .method("POST")
                .uri("/api/v1/firewall/rules")
                .header("content-type", "application/json")
                .extension(ConnectInfo(peer))
                .body(axum::body::Body::from(body))
                .unwrap()
        };
        let body = r#"{"id":"fw-life","priority":10,"action":"deny","dst_port":22}"#;

        let created = router.clone().oneshot(post(body)).await.unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(created.headers()[HEADER], "until-restart");

        let refused = router.clone().oneshot(post(body)).await.unwrap();
        assert!(!refused.status().is_success());
        assert!(refused.headers().get(HEADER).is_none());

        let listed = json_of(&router, "GET", "/api/v1/firewall/rules", "").await;
        let rule = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "fw-life")
            .unwrap();
        assert_eq!(rule["origin"], "api", "{rule}");

        // Deleting a rule the API wrote is not undone by a reload.
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let deleted = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/firewall/rules/fw-life")
                    .extension(ConnectInfo(peer))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert_eq!(deleted.headers()[HEADER], "until-restart");
    }

    /// The table is what the router enforces: an operator is refused every
    /// write the table gives to `admin` before the handler runs, and reaches
    /// the handler on every other one; a viewer is refused them all.
    #[tokio::test]
    async fn a_write_is_held_to_the_role_its_row_names() {
        use super::super::middleware::rbac::{WRITE_ROLES, WriteRole};
        use domain::auth::entity::JwtClaims;

        let router = build_router(
            Arc::new(base_test_state()),
            false,
            false,
            ApiRateLimitConfig::default(),
        );
        for role in ["operator", "viewer"] {
            let claims = JwtClaims {
                sub: format!("{role}-key"),
                exp: u64::MAX,
                iat: 0,
                iss: None,
                aud: None,
                role: Some(role.to_string()),
                namespaces: Some(vec!["prod".to_string()]),
                tenant_id: None,
                roles: None,
            };
            let as_role = router.clone().layer(axum::Extension(claims));
            for (method, path, needed) in WRITE_ROLES {
                let status = status_of(&as_role, method, &concrete_path(path), "{}").await;
                let refused = role == "viewer" || *needed == WriteRole::Admin;
                assert_eq!(
                    status == StatusCode::FORBIDDEN,
                    refused,
                    "{role} {method} {path} answered {status}"
                );
            }
        }
    }

    /// Substitute a value for every `{placeholder}` so the path can be requested.
    fn concrete_path(path: &str) -> String {
        let mut out = String::with_capacity(path.len());
        let mut skipping = false;
        for c in path.chars() {
            match c {
                '{' => {
                    skipping = true;
                    out.push('1');
                }
                '}' => skipping = false,
                _ if skipping => {}
                _ => out.push(c),
            }
        }
        out
    }

    /// Send a request and hand back nothing but the status the router answered
    /// with, from loopback so the write limiter stays out of the way.
    async fn status_of(router: &Router, method: &str, uri: &str, body: &str) -> StatusCode {
        use tower::ServiceExt;

        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(ConnectInfo(peer))
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        router.clone().oneshot(req).await.unwrap().status()
    }

    /// A route answers with the status its own specification declares. The
    /// dashboard's client is generated from that document, so a handler
    /// sending 200 where the document promises 201 is a client refusing the
    /// agent it was generated from, and a 204 carrying a JSON body is a
    /// response no cache and no proxy is obliged to keep.
    #[tokio::test]
    async fn a_created_thing_answers_with_the_status_the_specification_declares() {
        let state = Arc::new(
            base_test_state()
                .with_nat_service(Arc::new(tokio::sync::RwLock::new(
                    application::nat_service_impl::NatAppService::new(Arc::new(NoopMetrics)),
                )))
                .with_capture_engine(Arc::new(tokio::sync::RwLock::new(
                    domain::capture::engine::CaptureEngine::new(
                        600,
                        domain::capture::retention::RetentionPolicy::new(7, 1024),
                    ),
                )))
                .with_response_engine(Arc::new(tokio::sync::RwLock::new(
                    domain::response::engine::ResponseEngine::new(3600),
                ))),
        );
        let router = build_router(state, false, false, ApiRateLimitConfig::default());

        let created = status_of(
            &router,
            "POST",
            "/api/v1/nat/nptv6",
            r#"{"id":"npt-1","internal_prefix":"fd00::","external_prefix":"2001:db8::","prefix_len":48}"#,
        )
        .await;
        assert_eq!(created, StatusCode::CREATED, "NPTv6 rule created");

        let deleted = status_of(&router, "DELETE", "/api/v1/nat/nptv6/npt-1", "").await;
        assert_eq!(deleted, StatusCode::NO_CONTENT, "NPTv6 rule deleted");

        let capture = status_of(
            &router,
            "POST",
            "/api/v1/captures/manual",
            r#"{"filter":"host 203.0.113.9","duration_seconds":10}"#,
        )
        .await;
        assert_eq!(capture, StatusCode::CREATED, "capture started");

        let response = status_of(
            &router,
            "POST",
            "/api/v1/responses/manual",
            r#"{"action":"block_ip","target":"203.0.113.9","ttl":"1h"}"#,
        )
        .await;
        assert_eq!(response, StatusCode::CREATED, "response action created");
    }

    #[tokio::test]
    async fn every_mutating_route_passes_through_the_write_limiter() {
        use tower::ServiceExt;

        let cfg = ApiRateLimitConfig {
            write_per_second: 1,
            write_burst: 1,
            exempt_loopback: false,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);

        let mutating: Vec<MountedRoute> = parse_mounted_routes()
            .into_iter()
            .filter(|r| r.method != "get")
            .collect();

        for (index, route) in mutating.iter().enumerate() {
            // One peer per route: the limiter is keyed by IP, so a shared peer
            // would leave the first route to spend the burst for all of them.
            let peer: SocketAddr = format!("198.51.100.{}:40000", index + 1).parse().unwrap();
            let uri = concrete_path(&route.path);
            let mut statuses = Vec::new();
            for _ in 0..2 {
                let req = Request::builder()
                    .method(route.method.to_uppercase().as_str())
                    .uri(&uri)
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(peer))
                    .body(axum::body::Body::from("{}"))
                    .unwrap();
                statuses.push(router.clone().oneshot(req).await.unwrap().status());
            }
            assert_eq!(
                statuses[1],
                StatusCode::TOO_MANY_REQUESTS,
                "{} {} is not behind the write limiter (statuses {statuses:?})",
                route.method.to_uppercase(),
                route.path
            );
        }
    }

    #[tokio::test]
    async fn a_read_route_is_not_behind_the_write_limiter() {
        use tower::ServiceExt;

        let cfg = ApiRateLimitConfig {
            write_per_second: 1,
            write_burst: 1,
            exempt_loopback: false,
            ..ApiRateLimitConfig::default()
        };
        let router = build_router(limiter_test_state(), false, false, cfg);
        let peer: SocketAddr = "198.51.100.200:40000".parse().unwrap();

        for _ in 0..5 {
            let req = Request::builder()
                .method("GET")
                .uri("/api/v1/agent/status")
                .extension(ConnectInfo(peer))
                .body(axum::body::Body::empty())
                .unwrap();
            let status = router.clone().oneshot(req).await.unwrap().status();
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "a read must not spend the write budget"
            );
        }
    }

    // ── The document describes the surface ───────────────────────────
    //
    // `ApiDoc` is a hand-kept list of `#[utoipa::path]` annotations, so a
    // route can be mounted and never described, or described after being
    // unmounted. Either way a generated client is wrong about the agent.
    // The two sets are compared here, in both directions.

    /// Every method and path pair `ApiDoc` describes, upper-cased to match
    /// the parsed router.
    fn documented_routes() -> BTreeSet<(String, String)> {
        use utoipa::OpenApi;

        let spec = crate::http::openapi::ApiDoc::openapi();
        let mut pairs = BTreeSet::new();
        for (path, item) in spec.paths.paths {
            // `PathItem` carries one `Option<Operation>` per verb rather than a
            // map, so every verb is named here. A verb this list forgets would
            // make the comparison silently one-sided, which is the failure the
            // two tests below exist to prevent.
            let operations = [
                ("GET", item.get.is_some()),
                ("POST", item.post.is_some()),
                ("PUT", item.put.is_some()),
                ("PATCH", item.patch.is_some()),
                ("DELETE", item.delete.is_some()),
                ("HEAD", item.head.is_some()),
                ("OPTIONS", item.options.is_some()),
                ("TRACE", item.trace.is_some()),
            ];
            for (method, present) in operations {
                if present {
                    pairs.insert((method.to_string(), path.clone()));
                }
            }
        }
        pairs
    }

    /// Every method and path pair the router mounts.
    fn mounted_route_pairs() -> BTreeSet<(String, String)> {
        parse_mounted_routes()
            .into_iter()
            .map(|r| (r.method.to_uppercase(), r.path))
            .collect()
    }

    #[test]
    fn the_document_describes_every_mounted_route() {
        let mounted = mounted_route_pairs();
        assert!(
            mounted.len() > 90,
            "route parser found only {} routes, which means it stopped matching",
            mounted.len()
        );
        let undocumented: Vec<String> = mounted
            .difference(&documented_routes())
            .map(|(m, p)| format!("{m} {p}"))
            .collect();
        assert!(
            undocumented.is_empty(),
            "mounted but absent from ApiDoc, so a generated client cannot reach them: {undocumented:?}"
        );
    }

    #[test]
    fn the_document_describes_nothing_that_is_not_mounted() {
        let documented = documented_routes();
        assert!(
            documented.len() > 90,
            "ApiDoc describes only {} operations, which means the spec failed to build",
            documented.len()
        );
        let unmounted: Vec<String> = documented
            .difference(&mounted_route_pairs())
            .map(|(m, p)| format!("{m} {p}"))
            .collect();
        assert!(
            unmounted.is_empty(),
            "described by ApiDoc but mounted nowhere, so a generated client calls a 404: {unmounted:?}"
        );
    }

    #[test]
    fn the_document_is_versioned_from_the_build() {
        use utoipa::OpenApi;

        // The release pipeline rewrites the workspace `0.0.0-dev` placeholder
        // before building, so reading the crate version is what makes the spec
        // track the release. A literal here would freeze at whatever was typed.
        let spec = crate::http::openapi::ApiDoc::openapi();
        assert_eq!(spec.info.version, concat!("v", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn the_document_declares_the_licence_the_agent_ships_under() {
        use utoipa::OpenApi;

        let spec = crate::http::openapi::ApiDoc::openapi();
        let licence = spec.info.license.expect("the document names a licence");
        assert_eq!(licence.identifier.as_deref(), Some("AGPL-3.0-only"));
    }

    #[test]
    fn every_tag_an_operation_carries_is_declared_and_every_declared_tag_is_used() {
        use utoipa::OpenApi;

        let spec = crate::http::openapi::ApiDoc::openapi();
        let declared: std::collections::BTreeSet<String> = spec
            .tags
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.name)
            .collect();
        let used: std::collections::BTreeSet<String> = spec
            .paths
            .paths
            .values()
            .flat_map(|item| {
                [
                    &item.get,
                    &item.put,
                    &item.post,
                    &item.delete,
                    &item.patch,
                    &item.head,
                    &item.options,
                    &item.trace,
                ]
                .into_iter()
                .flatten()
                .flat_map(|op| op.tags.clone().unwrap_or_default())
                .collect::<Vec<_>>()
            })
            .collect();
        let undeclared: Vec<_> = used.difference(&declared).collect();
        let unused: Vec<_> = declared.difference(&used).collect();
        assert!(
            undeclared.is_empty(),
            "operations carry undeclared tags {undeclared:?}"
        );
        assert!(
            unused.is_empty(),
            "declared tags no operation carries {unused:?}"
        );
    }

    // ── CORS localhost origin validation ─────────────────────────────

    #[test]
    fn cors_accepts_localhost_http() {
        assert!(is_localhost_origin("http://localhost"));
        assert!(is_localhost_origin("http://localhost:8080"));
        assert!(is_localhost_origin("http://127.0.0.1"));
        assert!(is_localhost_origin("http://127.0.0.1:9090"));
        assert!(is_localhost_origin("http://[::1]"));
        assert!(is_localhost_origin("http://[::1]:3000"));
    }

    #[test]
    fn cors_accepts_localhost_https() {
        assert!(is_localhost_origin("https://localhost"));
        assert!(is_localhost_origin("https://localhost:8443"));
        assert!(is_localhost_origin("https://127.0.0.1"));
        assert!(is_localhost_origin("https://[::1]"));
    }

    #[test]
    fn cors_rejects_subdomain_bypass() {
        assert!(!is_localhost_origin("http://localhost.attacker.com"));
        assert!(!is_localhost_origin("http://localhost.evil.com:8080"));
        assert!(!is_localhost_origin("https://localhost-admin.com"));
    }

    #[test]
    fn cors_rejects_ip_prefix_bypass() {
        assert!(!is_localhost_origin("http://127.0.0.1.attacker.com"));
        assert!(!is_localhost_origin("http://127.0.0.100"));
        assert!(!is_localhost_origin("http://127.0.0.1x"));
    }

    #[test]
    fn cors_rejects_external_origins() {
        assert!(!is_localhost_origin("http://example.com"));
        assert!(!is_localhost_origin("https://attacker.com"));
        assert!(!is_localhost_origin("http://192.168.1.1:8080"));
    }

    #[test]
    fn cors_rejects_empty_and_invalid() {
        assert!(!is_localhost_origin(""));
        assert!(!is_localhost_origin("ftp://localhost"));
        assert!(!is_localhost_origin("localhost"));
        assert!(!is_localhost_origin("http://"));
    }

    fn triage_alert_literal(id: &str) -> domain::alert::entity::Alert {
        use domain::alert::entity::Alert;
        use domain::common::entity::{DomainMode, RuleId, Severity};
        Alert {
            id: id.to_string(),
            timestamp_ns: 1_000,
            component: "ids".to_string(),
            severity: Severity::High,
            rule_id: RuleId("ids-001".to_string()),
            action: DomainMode::Alert,
            src_addr: [0xC0A8_0001, 0, 0, 0],
            dst_addr: [0x0A00_0001, 0, 0, 0],
            src_port: 12345,
            dst_port: 80,
            protocol: 6,
            is_ipv6: false,
            message: "test alert".to_string(),
            false_positive: false,
            src_domain: None,
            dst_domain: None,
            src_domain_score: None,
            dst_domain_score: None,
            src_geo: None,
            dst_geo: None,
            confidence: None,
            threat_type: None,
            data_type: None,
            pid: None,
            tgid: None,
            direction: None,
            matched_domain: None,
            attack_type: None,
            peak_pps: None,
            current_pps: None,
            mitigation_status: None,
            total_packets: None,
            mitre_attack: None,
            ja4_fingerprint: None,
            ml_anomaly_score: None,
            ml_top_feature: None,
            ml_engine: None,
            ai_provider: None,
            ai_sni: None,
            ai_bytes_sent: None,
            ai_exfil_type: None,
            tls_threat_category: None,
            tls_pqc_status: None,
            container: None,
            container_metadata: None,
            executable_path: None,
            executable_dev: None,
            executable_inode: None,
            executable_source: None,
            flow_source: None,
            workload: None,
        }
    }

    /// A router over a real alert store holding `ids`, with triage wired the
    /// way startup wires it: one store cast to both ports.
    fn triage_router(ids: &[&str]) -> (Router, tempfile::NamedTempFile) {
        use adapters::storage::redb_alert_store::RedbAlertStore;
        use ports::secondary::alert_store::{AlertStore, AlertTriageStore};

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = Arc::new(RedbAlertStore::open(tmp.path()).unwrap());
        for id in ids {
            store.store_alert(&triage_alert_literal(id)).unwrap();
        }
        let state = base_test_state()
            .with_alert_store(Arc::clone(&store) as Arc<dyn AlertStore>)
            .with_alert_triage(store as Arc<dyn AlertTriageStore>);
        (
            build_router(Arc::new(state), false, false, ApiRateLimitConfig::default()),
            tmp,
        )
    }

    async fn json_of(router: &Router, method: &str, uri: &str, body: &str) -> serde_json::Value {
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(ConnectInfo(peer))
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn triage_refuses_an_unknown_alert_and_a_change_that_changes_nothing() {
        let (router, _tmp) = triage_router(&["a1"]);
        assert_eq!(
            status_of(
                &router,
                "PATCH",
                "/api/v1/alerts/nope/triage",
                r#"{"status":"resolved"}"#
            )
            .await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_of(&router, "PATCH", "/api/v1/alerts/a1/triage", "{}").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status_of(
                &router,
                "PATCH",
                "/api/v1/alerts/a1/triage",
                r#"{"status":"closed"}"#
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn a_write_carrying_a_key_it_does_not_know_changes_nothing() {
        let (router, _tmp) = triage_router(&["a1"]);
        assert_eq!(
            status_of(
                &router,
                "POST",
                "/api/v1/firewall/rules",
                r#"{"id":"fw-1","priority":10,"action":"deny","dstport":"22"}"#
            )
            .await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            status_of(
                &router,
                "PATCH",
                "/api/v1/alerts/a1/triage",
                r#"{"status":"resolved","asignee":"bob"}"#
            )
            .await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let alert = json_of(&router, "GET", "/api/v1/alerts/a1", "").await;
        assert_eq!(alert["status"], "open");
    }

    #[tokio::test]
    async fn the_alert_list_filters_on_min_severity_and_refuses_what_it_cannot_read() {
        let (router, _tmp) = triage_router(&["a1"]);
        let high = json_of(&router, "GET", "/api/v1/alerts?min_severity=high", "").await;
        assert_eq!(high["total"], 1);
        let critical = json_of(&router, "GET", "/api/v1/alerts?min_severity=critical", "").await;
        assert_eq!(critical["total"], 0);
        for uri in [
            "/api/v1/alerts?min_severity=urgent",
            "/api/v1/alerts?severity=high",
        ] {
            assert_eq!(
                status_of(&router, "GET", uri, "").await,
                StatusCode::BAD_REQUEST,
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn triage_is_read_back_on_the_alert_and_filters_the_queue() {
        let (router, _tmp) = triage_router(&["a1", "a2"]);
        let answer = json_of(
            &router,
            "PATCH",
            "/api/v1/alerts/a1/triage",
            r#"{"status":"investigating","assignee":"bob","note":"on it","author":"alice"}"#,
        )
        .await;
        assert_eq!(answer["status"], "investigating");
        assert_eq!(answer["assignee"], "bob");
        assert_eq!(answer["notes"][0]["author"], "alice");
        assert_eq!(answer["notes"][0]["via"], "local");

        let alert = json_of(&router, "GET", "/api/v1/alerts/a1", "").await;
        assert_eq!(alert["status"], "investigating");
        assert_eq!(alert["notes"][0]["text"], "on it");

        let open = json_of(&router, "GET", "/api/v1/alerts?status=open", "").await;
        let ids: Vec<&str> = open["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["a2"]);

        let mine = json_of(&router, "GET", "/api/v1/alerts?assignee=bob", "").await;
        assert_eq!(mine["alerts"].as_array().unwrap().len(), 1);
        let nobody = json_of(&router, "GET", "/api/v1/alerts?unassigned=true", "").await;
        assert_eq!(nobody["alerts"][0]["id"], "a2");

        let cleared = json_of(
            &router,
            "PATCH",
            "/api/v1/alerts/a1/triage",
            r#"{"assignee":null}"#,
        )
        .await;
        assert!(cleared["assignee"].is_null());
        assert_eq!(cleared["status"], "investigating");
    }

    #[tokio::test]
    async fn bulk_triage_says_which_alerts_it_could_not_find() {
        let (router, _tmp) = triage_router(&["a1", "a2"]);
        let answer = json_of(
            &router,
            "POST",
            "/api/v1/alerts/triage",
            r#"{"ids":["a1","a2","a1","ghost"],"status":"resolved"}"#,
        )
        .await;
        assert_eq!(answer["updated"], serde_json::json!(["a1", "a2"]));
        assert_eq!(answer["missing"], serde_json::json!(["ghost"]));
        assert_eq!(
            status_of(
                &router,
                "POST",
                "/api/v1/alerts/triage",
                r#"{"ids":[],"status":"resolved"}"#
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }

    fn admin(sub: &str) -> domain::auth::entity::JwtClaims {
        domain::auth::entity::JwtClaims {
            sub: sub.to_string(),
            exp: u64::MAX,
            iat: 0,
            iss: None,
            aud: None,
            role: Some("admin".to_string()),
            namespaces: None,
            tenant_id: None,
            roles: None,
        }
    }

    /// A rule history kept in memory, as the redb store keeps it on disk.
    #[derive(Default)]
    struct History(std::sync::Mutex<Vec<domain::audit::rule_change::RuleChangeEntry>>);

    impl ports::secondary::rule_change_store::RuleChangeStore for History {
        fn store_change(
            &self,
            entry: &domain::audit::rule_change::RuleChangeEntry,
        ) -> Result<(), AuditError> {
            self.0.lock().unwrap().push(entry.clone());
            Ok(())
        }

        fn query_rule_history(
            &self,
            rule_id: &str,
            limit: usize,
        ) -> Result<Vec<domain::audit::rule_change::RuleChangeEntry>, AuditError> {
            let mut entries: Vec<_> = self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.rule_id == rule_id)
                .cloned()
                .collect();
            entries.sort_by_key(|e| std::cmp::Reverse(e.version));
            entries.truncate(limit);
            Ok(entries)
        }

        fn next_version(&self, rule_id: &str) -> Result<u64, AuditError> {
            let entries = self.0.lock().unwrap();
            Ok(entries
                .iter()
                .filter(|e| e.rule_id == rule_id)
                .map(|e| e.version)
                .max()
                .unwrap_or(0)
                + 1)
        }
    }

    /// A rule written through the API names, in its history, the identity
    /// that sent it: the token's subject, or the API key's name, which the
    /// key provider hands on as the subject.
    #[tokio::test]
    async fn the_history_names_who_wrote_the_rule() {
        let mut state = base_test_state();
        state.audit_service = Arc::new(
            AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>)
                .with_rule_change_store(Arc::new(History::default())),
        );
        let router = build_router(Arc::new(state), false, false, ApiRateLimitConfig::default())
            .layer(axum::Extension(admin("soc-key")));

        assert_eq!(
            status_of(
                &router,
                "POST",
                "/api/v1/firewall/rules",
                r#"{"id":"fw-who","priority":10,"action":"deny","dst_port":22}"#
            )
            .await,
            StatusCode::CREATED
        );
        assert_eq!(
            status_of(&router, "DELETE", "/api/v1/firewall/rules/fw-who", "").await,
            StatusCode::NO_CONTENT
        );

        let history = json_of(&router, "GET", "/api/v1/audit/rules/fw-who/history", "").await;
        let entries = history["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "{history}");
        for entry in entries {
            assert_eq!(entry["actor"], "api", "{entry}");
            assert_eq!(entry["subject"], "soc-key", "{entry}");
        }
    }

    /// The provenance record takes the writer from what the authentication
    /// layer left on the request, and names nobody when it left nothing.
    #[test]
    fn the_runtime_write_is_recorded_under_the_authenticated_subject() {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/firewall/rules")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(writer(&req), None);
        req.extensions_mut().insert(admin("ci-pipeline"));
        assert_eq!(writer(&req).as_deref(), Some("ci-pipeline"));
    }
}
