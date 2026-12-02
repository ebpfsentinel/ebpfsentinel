//! In-process tests that drive the router and read what each answer says.
//!
//! A status code proves a route was reached; these tests decode the body and
//! hold its fields to what the services behind the route were given, so a
//! handler that answers 200 with the wrong figure, the wrong spelling or a
//! missing field fails here rather than in a client.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use adapters::metrics::AgentMetrics;
use application::alias_service_impl::AliasAppService;
use application::audit_service_impl::AuditAppService;
use application::conntrack_service_impl::ConnTrackAppService;
use application::ddos_service_impl::DdosAppService;
use application::dns_blocklist_service_impl::DnsBlocklistAppService;
use application::dns_cache_service_impl::DnsCacheAppService;
use application::firewall_service_impl::FirewallAppService;
use application::ids_service_impl::IdsAppService;
use application::ips_service_impl::IpsAppService;
use application::l7_service_impl::L7AppService;
use application::lb_service_impl::LbAppService;
use application::qos_service_impl::QosAppService;
use application::ratelimit_service_impl::RateLimitAppService;
use application::routing_service_impl::RoutingAppService;
use application::threatintel_service_impl::ThreatIntelAppService;
use application::zone_service_impl::ZoneAppService;
use axum::Router;
use axum::extract::{ConnectInfo, Request};
use axum::http::StatusCode;
use domain::alias::entity::{Alias, AliasId, AliasKind, GeoIpInfo};
use domain::audit::entity::AuditEntry;
use domain::audit::error::AuditError;
use domain::common::entity::DomainMode;
use domain::ddos::engine::DdosEngine;
use domain::dns::entity::{DnsCacheConfig, DomainBlocklistConfig};
use domain::firewall::engine::FirewallEngine;
use domain::ids::engine::IdsEngine;
use domain::ips::engine::IpsEngine;
use domain::l7::engine::L7Engine;
use domain::loadbalancer::engine::LbEngine;
use domain::ratelimit::engine::RateLimitEngine;
use domain::threatintel::engine::ThreatIntelEngine;
use domain::threatintel::entity::{Ioc, ThreatType};
use http_body_util::BodyExt;
use infrastructure::config::{AgentConfig, ApiRateLimitConfig, GeoIpConfig, GeoIpSource};
use ports::secondary::audit_sink::AuditSink;
use ports::secondary::geoip_port::GeoIpPort;
use ports::secondary::metrics_port::{FirewallMetrics, MetricsPort, PacketMetrics};
use ports::test_utils::NoopMetrics;
use serde_json::Value;
use tokio::sync::RwLock;
use tokio_rustls::rustls::NamedGroup;
use tower::ServiceExt;

use super::router::{build_metrics_router, build_router};
use super::state::AppState;
use super::tls::TlsConnectInfo;

// ── Harness ───────────────────────────────────────────────────────

struct NoopSink;

impl AuditSink for NoopSink {
    fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
        Ok(())
    }
}

/// A `GeoIP` database that knows one address and is loaded.
struct OneAddressGeoIp;

const KNOWN_ADDRESS: &str = "198.51.100.7";

impl GeoIpPort for OneAddressGeoIp {
    fn lookup(&self, ip: &IpAddr) -> Option<GeoIpInfo> {
        (ip.to_string() == KNOWN_ADDRESS).then(|| GeoIpInfo {
            country_code: Some("FR".to_string()),
            country_name: Some("France".to_string()),
            city: Some("Paris".to_string()),
            asn: Some(64_500),
            as_org: Some("Example Transit".to_string()),
            ..GeoIpInfo::default()
        })
    }

    fn is_ready(&self) -> bool {
        true
    }
}

fn noop() -> Arc<dyn MetricsPort> {
    Arc::new(NoopMetrics)
}

/// The state every agent has, with the threat-intel service it is handed
/// and the metrics registry the scrape reads.
fn state_with(ti_svc: ThreatIntelAppService, metrics: Arc<AgentMetrics>) -> AppState {
    let fw_svc = FirewallAppService::new(FirewallEngine::new(), None, noop());
    let ips_svc = IpsAppService::new(IpsEngine::default(), noop());
    let l7_svc = L7AppService::new(L7Engine::new(), noop());
    let rl_svc = RateLimitAppService::new(RateLimitEngine::new(), noop());
    let audit_svc = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
    let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
    AppState::new(
        metrics,
        Arc::new(AtomicBool::new(false)),
        Arc::new(RwLock::new(fw_svc)),
        Arc::new(arc_swap::ArcSwap::from_pointee(ips_svc)),
        Arc::new(arc_swap::ArcSwap::from_pointee(l7_svc)),
        Arc::new(RwLock::new(rl_svc)),
        Arc::new(arc_swap::ArcSwap::from_pointee(ti_svc)),
        Arc::new(audit_svc),
        Arc::new(RwLock::new(
            AgentConfig::from_yaml("agent:\n  interfaces: [eth0]").unwrap(),
        )),
        reload_tx,
        Arc::new(RwLock::new(std::collections::HashMap::new())),
    )
}

fn base_state() -> AppState {
    state_with(
        ThreatIntelAppService::new(ThreatIntelEngine::new(1_000_000), noop(), vec![]),
        Arc::new(AgentMetrics::new()),
    )
}

fn router_of(state: AppState) -> Router {
    build_router(Arc::new(state), false, false, ApiRateLimitConfig::default())
}

fn request(method: &str, uri: &str, body: &str) -> Request {
    let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .extension(ConnectInfo(peer))
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

async fn send(router: &Router, req: Request) -> (StatusCode, Vec<u8>) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

/// The status and the decoded JSON body of one request. A body that is not
/// JSON fails the test, which is the point: every route here answers JSON.
async fn call(router: &Router, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
    let (status, bytes) = send(router, request(method, uri, body)).await;
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "{method} {uri} answered {status} with a body that is not JSON ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, json)
}

// ── Aliases ───────────────────────────────────────────────────────

fn alias_router() -> Router {
    let mut svc = AliasAppService::new(noop());
    svc.reload_aliases(vec![
        Alias {
            id: AliasId("pushed".to_string()),
            kind: AliasKind::External,
            description: None,
        },
        Alias {
            id: AliasId("office".to_string()),
            kind: AliasKind::IpSet {
                values: vec![infrastructure::config::parse_cidr("192.0.2.0/24").unwrap()],
                exclude: vec![],
            },
            description: None,
        },
    ])
    .unwrap();
    router_of(base_state().with_alias_service(Arc::new(RwLock::new(svc))))
}

#[tokio::test]
async fn alias_status_counts_the_aliases_the_service_holds() {
    let router = alias_router();
    let (status, body) = call(&router, "GET", "/api/v1/aliases/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["alias_count"], 2);
}

#[tokio::test]
async fn pushed_alias_content_answers_what_the_alias_now_holds() {
    let router = alias_router();
    let (status, body) = call(
        &router,
        "PUT",
        "/api/v1/aliases/pushed/content",
        r#"{"ips":["198.51.100.7","203.0.113.0/24"]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["alias"], "pushed");
    assert_eq!(body["ips_loaded"], 2);
    // No firewall program loaded, so no kernel IP set holds any of them.
    assert_eq!(body["kernel_set_entries"], 0);
}

#[tokio::test]
async fn pushed_alias_content_is_refused_with_a_code_the_caller_can_read() {
    let router = alias_router();

    let (status, body) = call(
        &router,
        "PUT",
        "/api/v1/aliases/office/content",
        r#"{"ips":["198.51.100.7"]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "SET_EXTERNAL_FAILED");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not of type External"),
        "{body}"
    );

    let (status, body) = call(
        &router,
        "PUT",
        "/api/v1/aliases/pushed/content",
        r#"{"ips":["not-an-address"]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "INVALID_IP");
}

#[tokio::test]
async fn alias_routes_answer_not_found_without_the_service() {
    let router = router_of(base_state());
    let (status, body) = call(&router, "GET", "/api/v1/aliases/status", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "SERVICE_NOT_AVAILABLE");
}

// ── GeoIP ─────────────────────────────────────────────────────────

fn geoip_router() -> Router {
    let state = base_state().with_geoip_port(Arc::new(OneAddressGeoIp));
    {
        let mut config = state.config.try_write().unwrap();
        config.geoip = Some(GeoIpConfig {
            enabled: true,
            source: GeoIpSource::File {
                city_path: "/var/lib/ebpfsentinel/geoip/GeoLite2-City.mmdb".to_string(),
                asn_path: None,
            },
            refresh_interval_hours: 24,
            database_dir: "/var/lib/ebpfsentinel/geoip".to_string(),
        });
    }
    router_of(state)
}

#[tokio::test]
async fn geoip_status_reads_the_configuration_and_the_database() {
    let (status, body) = call(&geoip_router(), "GET", "/api/v1/geoip/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["ready"], true);

    let (status, body) = call(&router_of(base_state()), "GET", "/api/v1/geoip/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["ready"], false);
}

#[tokio::test]
async fn geoip_lookup_answers_every_field_the_database_holds() {
    let router = geoip_router();
    let (status, body) = call(
        &router,
        "GET",
        &format!("/api/v1/geoip/lookup?ip={KNOWN_ADDRESS}"),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ip"], KNOWN_ADDRESS);
    assert_eq!(body["country_code"], "FR");
    assert_eq!(body["country_name"], "France");
    assert_eq!(body["city"], "Paris");
    assert_eq!(body["asn"], 64_500);
    assert_eq!(body["as_org"], "Example Transit");

    // An address the database does not know answers itself and nothing
    // else, rather than empty strings a client would display.
    let (status, body) = call(&router, "GET", "/api/v1/geoip/lookup?ip=192.0.2.1", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({ "ip": "192.0.2.1" }));
}

#[tokio::test]
async fn geoip_lookup_refuses_what_is_not_an_address_and_answers_without_a_database() {
    let (status, body) = call(
        &geoip_router(),
        "GET",
        "/api/v1/geoip/lookup?ip=example.org",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "INVALID_IP");

    let (status, body) = call(
        &router_of(base_state()),
        "GET",
        "/api/v1/geoip/lookup?ip=192.0.2.1",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "SERVICE_NOT_AVAILABLE");
}

// ── Routing ───────────────────────────────────────────────────────

fn routing_router() -> Router {
    let mut svc = RoutingAppService::new();
    svc.set_enabled(true);
    router_of(base_state().with_routing_service(Arc::new(RwLock::new(svc))))
}

#[tokio::test]
async fn a_created_gateway_reads_back_and_carries_the_default_route() {
    let router = routing_router();

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/routing/gateways",
        r#"{"name":"wan1","ip":"203.0.113.1","interface":"eth1","weight":10}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["id"], "0");
    assert_eq!(created["name"], "wan1");
    assert_eq!(created["interface"], "eth1");
    assert_eq!(created["gateway_ip"], "203.0.113.1");
    assert_eq!(created["priority"], 10);
    assert_eq!(created["weight"], 10);
    assert_eq!(created["enabled"], true);
    assert_eq!(created["status"], "healthy");
    assert_eq!(created["health_status"], "healthy");

    let (status, body) = call(&router, "GET", "/api/v1/routing/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["gateway_count"], 1);

    let (status, body) = call(&router, "GET", "/api/v1/routing/gateways", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!([created]));

    let (status, body) = call(&router, "GET", "/api/v1/routing/routes", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!([{
            "destination": "0.0.0.0/0",
            "gateway_id": "0",
            "gateway_ip": "203.0.113.1",
        }])
    );
}

#[tokio::test]
async fn a_removed_gateway_takes_its_route_with_it() {
    let router = routing_router();
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/routing/gateways",
        r#"{"name":"wan1","ip":"203.0.113.1"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = send(&router, request("DELETE", "/api/v1/routing/gateways/0", "")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = call(&router, "GET", "/api/v1/routing/routes", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!([]));

    let (status, body) = call(&router, "DELETE", "/api/v1/routing/gateways/0", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "GATEWAY_NOT_FOUND");

    let (status, body) = call(&router, "DELETE", "/api/v1/routing/gateways/wan1", "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "INVALID_GATEWAY_ID");
}

// ── One body per handler group ────────────────────────────────────

#[tokio::test]
async fn ids_status_reads_the_mode_the_service_runs_in() {
    let mut svc = IdsAppService::new(IdsEngine::default(), None, noop());
    svc.set_enabled(true);
    svc.set_mode(DomainMode::Block);
    let router =
        router_of(base_state().with_ids_service(Arc::new(arc_swap::ArcSwap::from_pointee(svc))));
    let (status, body) = call(&router, "GET", "/api/v1/ids/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["mode"], "block");
    assert_eq!(body["rule_count"], 0);
}

#[tokio::test]
async fn tls_status_reads_the_connection_the_request_came_in_on() {
    let router = router_of(base_state());

    let (status, body) = call(&router, "GET", "/api/v1/tls/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!({ "tls": false, "negotiated_group": null, "post_quantum": false })
    );

    let mut req = request("GET", "/api/v1/tls/status", "");
    req.extensions_mut().insert(ConnectInfo(TlsConnectInfo {
        addr: "127.0.0.1:40000".parse().unwrap(),
        kx_group: Some(NamedGroup::X25519MLKEM768),
    }));
    let (status, bytes) = send(&router, req).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["tls"], true);
    assert_eq!(body["negotiated_group"], "X25519MLKEM768");
    assert_eq!(body["post_quantum"], true);
}

#[tokio::test]
async fn dns_status_counts_the_blocklist_patterns() {
    let blocklist = DnsBlocklistAppService::new(DomainBlocklistConfig::default(), None, noop());
    blocklist.add_pattern("*.malware.example").unwrap();
    blocklist.add_pattern("phishing.example").unwrap();
    let cache = DnsCacheAppService::new(DnsCacheConfig::default(), noop());
    let router = router_of(base_state().with_dns_services(Arc::new(cache), Arc::new(blocklist)));

    let (status, body) = call(&router, "GET", "/api/v1/dns/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["blocklist_pattern_count"], 2);
    assert_eq!(body["blocklist_domains_blocked"], 0);
    assert_eq!(body["blocklist_ips_injected"], 0);

    let (status, body) = call(&router_of(base_state()), "GET", "/api/v1/dns/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["blocklist_pattern_count"], 0);
}

#[tokio::test]
async fn a_created_ddos_policy_reads_back_in_the_words_it_was_written_in() {
    let svc = DdosAppService::new(DdosEngine::new(), noop());
    let router =
        router_of(base_state().with_ddos_service(Arc::new(arc_swap::ArcSwap::from_pointee(svc))));

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/ddos/policies",
        r#"{"id":"syn-guard","attack_type":"syn_flood","detection_threshold_pps":5000,
            "mitigation_action":"block","auto_block_duration_secs":300}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let (status, body) = call(&router, "GET", "/api/v1/ddos/policies", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!([{
            "id": "syn-guard",
            "attack_type": "syn_flood",
            "detection_threshold_pps": 5000,
            "mitigation_action": "block",
            "auto_block_duration_secs": 300,
            "enabled": true,
        }])
    );

    let (status, body) = call(&router, "GET", "/api/v1/ddos/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["policy_count"], 1);
    assert_eq!(body["active_attacks"], 0);
}

#[tokio::test]
async fn a_created_lb_service_reads_back_with_its_backends() {
    let mut svc = LbAppService::new(LbEngine::new(), noop());
    svc.set_enabled(true);
    let router = router_of(base_state().with_loadbalancer_service(Arc::new(RwLock::new(svc))));

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/lb/services",
        r#"{"id":"web","name":"web-service","protocol":"tcp","listen_port":443,
            "algorithm":"round_robin","mode":"dnat",
            "backends":[{"id":"be-1","addr":"10.0.0.1","port":8080,"weight":3,
                         "enabled":true,"same_segment":false}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["backend_count"], 1);
    assert_eq!(created["health_checked"], false);

    let (status, body) = call(&router, "GET", "/api/v1/lb/services/web", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "web-service");
    assert_eq!(body["protocol"], "tcp");
    assert_eq!(body["listen_port"], 443);
    assert_eq!(body["algorithm"], "round_robin");
    assert_eq!(body["mode"], "dnat");
    assert_eq!(body["enabled"], true);
    assert!(body.get("listen_addr").is_none(), "{body}");
    let backend = &body["backends"][0];
    assert_eq!(backend["id"], "be-1");
    assert_eq!(backend["addr"], "10.0.0.1");
    assert_eq!(backend["port"], 8080);
    assert_eq!(backend["weight"], 3);
    // No health check: the status is a default nothing measured.
    assert_eq!(backend["status"], "healthy");
    assert_eq!(backend["probed"], false);

    let (status, body) = call(&router, "GET", "/api/v1/lb/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["service_count"], 1);
}

#[tokio::test]
async fn a_created_qos_pipe_reads_back_and_is_counted() {
    let mut svc = QosAppService::new(noop());
    svc.set_enabled(true);
    let router = router_of(base_state().with_qos_service(Arc::new(RwLock::new(svc))));

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/qos/pipes",
        r#"{"id":"uplink","rate_bps":10000000,"burst_bytes":131072,"direction":"both","delay_ms":5}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let (status, body) = call(&router, "GET", "/api/v1/qos/pipes", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1), "{body}");
    let pipe = &body[0];
    assert_eq!(pipe["id"], "uplink");
    assert_eq!(pipe["rate_bps"], 10_000_000);
    assert_eq!(pipe["burst_bytes"], 131_072);
    assert_eq!(pipe["direction"], "both");
    assert_eq!(pipe["delay_ms"], 5);
    assert_eq!(pipe["enabled"], true);
    // A pipe created here is floating: no interface list is written.
    assert!(pipe.get("interfaces").is_none(), "{pipe}");

    let (status, body) = call(&router, "GET", "/api/v1/qos/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["pipe_count"], 1);
    assert_eq!(body["queue_count"], 0);
    assert_eq!(body["classifier_count"], 0);
}

#[tokio::test]
async fn a_created_zone_reads_back_with_its_interfaces_and_policy() {
    let mut svc = ZoneAppService::new();
    svc.set_enabled(true);
    let router = router_of(base_state().with_zone_service(Arc::new(RwLock::new(svc))));

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/zones",
        r#"{"name":"dmz","interfaces":["eth1"],"default_policy":"accept"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let (status, body) = call(&router, "GET", "/api/v1/zones", "").await;
    assert_eq!(status, StatusCode::OK);
    // `accept` is read as the configuration file reads it, and answered in
    // the one word the listing uses for it.
    assert_eq!(
        body,
        serde_json::json!([{ "id": "dmz", "interfaces": ["eth1"], "default_policy": "allow" }])
    );

    let (status, body) = call(&router, "GET", "/api/v1/zones/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["zone_count"], 1);
    assert_eq!(body["policy_count"], 0);
}

#[tokio::test]
async fn threatintel_answers_the_indicators_the_service_holds() {
    let mut ti_svc = ThreatIntelAppService::new(ThreatIntelEngine::new(1_000_000), noop(), vec![]);
    ti_svc.set_enabled(true);
    ti_svc.set_mode(DomainMode::Block);
    ti_svc
        .add_ioc(Ioc {
            ip: "203.0.113.66".parse().unwrap(),
            prefix_len: None,
            feed_id: "local-list".to_string(),
            confidence: 90,
            threat_type: ThreatType::C2,
            last_seen: 0,
            source_feed: "Local list".to_string(),
        })
        .unwrap();
    let router = router_of(state_with(ti_svc, Arc::new(AgentMetrics::new())));

    let (status, body) = call(&router, "GET", "/api/v1/threatintel/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["mode"], "block");
    assert_eq!(body["ioc_count"], 1);
    assert_eq!(body["feed_count"], 0);

    let (status, body) = call(&router, "GET", "/api/v1/threatintel/iocs", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body[0]["ip"], "203.0.113.66");
    assert_eq!(body[0]["feed_id"], "local-list");
    assert_eq!(body[0]["confidence"], 90);
    assert_eq!(body[0]["threat_type"], ThreatType::C2.to_string());
    assert_eq!(body[0]["source_feed"], "Local list");
}

#[tokio::test]
async fn conntrack_status_answers_no_count_rather_than_zero_without_a_reader() {
    let mut svc = ConnTrackAppService::new(noop());
    svc.set_enabled(true);
    let router = router_of(base_state().with_conntrack_service(Arc::new(RwLock::new(svc))));

    let (status, body) = call(&router, "GET", "/api/v1/conntrack/status", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert!(body["connection_count"].is_null(), "{body}");
    assert_eq!(
        body["max_connections"],
        u64::from(ebpf_common::conntrack::CT_MAX_ENTRIES_V4)
    );
}

#[tokio::test]
async fn a_created_ratelimit_rule_reads_back_in_the_listing() {
    let router = router_of(base_state());

    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/ratelimit/rules",
        r#"{"id":"rl-api","rate":1000,"burst":2000,"src_ip":"10.0.0.7","algorithm":"leaky_bucket"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let (status, body) = call(&router, "GET", "/api/v1/ratelimit/rules", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!([{
            "id": "rl-api",
            "rate": 1000,
            "burst": 2000,
            "action": "drop",
            "algorithm": "leaky_bucket",
            "src_ip": "10.0.0.7/32",
            "enabled": true,
        }])
    );
}

#[tokio::test]
async fn the_scrape_names_the_metrics_the_agent_recorded() {
    let metrics = Arc::new(AgentMetrics::new());
    metrics.record_packet("eth0", "drop");
    metrics.record_packet("eth0", "drop");
    metrics.set_rules_loaded("firewall", 3);
    metrics.set_ebpf_program_status("xdp-firewall", true);
    let state = state_with(
        ThreatIntelAppService::new(ThreatIntelEngine::new(1_000_000), noop(), vec![]),
        Arc::clone(&metrics),
    );
    let router = build_metrics_router(Arc::new(state), false);

    let resp = router
        .oneshot(request("GET", "/metrics", ""))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.starts_with("application/openmetrics-text"),
        "{content_type}"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    for name in [
        "# TYPE ebpfsentinel_packets counter",
        "ebpfsentinel_packets_total{interface=\"eth0\",action=\"drop\"} 2",
        "ebpfsentinel_rules_loaded{component=\"firewall\"} 3",
        "ebpfsentinel_ebpf_program_status{program=\"xdp-firewall\"} 1",
    ] {
        assert!(
            text.contains(name),
            "{name} missing from the scrape:\n{text}"
        );
    }
}

// ── Configuration sections: check and schema ──────────────────────

/// An agent started from a file holding `text`, readable by its owner only,
/// as the loader requires.
fn state_with_config_file(text: &str) -> (tempfile::TempDir, std::path::PathBuf, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.yaml");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut state = base_state();
    state.config_path = Some(Arc::from(path.to_string_lossy().as_ref()));
    (dir, path, state)
}

const ON_DISK: &str = "agent:\n  interfaces: [eth0]\n";

fn section_body(yaml: &str) -> String {
    serde_json::json!({ "yaml": yaml }).to_string()
}

/// The names in `dir`, so a test can tell nothing was staged beside the file.
fn names_in(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_section_start_up_accepts_is_answered_valid_and_nothing_is_written() {
    let (dir, path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state);
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/agent/validate",
        &section_body("agent:\n  interfaces: [eth1]\n"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!({ "valid": true }));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ON_DISK);
    assert_eq!(names_in(dir.path()), vec!["agent.yaml".to_string()]);
}

/// Writes are off on this agent (`agent.config_writes` is not `allowed`),
/// and the check still answers: it changes nothing a write would.
#[tokio::test]
async fn a_check_is_answered_where_writes_are_refused() {
    let (_dir, _path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state);
    let (status, body) = call(
        &router,
        "PUT",
        "/api/v1/config/agent",
        &section_body("agent:\n  interfaces: [eth1]\n"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/agent/validate",
        &section_body("agent:\n  interfaces: [eth1]\n"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_refused_section_names_the_key_with_its_line_and_column() {
    let (dir, path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state);
    let submitted = "firewall:\n  rules:\n    - id: r1\n      priority: high\n      action: deny\n";
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/firewall/validate",
        &section_body(submitted),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_CONFIG");
    let issue = &body["error"]["errors"][0];
    assert_eq!(issue["code"], "INVALID_CONFIG");
    assert_eq!(issue["path"], "firewall.rules[0].priority", "{issue}");
    assert_eq!(issue["line"], 4, "{issue}");
    assert_eq!(issue["column"], 17, "{issue}");
    assert!(
        !issue["message"].as_str().unwrap().contains(" at line "),
        "the parser's place in the merged document is not the sender's: {issue}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ON_DISK);
    assert_eq!(names_in(dir.path()), vec!["agent.yaml".to_string()]);
}

#[tokio::test]
async fn a_section_that_is_not_yaml_is_refused_at_its_line() {
    let (_dir, _path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state);
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/firewall/validate",
        &section_body("firewall:\n  rules: [\n    - id: r1\n"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let issue = &body["error"]["errors"][0];
    assert_eq!(issue["code"], "INVALID_YAML");
    assert!(issue["line"].as_u64().is_some(), "{issue}");
}

#[tokio::test]
async fn a_section_the_configuration_does_not_have_is_not_found() {
    let (_dir, _path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state);
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/no_such_section/validate",
        &section_body("no_such_section: {}\n"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "UNKNOWN_SECTION");

    let (status, body) = call(&router, "GET", "/api/v1/config/no_such_section/schema", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "UNKNOWN_SECTION");

    let (status, body) = call(
        &router,
        "GET",
        "/api/v1/config/firewall.no_such_key/schema",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn a_check_with_no_file_to_check_in_is_a_conflict() {
    let router = router_of(base_state());
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/config/agent/validate",
        &section_body("agent:\n  interfaces: [eth1]\n"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "NO_CONFIG_FILE");
}

#[tokio::test]
async fn the_schema_of_a_section_stands_on_its_own() {
    let router = router_of(base_state());
    let (status, body) = call(&router, "GET", "/api/v1/config/firewall/schema", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let node = body["$ref"]
        .as_str()
        .and_then(|r| r.strip_prefix("#/$defs/"))
        .map_or(&body, |name| &body["$defs"][name]);
    assert!(
        node["properties"]["rules"].is_object(),
        "the section's keys are in the schema, through its definitions: {body}"
    );
    assert!(body["$schema"].is_string());

    let (status, body) = call(&router, "GET", "/api/v1/config/firewall.rules/schema", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The community agent reads the enterprise block as an opaque value, so
    // anything below it is a section whose schema accepts anything.
    let (status, _) = call(
        &router,
        "GET",
        "/api/v1/config/enterprise.anything/schema",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// Hands every token the role it was built with.
struct RoleProvider(&'static str);

#[async_trait::async_trait]
impl ports::secondary::auth_provider::AuthProvider for RoleProvider {
    async fn validate_token(
        &self,
        _token: &str,
    ) -> Result<domain::auth::entity::JwtClaims, domain::auth::error::AuthError> {
        Ok(domain::auth::entity::JwtClaims {
            sub: "test-user".to_string(),
            exp: 9_999_999_999,
            iat: 0,
            iss: None,
            aud: None,
            role: Some(self.0.to_string()),
            namespaces: None,
            tenant_id: None,
            roles: None,
        })
    }
}

#[tokio::test]
async fn a_check_needs_the_role_a_write_needs_and_the_schema_is_a_read() {
    let (dir, path, state) = state_with_config_file(ON_DISK);
    let router = router_of(state.with_auth_provider(Arc::new(RoleProvider("operator")), false));
    let mut req = request(
        "POST",
        "/api/v1/config/agent/validate",
        &section_body("agent:\n  interfaces: [eth1]\n"),
    );
    req.headers_mut()
        .insert("authorization", "Bearer token".parse().unwrap());
    let (status, bytes) = send(&router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], "INSUFFICIENT_ROLE");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ON_DISK);
    assert_eq!(names_in(dir.path()), vec!["agent.yaml".to_string()]);

    let viewer =
        router_of(base_state().with_auth_provider(Arc::new(RoleProvider("viewer")), false));
    let mut req = request("GET", "/api/v1/config/firewall/schema", "");
    req.headers_mut()
        .insert("authorization", "Bearer token".parse().unwrap());
    let (status, _) = send(&viewer, req).await;
    assert_eq!(status, StatusCode::OK);
}
