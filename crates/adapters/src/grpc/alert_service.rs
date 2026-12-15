use std::sync::Arc;

use domain::alert::entity::Alert;
use domain::common::entity::Severity;
use domain::error_code::STREAM_SUBSCRIBER_BEHIND;
use ports::secondary::metrics_port::MetricsPort;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tonic::{Request, Response, Status};

use crate::grpc::proto;
use proto::alert_stream_service_server::AlertStreamService;

/// Converts a domain `Alert` to the protobuf `AlertEvent`.
fn alert_to_event(alert: &Alert) -> proto::AlertEvent {
    proto::AlertEvent {
        id: alert.id.clone(),
        timestamp_ns: alert.timestamp_ns,
        component: alert.component.clone(),
        severity: severity_label(alert.severity).to_string(),
        rule_id: alert.rule_id.0.clone(),
        action: alert.action.as_str().to_string(),
        src_addr: alert.src_addr.to_vec(),
        dst_addr: alert.dst_addr.to_vec(),
        src_port: u32::from(alert.src_port),
        dst_port: u32::from(alert.dst_port),
        protocol: u32::from(alert.protocol),
        message: alert.message.clone(),
        is_ipv6: alert.is_ipv6,
        false_positive: alert.false_positive,
        src_domain: alert.src_domain.clone().unwrap_or_default(),
        dst_domain: alert.dst_domain.clone().unwrap_or_default(),
        src_domain_score: alert.src_domain_score.unwrap_or(-1.0),
        dst_domain_score: alert.dst_domain_score.unwrap_or(-1.0),
        src_geo: alert.src_geo.clone().unwrap_or_default(),
        dst_geo: alert.dst_geo.clone().unwrap_or_default(),
        confidence: alert.confidence.map_or(-1, i32::from),
        threat_type: alert.threat_type.clone().unwrap_or_default(),
        data_type: alert.data_type.clone().unwrap_or_default(),
        pid: alert.pid.unwrap_or(0),
        tgid: alert.tgid.unwrap_or(0),
        direction: alert.direction.map_or(-1, i32::from),
        matched_domain: alert.matched_domain.clone().unwrap_or_default(),
        attack_type: alert.attack_type.clone().unwrap_or_default(),
        peak_pps: alert.peak_pps.unwrap_or(0),
        current_pps: alert.current_pps.unwrap_or(0),
        mitigation_status: alert.mitigation_status.clone().unwrap_or_default(),
        total_packets: alert.total_packets.unwrap_or(0),
        mitre_technique_id: alert
            .mitre_attack
            .as_ref()
            .map_or_else(String::new, |m| m.technique_id.clone()),
        mitre_technique_name: alert
            .mitre_attack
            .as_ref()
            .map_or_else(String::new, |m| m.technique_name.clone()),
        mitre_tactic: alert
            .mitre_attack
            .as_ref()
            .map_or_else(String::new, |m| m.tactic.clone()),
        ja4_fingerprint: alert.ja4_fingerprint.clone().unwrap_or_default(),
        container: container_context(alert),
        workload: workload_block(alert),
    }
}

/// The alert's workload block on the wire, or nothing where the agent could
/// not name a process. A block is never half-built: the pid and the source
/// are what make it exist, everything else is what the node could add.
fn workload_block(alert: &Alert) -> Option<proto::Workload> {
    let w = alert.workload.as_ref().filter(|w| w.pid != 0)?;
    let ancestry = w.ancestry.as_ref();
    Some(proto::Workload {
        pid: w.pid,
        source: w.source.as_str().to_string(),
        exe: w.exe.clone().unwrap_or_default(),
        exe_hash: w.exe_hash.map_or_default(|h| h.to_string()),
        command_line: w.command_line.clone().unwrap_or_default(),
        uid: w.uid.unwrap_or(0),
        cgroup: w.cgroup.unwrap_or(0),
        container: w.container.clone().unwrap_or_default(),
        image: w.image.clone().unwrap_or_default(),
        pod: w.pod.clone().unwrap_or_default(),
        namespace: w.namespace.clone().unwrap_or_default(),
        service_account: w.service_account.clone().unwrap_or_default(),
        unit: w.unit.clone().unwrap_or_default(),
        ancestors: ancestry.map_or_default(|a| {
            a.ancestors
                .iter()
                .map(|a| proto::WorkloadAncestor {
                    pid: a.pid,
                    exe: a.exe.clone().unwrap_or_default(),
                    name: a.name.clone(),
                    uid: a.uid,
                    start_ns: a.start_ns.unwrap_or(0),
                    exited: a.exited,
                })
                .collect()
        }),
        ancestry_truncated: ancestry.is_some_and(|a| a.truncated),
        ancestry_incomplete: ancestry.is_some_and(|a| a.incomplete),
        peer: w.peer.as_ref().map(|p| proto::PeerWorkload {
            address: p.address.to_string(),
            source: p.source.as_str().to_string(),
            node: p.node.clone(),
            kind: p.kind.as_str().to_string(),
            list_version: p.list_version.clone(),
            container: p.container.clone().unwrap_or_default(),
            image: p.image.clone().unwrap_or_default(),
            pod: p.pod.clone().unwrap_or_default(),
            namespace: p.namespace.clone().unwrap_or_default(),
            service_account: p.service_account.clone().unwrap_or_default(),
            guest: p.guest.clone().unwrap_or_default(),
        }),
    })
}

/// Build the alert's [`proto::ContainerContext`] from the domain container
/// context. Returns `None` for a host-namespace process (nothing to surface)
/// and folds any Kubernetes enricher metadata into the namespace/pod fields.
fn container_context(alert: &Alert) -> Option<proto::ContainerIdentity> {
    use domain::container::entity::{ContainerInfo, ContainerMetadata};

    let ContainerInfo::Container {
        container_id,
        runtime,
        cgroup_path,
        ..
    } = alert.container.as_ref()?
    else {
        return None;
    };

    let (namespace, pod, container_name) = match alert.container_metadata.as_ref() {
        Some(ContainerMetadata::Kubernetes(k)) => (
            k.namespace.clone(),
            k.pod_name.clone(),
            k.container_name.clone(),
        ),
        _ => (String::new(), String::new(), String::new()),
    };
    // Carried for the same reason the REST reading carries it: an enriched
    // Docker host was paying for metadata that reached no consumer at all.
    let (name, image) = match alert.container_metadata.as_ref() {
        Some(ContainerMetadata::Docker(d)) => (d.name.clone(), d.image.clone()),
        _ => (String::new(), String::new()),
    };

    Some(proto::ContainerIdentity {
        runtime: runtime.to_string(),
        id: container_id.clone(),
        cgroup_path: cgroup_path.clone(),
        namespace,
        pod,
        container_name,
        name,
        image,
    })
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Parse a severity string into a minimum severity u8 threshold.
/// Returns 0 (all) if empty or unrecognized.
fn parse_min_severity(s: &str) -> u8 {
    match s.to_lowercase().as_str() {
        "medium" => 1,
        "high" => 2,
        "critical" => 3,
        _ => 0, // "low" and unrecognized → show all
    }
}

/// gRPC implementation of the `AlertStreamService`.
///
/// Subscribes to a broadcast channel of domain `Alert`s and streams
/// them to connected clients with optional severity/component filtering.
///
/// A subscriber that reads slower than the channel fills loses the alerts
/// the channel overwrote. Those are counted, and the stream ends with
/// `DATA_LOSS` saying how many, so the client knows to subscribe again and
/// backfill from `GET /api/v1/alerts` rather than carry on with a hole it
/// cannot see.
pub struct AlertStreamServiceImpl {
    alert_tx: broadcast::Sender<Alert>,
    metrics: Arc<dyn MetricsPort>,
}

impl AlertStreamServiceImpl {
    pub fn new(alert_tx: broadcast::Sender<Alert>, metrics: Arc<dyn MetricsPort>) -> Self {
        Self { alert_tx, metrics }
    }
}

/// The status a lagging subscriber's stream ends with.
fn missed_alerts_status(missed: u64) -> Status {
    super::coded_status(
        tonic::Code::DataLoss,
        STREAM_SUBSCRIBER_BEHIND,
        format!(
            "this subscriber fell behind the alert stream and missed {missed} alerts; \
             subscribe again and backfill from GET /api/v1/alerts"
        ),
    )
}

#[tonic::async_trait]
impl AlertStreamService for AlertStreamServiceImpl {
    type StreamAlertsStream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<proto::AlertEvent, Status>> + Send>,
    >;

    async fn stream_alerts(
        &self,
        request: Request<proto::StreamAlertsRequest>,
    ) -> Result<Response<Self::StreamAlertsStream>, Status> {
        let req = request.into_inner();
        let min_severity = parse_min_severity(&req.min_severity);
        let component_filter = if req.component.is_empty() {
            None
        } else {
            Some(req.component.to_lowercase())
        };
        let tactic_filter = if req.mitre_tactic.is_empty() {
            None
        } else {
            Some(req.mitre_tactic.to_lowercase())
        };
        let technique_filter = if req.mitre_technique_id.is_empty() {
            None
        } else {
            Some(req.mitre_technique_id.to_uppercase())
        };

        tracing::info!(
            min_severity = %req.min_severity,
            component = %req.component,
            mitre_tactic = %req.mitre_tactic,
            mitre_technique_id = %req.mitre_technique_id,
            "gRPC client subscribed to alert stream"
        );

        let rx = self.alert_tx.subscribe();
        let stream = BroadcastStream::new(rx);
        let metrics = Arc::clone(&self.metrics);

        let output = tokio_stream::StreamExt::filter_map(stream, move |result| {
            match result {
                Ok(alert) => {
                    // Apply severity filter
                    if alert.severity.to_u8() < min_severity {
                        return None;
                    }
                    // Apply component filter
                    if let Some(ref comp) = component_filter
                        && alert.component.to_lowercase() != *comp
                    {
                        return None;
                    }
                    // Apply MITRE ATT&CK tactic filter
                    if let Some(ref tactic) = tactic_filter {
                        match &alert.mitre_attack {
                            Some(m) if m.tactic.to_lowercase() == *tactic => {}
                            _ => return None,
                        }
                    }
                    // Apply MITRE ATT&CK technique filter
                    if let Some(ref technique) = technique_filter {
                        match &alert.mitre_attack {
                            Some(m) if m.technique_id.to_uppercase() == *technique => {}
                            _ => return None,
                        }
                    }
                    Some(Ok(alert_to_event(&alert)))
                }
                Err(BroadcastStreamRecvError::Lagged(missed)) => {
                    // tonic ends a server stream on its first error item and
                    // sends the status as the trailers, so this is the last
                    // thing the client reads.
                    metrics.record_grpc_alerts_missed(missed);
                    tracing::warn!(missed, "gRPC alert-stream subscriber fell behind");
                    Some(Err(missed_alerts_status(missed)))
                }
            }
        });

        Ok(Response::new(Box::pin(output)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::AgentMetrics;
    use domain::common::entity::{DomainMode, RuleId};
    use tokio_stream::StreamExt;

    fn service(tx: &broadcast::Sender<Alert>) -> (AlertStreamServiceImpl, Arc<AgentMetrics>) {
        let metrics = Arc::new(AgentMetrics::new());
        let svc =
            AlertStreamServiceImpl::new(tx.clone(), Arc::clone(&metrics) as Arc<dyn MetricsPort>);
        (svc, metrics)
    }

    fn make_alert(component: &str, severity: Severity, rule_id: &str) -> Alert {
        Alert {
            id: format!("test-{rule_id}"),
            timestamp_ns: 1_000_000_000,
            component: component.to_string(),
            severity,
            rule_id: RuleId(rule_id.to_string()),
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

    #[test]
    fn alert_to_event_maps_all_fields() {
        let alert = make_alert("ids", Severity::High, "ids-001");
        let event = alert_to_event(&alert);
        assert_eq!(event.id, "test-ids-001");
        assert_eq!(event.component, "ids");
        assert_eq!(event.severity, "high");
        assert_eq!(event.rule_id, "ids-001");
        assert_eq!(event.action, "alert");
        assert_eq!(event.src_addr, vec![0xC0A8_0001, 0, 0, 0]);
        assert_eq!(event.dst_addr, vec![0x0A00_0001, 0, 0, 0]);
        assert_eq!(event.src_port, 12345);
        assert_eq!(event.dst_port, 80);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.message, "test alert");
        assert!(!event.is_ipv6);
        assert!(!event.false_positive);
        assert_eq!(event.src_domain, "");
        assert_eq!(event.dst_domain, "");
        assert!((event.src_domain_score - (-1.0)).abs() < f64::EPSILON);
        assert!((event.dst_domain_score - (-1.0)).abs() < f64::EPSILON);
        // Host-namespace process: no container context surfaced.
        assert!(event.container.is_none());
    }

    #[test]
    fn an_alert_with_no_workload_carries_no_block() {
        let alert = make_alert("ids", Severity::High, "ids-001");
        assert!(alert_to_event(&alert).workload.is_none());
    }

    #[test]
    fn the_workload_block_rides_the_stream_whole() {
        use domain::workload::entity::{Workload, WorkloadSource};

        let mut alert = make_alert("ids", Severity::High, "ids-001");
        let mut workload = Workload::new(4242, WorkloadSource::Socket).expect("a pid builds one");
        workload.exe = Some("/usr/bin/curl".to_string());
        workload.pod = Some("api-7f9".to_string());
        alert.workload = Some(workload);

        let block = alert_to_event(&alert).workload.expect("the block travels");
        assert_eq!(block.pid, 4242);
        assert_eq!(block.source, "socket");
        assert_eq!(block.exe, "/usr/bin/curl");
        assert_eq!(block.pod, "api-7f9");
        // What the node could not add is empty rather than invented.
        assert_eq!(block.namespace, "");
        assert_eq!(block.cgroup, 0);
        assert!(block.ancestors.is_empty());
        assert!(block.peer.is_none());
    }

    #[test]
    fn the_peer_half_rides_the_stream_marked_as_relayed() {
        use domain::identity::IdentityKind;
        use domain::workload::entity::{PeerSource, PeerWorkload, Workload, WorkloadSource};

        let mut alert = make_alert("ids", Severity::High, "ids-001");
        let mut workload = Workload::new(4242, WorkloadSource::Socket).expect("a pid builds one");
        workload.peer = Some(PeerWorkload {
            address: "10.1.2.3".parse().expect("an address"),
            source: PeerSource::RemoteList,
            node: "node-b".to_string(),
            kind: IdentityKind::Pod,
            list_version: "v7".to_string(),
            container: None,
            image: None,
            pod: Some("db-0".to_string()),
            namespace: Some("shop".to_string()),
            service_account: None,
            guest: None,
        });
        alert.workload = Some(workload);

        let peer = alert_to_event(&alert)
            .workload
            .and_then(|w| w.peer)
            .expect("the peer travels");
        assert_eq!(peer.source, "remote_list");
        assert_eq!(peer.node, "node-b");
        assert_eq!(peer.address, "10.1.2.3");
        assert_eq!(peer.pod, "db-0");
        assert_eq!(peer.image, "");
    }

    #[test]
    fn the_ancestry_rides_the_stream_parent_first() {
        use domain::workload::entity::{
            Workload, WorkloadAncestor, WorkloadAncestry, WorkloadSource,
        };

        let mut alert = make_alert("ids", Severity::High, "ids-001");
        let mut workload = Workload::new(4242, WorkloadSource::Socket).expect("a pid builds one");
        workload.ancestry = Some(WorkloadAncestry {
            ancestors: vec![WorkloadAncestor {
                pid: 900,
                exe: None,
                name: "sh".to_string(),
                uid: 33,
                start_ns: Some(7),
                exited: true,
            }],
            truncated: false,
            incomplete: true,
        });
        alert.workload = Some(workload);

        let block = alert_to_event(&alert).workload.expect("the block travels");
        assert_eq!(block.ancestors.len(), 1);
        assert_eq!(block.ancestors[0].pid, 900);
        assert_eq!(block.ancestors[0].name, "sh");
        assert_eq!(block.ancestors[0].exe, "");
        assert_eq!(block.ancestors[0].start_ns, 7);
        assert!(block.ancestors[0].exited);
        assert!(block.ancestry_incomplete);
        assert!(!block.ancestry_truncated);
    }

    #[test]
    fn a_block_naming_no_process_never_reaches_the_stream() {
        use domain::workload::entity::{Workload, WorkloadSource};

        let mut alert = make_alert("ids", Severity::High, "ids-001");
        let mut workload = Workload::new(4242, WorkloadSource::Flow).expect("a pid builds one");
        workload.pid = 0;
        alert.workload = Some(workload);
        assert!(alert_to_event(&alert).workload.is_none());
    }

    #[test]
    fn container_context_folds_kubernetes_metadata() {
        use domain::container::entity::{
            ContainerInfo, ContainerMetadata, ContainerRuntime, KubernetesMetadata,
        };

        let mut alert = make_alert("ids", Severity::High, "ids-002");
        alert.container = Some(ContainerInfo::Container {
            container_id: "abc123".to_string(),
            runtime: ContainerRuntime::Containerd,
            cgroup_path: "/kubepods/pod-abc/abc123".to_string(),
            pid: 4242,
        });
        alert.container_metadata = Some(ContainerMetadata::Kubernetes(KubernetesMetadata {
            pod_name: "web-0".to_string(),
            namespace: "prod".to_string(),
            container_name: "web".to_string(),
            labels: Vec::new(),
            annotations: Vec::new(),
            service_account: String::new(),
            owner_kind: None,
            owner_name: None,
            node_name: String::new(),
            namespace_labels: Vec::new(),
        }));

        let ctx = alert_to_event(&alert)
            .container
            .expect("container context surfaced for a resolved container");
        assert_eq!(ctx.id, "abc123");
        assert_eq!(ctx.runtime, "containerd");
        assert_eq!(ctx.cgroup_path, "/kubepods/pod-abc/abc123");
        assert_eq!(ctx.namespace, "prod");
        assert_eq!(ctx.pod, "web-0");
        assert_eq!(ctx.container_name, "web");
        // No Docker enricher answered, so its half stays empty rather than
        // repeating the Kubernetes container name under a second spelling.
        assert_eq!(ctx.name, "");
        assert_eq!(ctx.image, "");
    }

    /// The stream carries what the REST reading carries. A Docker host used
    /// to enrich an alert and have the result dropped on both, so a consumer
    /// got a cgroup id for a workload the agent could already name.
    #[test]
    fn container_context_folds_docker_metadata() {
        use domain::container::entity::{
            ContainerInfo, ContainerMetadata, ContainerRuntime, DockerMetadata,
        };

        let mut alert = make_alert("ids", Severity::High, "ids-003");
        alert.container = Some(ContainerInfo::Container {
            container_id: "abc123".to_string(),
            runtime: ContainerRuntime::Docker,
            cgroup_path: "/docker/abc123".to_string(),
            pid: 4242,
        });
        alert.container_metadata = Some(ContainerMetadata::Docker(DockerMetadata {
            name: "web".to_string(),
            image: "nginx:1.25".to_string(),
            labels: Vec::new(),
            created_at: String::new(),
            status: "running".to_string(),
        }));

        let ctx = alert_to_event(&alert)
            .container
            .expect("container context surfaced for a resolved container");
        assert_eq!(ctx.name, "web");
        assert_eq!(ctx.image, "nginx:1.25");
        assert_eq!(ctx.namespace, "");
        assert_eq!(ctx.pod, "");
    }

    #[test]
    fn parse_min_severity_values() {
        assert_eq!(parse_min_severity("low"), 0);
        assert_eq!(parse_min_severity("medium"), 1);
        assert_eq!(parse_min_severity("high"), 2);
        assert_eq!(parse_min_severity("critical"), 3);
        assert_eq!(parse_min_severity(""), 0);
        assert_eq!(parse_min_severity("unknown"), 0);
        assert_eq!(parse_min_severity("HIGH"), 2);
    }

    #[test]
    fn severity_label_mapping() {
        assert_eq!(severity_label(Severity::Low), "low");
        assert_eq!(severity_label(Severity::Medium), "medium");
        assert_eq!(severity_label(Severity::High), "high");
        assert_eq!(severity_label(Severity::Critical), "critical");
    }

    #[tokio::test]
    async fn stream_alerts_receives_broadcast() {
        let (tx, _rx) = broadcast::channel::<Alert>(16);
        let (svc, _metrics) = service(&tx);

        let request = Request::new(proto::StreamAlertsRequest {
            min_severity: String::new(),
            component: String::new(),
            mitre_tactic: String::new(),
            mitre_technique_id: String::new(),
        });

        let response = svc.stream_alerts(request).await.unwrap();
        let mut stream = response.into_inner();

        // Send an alert after subscribing
        tx.send(make_alert("ids", Severity::High, "ids-001"))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.rule_id, "ids-001");
        assert_eq!(event.severity, "high");
    }

    #[tokio::test]
    async fn stream_filters_by_severity() {
        let (tx, _rx) = broadcast::channel::<Alert>(16);
        let (svc, _metrics) = service(&tx);

        let request = Request::new(proto::StreamAlertsRequest {
            min_severity: "high".to_string(),
            component: String::new(),
            mitre_tactic: String::new(),
            mitre_technique_id: String::new(),
        });

        let response = svc.stream_alerts(request).await.unwrap();
        let mut stream = response.into_inner();

        // Send a low-severity alert (should be filtered)
        tx.send(make_alert("ids", Severity::Low, "ids-low"))
            .unwrap();
        // Send a high-severity alert (should pass)
        tx.send(make_alert("ids", Severity::High, "ids-high"))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.rule_id, "ids-high");
    }

    #[tokio::test]
    async fn stream_filters_by_component() {
        let (tx, _rx) = broadcast::channel::<Alert>(16);
        let (svc, _metrics) = service(&tx);

        let request = Request::new(proto::StreamAlertsRequest {
            min_severity: String::new(),
            component: "dlp".to_string(),
            mitre_tactic: String::new(),
            mitre_technique_id: String::new(),
        });

        let response = svc.stream_alerts(request).await.unwrap();
        let mut stream = response.into_inner();

        // Send an IDS alert (should be filtered)
        tx.send(make_alert("ids", Severity::High, "ids-001"))
            .unwrap();
        // Send a DLP alert (should pass)
        tx.send(make_alert("dlp", Severity::High, "dlp-001"))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.component, "dlp");
        assert_eq!(event.rule_id, "dlp-001");
    }

    #[tokio::test]
    async fn a_subscriber_that_falls_behind_is_counted_and_told() {
        let (tx, _rx) = broadcast::channel::<Alert>(2);
        let (svc, metrics) = service(&tx);

        let request = Request::new(proto::StreamAlertsRequest {
            min_severity: String::new(),
            component: String::new(),
            mitre_tactic: String::new(),
            mitre_technique_id: String::new(),
        });
        let response = svc.stream_alerts(request).await.unwrap();
        let mut stream = response.into_inner();

        // Five alerts into a channel of two before the subscriber reads:
        // the first three are overwritten.
        for n in 0..5 {
            tx.send(make_alert("ids", Severity::High, &format!("ids-{n}")))
                .unwrap();
        }

        let status = stream.next().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::DataLoss);
        assert!(status.message().contains("missed 3 alerts"));
        let info = tonic_types::StatusExt::get_error_details(&status)
            .error_info()
            .cloned()
            .expect("the refusal carries an ErrorInfo");
        assert_eq!(info.reason, "API-063");
        assert_eq!(info.domain, "docs.ebpfsentinel.io");
        assert_eq!(
            info.metadata.get("doc").map(String::as_str),
            Some("https://docs.ebpfsentinel.io/errors/API-063")
        );

        let encoded = metrics.encode();
        assert!(
            encoded.contains("\nebpfsentinel_alerts_grpc_missed_total 3\n"),
            "the missed alerts were not counted:\n{encoded}"
        );
    }
}
