//! The TPM evidence a remote verifier reads: a quote over the boot PCRs and
//! the one program loads are measured into, with the logs they replay from,
//! the keys the node is enrolled with, and the credential activation that
//! proves both keys live in the same TPM.
//!
//! The agent never opens the TPM; the warden answers. Nothing is judged here:
//! the verifier decides what a quote means. A node that does not attest says
//! so with a 503 and the reason, which a verifier reads apart from a failure.
//!
//! On the wire, bytes are standard base64 with padding, digests lowercase
//! hexadecimal, and `pcr_values` an object keyed by the PCR's decimal index.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use domain::tpm_evidence::{
    EkTemplate, LoadGuardState, TpmEnrolment, TpmEvidenceError, TpmQuote, parse_nonce, to_hex,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::{ApiError, ErrorBody};
use super::state::AppState;

/// The reason given when `attestation.tpm.enabled` is off, worded as the
/// warden words its own disabled status.
const NOT_ENABLED: &str = "TPM attestation is not enabled";

/// Why the node gave no evidence.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AttestationRefusal {
    /// What the node or its TPM said: attestation off, the TPM unavailable
    /// and why, the measurement log full, or the TPM's refusal.
    pub reason: String,
}

/// The quote's query.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct QuoteParams {
    /// The verifier's nonce: 32 bytes as 64 hexadecimal characters.
    pub nonce: String,
    /// The byte offset of the IMA measurement list to start the page at,
    /// the `next` of the previous quote (default 0, the whole list).
    pub ima_from: Option<u64>,
}

/// A page of the kernel's IMA measurement list, in its binary form.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImaPageBody {
    /// The byte offset the page starts at.
    pub from: u64,
    /// The offset to ask from next time.
    pub next: u64,
    /// The list held more than this page carries.
    pub truncated: bool,
    /// The list's bytes from `from` to `next`, base64.
    pub bytes: String,
}

/// Whether the warden's guard on program loads was attached when the quote
/// was taken: `"Attached"`, or `{"Absent": {"reason": ..}}`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub enum LoadGuardBody {
    /// Every program load goes past the guard.
    Attached,
    /// The guard is not attached.
    Absent {
        /// Why not.
        reason: String,
    },
}

/// A quote and everything a verifier replays it from.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TpmQuoteBody {
    /// The `TPMS_ATTEST` structure the TPM signed, base64.
    pub attest: String,
    /// The attestation key's signature over `attest`, base64.
    pub signature: String,
    /// The attestation key's public area, base64.
    pub ak_public: String,
    /// The PCR program loads are measured into.
    pub pcr: u8,
    /// Every quoted PCR's SHA-256 value, lowercase hexadecimal, keyed by the
    /// PCR's decimal index.
    pub pcr_values: BTreeMap<String, String>,
    /// The warden's measurement log, which replays `pcr`, base64.
    pub measurement_log: String,
    /// The firmware's event log, base64, `null` where the kernel exposes
    /// none.
    pub uefi_log: Option<String>,
    /// systemd's measurement log, base64, `null` where the host keeps none.
    pub systemd_log: Option<String>,
    /// The page of the IMA list asked for.
    pub ima_log: ImaPageBody,
    /// The load guard when the quote was taken.
    pub guard: LoadGuardBody,
    /// The kernel's boot identifier.
    pub boot_id: String,
}

/// The template the endorsement key was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum EkTemplateBody {
    /// RSA 2048, the TCG low range template L-1.
    RsaL1,
    /// ECC NIST P-256, the TCG low range template L-2.
    EccL2,
}

/// The keys a verifier enrols this node with.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TpmEnrolmentBody {
    /// The attestation key's public area, base64.
    pub ak_public: String,
    /// The attestation key's name, which a credential is sealed to, base64.
    pub ak_name: String,
    /// The endorsement key's public area, base64.
    pub ek_public: String,
    /// The endorsement key's certificate, base64, `null` where the TPM holds
    /// none.
    pub ek_certificate: Option<String>,
    /// The template the endorsement key was made from.
    pub ek_template: EkTemplateBody,
}

/// A credential a verifier sealed to this node's endorsement key and
/// attestation key name.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivateCredentialRequest {
    /// The `TPM2B_ID_OBJECT` contents, base64.
    pub credential_blob: String,
    /// The `TPM2B_ENCRYPTED_SECRET` contents, base64.
    pub encrypted_secret: String,
}

/// The secret the TPM released.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ActivateCredentialResponse {
    /// The secret, base64.
    pub secret: String,
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn quote_body(quote: TpmQuote) -> TpmQuoteBody {
    TpmQuoteBody {
        attest: b64(&quote.attest),
        signature: b64(&quote.signature),
        ak_public: b64(&quote.ak_public),
        pcr: quote.pcr,
        pcr_values: quote
            .pcr_values
            .iter()
            .map(|(index, digest)| (index.to_string(), to_hex(digest)))
            .collect(),
        measurement_log: b64(&quote.measurement_log),
        uefi_log: quote.uefi_log.as_deref().map(b64),
        systemd_log: quote.systemd_log.as_deref().map(b64),
        ima_log: ImaPageBody {
            from: quote.ima_log.from,
            next: quote.ima_log.next,
            truncated: quote.ima_log.truncated,
            bytes: b64(&quote.ima_log.bytes),
        },
        guard: match quote.guard {
            LoadGuardState::Attached => LoadGuardBody::Attached,
            LoadGuardState::Absent { reason } => LoadGuardBody::Absent { reason },
        },
        boot_id: quote.boot_id,
    }
}

fn enrolment_body(enrolment: &TpmEnrolment) -> TpmEnrolmentBody {
    TpmEnrolmentBody {
        ak_public: b64(&enrolment.ak_public),
        ak_name: b64(&enrolment.ak_name),
        ek_public: b64(&enrolment.ek_public),
        ek_certificate: enrolment.ek_certificate.as_deref().map(b64),
        ek_template: match enrolment.ek_template {
            EkTemplate::RsaL1 => EkTemplateBody::RsaL1,
            EkTemplate::EccL2 => EkTemplateBody::EccL2,
        },
    }
}

fn refusal(status: StatusCode, reason: String) -> Response {
    (status, Json(AttestationRefusal { reason })).into_response()
}

/// Runs one TPM call off the runtime's workers, since the TPM answers in
/// its own time, and turns a refusal into the response that says it.
async fn ask<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, TpmEvidenceError> + Send + 'static,
) -> Result<T, Box<Response>> {
    match tokio::task::spawn_blocking(call).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(TpmEvidenceError::NotReady(reason))) => {
            Err(Box::new(refusal(StatusCode::SERVICE_UNAVAILABLE, reason)))
        }
        Ok(Err(TpmEvidenceError::Failed(reason))) => {
            Err(Box::new(refusal(StatusCode::BAD_GATEWAY, reason)))
        }
        Err(e) => Err(Box::new(
            ApiError::Internal {
                message: format!("the TPM call did not complete: {e}"),
            }
            .into_response(),
        )),
    }
}

/// `GET /api/v1/attestation/quote` - a quote signed over the verifier's
/// nonce, with the logs its PCRs replay from and a page of the IMA list.
#[utoipa::path(
    get, path = "/api/v1/attestation/quote",
    tag = "Attestation",
    params(QuoteParams),
    responses(
        (status = 200, description = "The quote and the logs it replays from", body = TpmQuoteBody),
        (status = 400, description = "The nonce is not 64 hexadecimal characters", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 500, description = "The TPM call did not complete", body = ErrorBody),
        (status = 502, description = "The TPM or the warden refused the quote", body = AttestationRefusal),
        (status = 503, description = "The node does not attest: attestation is off, the TPM is unavailable, or the measurement log is full", body = AttestationRefusal),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn tpm_quote(
    State(state): State<Arc<AppState>>,
    Query(params): Query<QuoteParams>,
) -> Response {
    let nonce = match parse_nonce(&params.nonce) {
        Ok(nonce) => nonce,
        Err(why) => {
            return ApiError::BadRequest {
                code: domain::error_code::INVALID_NONCE,
                message: why,
            }
            .into_response();
        }
    };
    let Some(source) = state.tpm_evidence.clone() else {
        return refusal(StatusCode::SERVICE_UNAVAILABLE, NOT_ENABLED.to_string());
    };
    let ima_from = params.ima_from.unwrap_or(0);
    match ask(move || source.quote(nonce, ima_from)).await {
        Ok(quote) => Json(quote_body(quote)).into_response(),
        Err(response) => *response,
    }
}

/// `GET /api/v1/attestation/enrolment` - the attestation key and the
/// endorsement key a verifier enrols this node with.
#[utoipa::path(
    get, path = "/api/v1/attestation/enrolment",
    tag = "Attestation",
    responses(
        (status = 200, description = "The attestation and endorsement keys", body = TpmEnrolmentBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 500, description = "The TPM call did not complete", body = ErrorBody),
        (status = 502, description = "The endorsement key could not be read or made", body = AttestationRefusal),
        (status = 503, description = "The node does not attest", body = AttestationRefusal),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn tpm_enrolment(State(state): State<Arc<AppState>>) -> Response {
    let Some(source) = state.tpm_evidence.clone() else {
        return refusal(StatusCode::SERVICE_UNAVAILABLE, NOT_ENABLED.to_string());
    };
    match ask(move || source.enrolment()).await {
        Ok(enrolment) => Json(enrolment_body(&enrolment)).into_response(),
        Err(response) => *response,
    }
}

/// `POST /api/v1/attestation/activate-credential` - the secret a verifier
/// sealed to this node's endorsement key and attestation key name, which
/// only the TPM holding both releases.
#[utoipa::path(
    post, path = "/api/v1/attestation/activate-credential",
    tag = "Attestation",
    request_body = ActivateCredentialRequest,
    responses(
        (status = 200, description = "The secret the TPM released", body = ActivateCredentialResponse),
        (status = 400, description = "A field is not base64", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 500, description = "The TPM call did not complete", body = ErrorBody),
        (status = 502, description = "The TPM refused the credential", body = AttestationRefusal),
        (status = 503, description = "The node does not attest", body = AttestationRefusal),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn activate_credential(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ActivateCredentialRequest>,
) -> Response {
    let decoded = STANDARD
        .decode(request.credential_blob.as_bytes())
        .map_err(|e| format!("credential_blob is not base64: {e}"))
        .and_then(|blob| {
            STANDARD
                .decode(request.encrypted_secret.as_bytes())
                .map(|secret| (blob, secret))
                .map_err(|e| format!("encrypted_secret is not base64: {e}"))
        });
    let (blob, secret) = match decoded {
        Ok(fields) => fields,
        Err(message) => {
            return ApiError::BadRequest {
                code: domain::error_code::INVALID_CREDENTIAL,
                message,
            }
            .into_response();
        }
    };
    let Some(source) = state.tpm_evidence.clone() else {
        return refusal(StatusCode::SERVICE_UNAVAILABLE, NOT_ENABLED.to_string());
    };
    match ask(move || source.activate_credential(&blob, &secret)).await {
        Ok(released) => Json(ActivateCredentialResponse {
            secret: b64(&released),
        })
        .into_response(),
        Err(response) => *response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use adapters::metrics::AgentMetrics;
    use application::audit_service_impl::AuditAppService;
    use application::firewall_service_impl::FirewallAppService;
    use application::ips_service_impl::IpsAppService;
    use application::l7_service_impl::L7AppService;
    use application::ratelimit_service_impl::RateLimitAppService;
    use application::threatintel_service_impl::ThreatIntelAppService;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::{get, post};
    use domain::audit::entity::AuditEntry;
    use domain::audit::error::AuditError;
    use domain::firewall::engine::FirewallEngine;
    use domain::ips::engine::IpsEngine;
    use domain::l7::engine::L7Engine;
    use domain::ratelimit::engine::RateLimitEngine;
    use domain::threatintel::engine::ThreatIntelEngine;
    use domain::tpm_evidence::{ImaPage, NONCE_LEN};
    use http_body_util::BodyExt;
    use ports::secondary::audit_sink::AuditSink;
    use ports::secondary::metrics_port::MetricsPort;
    use ports::secondary::tpm_evidence_port::TpmEvidenceSource;
    use ports::test_utils::NoopMetrics;
    use tower::ServiceExt;

    struct NoopSink;
    impl AuditSink for NoopSink {
        fn write_entry(&self, _entry: &AuditEntry) -> Result<(), AuditError> {
            Ok(())
        }
    }

    /// A TPM that answers, or one that says it is not ready.
    struct FakeTpm {
        ready: bool,
        nonces: Mutex<Vec<[u8; NONCE_LEN]>>,
    }

    impl FakeTpm {
        fn ready() -> Self {
            Self {
                ready: true,
                nonces: Mutex::new(Vec::new()),
            }
        }

        fn unavailable() -> Self {
            Self {
                ready: false,
                nonces: Mutex::new(Vec::new()),
            }
        }

        fn gate(&self) -> Result<(), TpmEvidenceError> {
            if self.ready {
                Ok(())
            } else {
                Err(TpmEvidenceError::NotReady(
                    "TPM unavailable: no TPM device".into(),
                ))
            }
        }
    }

    impl TpmEvidenceSource for FakeTpm {
        fn quote(
            &self,
            nonce: [u8; NONCE_LEN],
            ima_from: u64,
        ) -> Result<TpmQuote, TpmEvidenceError> {
            self.gate()?;
            self.nonces.lock().unwrap().push(nonce);
            Ok(TpmQuote {
                attest: b"attest".to_vec(),
                signature: b"sig".to_vec(),
                ak_public: b"ak".to_vec(),
                pcr: 13,
                pcr_values: vec![(0, [0xab; 32]), (13, [0x01; 32])],
                measurement_log: b"{\"seq\":0}\n".to_vec(),
                uefi_log: Some(b"uefi".to_vec()),
                systemd_log: None,
                ima_log: ImaPage {
                    from: ima_from,
                    next: ima_from + 3,
                    truncated: true,
                    bytes: b"ima".to_vec(),
                },
                guard: LoadGuardState::Absent {
                    reason: "no BPF LSM".into(),
                },
                boot_id: "a-boot".into(),
            })
        }

        fn enrolment(&self) -> Result<TpmEnrolment, TpmEvidenceError> {
            self.gate()?;
            Ok(TpmEnrolment {
                ak_public: b"ak".to_vec(),
                ak_name: b"name".to_vec(),
                ek_public: b"ek".to_vec(),
                ek_certificate: None,
                ek_template: EkTemplate::RsaL1,
            })
        }

        fn activate_credential(
            &self,
            credential_blob: &[u8],
            encrypted_secret: &[u8],
        ) -> Result<Vec<u8>, TpmEvidenceError> {
            self.gate()?;
            // The fake releases what it was handed, joined, so a test can
            // see both fields arrived decoded.
            Ok([credential_blob, encrypted_secret].concat())
        }
    }

    fn state(tpm: Option<Arc<dyn TpmEvidenceSource>>) -> Arc<AppState> {
        let noop: Arc<dyn MetricsPort> = Arc::new(NoopMetrics);
        let fw = FirewallAppService::new(FirewallEngine::new(), None, Arc::clone(&noop));
        let ips = IpsAppService::new(IpsEngine::default(), Arc::clone(&noop));
        let l7 = L7AppService::new(L7Engine::new(), Arc::clone(&noop));
        let rl = RateLimitAppService::new(RateLimitEngine::new(), Arc::clone(&noop));
        let ti = ThreatIntelAppService::new(
            ThreatIntelEngine::new(1_000_000),
            Arc::clone(&noop),
            vec![],
        );
        let audit = AuditAppService::new(Arc::new(NoopSink) as Arc<dyn AuditSink>);
        let (reload_tx, _reload_rx) = tokio::sync::mpsc::channel(1);
        let mut state = AppState::new(
            Arc::new(AgentMetrics::new()),
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::RwLock::new(fw)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ips)),
            Arc::new(arc_swap::ArcSwap::from_pointee(l7)),
            Arc::new(tokio::sync::RwLock::new(rl)),
            Arc::new(arc_swap::ArcSwap::from_pointee(ti)),
            Arc::new(audit),
            Arc::new(tokio::sync::RwLock::new(
                infrastructure::config::AgentConfig::from_yaml("agent:\n  interfaces: [eth0]")
                    .unwrap(),
            )),
            reload_tx,
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        );
        if let Some(tpm) = tpm {
            state = state.with_tpm_evidence(tpm);
        }
        Arc::new(state)
    }

    fn router(state: Arc<AppState>) -> Router {
        Router::new()
            .route("/api/v1/attestation/quote", get(tpm_quote))
            .route("/api/v1/attestation/enrolment", get(tpm_enrolment))
            .route(
                "/api/v1/attestation/activate-credential",
                post(activate_credential),
            )
            .with_state(state)
    }

    async fn call(
        router: Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(uri);
        let body = match body {
            Some(json) => {
                request = request.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = router.oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    const NONCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[tokio::test]
    async fn a_nonce_that_is_not_64_hex_characters_is_a_bad_request() {
        let tpm = Arc::new(FakeTpm::ready());
        let app = router(state(Some(Arc::clone(&tpm) as Arc<dyn TpmEvidenceSource>)));
        let nonces = ["abcd".to_string(), "zz".repeat(32), "ab".repeat(33)];
        for nonce in &nonces {
            let (status, body) = call(
                app.clone(),
                "GET",
                &format!("/api/v1/attestation/quote?nonce={nonce}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "nonce {nonce}");
            assert_eq!(body["code"], "API-050");
        }
        assert!(tpm.nonces.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_node_without_attestation_says_so_with_a_reason() {
        let app = router(state(None));
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/api/v1/attestation/quote?nonce={NONCE}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], NOT_ENABLED);
        let (status, body) = call(app, "GET", "/api/v1/attestation/enrolment", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], NOT_ENABLED);
    }

    #[tokio::test]
    async fn a_tpm_not_ready_is_a_refusal_carrying_the_warden_status() {
        let app = router(state(Some(
            Arc::new(FakeTpm::unavailable()) as Arc<dyn TpmEvidenceSource>
        )));
        let (status, body) = call(
            app,
            "GET",
            &format!("/api/v1/attestation/quote?nonce={NONCE}&ima_from=0"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], "TPM unavailable: no TPM device");
    }

    #[tokio::test]
    async fn a_quote_reads_the_way_the_contract_writes_it() {
        let tpm = Arc::new(FakeTpm::ready());
        let app = router(state(Some(Arc::clone(&tpm) as Arc<dyn TpmEvidenceSource>)));
        let upper = NONCE.to_ascii_uppercase();
        let (status, body) = call(
            app,
            "GET",
            &format!("/api/v1/attestation/quote?nonce={upper}&ima_from=7"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["attest"], STANDARD.encode(b"attest"));
        assert_eq!(body["signature"], STANDARD.encode(b"sig"));
        assert_eq!(body["ak_public"], STANDARD.encode(b"ak"));
        assert_eq!(body["pcr"], 13);
        assert_eq!(body["pcr_values"]["0"], "ab".repeat(32));
        assert_eq!(body["pcr_values"]["13"], "01".repeat(32));
        assert_eq!(body["measurement_log"], STANDARD.encode(b"{\"seq\":0}\n"));
        assert_eq!(body["uefi_log"], STANDARD.encode(b"uefi"));
        assert!(body["systemd_log"].is_null());
        assert_eq!(body["ima_log"]["from"], 7);
        assert_eq!(body["ima_log"]["next"], 10);
        assert_eq!(body["ima_log"]["truncated"], true);
        assert_eq!(body["ima_log"]["bytes"], STANDARD.encode(b"ima"));
        assert_eq!(body["guard"]["Absent"]["reason"], "no BPF LSM");
        assert_eq!(body["boot_id"], "a-boot");
        let asked = tpm.nonces.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert_eq!(to_hex(&asked[0]), NONCE);
    }

    #[tokio::test]
    async fn an_enrolment_names_its_template_and_a_missing_certificate() {
        let app = router(state(Some(
            Arc::new(FakeTpm::ready()) as Arc<dyn TpmEvidenceSource>
        )));
        let (status, body) = call(app, "GET", "/api/v1/attestation/enrolment", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ak_name"], STANDARD.encode(b"name"));
        assert_eq!(body["ek_public"], STANDARD.encode(b"ek"));
        assert!(body["ek_certificate"].is_null());
        assert_eq!(body["ek_template"], "RsaL1");
    }

    #[tokio::test]
    async fn a_credential_goes_in_decoded_and_its_secret_comes_back_encoded() {
        let app = router(state(Some(
            Arc::new(FakeTpm::ready()) as Arc<dyn TpmEvidenceSource>
        )));
        let (status, body) = call(
            app.clone(),
            "POST",
            "/api/v1/attestation/activate-credential",
            Some(serde_json::json!({
                "credential_blob": STANDARD.encode(b"blob-"),
                "encrypted_secret": STANDARD.encode(b"secret"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let secret = STANDARD.decode(body["secret"].as_str().unwrap()).unwrap();
        assert_eq!(secret, b"blob-secret");

        let (status, body) = call(
            app,
            "POST",
            "/api/v1/attestation/activate-credential",
            Some(serde_json::json!({
                "credential_blob": "not base64!",
                "encrypted_secret": STANDARD.encode(b"secret"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "API-052");
    }

    #[test]
    fn the_guard_reads_the_way_the_dashboard_parses_it() {
        assert_eq!(
            serde_json::to_value(LoadGuardBody::Attached).unwrap(),
            serde_json::json!("Attached")
        );
        assert_eq!(
            serde_json::to_value(LoadGuardBody::Absent { reason: "r".into() }).unwrap(),
            serde_json::json!({"Absent": {"reason": "r"}})
        );
    }
}
