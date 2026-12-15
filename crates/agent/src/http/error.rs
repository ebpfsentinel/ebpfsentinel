use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use domain::auth::error::AuthError;
use domain::common::error::DomainError;
use domain::error_code::{self, ErrorCode};
use serde::Serialize;
use utoipa::ToSchema;

/// An RFC 9457 problem: every error response of the API, served as
/// `application/problem+json`.
#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    /// The page that explains the code and its fix.
    #[serde(rename = "type")]
    kind: String,
    /// The catalogue title of the code: one fixed line, never the variable
    /// text.
    title: &'static str,
    /// The HTTP status of the response.
    status: u16,
    /// What was refused this time, in a sentence.
    detail: String,
    /// The stable error code, such as `API-013`.
    #[schema(value_type = String)]
    code: &'static str,
    /// Each thing a checked document is refused for, when the refusal is a
    /// check that found more than one place to point at.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<ConfigIssue>,
}

/// The media type of every error response.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// One reason a configuration document is refused, placed in the document
/// where that can be known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ConfigIssue {
    /// The page that explains the reason and its fix.
    #[serde(rename = "type")]
    pub doc: String,
    /// The error code of the reason, such as `CFG-004`.
    #[schema(value_type = String)]
    pub code: &'static str,
    /// Human-readable description of the reason.
    pub message: String,
    /// The key the reason is about, dotted from the document root, with a
    /// list index in brackets (e.g. `firewall.rules[2].action`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// 1-based line of the submitted text the reason points at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-based column of the submitted text the reason points at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
}

impl ConfigIssue {
    /// A reason that points nowhere in particular.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str(),
            doc: code.doc_url(),
            message: message.into(),
            path: None,
            line: None,
            column: None,
        }
    }
}

/// Standard API error type.
///
/// Every variant renders one RFC 9457 problem whose `code` is a catalogue
/// code and whose `type` is the page explaining it.
///
/// `InsufficientStorage` is a valid request the kernel had no room for, such
/// as a host route in a full LPM trie.
///
/// `Unprocessable` is a well-formed request whose document a check refused;
/// its body adds `errors`, one [`ConfigIssue`] per reason.
#[derive(Debug)]
pub enum ApiError {
    NotFound {
        code: ErrorCode,
        message: String,
    },
    BadRequest {
        code: ErrorCode,
        message: String,
    },
    Unauthorized {
        message: String,
    },
    Forbidden {
        code: ErrorCode,
        message: String,
    },
    Conflict {
        code: ErrorCode,
        message: String,
    },
    Internal {
        message: String,
    },
    ServiceUnavailable {
        message: String,
    },
    InsufficientStorage {
        code: ErrorCode,
        message: String,
    },
    Unprocessable {
        code: ErrorCode,
        message: String,
        errors: Vec<ConfigIssue>,
    },
}

/// The problem response for `code` at `status`, outside [`ApiError`]: a
/// middleware refusing before any handler runs.
pub fn problem(
    status: StatusCode,
    code: ErrorCode,
    detail: impl Into<String>,
    errors: Vec<ConfigIssue>,
) -> Response {
    let body = ErrorBody {
        kind: code.doc_url(),
        title: code.entry().map_or(code.as_str(), |e| e.title),
        status: status.as_u16(),
        detail: detail.into(),
        code: code.as_str(),
        errors,
    };
    (
        status,
        [(axum::http::header::CONTENT_TYPE, PROBLEM_JSON)],
        Json(body),
    )
        .into_response()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message, errors) = match self {
            Self::NotFound { code, message } => (StatusCode::NOT_FOUND, code, message, Vec::new()),
            Self::BadRequest { code, message } => {
                (StatusCode::BAD_REQUEST, code, message, Vec::new())
            }
            Self::Unauthorized { message } => (
                StatusCode::UNAUTHORIZED,
                error_code::AUTHENTICATION_REQUIRED,
                message,
                Vec::new(),
            ),
            Self::Forbidden { code, message } => (StatusCode::FORBIDDEN, code, message, Vec::new()),
            Self::Conflict { code, message } => (StatusCode::CONFLICT, code, message, Vec::new()),
            Self::Internal { message } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                error_code::INTERNAL_ERROR,
                message,
                Vec::new(),
            ),
            Self::ServiceUnavailable { message } => (
                StatusCode::SERVICE_UNAVAILABLE,
                error_code::SERVICE_UNAVAILABLE,
                message,
                Vec::new(),
            ),
            Self::InsufficientStorage { code, message } => {
                (StatusCode::INSUFFICIENT_STORAGE, code, message, Vec::new())
            }
            Self::Unprocessable {
                code,
                message,
                errors,
            } => (StatusCode::UNPROCESSABLE_ENTITY, code, message, errors),
        };
        problem(status, code, message, errors)
    }
}

/// The longest bare error body kept as a problem's detail.
const BARE_DETAIL_MAX: usize = 1024;

/// Turns an error response nothing here wrote, such as the framework's
/// refusal of a body it could not parse, an unmatched path or a rate
/// limiter's 429, into a problem. A response that already carries JSON is
/// left as it is: a handler's own body is the handler's answer.
pub async fn problem_for_bare_errors(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let response = next.run(req).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let carries_json = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("json"));
    if carries_json {
        return response;
    }
    let code = code_for_status(status);
    let (parts, body) = response.into_parts();
    let text = axum::body::to_bytes(body, BARE_DETAIL_MAX)
        .await
        .map_or_else(
            |_| String::new(),
            |b| String::from_utf8_lossy(&b).trim().to_string(),
        );
    let detail = if status.is_server_error() || text.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("request refused")
            .to_lowercase()
    } else {
        text
    };
    let mut rewritten = problem(status, code, detail, Vec::new());
    for name in [
        axum::http::header::RETRY_AFTER,
        axum::http::header::ALLOW,
        axum::http::header::WWW_AUTHENTICATE,
    ] {
        if let Some(value) = parts.headers.get(&name) {
            rewritten.headers_mut().insert(name, value.clone());
        }
    }
    rewritten
}

/// The code a refusal is given from its status alone, when nothing more
/// precise names it: a bare framework response, or a refusal written by a
/// binary built on these crates.
#[must_use]
pub fn code_for_status(status: StatusCode) -> ErrorCode {
    match status {
        StatusCode::UNAUTHORIZED => error_code::AUTHENTICATION_REQUIRED,
        StatusCode::FORBIDDEN => error_code::PERMISSION_DENIED,
        StatusCode::NOT_FOUND => error_code::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS => error_code::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE => error_code::SERVICE_UNAVAILABLE,
        StatusCode::CONFLICT => error_code::CONFLICT,
        StatusCode::UNPROCESSABLE_ENTITY => error_code::UNPROCESSABLE,
        s if s.is_server_error() => error_code::INTERNAL_ERROR,
        _ => error_code::INVALID_REQUEST,
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Forbidden(ref msg) => Self::Forbidden {
                code: domain::error_code::NAMESPACE_FORBIDDEN,
                message: msg.clone(),
            },
            _ => Self::Unauthorized {
                message: err.to_string(),
            },
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(err: DomainError) -> Self {
        match &err {
            DomainError::RuleNotFound(_) => Self::NotFound {
                code: domain::error_code::RULE_NOT_FOUND,
                message: err.to_string(),
            },
            DomainError::DuplicateRule(_) => Self::Conflict {
                code: domain::error_code::DUPLICATE_RULE,
                message: err.to_string(),
            },
            DomainError::InvalidRule(_) | DomainError::InvalidConfig(_) => Self::BadRequest {
                code: domain::error_code::VALIDATION_ERROR,
                message: err.to_string(),
            },
            DomainError::EngineError(_) => {
                // Engine internals must not leak to API clients in a 500 body;
                // log the detail server-side, under the code the client sees.
                tracing::error!(
                    detail = %err,
                    error.code = error_code::INTERNAL_ERROR.as_str(),
                    error.doc = %error_code::INTERNAL_ERROR.doc_url(),
                    "internal engine error serving API request"
                );
                Self::Internal {
                    message: "internal server error".to_string(),
                }
            }
            DomainError::PermissionDenied(_) => Self::Forbidden {
                code: domain::error_code::PERMISSION_DENIED,
                message: err.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn response_body(resp: Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn not_found_produces_correct_json() {
        let err = ApiError::NotFound {
            code: domain::error_code::RULE_NOT_FOUND,
            message: "Rule fw-999 not found".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        assert_eq!(
            resp.headers()[axum::http::header::CONTENT_TYPE],
            PROBLEM_JSON
        );
        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-013");
        assert_eq!(body["type"], "https://docs.ebpfsentinel.io/errors/API-013");
        assert_eq!(body["title"], "Rule not found");
        assert_eq!(body["status"], 404);
        assert_eq!(body["detail"], "Rule fw-999 not found");
        assert!(body.get("instance").is_none() && body.get("error").is_none());
    }

    #[tokio::test]
    async fn bad_request_produces_correct_json() {
        let err = ApiError::BadRequest {
            code: domain::error_code::INVALID_RULE,
            message: "priority must be > 0".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-015");
    }

    #[tokio::test]
    async fn internal_error_produces_correct_json() {
        let err = ApiError::Internal {
            message: "unexpected failure".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-007");
    }

    #[tokio::test]
    async fn conflict_produces_correct_json() {
        let err = ApiError::Conflict {
            code: domain::error_code::DUPLICATE_RULE,
            message: "rule fw-001 already exists".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-014");
    }

    #[tokio::test]
    async fn domain_engine_error_does_not_leak_detail() {
        let err = ApiError::from(DomainError::EngineError(
            "bpf map IDS_PATTERNS write failed: ENOSPC".to_string(),
        ));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-007");
        // The internal detail must not reach the client.
        assert_eq!(body["detail"], "internal server error");
        let msg = body["detail"].as_str().unwrap();
        assert!(!msg.contains("IDS_PATTERNS") && !msg.contains("ENOSPC"));
    }

    #[tokio::test]
    async fn domain_rule_not_found_maps_to_404() {
        let err = ApiError::from(DomainError::RuleNotFound("fw-999".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-013");
    }

    #[tokio::test]
    async fn domain_duplicate_maps_to_409() {
        let err = ApiError::from(DomainError::DuplicateRule("fw-001".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-014");
    }

    #[tokio::test]
    async fn domain_invalid_rule_maps_to_400() {
        let err = ApiError::from(DomainError::InvalidRule("bad priority".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-010");
    }

    #[tokio::test]
    async fn unauthorized_produces_correct_json() {
        let err = ApiError::Unauthorized {
            message: "token expired".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-001");
        assert_eq!(body["detail"], "token expired");
    }

    #[tokio::test]
    async fn auth_error_maps_to_401() {
        let err = ApiError::from(AuthError::TokenExpired);
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-001");
    }

    #[tokio::test]
    async fn forbidden_produces_correct_json() {
        let err = ApiError::Forbidden {
            code: domain::error_code::NAMESPACE_FORBIDDEN,
            message: "access denied: namespace 'prod'".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-003");
        assert_eq!(body["detail"], "access denied: namespace 'prod'");
    }

    #[tokio::test]
    async fn auth_forbidden_maps_to_403() {
        let err = ApiError::from(AuthError::Forbidden("namespace denied".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-003");
    }

    #[tokio::test]
    async fn service_unavailable_produces_correct_json() {
        let err = ApiError::ServiceUnavailable {
            message: "eBPF not loaded".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-008");
    }

    #[tokio::test]
    async fn an_unprocessable_document_lists_each_reason_where_it_was_found() {
        let err = ApiError::Unprocessable {
            code: domain::error_code::INVALID_CONFIG,
            message: "the configuration is refused".to_string(),
            errors: vec![ConfigIssue {
                path: Some("firewall.rules[0].action".to_string()),
                line: Some(4),
                column: Some(15),
                ..ConfigIssue::new(
                    domain::error_code::CFG_VALUE_REFUSED,
                    "unknown variant `maybe`",
                )
            }],
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-059");
        let issue = &body["errors"][0];
        assert_eq!(issue["code"], "CFG-006");
        assert_eq!(issue["type"], "https://docs.ebpfsentinel.io/errors/CFG-006");
        assert_eq!(issue["path"], "firewall.rules[0].action");
        assert_eq!(issue["line"], 4);
        assert_eq!(issue["column"], 15);
    }

    #[tokio::test]
    async fn an_error_with_no_reasons_to_list_carries_no_errors_key() {
        let resp = ApiError::BadRequest {
            code: domain::error_code::CFG_SECTION_UNKNOWN,
            message: "malformed section name".to_string(),
        }
        .into_response();
        let body = response_body(resp).await;
        assert!(body.get("errors").is_none(), "{body}");

        let resp = ApiError::Unprocessable {
            code: domain::error_code::INVALID_CONFIG,
            message: "refused".to_string(),
            errors: vec![ConfigIssue::new(
                domain::error_code::CFG_VALUE_REFUSED,
                "refused",
            )],
        }
        .into_response();
        let body = response_body(resp).await;
        let issue = &body["errors"][0];
        assert!(
            issue.get("path").is_none() && issue.get("line").is_none(),
            "a place that is not known is left out rather than null: {issue}"
        );
    }

    #[tokio::test]
    async fn a_bare_framework_refusal_becomes_a_problem() {
        use axum::Router;
        use axum::routing::post;
        use tower::ServiceExt;

        async fn takes_json(Json(_): Json<serde_json::Value>) -> &'static str {
            "ok"
        }
        let app = Router::new()
            .route("/x", post(takes_json))
            .layer(axum::middleware::from_fn(problem_for_bare_errors));

        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::post("/x")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()[axum::http::header::CONTENT_TYPE],
            PROBLEM_JSON
        );
        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-011");
        assert!(!body["detail"].as_str().unwrap().is_empty());

        let resp = app
            .oneshot(
                axum::http::Request::get("/nowhere")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = response_body(resp).await;
        assert_eq!(body["code"], "API-012");
        assert_eq!(body["status"], 404);
    }

    #[test]
    fn every_api_code_carries_the_status_it_answers() {
        for entry in domain::error_code::CATALOGUE {
            if entry.area == "api" {
                let status = entry.status.expect("an API entry has a status");
                assert!(
                    StatusCode::from_u16(status)
                        .is_ok_and(|s| s.is_client_error() || s.is_server_error()),
                    "{} answers {status}",
                    entry.code
                );
            }
        }
    }
}
