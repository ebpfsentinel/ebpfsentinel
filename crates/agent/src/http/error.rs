use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use domain::auth::error::AuthError;
use domain::common::error::DomainError;
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
pub(crate) struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ErrorDetail {
    /// Machine-readable error code (e.g. `RULE_NOT_FOUND`).
    #[schema(value_type = String)]
    code: &'static str,
    /// Human-readable description of the error.
    message: String,
    /// Each thing a checked document is refused for, when the refusal is a
    /// check that found more than one place to point at.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<ConfigIssue>,
}

/// One reason a configuration document is refused, placed in the document
/// where that can be known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ConfigIssue {
    /// Machine-readable reason (e.g. `INVALID_YAML`, `INVALID_CONFIG`).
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
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: None,
            line: None,
            column: None,
        }
    }
}

/// Standard API error type.
///
/// All variants produce a JSON response matching:
/// `{"error":{"code":"SCREAMING_SNAKE","message":"human-readable"}}`.
///
/// `InsufficientStorage` is a valid request the kernel had no room for, such
/// as a host route in a full LPM trie.
///
/// `Unprocessable` is a well-formed request whose document a check refused;
/// its body adds `errors`, one [`ConfigIssue`] per reason.
#[derive(Debug)]
pub enum ApiError {
    NotFound {
        code: &'static str,
        message: String,
    },
    BadRequest {
        code: &'static str,
        message: String,
    },
    Unauthorized {
        message: String,
    },
    Forbidden {
        code: &'static str,
        message: String,
    },
    Conflict {
        code: &'static str,
        message: String,
    },
    Internal {
        message: String,
    },
    ServiceUnavailable {
        message: String,
    },
    InsufficientStorage {
        code: &'static str,
        message: String,
    },
    Unprocessable {
        code: &'static str,
        message: String,
        errors: Vec<ConfigIssue>,
    },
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
                "AUTHENTICATION_REQUIRED",
                message,
                Vec::new(),
            ),
            Self::Forbidden { code, message } => (StatusCode::FORBIDDEN, code, message, Vec::new()),
            Self::Conflict { code, message } => (StatusCode::CONFLICT, code, message, Vec::new()),
            Self::Internal { message } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                message,
                Vec::new(),
            ),
            Self::ServiceUnavailable { message } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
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

        (
            status,
            Json(ErrorBody {
                error: ErrorDetail {
                    code,
                    message,
                    errors,
                },
            }),
        )
            .into_response()
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Forbidden(ref msg) => Self::Forbidden {
                code: "NAMESPACE_FORBIDDEN",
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
                code: "RULE_NOT_FOUND",
                message: err.to_string(),
            },
            DomainError::DuplicateRule(_) => Self::Conflict {
                code: "DUPLICATE_RULE",
                message: err.to_string(),
            },
            DomainError::InvalidRule(_) | DomainError::InvalidConfig(_) => Self::BadRequest {
                code: "VALIDATION_ERROR",
                message: err.to_string(),
            },
            DomainError::EngineError(_) => {
                // Engine internals must not leak to API clients in a 500 body;
                // log the detail server-side and return a generic message.
                tracing::error!(detail = %err, "internal engine error serving API request");
                Self::Internal {
                    message: "internal server error".to_string(),
                }
            }
            DomainError::PermissionDenied(_) => Self::Forbidden {
                code: "PERMISSION_DENIED",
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
            code: "RULE_NOT_FOUND",
            message: "Rule fw-999 not found".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "RULE_NOT_FOUND");
        assert_eq!(body["error"]["message"], "Rule fw-999 not found");
    }

    #[tokio::test]
    async fn bad_request_produces_correct_json() {
        let err = ApiError::BadRequest {
            code: "INVALID_RULE",
            message: "priority must be > 0".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "INVALID_RULE");
    }

    #[tokio::test]
    async fn internal_error_produces_correct_json() {
        let err = ApiError::Internal {
            message: "unexpected failure".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "INTERNAL_ERROR");
    }

    #[tokio::test]
    async fn conflict_produces_correct_json() {
        let err = ApiError::Conflict {
            code: "DUPLICATE_RULE",
            message: "rule fw-001 already exists".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "DUPLICATE_RULE");
    }

    #[tokio::test]
    async fn domain_engine_error_does_not_leak_detail() {
        let err = ApiError::from(DomainError::EngineError(
            "bpf map IDS_PATTERNS write failed: ENOSPC".to_string(),
        ));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "INTERNAL_ERROR");
        // The internal detail must not reach the client.
        assert_eq!(body["error"]["message"], "internal server error");
        let msg = body["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("IDS_PATTERNS") && !msg.contains("ENOSPC"));
    }

    #[tokio::test]
    async fn domain_rule_not_found_maps_to_404() {
        let err = ApiError::from(DomainError::RuleNotFound("fw-999".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "RULE_NOT_FOUND");
    }

    #[tokio::test]
    async fn domain_duplicate_maps_to_409() {
        let err = ApiError::from(DomainError::DuplicateRule("fw-001".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "DUPLICATE_RULE");
    }

    #[tokio::test]
    async fn domain_invalid_rule_maps_to_400() {
        let err = ApiError::from(DomainError::InvalidRule("bad priority".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn unauthorized_produces_correct_json() {
        let err = ApiError::Unauthorized {
            message: "token expired".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "AUTHENTICATION_REQUIRED");
        assert_eq!(body["error"]["message"], "token expired");
    }

    #[tokio::test]
    async fn auth_error_maps_to_401() {
        let err = ApiError::from(AuthError::TokenExpired);
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "AUTHENTICATION_REQUIRED");
    }

    #[tokio::test]
    async fn forbidden_produces_correct_json() {
        let err = ApiError::Forbidden {
            code: "NAMESPACE_FORBIDDEN",
            message: "access denied: namespace 'prod'".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "NAMESPACE_FORBIDDEN");
        assert_eq!(body["error"]["message"], "access denied: namespace 'prod'");
    }

    #[tokio::test]
    async fn auth_forbidden_maps_to_403() {
        let err = ApiError::from(AuthError::Forbidden("namespace denied".to_string()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "NAMESPACE_FORBIDDEN");
    }

    #[tokio::test]
    async fn service_unavailable_produces_correct_json() {
        let err = ApiError::ServiceUnavailable {
            message: "eBPF not loaded".to_string(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "SERVICE_UNAVAILABLE");
    }

    #[tokio::test]
    async fn an_unprocessable_document_lists_each_reason_where_it_was_found() {
        let err = ApiError::Unprocessable {
            code: "INVALID_CONFIG",
            message: "the configuration is refused".to_string(),
            errors: vec![ConfigIssue {
                path: Some("firewall.rules[0].action".to_string()),
                line: Some(4),
                column: Some(15),
                ..ConfigIssue::new("INVALID_CONFIG", "unknown variant `maybe`")
            }],
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let body = response_body(resp).await;
        assert_eq!(body["error"]["code"], "INVALID_CONFIG");
        let issue = &body["error"]["errors"][0];
        assert_eq!(issue["code"], "INVALID_CONFIG");
        assert_eq!(issue["path"], "firewall.rules[0].action");
        assert_eq!(issue["line"], 4);
        assert_eq!(issue["column"], 15);
    }

    #[tokio::test]
    async fn an_error_with_no_reasons_to_list_carries_no_errors_key() {
        let resp = ApiError::BadRequest {
            code: "INVALID_SECTION",
            message: "malformed section name".to_string(),
        }
        .into_response();
        let body = response_body(resp).await;
        assert!(body["error"].get("errors").is_none(), "{body}");

        let resp = ApiError::Unprocessable {
            code: "INVALID_CONFIG",
            message: "refused".to_string(),
            errors: vec![ConfigIssue::new("INVALID_CONFIG", "refused")],
        }
        .into_response();
        let body = response_body(resp).await;
        let issue = &body["error"]["errors"][0];
        assert!(
            issue.get("path").is_none() && issue.get("line").is_none(),
            "a place that is not known is left out rather than null: {issue}"
        );
    }
}
