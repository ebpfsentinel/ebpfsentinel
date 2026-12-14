//! A write to a section the configuration file also carries, kept in the
//! configuration overlay so the next reload and the next restart keep it.
//!
//! A handler checks [`refuse_if_file_only`] before it changes anything, makes
//! the change in the running agent, then records it with [`keep_put`] or
//! [`keep_remove`] and answers through [`said`], which states the lifetime
//! the write really got: `stored` when the overlay kept it, `until-reload`
//! when there is no store to keep it in or the store refused it.

use axum::Extension;
use axum::http::{HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use domain::auth::entity::JwtClaims;
use domain::overlay::OverlaySection;
use infrastructure::config::ApiWrites;
use serde::Serialize;

use super::error::ApiError;
use super::middleware::auth::subject;
use super::state::AppState;
use super::write_lifetime::{HEADER, Lifetime};

/// The code a write refused by `agent.api_writes: refuse` answers with.
pub const REFUSED_CODE: &str = "API_WRITES_REFUSED";

/// Refuse the write when the configuration file is the one source of truth.
///
/// # Errors
///
/// `409 API_WRITES_REFUSED`, naming the setting and the file.
pub async fn refuse_if_file_only(
    state: &AppState,
    section: OverlaySection,
) -> Result<(), ApiError> {
    if state.config.read().await.agent.api_writes == ApiWrites::Refuse {
        return Err(ApiError::Conflict {
            code: REFUSED_CODE,
            message: format!(
                "agent.api_writes is refuse: the configuration file is the source of truth for \
                 {section}; change the file and reload"
            ),
        });
    }
    Ok(())
}

/// Record that `entry`, in the shape the file gives it, is now entry `id` of
/// `section`, written by the caller `claims` names: its subject is the
/// author, its tenant the tenant the entry belongs to.
pub fn keep_put<T: Serialize>(
    section: OverlaySection,
    id: &str,
    entry: &T,
    claims: Option<&Extension<JwtClaims>>,
) -> Lifetime {
    keep_put_as(section, id, entry, subject(claims), tenant(claims))
}

/// Record that entry `id` of `section` is removed by the caller `claims`
/// names.
pub fn keep_remove(
    section: OverlaySection,
    id: &str,
    claims: Option<&Extension<JwtClaims>>,
) -> Lifetime {
    keep_remove_as(section, id, subject(claims), tenant(claims))
}

/// [`keep_put`] for a writer that is no HTTP caller, such as a policy
/// another node distributed: the author and the tenant are given as they are.
pub fn keep_put_as<T: Serialize>(
    section: OverlaySection,
    id: &str,
    entry: &T,
    author: Option<&str>,
    tenant: Option<&str>,
) -> Lifetime {
    lifetime(
        section,
        id,
        crate::config_overlay::record_put(
            section,
            id,
            entry,
            author.map(str::to_string),
            tenant.map(str::to_string),
        ),
    )
}

/// [`keep_remove`] for a writer that is no HTTP caller.
pub fn keep_remove_as(
    section: OverlaySection,
    id: &str,
    author: Option<&str>,
    tenant: Option<&str>,
) -> Lifetime {
    lifetime(
        section,
        id,
        crate::config_overlay::record_remove(
            section,
            id,
            author.map(str::to_string),
            tenant.map(str::to_string),
        ),
    )
}

/// The tenant the caller's credential names, if any.
fn tenant(claims: Option<&Extension<JwtClaims>>) -> Option<&str> {
    claims.and_then(|Extension(claims)| claims.tenant())
}

fn lifetime(section: OverlaySection, id: &str, kept: Result<bool, String>) -> Lifetime {
    match kept {
        Ok(true) => Lifetime::Stored,
        Ok(false) => Lifetime::UntilReload,
        Err(e) => {
            tracing::warn!(
                section = %section,
                id,
                error = %e,
                "write applied but not kept: the next reload puts back what the file says"
            );
            Lifetime::UntilReload
        }
    }
}

/// `response`, carrying the lifetime the write got.
pub fn said(lifetime: Lifetime, response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response.headers_mut().insert(
        HeaderName::from_static(HEADER),
        HeaderValue::from_static(lifetime.as_str()),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_that_refused_leaves_the_write_until_the_reload() {
        assert_eq!(
            lifetime(OverlaySection::QosPipes, "p", Err("full".to_string())),
            Lifetime::UntilReload
        );
        assert_eq!(
            lifetime(OverlaySection::QosPipes, "p", Ok(false)),
            Lifetime::UntilReload
        );
        assert_eq!(
            lifetime(OverlaySection::QosPipes, "p", Ok(true)),
            Lifetime::Stored
        );
    }

    #[test]
    fn the_answer_carries_the_lifetime() {
        let response = said(Lifetime::Stored, axum::http::StatusCode::CREATED);
        assert_eq!(response.headers()[HEADER], "stored");
    }
}
