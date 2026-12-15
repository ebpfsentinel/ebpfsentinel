//! `GET` and `DELETE /api/v1/config/overlay`: what the control API wrote over
//! the configuration file, and how to take it back.
//!
//! Every write the API makes to a section the overlay covers is kept in the
//! agent's store and laid over the file at each reload and each start (see
//! [`crate::config_overlay`]). These routes list those entries and drop them:
//! one entry, a whole section, or everything. A drop is followed by a reload,
//! so the agent runs what the file says for what was dropped before the
//! answer comes back; a reload that refuses the result puts the dropped
//! entries back and says why.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::response::Response;
use domain::overlay::{OverlayChange, OverlayEntry, OverlaySection};
use ports::secondary::config_overlay_store::ConfigOverlayStore;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::{ApiError, ErrorBody};
use super::ops_handler::trigger_and_confirm_reload;
use super::overlay_write::said;
use super::state::AppState;
use super::write_lifetime::Lifetime;

/// One entry of the overlay.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverlayEntryResponse {
    /// The section, by its dotted path in the configuration file
    /// (e.g. `ratelimit.rules`).
    pub section: String,
    /// The entry's id within the section.
    pub id: String,
    /// `put` when the API wrote the entry, `remove` when it removed it.
    pub change: String,
    /// The entry as the configuration file would carry it, for a `put`: an
    /// object for a rule, a string for a value list such as
    /// `dns.blocklist.domains`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<serde_json::Value>,
    /// When the write was made, in nanoseconds since the Unix epoch.
    pub written_at_ns: u64,
    /// Who made the write, as the API knew the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// The tenant the write was made for, where the caller had one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl From<&OverlayEntry> for OverlayEntryResponse {
    fn from(e: &OverlayEntry) -> Self {
        let (change, entry) = match &e.change {
            OverlayChange::Put { entry } => ("put", serde_json::from_str(entry).ok()),
            OverlayChange::Remove => ("remove", None),
        };
        Self {
            section: e.section.key().to_string(),
            id: e.id.clone(),
            change: change.to_string(),
            entry,
            written_at_ns: e.written_at_ns,
            author: e.author.clone(),
            tenant: e.tenant.clone(),
        }
    }
}

/// What the overlay holds.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverlayListResponse {
    /// `overlay` when API writes are kept, `refuse` when the file is the one
    /// source of truth and the API refuses the writes the overlay would keep.
    pub api_writes: String,
    /// Whether the agent has a store to keep the writes in. Without one, a
    /// write lasts until the next reload.
    pub stored: bool,
    /// The entries, oldest write first.
    pub entries: Vec<OverlayEntryResponse>,
}

/// Which entries to list.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct OverlayListQuery {
    /// Only this section, by its dotted path (e.g. `ratelimit.rules`).
    pub section: Option<String>,
    /// Only the writes made for this tenant.
    pub tenant: Option<String>,
}

/// Which entries to drop: one entry (`section` and `id`), a section
/// (`section`), or every entry (`all=true`).
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct OverlayDropQuery {
    /// The section, by its dotted path (e.g. `ratelimit.rules`).
    pub section: Option<String>,
    /// The entry's id within the section.
    pub id: Option<String>,
    /// Drop every entry of every section.
    #[serde(default)]
    pub all: bool,
}

/// What a drop took back.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverlayDropResponse {
    /// The entries dropped; the agent now runs what the file says for them.
    pub dropped: Vec<OverlayEntryResponse>,
    /// The reload that followed: `ok`, or `pending` when it had not finished
    /// within the bound the route waits.
    pub reload: String,
}

/// `GET /api/v1/config/overlay` - what the API wrote over the file.
#[utoipa::path(
    get, path = "/api/v1/config/overlay",
    tag = "Operations",
    params(OverlayListQuery),
    responses(
        (status = 200, description = "The entries the overlay lays over the configuration file, oldest write first", body = OverlayListResponse),
        (status = 400, description = "Unknown section", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn list_config_overlay(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OverlayListQuery>,
) -> Result<Json<OverlayListResponse>, ApiError> {
    let section = query.section.as_deref().map(section_named).transpose()?;
    let api_writes = state.config.read().await.agent.api_writes.as_str();
    let store = crate::config_overlay::installed();
    let entries = match &store {
        Some(store) => store.load_all().map_err(unreadable)?,
        None => Vec::new(),
    };
    Ok(Json(OverlayListResponse {
        api_writes: api_writes.to_string(),
        stored: store.is_some(),
        entries: entries
            .iter()
            .filter(|e| section.is_none_or(|s| e.section == s))
            .filter(|e| {
                query
                    .tenant
                    .as_deref()
                    .is_none_or(|t| e.tenant.as_deref() == Some(t))
            })
            .map(OverlayEntryResponse::from)
            .collect(),
    }))
}

/// `DELETE /api/v1/config/overlay` - drop entries and reload.
#[utoipa::path(
    delete, path = "/api/v1/config/overlay",
    tag = "Operations",
    params(OverlayDropQuery),
    responses(
        (status = 200, description = "Entries dropped and the configuration reloaded: the agent runs what the file says for them", body = OverlayDropResponse),
        (status = 400, description = "Neither an entry, a section nor `all=true` named (`OVERLAY_TARGET_REQUIRED`), an unknown section (`UNKNOWN_SECTION`), or the reload refused the result (`RELOAD_REFUSED`) and the entries were put back", body = ErrorBody),
        (status = 404, description = "No such entry", body = ErrorBody),
        (status = 503, description = "The agent has no overlay store", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn drop_config_overlay(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OverlayDropQuery>,
) -> Result<Response, ApiError> {
    let target = Target::from_query(&query)?;
    let store = crate::config_overlay::installed().ok_or_else(|| ApiError::ServiceUnavailable {
        message: "the agent has no configuration overlay store".to_string(),
    })?;

    let held = store.load_all().map_err(unreadable)?;
    let dropped: Vec<OverlayEntry> = held.into_iter().filter(|e| target.covers(e)).collect();
    if dropped.is_empty()
        && let Target::Entry(section, id) = &target
    {
        return Err(ApiError::NotFound {
            code: domain::error_code::OVERLAY_ENTRY_NOT_FOUND,
            message: format!("the overlay holds no entry {id} in {section}"),
        });
    }

    forget(store.as_ref(), &target).map_err(unreadable)?;
    crate::config_overlay::refresh(store.as_ref());

    let reload = match trigger_and_confirm_reload(&state).await {
        Ok(reload) => reload,
        Err(e) => {
            put_back(store.as_ref(), &dropped);
            return Err(e);
        }
    };
    reconcile_dns_blocklist(&state, &dropped).await;

    tracing::info!(
        dropped = dropped.len(),
        "configuration overlay entries dropped; the file says again what they changed"
    );
    Ok(said(
        Lifetime::Stored,
        Json(OverlayDropResponse {
            dropped: dropped.iter().map(OverlayEntryResponse::from).collect(),
            reload: reload.status,
        }),
    ))
}

/// What a drop names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Entry(OverlaySection, String),
    Section(OverlaySection),
    All,
}

impl Target {
    fn from_query(query: &OverlayDropQuery) -> Result<Self, ApiError> {
        let section = query.section.as_deref().map(section_named).transpose()?;
        match (query.all, section, query.id.as_deref()) {
            (true, None, None) => Ok(Self::All),
            (false, Some(section), Some(id)) if !id.is_empty() => {
                Ok(Self::Entry(section, id.to_string()))
            }
            (false, Some(section), None) => Ok(Self::Section(section)),
            _ => Err(ApiError::BadRequest {
                code: domain::error_code::OVERLAY_TARGET_REQUIRED,
                message: "name one entry (section and id), one section, or all=true".to_string(),
            }),
        }
    }

    fn covers(&self, entry: &OverlayEntry) -> bool {
        match self {
            Self::Entry(section, id) => entry.section == *section && entry.id == *id,
            Self::Section(section) => entry.section == *section,
            Self::All => true,
        }
    }
}

fn forget(
    store: &dyn ConfigOverlayStore,
    target: &Target,
) -> Result<(), domain::common::error::DomainError> {
    match target {
        Target::Entry(section, id) => store.remove(*section, id).map(|_| ()),
        Target::Section(section) => store.clear_section(*section).map(|_| ()),
        Target::All => store.clear_all().map(|_| ()),
    }
}

/// Put back what a refused drop took out, so the store still says what the
/// agent runs.
fn put_back(store: &dyn ConfigOverlayStore, dropped: &[OverlayEntry]) {
    for entry in dropped {
        if let Err(e) = store.put(entry) {
            tracing::error!(
                section = %entry.section,
                id = %entry.id,
                error = %e,
                "configuration overlay entry could not be put back after a refused reload"
            );
        }
    }
    crate::config_overlay::refresh(store);
}

/// The DNS blocklist is not rebuilt by a reload: set the patterns the dropped
/// entries touched to what the composed configuration now says.
async fn reconcile_dns_blocklist(state: &AppState, dropped: &[OverlayEntry]) {
    let Some(blocklist) = state.dns_blocklist_service.as_ref() else {
        return;
    };
    let config = state.config.read().await;
    let listed = &config.dns.blocklist.domains;
    for entry in dropped
        .iter()
        .filter(|e| e.section == OverlaySection::DnsBlocklist)
    {
        let outcome = if listed.contains(&entry.id) {
            blocklist.add_pattern(&entry.id)
        } else {
            blocklist.remove_pattern(&entry.id)
        };
        if let Err(e) = outcome {
            tracing::debug!(domain = %entry.id, error = %e, "blocklist already as the file says");
        }
    }
}

fn section_named(key: &str) -> Result<OverlaySection, ApiError> {
    OverlaySection::from_key(key).ok_or_else(|| ApiError::BadRequest {
        code: domain::error_code::CFG_SECTION_UNKNOWN,
        message: format!(
            "{key} is not a section the overlay covers; one of {}",
            OverlaySection::ALL
                .iter()
                .map(|s| s.key())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    })
}

#[allow(clippy::needless_pass_by_value)] // map_err hands the error by value
fn unreadable(e: domain::common::error::DomainError) -> ApiError {
    ApiError::Internal {
        message: format!("configuration overlay store: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(section: Option<&str>, id: Option<&str>, all: bool) -> OverlayDropQuery {
        OverlayDropQuery {
            section: section.map(str::to_string),
            id: id.map(str::to_string),
            all,
        }
    }

    fn entry(section: OverlaySection, id: &str) -> OverlayEntry {
        OverlayEntry {
            section,
            id: id.to_string(),
            change: OverlayChange::Put {
                entry: format!(r#"{{"id":"{id}"}}"#),
            },
            written_at_ns: 1,
            author: Some("ops".to_string()),
            tenant: None,
        }
    }

    #[test]
    fn a_drop_names_an_entry_a_section_or_everything() {
        assert_eq!(
            Target::from_query(&query(Some("ratelimit.rules"), Some("r1"), false)).unwrap(),
            Target::Entry(OverlaySection::RateLimitRules, "r1".to_string())
        );
        assert_eq!(
            Target::from_query(&query(Some("qos.pipes"), None, false)).unwrap(),
            Target::Section(OverlaySection::QosPipes)
        );
        assert_eq!(
            Target::from_query(&query(None, None, true)).unwrap(),
            Target::All
        );
    }

    #[test]
    fn a_drop_naming_nothing_or_too_much_is_refused() {
        for q in [
            query(None, None, false),
            query(None, Some("r1"), false),
            query(Some("ratelimit.rules"), None, true),
            query(Some("ratelimit.rules"), Some(""), false),
        ] {
            assert!(matches!(
                Target::from_query(&q),
                Err(ApiError::BadRequest {
                    code: domain::error_code::OVERLAY_TARGET_REQUIRED,
                    ..
                })
            ));
        }
    }

    #[test]
    fn an_unknown_section_is_refused_with_the_known_ones() {
        let Err(ApiError::BadRequest { code, message }) = section_named("firewall.rules") else {
            panic!("firewall.rules is not an overlay section");
        };
        assert_eq!(code, domain::error_code::CFG_SECTION_UNKNOWN);
        assert!(message.contains("ratelimit.rules"));
    }

    #[test]
    fn a_target_covers_only_what_it_names() {
        let rl = entry(OverlaySection::RateLimitRules, "r1");
        let other = entry(OverlaySection::RateLimitRules, "r2");
        let pipe = entry(OverlaySection::QosPipes, "r1");
        let one = Target::Entry(OverlaySection::RateLimitRules, "r1".to_string());
        assert!(one.covers(&rl) && !one.covers(&other) && !one.covers(&pipe));
        let section = Target::Section(OverlaySection::RateLimitRules);
        assert!(section.covers(&rl) && section.covers(&other) && !section.covers(&pipe));
        assert!(Target::All.covers(&pipe));
    }

    #[test]
    fn an_entry_is_listed_in_the_file_shape() {
        let listed = OverlayEntryResponse::from(&entry(OverlaySection::RateLimitRules, "r1"));
        assert_eq!(listed.section, "ratelimit.rules");
        assert_eq!(listed.change, "put");
        assert_eq!(listed.entry, Some(serde_json::json!({"id": "r1"})));
        let removed = OverlayEntryResponse::from(&OverlayEntry {
            change: OverlayChange::Remove,
            ..entry(OverlaySection::Zones, "dmz")
        });
        assert_eq!(removed.change, "remove");
        assert!(removed.entry.is_none());
    }
}
