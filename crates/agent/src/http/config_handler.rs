//! Writing one section of the agent's own configuration file.
//!
//! The read half has always existed: `/api/v1/config` serves the running
//! configuration and `/api/v1/config/reload` re-reads the file. What was
//! missing is the middle - a way for an operator editing a section on a
//! screen to put it back, which meant every configuration screen in the
//! dashboard could copy a document and download it and do nothing with it.
//!
//! Three things make this safe to expose rather than merely possible:
//!
//! * It is off unless `agent.config_writes` is `allowed`, because an agent
//!   whose file is rendered by the Kubernetes operator has it rewritten at
//!   the next reconcile and a write accepted here would vanish silently.
//! * A masked value is never written back. The served configuration masks
//!   every secret as `***`, and a URL that may carry one as
//!   `scheme://host/***`, so a section round-tripped through a screen
//!   carries those strings where the secret was; writing them would replace
//!   the secret with asterisks. Wherever the submitted document holds a
//!   mask, the value already on disk is kept, and a list item is matched to
//!   the one on disk by its `id`, or its `name`, never by its position.
//! * The merged document is validated as a whole, by the checks start-up
//!   runs, before it replaces anything, and it lands by rename, so a
//!   rejected edit leaves the file exactly as it was and an accepted one is
//!   never half-written. Writes are taken one at a time, and the answer is
//!   the reload's own: a file the agent refuses to run is an error, and the
//!   settings that wait for a restart are named.
//!
//! Two routes stand beside the write. `POST .../validate` runs the same
//! merge and the same checks on the same section and stops short of the
//! file: nothing is staged, written or reloaded, and each reason a document
//! is refused for is answered with the key it is about and, where that key
//! is in the submitted text, its line and column. `GET .../schema` serves
//! the JSON Schema of a section, generated from the types the loader reads
//! it into, so an editor can check a key before anything is sent.
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::extract::{Path, State};
use infrastructure::config::{AgentConfig, ConfigError, ConfigWrites, url_host_only};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_norway::Value;
use utoipa::ToSchema;

use super::error::{ApiError, ConfigIssue, ErrorBody};
use super::ops_handler::{
    DocumentRefusal, ReloadResponse, load_and_validate, trigger_and_confirm_reload, validate_text,
};
use super::state::AppState;

/// What the served configuration writes where a secret is.
const MASK: &str = "***";

/// What the served configuration ends a URL with when it dropped the path,
/// query and credentials, which is where a URL carries a secret.
const URL_MASK_TAIL: &str = "/***";

/// One configuration write at a time, from the file read to the reload's
/// answer: two writes merged into the same file read would each drop the
/// other's section, and a reload answer would describe whichever file won.
static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Tells the staging files of one process apart.
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// One section of the configuration, as the editor holds it.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigSectionWrite {
    /// A YAML document rooted at the section's own key, exactly as the read
    /// route renders it, so the text an operator edited is the text that
    /// comes back.
    pub yaml: String,
}

/// The answer of a check that found nothing to refuse.
#[derive(Serialize, ToSchema)]
pub struct ConfigValidity {
    /// Always `true`: a refused section is answered with `422` instead.
    pub valid: bool,
}

/// The same rules the dashboard applies before a section name reaches a
/// lookup: a name is spliced into a path walk and echoed in errors.
fn valid_section(section: &str) -> bool {
    !section.is_empty()
        && section.len() <= 64
        && !section.starts_with('.')
        && !section.ends_with('.')
        && !section.contains("..")
        && section
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Walks a dotted section down a document.
fn at<'a>(document: &'a Value, section: &str) -> Option<&'a Value> {
    section
        .split('.')
        .try_fold(document, |value, key| value.get(key))
}

/// Replaces the value at a dotted section, creating the maps on the way.
fn put_at(document: &mut Value, section: &str, value: Value) -> Result<(), String> {
    let mut cursor = document;
    let keys: Vec<&str> = section.split('.').collect();
    let (last, parents) = keys.split_last().unwrap_or((&"", &[]));
    for key in parents {
        let Value::Mapping(map) = cursor else {
            return Err(format!("`{key}` is not a mapping"));
        };
        cursor = map
            .entry(Value::String((*key).to_string()))
            .or_insert_with(|| Value::Mapping(serde_norway::Mapping::new()));
    }
    match cursor {
        Value::Mapping(map) => {
            map.insert(Value::String((*last).to_string()), value);
            Ok(())
        }
        _ => Err(format!("`{last}` is not a mapping")),
    }
}

/// The submitted section, with every masked value taken from what is on
/// disk instead.
///
/// The mask is a string the served document carries in place of a secret,
/// so the rule is only ever about strings: anywhere the incoming value is
/// exactly `***`, the file wins, and anywhere it is a URL ending in `/***`,
/// the file's URL wins when its scheme and host are the ones shown.
///
/// A list item is paired with the item on disk that carries the same `id`,
/// or the same `name` when it has no `id`: an editor that reorders, inserts
/// or deletes items moves positions, and pairing by position would hand one
/// item's secret to another. An item with neither key, or whose key is not
/// unique on disk, has nothing behind it.
///
/// A mask with nothing behind it is refused rather than resolved to
/// something - writing `***` as a password and quietly dropping the field
/// are both ways of destroying a secret nobody asked to change.
fn keep_masked(incoming: Value, on_disk: Option<&Value>, path: &str) -> Result<Value, String> {
    match incoming {
        Value::String(ref text) if text == MASK => on_disk.cloned().ok_or_else(|| {
            format!("`{path}` is masked and the file holds no value there; write the value out")
        }),
        Value::String(ref text) if text.ends_with(URL_MASK_TAIL) => match on_disk {
            Some(Value::String(held)) if url_host_only(held) == *text => {
                Ok(Value::String(held.clone()))
            }
            _ => Err(format!(
                "`{path}` is a masked URL and the file holds no URL with that scheme and host \
                 there; write the URL out"
            )),
        },
        Value::Mapping(map) => {
            let mut merged = serde_norway::Mapping::new();
            for (key, value) in map {
                let held = on_disk.and_then(|v| v.get(&key));
                let below = match key.as_str() {
                    Some(name) if path.is_empty() => name.to_string(),
                    Some(name) => format!("{path}.{name}"),
                    None => path.to_string(),
                };
                merged.insert(key, keep_masked(value, held, &below)?);
            }
            Ok(Value::Mapping(merged))
        }
        Value::Sequence(items) => {
            let held = on_disk.and_then(|v| v.as_sequence());
            items
                .into_iter()
                .enumerate()
                .map(|(i, item)| {
                    let paired = held.and_then(|s| same_item(&item, s));
                    keep_masked(item, paired, &format!("{path}[{i}]"))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Sequence)
        }
        other => Ok(other),
    }
}

/// The key a list item is known by: its `id`, else its `name`, when that is
/// a string.
fn item_key(item: &Value) -> Option<(&'static str, &str)> {
    ["id", "name"]
        .into_iter()
        .find_map(|field| item.get(field).and_then(Value::as_str).map(|v| (field, v)))
}

/// The one item of `on_disk` known by the same key as `item`; `None` when
/// `item` has no key or the key names no item, or more than one.
fn same_item<'a>(item: &Value, on_disk: &'a [Value]) -> Option<&'a Value> {
    let (field, key) = item_key(item)?;
    let mut matching = on_disk
        .iter()
        .filter(|held| held.get(field).and_then(Value::as_str) == Some(key));
    let found = matching.next()?;
    matching.next().is_none().then_some(found)
}

/// A temporary file beside the target, so the rename that follows stays on
/// one filesystem and is therefore atomic.
fn staging_path(target: &FsPath) -> PathBuf {
    let name = target
        .file_name()
        .map_or_else(|| "config.yaml".to_string(), |n| n.to_string_lossy().into());
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    target.with_file_name(format!(".{name}.{}.{seq}.tmp", std::process::id()))
}

/// Write one section of the agent configuration file and reload.
#[utoipa::path(
    put, path = "/api/v1/config/{section}",
    tag = "Operations",
    params(
        ("section" = String, Path, description = "Configuration key, dotted for a nested one"),
    ),
    request_body = ConfigSectionWrite,
    responses(
        (status = 200, description = "Section written; `ok` once the agent runs it, `pending` while the reload is still in progress; `pending_restart` names what waits for a restart", body = ReloadResponse),
        (status = 400, description = "Malformed section, malformed YAML, a mask with no value behind it (`CFG-011`), a configuration start-up would refuse (its `CFG` code), or one the reload refused (`RELOAD_REFUSED`)", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Configuration writes are not enabled on this agent", body = ErrorBody),
        (status = 500, description = "The file could not be read or replaced", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn put_config_section(
    State(state): State<Arc<AppState>>,
    Path(section): Path<String>,
    Json(body): Json<ConfigSectionWrite>,
) -> Result<Json<ReloadResponse>, ApiError> {
    if !valid_section(&section) {
        return Err(ApiError::BadRequest {
            code: domain::error_code::CFG_SECTION_UNKNOWN,
            message: "malformed section name".to_string(),
        });
    }
    if state.config.read().await.agent.config_writes != ConfigWrites::Allowed {
        return Err(ApiError::Forbidden {
            code: domain::error_code::CFG_WRITES_DISABLED,
            message: "configuration writes are refused on this agent \
                      (agent.config_writes)"
                .to_string(),
        });
    }
    let Some(path) = state.config_path.as_deref() else {
        return Err(ApiError::Forbidden {
            code: domain::error_code::CFG_WRITES_DISABLED,
            message: "this agent was not started from a configuration file".to_string(),
        });
    };
    let path = PathBuf::from(path);

    // Held until the reload has answered: the file read, the merge, the
    // replace and the verdict belong to this write alone.
    let _write = WRITE_LOCK.lock().await;
    let rendered = merge_section(&path, &section, &body.yaml)
        .await
        .map_err(Refusal::for_write)?;

    write_validated(&path, rendered).await?;
    // The section was written from what the agent runs, the overlay laid
    // over it, so the file now states those entries: an overlay entry kept
    // would lay an older write over this one at the reload.
    match crate::config_overlay::forget_under(&section) {
        Ok(0) => {}
        Ok(forgotten) => tracing::info!(
            section = %section,
            forgotten,
            "configuration overlay entries now stated by the file, forgotten"
        ),
        Err(e) => {
            tracing::warn!(section = %section, error = %e, "configuration overlay kept entries the file now states");
        }
    }

    tracing::info!(section = %section, "agent configuration section written");
    Ok(Json(trigger_and_confirm_reload(&state).await?))
}

/// Why a submitted section goes no further than the merge.
enum Refusal {
    /// Something about the section itself: the sender can fix it.
    Invalid(ConfigIssue),
    /// Something about this agent: the file could not be read or rendered.
    Failed(ApiError),
}

impl Refusal {
    /// The answer a write gives: `400` with the reason's code.
    fn for_write(self) -> ApiError {
        match self {
            Self::Invalid(issue) => ApiError::BadRequest {
                code: domain::error_code::ErrorCode::new(issue.code),
                message: issue.message,
            },
            Self::Failed(error) => error,
        }
    }

    /// The answer a check gives: `422` listing the reason.
    fn for_check(self) -> ApiError {
        match self {
            Self::Invalid(issue) => refused(issue),
            Self::Failed(error) => error,
        }
    }
}

/// A check's refusal of a document, for one reason.
fn refused(issue: ConfigIssue) -> ApiError {
    ApiError::Unprocessable {
        code: domain::error_code::ErrorCode::new(issue.code),
        message: issue.message.clone(),
        errors: vec![issue],
    }
}

/// The configuration file at `path` as it reads with the section `yaml`
/// carries at `section` put in place: the merge a write performs, a masked
/// value taken from the file, rendered and not yet checked.
async fn merge_section(path: &FsPath, section: &str, yaml: &str) -> Result<String, Refusal> {
    let submitted: Value = serde_norway::from_str(yaml).map_err(|e| {
        let place = e.location();
        Refusal::Invalid(ConfigIssue {
            line: place.as_ref().map(serde_norway::Location::line),
            column: place.as_ref().map(serde_norway::Location::column),
            ..ConfigIssue::new(
                domain::error_code::CFG_YAML_INVALID,
                format!("section is not valid YAML: {e}"),
            )
        })
    })?;
    let Some(incoming) = at(&submitted, section) else {
        return Err(Refusal::Invalid(ConfigIssue {
            path: Some(section.to_string()),
            ..ConfigIssue::new(
                domain::error_code::CFG_SECTION_MISSING,
                format!("the document does not carry `{section}`"),
            )
        }));
    };
    let text = tokio::fs::read_to_string(path).await.map_err(|e| {
        Refusal::Failed(ApiError::Internal {
            message: format!("configuration file unreadable: {e}"),
        })
    })?;
    let mut document: Value = serde_norway::from_str(&text).map_err(|e| {
        Refusal::Failed(ApiError::Internal {
            message: format!("configuration file is not valid YAML: {e}"),
        })
    })?;
    let merged =
        keep_masked(incoming.clone(), at(&document, section), section).map_err(|message| {
            Refusal::Invalid(ConfigIssue::new(
                domain::error_code::CFG_MASK_UNRESOLVED,
                message,
            ))
        })?;
    put_at(&mut document, section, merged).map_err(|message| {
        Refusal::Invalid(ConfigIssue::new(
            domain::error_code::CFG_SECTION_UNKNOWN,
            message,
        ))
    })?;
    serde_norway::to_string(&document).map_err(|e| {
        Refusal::Failed(ApiError::Internal {
            message: format!("merged configuration could not be written: {e}"),
        })
    })
}

/// Check one section of the agent configuration file without writing it.
///
/// The section is merged into the file the way a write merges it and the
/// result is put through the checks start-up runs, then dropped: nothing is
/// staged, written or reloaded, whatever the answer. Allowed where writes
/// are refused, since it changes nothing.
#[utoipa::path(
    post, path = "/api/v1/config/{section}/validate",
    tag = "Operations",
    params(
        ("section" = String, Path, description = "Configuration key, dotted for a nested one"),
    ),
    request_body = ConfigSectionWrite,
    responses(
        (status = 200, description = "The configuration start-up would run with this section in place", body = ConfigValidity),
        (status = 400, description = "Malformed section name", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "The caller may not write the configuration", body = ErrorBody),
        (status = 404, description = "No section of the configuration has this name (`UNKNOWN_SECTION`)", body = ErrorBody),
        (status = 409, description = "This agent was not started from a configuration file (`NO_CONFIG_FILE`)", body = ErrorBody),
        (status = 422, description = "The section is refused; `errors` lists each reason with its `CFG` code and `type` page (`CFG-003` YAML, `CFG-004` unknown key, `CFG-005` wrong type, `CFG-006` refused value, `CFG-007` missing key, `CFG-009` section, `CFG-010` section missing, `CFG-011` mask) with its `path`, `line` and `column` where known", body = ErrorBody),
        (status = 500, description = "The file could not be read", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn validate_config_section(
    State(state): State<Arc<AppState>>,
    Path(section): Path<String>,
    Json(body): Json<ConfigSectionWrite>,
) -> Result<Json<ConfigValidity>, ApiError> {
    if !valid_section(&section) {
        return Err(ApiError::BadRequest {
            code: domain::error_code::CFG_SECTION_UNKNOWN,
            message: "malformed section name".to_string(),
        });
    }
    if section_schema(config_schema(), &section).is_none() {
        return Err(unknown_section(&section));
    }
    let Some(path) = state.config_path.as_deref() else {
        return Err(ApiError::Conflict {
            code: domain::error_code::NO_CONFIG_FILE,
            message: "this agent was not started from a configuration file, so there is no \
                      document to check a section in"
                .to_string(),
        });
    };
    let rendered = merge_section(FsPath::new(path), &section, &body.yaml)
        .await
        .map_err(Refusal::for_check)?;
    let submitted = body.yaml;
    tokio::task::spawn_blocking(move || check_document(&rendered, &section, &submitted))
        .await
        .map_err(|e| ApiError::Internal {
            message: format!("config validation task failed: {e}"),
        })?
        .map(|()| Json(ConfigValidity { valid: true }))
        .map_err(refused)
}

/// The JSON Schema of one section of the agent configuration.
#[utoipa::path(
    get, path = "/api/v1/config/{section}/schema",
    tag = "Operations",
    params(
        ("section" = String, Path, description = "Configuration key, dotted for a nested one"),
    ),
    responses(
        (status = 200, description = "JSON Schema (draft 2020-12) of the section, with the definitions it refers to under `$defs` and, under `x-error-codes`, the configuration code and page a refusal by each keyword carries; a section whose content the agent does not read is the schema that accepts anything", body = Object),
        (status = 400, description = "Malformed section name", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 404, description = "No section of the configuration has this name (`UNKNOWN_SECTION`)", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_config_section_schema(
    Path(section): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !valid_section(&section) {
        return Err(ApiError::BadRequest {
            code: domain::error_code::CFG_SECTION_UNKNOWN,
            message: "malformed section name".to_string(),
        });
    }
    section_schema(config_schema(), &section)
        .map(Json)
        .ok_or_else(|| unknown_section(&section))
}

/// A section name that is well formed and names nothing.
fn unknown_section(section: &str) -> ApiError {
    ApiError::NotFound {
        code: domain::error_code::CFG_SECTION_UNKNOWN,
        message: format!("`{section}` is not a section of the configuration"),
    }
}

/// The JSON Schema of the whole configuration file, generated once from the
/// types the loader reads it into.
pub fn config_schema() -> &'static serde_json::Value {
    static SCHEMA: LazyLock<serde_json::Value> =
        LazyLock::new(|| schemars::schema_for!(AgentConfig).to_value());
    &SCHEMA
}

/// How deep a walk follows `$ref` and combinators before it gives up, well
/// past the nesting of any configuration type.
const SCHEMA_WALK_LIMIT: usize = 64;

/// The schema of the dotted `section` inside the schema `root`, standing on
/// its own: the definitions it refers to come with it under `$defs`.
///
/// `None` when a key on the way is not one the schema has. A node that says
/// nothing about its content (`true`, or `{}`) accepts any key below it,
/// since the loader reads such a value without looking inside it.
pub fn section_schema(root: &serde_json::Value, section: &str) -> Option<serde_json::Value> {
    let node = section
        .split('.')
        .try_fold(root, |node, key| schema_child(root, node, key, 0))?;
    let mut out = match node {
        serde_json::Value::Object(map) => map.clone(),
        serde_json::Value::Bool(true) => serde_json::Map::new(),
        _ => return None,
    };
    if let Some(dialect) = root.get("$schema") {
        out.insert("$schema".to_string(), dialect.clone());
    }
    if let Some(defs) = root.get("$defs") {
        out.insert("$defs".to_string(), defs.clone());
    }
    out.insert("x-error-codes".to_string(), error_codes_by_keyword());
    Some(serde_json::Value::Object(out))
}

/// Which configuration code a refusal by each schema keyword carries, so an
/// editor validating against the schema can name the page a check would:
/// a key the schema does not list, a value of the wrong type, a value
/// outside what the key accepts, a required key absent.
fn error_codes_by_keyword() -> serde_json::Value {
    use domain::error_code::{
        CFG_KEY_MISSING, CFG_TYPE_MISMATCH, CFG_UNKNOWN_KEY, CFG_VALUE_REFUSED,
    };
    let entry = |code: domain::error_code::ErrorCode| serde_json::json!({ "code": code.as_str(), "doc": code.doc_url() });
    serde_json::json!({
        "additionalProperties": entry(CFG_UNKNOWN_KEY),
        "type": entry(CFG_TYPE_MISMATCH),
        "enum": entry(CFG_VALUE_REFUSED),
        "minimum": entry(CFG_VALUE_REFUSED),
        "maximum": entry(CFG_VALUE_REFUSED),
        "required": entry(CFG_KEY_MISSING),
    })
}

/// The keywords that give a schema node a shape of its own; a node with none
/// of them accepts anything.
const SHAPED: [&str; 8] = [
    "type",
    "properties",
    "anyOf",
    "oneOf",
    "allOf",
    "enum",
    "const",
    "items",
];

/// The node a `$ref` into `$defs` stands for, followed to its end.
fn schema_deref<'a>(
    root: &'a serde_json::Value,
    mut node: &'a serde_json::Value,
) -> Option<&'a serde_json::Value> {
    for _ in 0..SCHEMA_WALK_LIMIT {
        let Some(reference) = node.get("$ref").and_then(serde_json::Value::as_str) else {
            return Some(node);
        };
        let name = reference.strip_prefix("#/$defs/")?;
        node = root.get("$defs")?.get(name)?;
    }
    None
}

/// The schema of `key` below `node`, through `$ref`, `anyOf`, `oneOf` and
/// `allOf`, then a map's value schema.
fn schema_child<'a>(
    root: &'a serde_json::Value,
    node: &'a serde_json::Value,
    key: &str,
    depth: usize,
) -> Option<&'a serde_json::Value> {
    if depth > SCHEMA_WALK_LIMIT {
        return None;
    }
    let node = schema_deref(root, node)?;
    let map = match node {
        serde_json::Value::Bool(true) => return Some(node),
        serde_json::Value::Object(map) => map,
        _ => return None,
    };
    if let Some(found) = map.get("properties").and_then(|p| p.get(key)) {
        return Some(found);
    }
    for combinator in ["anyOf", "oneOf", "allOf"] {
        if let Some(serde_json::Value::Array(branches)) = map.get(combinator)
            && let Some(found) = branches
                .iter()
                .find_map(|branch| schema_child(root, branch, key, depth + 1))
        {
            return Some(found);
        }
    }
    match map.get("additionalProperties") {
        Some(serde_json::Value::Bool(false)) => return None,
        Some(value) => return Some(value),
        None => {}
    }
    if SHAPED.iter().any(|word| map.contains_key(*word)) {
        None
    } else {
        Some(node)
    }
}

/// Run on `rendered` the checks start-up runs, and when it is refused, say
/// where: the key the refusal is about, and its line and column in
/// `submitted` when that key is inside `section`.
///
/// Compiles every rule regex: call it off the runtime.
fn check_document(rendered: &str, section: &str, submitted: &str) -> Result<(), ConfigIssue> {
    let Err(refusal) = validate_text(rendered) else {
        return Ok(());
    };
    let (message, path) = match &refusal {
        DocumentRefusal::Load(ConfigError::Yaml(_)) => {
            // The loader's message places the error in the merged document,
            // which the sender never saw; the path is asked of the same parse
            // again, and the place is found in what was sent.
            let path = serde_path_to_error::deserialize::<_, AgentConfig>(
                serde_norway::Deserializer::from_str(rendered),
            )
            .err()
            .map(|e| e.path().to_string());
            (
                format!(
                    "configuration rejected: {}",
                    without_place(&refusal.to_string())
                ),
                path,
            )
        }
        DocumentRefusal::Load(
            ConfigError::Validation { field, .. } | ConfigError::InvalidValue { field, .. },
        ) => (
            format!("configuration rejected: {refusal}"),
            Some(field.clone()),
        ),
        _ => (format!("configuration rejected: {refusal}"), None),
    };
    let mut issue = ConfigIssue::new(refusal.code(), message);
    if let Some(path) = path.filter(|p| is_config_path(p)) {
        // The sender's text carries the section and nothing else, so a key
        // outside it has no line there.
        if path_steps(&path).starts_with(&path_steps(section))
            && let Some((line, column)) = place_in(submitted, &path)
        {
            issue.line = Some(line);
            issue.column = Some(column);
        }
        issue.path = Some(path);
    }
    Err(issue)
}

/// `message` without the ` at line N column M` the YAML parser ends it with.
fn without_place(message: &str) -> &str {
    message
        .rfind(" at line ")
        .filter(|&i| {
            message[i + " at line ".len()..]
                .split(" column ")
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .map_or(message, |i| &message[..i])
}

/// Whether `path` starts at a key the configuration has, rather than at a
/// name a check uses for the document as a whole.
fn is_config_path(path: &str) -> bool {
    matches!(
        path_steps(path).first(),
        Some(PathStep::Key(key))
            if config_schema().get("properties").and_then(|p| p.get(key)).is_some()
    )
}

/// One step of a path into a document.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathStep {
    Key(String),
    Index(usize),
}

/// The steps of a dotted path with list indices in brackets
/// (`firewall.rules[2].action`), as far as they can be read: a `?`, which
/// stands for a step a parser could not name, ends it.
fn path_steps(path: &str) -> Vec<PathStep> {
    let mut steps = Vec::new();
    for part in path.split('.') {
        let (key, mut indices) = part.split_once('[').unwrap_or((part, ""));
        if key == "?" {
            return steps;
        }
        if !key.is_empty() {
            steps.push(PathStep::Key(key.to_string()));
        }
        while let Some((index, rest)) = indices.split_once(']') {
            let Ok(index) = index.parse() else {
                return steps;
            };
            steps.push(PathStep::Index(index));
            indices = rest.strip_prefix('[').unwrap_or(rest);
        }
    }
    steps
}

/// The 1-based line and column of the value at `path` in the YAML text
/// `submitted`, or of the deepest node on the way to it the text holds.
///
/// `None` when the text is not YAML or holds nothing on the way.
pub fn place_in(submitted: &str, path: &str) -> Option<(usize, usize)> {
    let steps = path_steps(path);
    if steps.is_empty() {
        return None;
    }
    // A text the parser cannot read fails the walk with its own position,
    // which says where the syntax broke and nothing about where the key is.
    serde_norway::from_str::<IgnoredAny>(submitted).ok()?;
    let deserializer = serde_norway::Deserializer::from_str(submitted);
    let error = Seek { steps: &steps }.deserialize(deserializer).err()?;
    error.location().map(|at| (at.line(), at.column()))
}

/// Walks a document down `steps` and fails where they end, so the parser
/// stamps its own position on the failure.
struct Seek<'a> {
    steps: &'a [PathStep],
}

/// What a walk fails with once it is where it was sent.
const ARRIVED: &str = "arrived";

impl<'de> DeserializeSeed<'de> for Seek<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seek<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a node of the document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Some((PathStep::Key(wanted), rest)) = self.steps.split_first() else {
            return Err(de::Error::custom(ARRIVED));
        };
        while let Some(key) = map.next_key::<Value>()? {
            let same = match &key {
                Value::String(text) => text == wanted,
                Value::Number(number) => number.to_string() == *wanted,
                Value::Bool(flag) => flag.to_string() == *wanted,
                _ => false,
            };
            if same {
                return map.next_value_seed(Seek { steps: rest });
            }
            map.next_value::<IgnoredAny>()?;
        }
        Err(de::Error::custom(ARRIVED))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Some((PathStep::Index(wanted), rest)) = self.steps.split_first() else {
            return Err(de::Error::custom(ARRIVED));
        };
        for _ in 0..*wanted {
            if seq.next_element::<IgnoredAny>()?.is_none() {
                return Err(de::Error::custom(ARRIVED));
            }
        }
        seq.next_element_seed(Seek { steps: rest })?;
        Err(de::Error::custom(ARRIVED))
    }
}

/// Stage, validate, and only then replace.
///
/// Validation is what start-up runs: `AgentConfig::load`, then every
/// conversion the agent refuses to start without. It runs on a blocking
/// thread because it parses and validates the whole document and a runtime
/// worker blocked on it is every request in flight blocked with it.
/// The staged file carries the permissions of the file it replaces, so a
/// configuration holding secrets does not widen to the process umask on the
/// way through - and it is set before validation rather than after, since
/// the loader refuses a world-readable configuration file outright.
async fn write_validated(path: &FsPath, rendered: String) -> Result<(), ApiError> {
    let staging = staging_path(path);
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        tokio::fs::metadata(path)
            .await
            .map_or(0o600, |m| m.permissions().mode())
    };

    tokio::fs::write(&staging, rendered)
        .await
        .map_err(|e| ApiError::Internal {
            message: format!("configuration could not be staged: {e}"),
        })?;

    // Before validation rather than after: the loader refuses a configuration
    // file anyone can read, and a staged file inherits the process umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tokio::fs::set_permissions(&staging, std::fs::Permissions::from_mode(mode))
            .await
            .map_err(|e| ApiError::Internal {
                message: format!("staged configuration could not be secured: {e}"),
            })?;
    }

    let candidate = staging.clone();
    let validated = tokio::task::spawn_blocking(move || load_and_validate(&candidate).map(|_| ()))
        .await
        .map_err(|e| ApiError::Internal {
            message: format!("config validation task failed: {e}"),
        })?;
    if let Err(e) = validated {
        let _ = tokio::fs::remove_file(&staging).await;
        return Err(ApiError::BadRequest {
            code: e.code(),
            message: format!("configuration rejected: {e}"),
        });
    }

    tokio::fs::rename(&staging, path)
        .await
        .map_err(|e| ApiError::Internal {
            message: format!("configuration could not be replaced: {e}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(text: &str) -> Value {
        serde_norway::from_str(text).expect("test fixture parses")
    }

    #[test]
    fn a_section_name_is_what_a_lookup_can_be_handed() {
        assert!(valid_section("agent"));
        assert!(valid_section("enterprise.ml_detection"));
        assert!(!valid_section(""));
        assert!(!valid_section(".agent"));
        assert!(!valid_section("agent."));
        assert!(!valid_section("agent..tls"));
        assert!(!valid_section("agent/tls"));
        assert!(!valid_section(&"a".repeat(65)));
    }

    #[test]
    fn a_dotted_section_is_created_on_the_way_down() {
        let mut document = yaml("agent:\n  interfaces: [eth0]\n");
        put_at(&mut document, "auth.jwt", yaml("issuer: here\n")).expect("the walk succeeds");
        assert_eq!(
            at(&document, "auth.jwt.issuer").and_then(Value::as_str),
            Some("here"),
        );
        assert_eq!(
            at(&document, "agent.interfaces")
                .and_then(Value::as_sequence)
                .map(Vec::len),
            Some(1),
            "the rest of the document is left alone",
        );
    }

    #[test]
    fn a_scalar_in_the_way_of_the_walk_is_refused() {
        let mut document = yaml("auth: off\n");
        put_at(&mut document, "auth.jwt.issuer", Value::from("here"))
            .expect_err("a scalar cannot hold a key");
    }

    /// The failure this route exists to avoid: the served document carries
    /// `***` where the secret is, so a section edited on a screen and sent
    /// back would write three asterisks over a real password.
    #[test]
    fn a_masked_value_is_taken_from_the_file_rather_than_written() {
        let on_disk = yaml("smtp:\n  host: mail\n  password: hunter2\n");
        let incoming = yaml("smtp:\n  host: relay\n  password: '***'\n");
        let merged = keep_masked(incoming, Some(&on_disk), "alerting").expect("nothing unresolved");
        assert_eq!(
            at(&merged, "smtp.password").and_then(Value::as_str),
            Some("hunter2"),
        );
        assert_eq!(
            at(&merged, "smtp.host").and_then(Value::as_str),
            Some("relay"),
            "what was actually edited still lands",
        );
    }

    fn keys_by_name(merged: &Value, list: &str) -> Vec<(String, String)> {
        merged
            .get(list)
            .and_then(Value::as_sequence)
            .expect("the list survives")
            .iter()
            .map(|entry| {
                let field = |name: &str| {
                    entry
                        .get(name)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                (field("name"), field("key"))
            })
            .collect()
    }

    #[test]
    fn a_masked_value_in_a_list_is_paired_by_key_not_position() {
        let on_disk =
            yaml("api_keys:\n  - name: one\n    key: first\n  - name: two\n    key: second\n");
        // The editor reordered the list and inserted a key of its own.
        let incoming = yaml(
            "api_keys:\n  - name: new\n    key: fresh\n  - name: two\n    key: '***'\n  \
             - name: one\n    key: '***'\n",
        );
        let merged = keep_masked(incoming, Some(&on_disk), "auth").expect("nothing unresolved");
        assert_eq!(
            keys_by_name(&merged, "api_keys"),
            vec![
                ("new".to_string(), "fresh".to_string()),
                ("two".to_string(), "second".to_string()),
                ("one".to_string(), "first".to_string()),
            ],
            "each secret stays with the item that owns it"
        );
    }

    #[test]
    fn a_list_item_is_known_by_its_id_before_its_name() {
        let on_disk = yaml(
            "feeds:\n  - id: a\n    name: same\n    auth_header: 'Bearer A'\n  \
             - id: b\n    name: same\n    auth_header: 'Bearer B'\n",
        );
        let incoming = yaml(
            "feeds:\n  - id: b\n    name: same\n    auth_header: '***'\n  \
             - id: a\n    name: same\n    auth_header: '***'\n",
        );
        let merged =
            keep_masked(incoming, Some(&on_disk), "threatintel").expect("nothing unresolved");
        let headers: Vec<&str> = merged
            .get("feeds")
            .and_then(Value::as_sequence)
            .expect("the list survives")
            .iter()
            .filter_map(|feed| feed.get("auth_header").and_then(Value::as_str))
            .collect();
        assert_eq!(headers, vec!["Bearer B", "Bearer A"]);
    }

    /// Deleting the first item used to hand the second item the deleted
    /// one's secret, by position.
    #[test]
    fn a_deleted_item_takes_its_secret_with_it() {
        let on_disk =
            yaml("api_keys:\n  - name: one\n    key: first\n  - name: two\n    key: second\n");
        let incoming = yaml("api_keys:\n  - name: two\n    key: '***'\n");
        let merged = keep_masked(incoming, Some(&on_disk), "auth").expect("nothing unresolved");
        assert_eq!(
            keys_by_name(&merged, "api_keys"),
            vec![("two".to_string(), "second".to_string())]
        );
    }

    #[test]
    fn a_masked_item_with_no_key_is_refused() {
        let on_disk = yaml("tokens:\n  - secret: first\n");
        let incoming = yaml("tokens:\n  - secret: '***'\n");
        let refusal = keep_masked(incoming, Some(&on_disk), "auth")
            .expect_err("a keyless item is not paired by position");
        assert!(refusal.contains("auth.tokens[0].secret"), "{refusal}");
    }

    #[test]
    fn a_masked_item_whose_key_is_not_unique_on_disk_is_refused() {
        let on_disk =
            yaml("api_keys:\n  - name: dup\n    key: first\n  - name: dup\n    key: second\n");
        let incoming = yaml("api_keys:\n  - name: dup\n    key: '***'\n");
        keep_masked(incoming, Some(&on_disk), "auth")
            .expect_err("which secret is meant is unknown");
    }

    /// The served configuration shows a webhook or feed URL as
    /// `scheme://host/***`; sent back unchanged it is the URL on disk.
    #[test]
    fn a_masked_url_is_taken_from_the_file_when_scheme_and_host_match() {
        let on_disk = yaml(
            "routes:\n  - name: hook\n    webhook_url: 'https://hooks.example.com/T0/B0/s3cr3t?k=v'\n",
        );
        let incoming =
            yaml("routes:\n  - name: hook\n    webhook_url: 'https://hooks.example.com/***'\n");
        let merged =
            keep_masked(incoming, Some(&on_disk), "alerting").expect("the URL is restored");
        let url = merged
            .get("routes")
            .and_then(Value::as_sequence)
            .and_then(|routes| routes.first())
            .and_then(|route| route.get("webhook_url"))
            .and_then(Value::as_str);
        assert_eq!(url, Some("https://hooks.example.com/T0/B0/s3cr3t?k=v"));
    }

    #[test]
    fn a_masked_url_whose_host_changed_is_refused() {
        let on_disk = yaml("url: 'https://feeds.example.com/list?token=abc'\n");
        let incoming = yaml("url: 'https://elsewhere.example.com/***'\n");
        let refusal = keep_masked(incoming, Some(&on_disk), "threatintel")
            .expect_err("a masked URL cannot move to another host");
        assert!(refusal.contains("threatintel.url"), "{refusal}");

        let incoming = yaml("url: 'https://new.example.com/***'\n");
        keep_masked(incoming, None, "threatintel").expect_err("nothing on disk to restore");
    }

    /// A mask with nothing behind it is refused rather than resolved: both
    /// ways of guessing - writing the mask, or dropping the field - destroy a
    /// secret the operator never meant to touch.
    #[test]
    fn a_mask_the_file_cannot_answer_is_refused_by_name() {
        let on_disk = yaml("smtp:\n  host: mail\n");
        let incoming = yaml("smtp:\n  host: mail\n  password: '***'\n");
        let refusal = keep_masked(incoming, Some(&on_disk), "alerting")
            .expect_err("the mask resolves to nothing");
        assert!(
            refusal.contains("alerting.smtp.password"),
            "the refusal names the value: {refusal}",
        );
    }

    #[test]
    fn a_path_reads_as_keys_and_list_indices() {
        assert_eq!(
            path_steps("firewall.rules[2].action"),
            vec![
                PathStep::Key("firewall".to_string()),
                PathStep::Key("rules".to_string()),
                PathStep::Index(2),
                PathStep::Key("action".to_string()),
            ]
        );
        assert_eq!(
            path_steps("a[0][1]"),
            vec![
                PathStep::Key("a".to_string()),
                PathStep::Index(0),
                PathStep::Index(1),
            ]
        );
        assert_eq!(
            path_steps("ids.?.x"),
            vec![PathStep::Key("ids".to_string())],
            "a step the parser could not name ends the path"
        );
    }

    #[test]
    fn a_key_is_placed_at_its_value_in_the_text_sent() {
        let text = "firewall:\n  rules:\n    - id: a\n      action: allow\n    - id: b\n      action: maybe\n";
        assert_eq!(place_in(text, "firewall.rules[1].action"), Some((6, 15)));
        assert_eq!(place_in(text, "firewall.rules[0]"), Some((3, 7)));
    }

    #[test]
    fn a_key_the_text_does_not_hold_is_placed_at_the_deepest_node_it_does() {
        let text = "firewall:\n  rules:\n    - id: a\n";
        let (line, _) = place_in(text, "firewall.rules[0].action").expect("the item is there");
        assert_eq!(line, 3);
        let (line, _) = place_in(text, "firewall.rules[4]").expect("the list is there");
        assert_eq!(line, 3);
        assert_eq!(place_in("firewall: [", "firewall"), None, "not YAML");
    }

    #[test]
    fn the_parser_place_is_cut_from_a_message_and_nothing_else_is() {
        assert_eq!(
            without_place("rules[0].priority: invalid type at line 12 column 17"),
            "rules[0].priority: invalid type"
        );
        assert_eq!(
            without_place("a rule at line of sight"),
            "a rule at line of sight"
        );
    }

    #[test]
    fn a_section_schema_follows_references_options_and_maps() {
        let root = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "fw": { "$ref": "#/$defs/Fw" },
                "opt": { "anyOf": [{ "$ref": "#/$defs/Fw" }, { "type": "null" }] },
                "named": { "type": "object", "additionalProperties": { "$ref": "#/$defs/Fw" } },
                "opaque": true,
                "leaf": { "type": "string" }
            },
            "additionalProperties": false,
            "$defs": {
                "Fw": {
                    "type": "object",
                    "properties": { "rules": { "type": "array" } },
                    "additionalProperties": false
                }
            }
        });
        let fw = section_schema(&root, "fw").expect("a key the root has");
        assert_eq!(fw["$ref"], "#/$defs/Fw");
        assert!(
            fw["$defs"]["Fw"].is_object(),
            "its definitions come with it"
        );
        assert_eq!(fw["$schema"], root["$schema"]);
        assert_eq!(
            fw["x-error-codes"]["additionalProperties"]["code"],
            "CFG-004"
        );
        assert_eq!(
            fw["x-error-codes"]["type"]["doc"],
            "https://docs.ebpfsentinel.io/errors/CFG-005"
        );
        assert!(section_schema(&root, "fw.rules").is_some());
        assert!(section_schema(&root, "opt.rules").is_some());
        assert!(section_schema(&root, "named.any_name.rules").is_some());
        assert!(section_schema(&root, "opaque.anything.below").is_some());
        assert!(section_schema(&root, "nothing").is_none());
        assert!(section_schema(&root, "fw.nothing").is_none());
        assert!(section_schema(&root, "leaf.below").is_none());
    }

    #[test]
    fn the_configuration_schema_has_every_top_level_key_the_loader_reads() {
        let schema = config_schema();
        for key in ["agent", "firewall", "ids", "enterprise"] {
            assert!(
                section_schema(schema, key).is_some(),
                "`{key}` is a section of the configuration"
            );
        }
    }

    #[test]
    fn a_document_start_up_accepts_is_not_refused_by_the_check() {
        assert_eq!(
            check_document(
                "agent:\n  interfaces: [eth0]\n",
                "agent",
                "agent:\n  interfaces: [eth0]\n"
            ),
            Ok(())
        );
    }

    /// The refusal is placed in what the sender wrote, not in the merged
    /// document the parser read, which holds other sections above it.
    #[test]
    fn a_refusal_inside_the_section_is_placed_in_the_text_sent() {
        let submitted =
            "firewall:\n  rules:\n    - id: r1\n      priority: high\n      action: deny\n";
        let rendered = format!("agent:\n  interfaces: [eth0]\n{submitted}");
        let issue = check_document(&rendered, "firewall", submitted).expect_err("refused");
        assert_eq!(issue.code, "CFG-005");
        assert_eq!(issue.path.as_deref(), Some("firewall.rules[0].priority"));
        assert_eq!((issue.line, issue.column), (Some(4), Some(17)));
    }

    /// A check of the document as a whole can refuse a key the sender did
    /// not send; it is named, and no line of the sent text is made up for it.
    #[test]
    fn a_refusal_outside_the_section_names_the_key_and_no_line() {
        let rendered = "agent:\n  interfaces: [eth0]\nfirewall:\n  rules:\n    - id: r1\n      priority: high\n      action: deny\n";
        let issue = check_document(rendered, "agent", "agent:\n  interfaces: [eth0]\n")
            .expect_err("refused");
        assert_eq!(issue.path.as_deref(), Some("firewall.rules[0].priority"));
        assert_eq!((issue.line, issue.column), (None, None));
    }

    #[test]
    fn the_staging_file_is_a_sibling_so_the_rename_stays_atomic() {
        let staged = staging_path(FsPath::new("/etc/ebpfsentinel/agent.yaml"));
        assert_eq!(
            staged.parent(),
            FsPath::new("/etc/ebpfsentinel/agent.yaml").parent()
        );
        assert_ne!(staged, PathBuf::from("/etc/ebpfsentinel/agent.yaml"));
    }

    /// Two writes in flight never share a staging file, so neither can
    /// rename the other's half-written document into place.
    #[test]
    fn every_staging_file_has_a_name_of_its_own() {
        let target = FsPath::new("/etc/ebpfsentinel/agent.yaml");
        assert_ne!(staging_path(target), staging_path(target));
    }

    fn config_file(text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("agent.yaml");
        std::fs::write(&path, text).expect("the fixture is written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("the fixture is not world-readable");
        }
        (dir, path)
    }

    #[tokio::test]
    async fn a_valid_configuration_replaces_the_file() {
        let (_dir, path) = config_file("agent:\n  interfaces: [eth0]\n");
        write_validated(&path, "agent:\n  interfaces: [eth1]\n".to_string())
            .await
            .expect("the configuration is accepted");
        let written = std::fs::read_to_string(&path).expect("the file is readable");
        assert!(written.contains("eth1"));
    }

    #[tokio::test]
    async fn a_rejected_configuration_leaves_the_file_exactly_as_it_was() {
        let original = "agent:\n  interfaces: [eth0]\n";
        let (dir, path) = config_file(original);
        let refusal = write_validated(&path, "agent:\n  interfaces: []\n".to_string())
            .await
            .expect_err("an agent with no interface is not a configuration");
        assert!(matches!(refusal, ApiError::BadRequest { code, .. } if code.as_str() == "CFG-006"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("the file is readable"),
            original,
        );
        let left_behind: Vec<_> = std::fs::read_dir(dir.path())
            .expect("the directory is readable")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .filter(|name| name != "agent.yaml")
            .collect();
        assert!(left_behind.is_empty(), "the staged file is cleaned up");
    }

    /// The file parses, and start-up would still refuse it: a rule scoped
    /// to an interface the agent does not watch. Accepting it would leave an
    /// agent that runs the previous rules and a file the next start refuses.
    #[tokio::test]
    async fn a_configuration_start_up_refuses_is_refused_before_it_lands() {
        let original = "agent:\n  interfaces: [eth0]\n";
        let (_dir, path) = config_file(original);
        let refusal = write_validated(
            &path,
            "agent:\n  interfaces: [eth0]\nfirewall:\n  rules:\n    - id: deny-eth9\n      \
             priority: 10\n      action: deny\n      scope: { interface: eth9 }\n"
                .to_string(),
        )
        .await
        .expect_err("start-up refuses this rule");
        assert!(
            matches!(&refusal, ApiError::BadRequest { code, message }
                if code.as_str() == "CFG-006" && message.contains("eth9")),
            "{refusal:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the file is readable"),
            original,
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_replacement_keeps_the_permissions_of_what_it_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, path) = config_file("agent:\n  interfaces: [eth0]\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .expect("the fixture is narrowed");
        write_validated(&path, "agent:\n  interfaces: [eth1]\n".to_string())
            .await
            .expect("the configuration is accepted");
        let mode = std::fs::metadata(&path)
            .expect("the file is readable")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
    }
}
