//! What the OTLP exporter is built out of.
//!
//! The exporter's own defaults carry the two signals this product does not
//! emit and select a blocking HTTP client, which inside an asynchronous
//! agent means an export parking a runtime thread. None of that shows up as
//! a compile error, so it is asserted here: the manifest is read the way a
//! reviewer would read it, and a feature list edited back to the defaults
//! fails here rather than in production.

#![allow(clippy::panic)]

/// The workspace manifest, which is where every dependency of every crate
/// in the tree is declared.
fn workspace_manifest() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    std::fs::read_to_string(path).expect("the workspace manifest is readable")
}

/// The one line declaring `name`, comments and blank lines skipped.
fn declaration(manifest: &str, name: &str) -> String {
    manifest
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&format!("{name} = ")))
        .unwrap_or_else(|| panic!("the workspace declares no {name}"))
        .to_string()
}

#[test]
fn the_exporter_takes_none_of_its_own_defaults() {
    let manifest = workspace_manifest();
    for crate_name in ["opentelemetry", "opentelemetry_sdk", "opentelemetry-otlp"] {
        let line = declaration(&manifest, crate_name);
        assert!(
            line.contains("default-features = false"),
            "{crate_name} takes its own defaults, which carry trace and metrics: {line}"
        );
    }
}

#[test]
fn the_exporter_asks_for_no_signal_it_does_not_emit() {
    let line = declaration(&workspace_manifest(), "opentelemetry-otlp");
    for signal in ["\"trace\"", "\"metrics\""] {
        assert!(
            !line.contains(signal),
            "the exporter compiles a signal the product never emits: {line}"
        );
    }
    assert!(
        line.contains("\"logs\""),
        "the exporter emits log records, so the logs feature is not optional: {line}"
    );
}

#[test]
fn the_http_exporter_links_the_blocking_client() {
    let line = declaration(&workspace_manifest(), "opentelemetry-otlp");
    assert!(
        line.contains("reqwest-blocking-client"),
        "the batch log processor exports from a thread of its own with no \
         reactor on it, where an asynchronous client panics and takes the \
         agent down with it: {line}"
    );
    assert!(
        !line.contains("\"reqwest-client\""),
        "two HTTP clients compiled in is one of them exporting nothing: {line}"
    );
    let reqwest = declaration(&workspace_manifest(), "reqwest");
    assert!(
        reqwest.contains("\"blocking\""),
        "the sender builds the blocking client itself, so the feature is \
         ours to declare rather than another crate's to unify in: {reqwest}"
    );
}

#[test]
fn https_is_built_by_the_agent_and_by_no_backend_of_the_exporter() {
    let line = declaration(&workspace_manifest(), "opentelemetry-otlp");
    for backend in [
        "\"tls\"",
        "\"tls-aws-lc\"",
        "\"tls-ring\"",
        "\"tls-roots\"",
        "\"tls-webpki-roots\"",
    ] {
        assert!(
            !line.contains(backend),
            "the exporter's TLS comes from `adapters::tls` under the otlp link, \
             so a backend of its own is a second configuration the posture \
             cannot see: {line}"
        );
    }
    let transport = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/otlp_transport.rs"),
    )
    .expect("the OTLP transport source");
    assert!(
        transport.contains("tls::client_config(LINK_OTLP"),
        "the OTLP transport builds its TLS from adapters::tls under its own link"
    );
}
