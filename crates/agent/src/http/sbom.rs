//! One root's inventory as a software bill of materials, in the two formats
//! scanners read: `CycloneDX` 1.6 JSON and SPDX 2.3 JSON.
//!
//! The documents are written field by field rather than through a crate of
//! either format's types: the subset written is small, and what each field
//! means here is stated beside it. Each names the root it describes, the
//! distribution that root's `os-release` names, every package its databases
//! list and every module the Go executables running in it state, each with
//! its package URL. Nothing here names a vulnerability: matching packages
//! against advisories is the scanner's work.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use domain::flow::siem::rfc3339_millis;
use domain::inventory::{
    Distribution, GoOutcome, InventorySweep, RootInventory, RootScope, go_module_url, package_url,
};
use serde::Deserialize;
use serde_json::{Value, json};
use utoipa::IntoParams;

use super::error::{ApiError, ErrorBody};
use super::state::AppState;

/// The tool named as each document's author.
const TOOL: &str = "ebpfsentinel-agent";
/// Its version, as the release stamps it.
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The two formats a bill of materials is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    CycloneDx,
    Spdx,
}

impl SbomFormat {
    /// `cyclonedx` or `spdx`; `None` for anything else.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "cyclonedx" => Some(Self::CycloneDx),
            "spdx" => Some(Self::Spdx),
            _ => None,
        }
    }
}

/// One component of a root, with its package URL.
#[derive(Debug, Clone)]
struct Component {
    purl: String,
    name: String,
    version: String,
    /// A package a distribution's database lists, as against a Go module.
    system: bool,
}

/// What one document describes.
struct Subject<'a> {
    root: &'a RootInventory,
    /// Every distinct component, packages first.
    components: Vec<Component>,
    /// When the inventory was read, RFC 3339 to the millisecond.
    created: String,
    /// What makes this document's identifiers its own.
    serial: String,
}

impl<'a> Subject<'a> {
    fn new(root: &'a RootInventory, sweep: &InventorySweep, scanned_at_ns: u64) -> Self {
        let distribution = root.distribution.as_ref();
        // Keyed by package URL, which is each component's reference in the
        // document and so is never written twice.
        let mut packages = BTreeMap::new();
        for p in root.packages() {
            let purl = package_url(p, distribution);
            packages.entry(purl.clone()).or_insert(Component {
                purl,
                name: p.name.clone(),
                version: p.version.clone(),
                system: true,
            });
        }
        // A Go executable is reported by the root of the lowest process
        // running it; a root no runtime names cannot be told from another
        // such root, so its executables are left out rather than guessed.
        let mut modules = BTreeMap::new();
        if root.scope != RootScope::Other {
            for exe in sweep
                .go_executables
                .iter()
                .filter(|e| e.scope == root.scope)
            {
                if let GoOutcome::Read { build } = &exe.outcome {
                    for m in build.modules().filter(|m| !m.path.is_empty()) {
                        let purl = go_module_url(m);
                        if !packages.contains_key(&purl) {
                            modules.entry(purl.clone()).or_insert(Component {
                                purl,
                                name: m.path.clone(),
                                version: m.version.clone(),
                                system: false,
                            });
                        }
                    }
                }
            }
        }
        let components = packages
            .into_values()
            .chain(modules.into_values())
            .collect();
        Self {
            root,
            components,
            created: rfc3339_millis(scanned_at_ns / 1_000_000),
            serial: uuid::Uuid::now_v7().to_string(),
        }
    }

    /// `host`, the container id, or `root-<pid>`.
    fn name(&self) -> String {
        match &self.root.scope {
            RootScope::Host => "host".to_string(),
            RootScope::Container { container_id, .. } => container_id.clone(),
            RootScope::Other => format!("root-{}", self.root.pid),
        }
    }

    fn distribution(&self) -> Option<&Distribution> {
        self.root.distribution.as_ref()
    }
}

/// The `CycloneDX` 1.6 document of one root.
///
/// The root is the metadata component; the distribution is an
/// `operating-system` component the root depends on, and which depends on
/// every package its databases list, the way scanners tie a package to the
/// feed it is matched against.
fn cyclonedx(s: &Subject<'_>) -> Value {
    let root_ref = format!("root-{}", s.root.pid);
    let os_ref = "operating-system";
    let mut components = Vec::new();
    let mut system = Vec::new();
    let mut direct = Vec::new();
    if let Some(d) = s.distribution() {
        let mut os = json!({
            "type": "operating-system",
            "bom-ref": os_ref,
            "name": d.id,
        });
        if let Some(v) = &d.version_id {
            os["version"] = json!(v);
        }
        components.push(os);
        direct.push(json!(os_ref));
    }
    for c in &s.components {
        components.push(json!({
            "type": "library",
            "bom-ref": c.purl,
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
        }));
        if c.system && s.distribution().is_some() {
            system.push(json!(c.purl));
        } else {
            direct.push(json!(c.purl));
        }
    }
    let mut dependencies = vec![json!({ "ref": root_ref, "dependsOn": direct })];
    if s.distribution().is_some() {
        dependencies.push(json!({ "ref": os_ref, "dependsOn": system }));
    }
    let root_type = match s.root.scope {
        RootScope::Container { .. } => "container",
        RootScope::Host | RootScope::Other => "platform",
    };
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", s.serial),
        "version": 1,
        "metadata": {
            "timestamp": s.created,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": TOOL,
                    "version": TOOL_VERSION,
                }],
            },
            "component": {
                "type": root_type,
                "bom-ref": root_ref,
                "name": s.name(),
            },
        },
        "components": components,
        "dependencies": dependencies,
    })
}

/// One SPDX package: no file is listed, so no verification code is owed.
fn spdx_package(id: &str, name: &str, version: Option<&str>, purpose: &str) -> Value {
    let mut p = json!({
        "SPDXID": id,
        "name": name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "primaryPackagePurpose": purpose,
    });
    if let Some(v) = version {
        p["versionInfo"] = json!(v);
    }
    p
}

fn relationship(from: &str, kind: &str, to: &str) -> Value {
    json!({
        "spdxElementId": from,
        "relationshipType": kind,
        "relatedSpdxElement": to,
    })
}

/// The SPDX 2.3 document of one root.
///
/// The document describes the root; the root contains the distribution,
/// which contains every package its databases list, and the Go modules.
fn spdx(s: &Subject<'_>) -> Value {
    let root_id = "SPDXRef-Root";
    let os_id = "SPDXRef-OperatingSystem";
    let purpose = match s.root.scope {
        RootScope::Container { .. } => "CONTAINER",
        RootScope::Host | RootScope::Other => "OPERATING-SYSTEM",
    };
    let mut packages = vec![spdx_package(root_id, &s.name(), None, purpose)];
    let mut relationships = vec![relationship("SPDXRef-DOCUMENT", "DESCRIBES", root_id)];
    if let Some(d) = s.distribution() {
        packages.push(spdx_package(
            os_id,
            &d.id,
            d.version_id.as_deref(),
            "OPERATING-SYSTEM",
        ));
        relationships.push(relationship(root_id, "CONTAINS", os_id));
    }
    for (i, c) in s.components.iter().enumerate() {
        let id = format!("SPDXRef-Package-{i}");
        let mut p = spdx_package(&id, &c.name, Some(&c.version), "LIBRARY");
        p["externalRefs"] = json!([{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": c.purl,
        }]);
        packages.push(p);
        let parent = if c.system && s.distribution().is_some() {
            os_id
        } else {
            root_id
        };
        relationships.push(relationship(parent, "CONTAINS", &id));
    }
    // SPDX writes its creation time to the second.
    let created = s
        .created
        .split('.')
        .next()
        .map_or_else(|| s.created.clone(), |seconds| format!("{seconds}Z"));
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": s.name(),
        "documentNamespace": format!("https://spdx.org/spdxdocs/{TOOL}-{}", s.serial),
        "creationInfo": {
            "created": created,
            "creators": [format!("Tool: {TOOL}-{TOOL_VERSION}")],
        },
        "packages": packages,
        "relationships": relationships,
    })
}

/// The bill of materials of the root read through `pid`, in `format`;
/// `None` when no root of the sweep was read through that process.
#[must_use]
pub fn bill_of_materials(
    sweep: &InventorySweep,
    scanned_at_ns: u64,
    pid: u32,
    format: SbomFormat,
) -> Option<Value> {
    let root = sweep.roots.iter().find(|r| r.pid == pid)?;
    let subject = Subject::new(root, sweep, scanned_at_ns);
    Some(match format {
        SbomFormat::CycloneDx => cyclonedx(&subject),
        SbomFormat::Spdx => spdx(&subject),
    })
}

/// The format asked for.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SbomQuery {
    /// `cyclonedx` (`CycloneDX` 1.6 JSON, the default) or `spdx` (SPDX 2.3
    /// JSON).
    pub format: Option<String>,
}

/// `GET /api/v1/surface/packages/{pid}/sbom` - the inventory of one root as
/// a bill of materials a scanner reads.
#[utoipa::path(
    get, path = "/api/v1/surface/packages/{pid}/sbom",
    tag = "Operations",
    params(
        ("pid" = u32, Path, description = "The process naming the root, as in the package inventory"),
        SbomQuery,
    ),
    responses(
        (status = 200, description = "The root's packages and Go modules as a CycloneDX 1.6 or SPDX 2.3 JSON document, each with its package URL, the distribution its os-release names in the `distro` qualifier", body = Object),
        (status = 400, description = "A format other than `cyclonedx` or `spdx` (`UNKNOWN_FORMAT`)", body = ErrorBody),
        (status = 401, description = "Authentication required", body = ErrorBody),
        (status = 403, description = "Insufficient permissions", body = ErrorBody),
        (status = 404, description = "No root of the last sweep was read through this process (`ROOT_NOT_FOUND`)", body = ErrorBody),
        (status = 503, description = "The package inventory is off", body = ErrorBody),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = []),
    )
)]
pub async fn get_sbom(
    State(state): State<Arc<AppState>>,
    Path(pid): Path<u32>,
    Query(query): Query<SbomQuery>,
) -> Result<Json<Value>, ApiError> {
    let name = query.format.as_deref().unwrap_or("cyclonedx");
    let format = SbomFormat::parse(name).ok_or_else(|| ApiError::BadRequest {
        code: domain::error_code::UNKNOWN_FORMAT,
        message: format!("no bill of materials format named {name}: cyclonedx or spdx"),
    })?;
    let service =
        state
            .package_inventory
            .load_full()
            .ok_or_else(|| ApiError::ServiceUnavailable {
                message: "the package inventory is off".to_string(),
            })?;
    let report = service.report();
    bill_of_materials(&report.sweep, report.scanned_at_ns, pid, format)
        .map(Json)
        .ok_or_else(|| ApiError::NotFound {
            code: domain::error_code::ROOT_NOT_FOUND,
            message: format!("no root of the last sweep was read through process {pid}"),
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use domain::container::entity::ContainerRuntime;
    use domain::inventory::{
        DatabaseOutcome, DatabaseReading, Package, PackageManager, PackageState, go_reading,
    };

    fn dpkg(name: &str, version: &str) -> Package {
        Package {
            manager: PackageManager::Dpkg,
            name: name.into(),
            version: version.into(),
            arch: Some("amd64".into()),
            state: PackageState::Installed,
            files: None,
        }
    }

    fn sweep(distribution: Option<Distribution>) -> InventorySweep {
        let scope = RootScope::Container {
            container_id: "ab".repeat(32),
            runtime: ContainerRuntime::Containerd,
        };
        InventorySweep {
            roots: vec![RootInventory {
                scope: scope.clone(),
                pid: 4242,
                databases: vec![DatabaseReading {
                    manager: PackageManager::Dpkg,
                    path: "/var/lib/dpkg/status".into(),
                    outcome: DatabaseOutcome::Read {
                        packages: vec![
                            dpkg("openssl", "3.0.11-1~deb12u2"),
                            dpkg("libc6", "2.36-9+deb12u4"),
                            dpkg("zlib1g", "1:1.2.13.dfsg-1"),
                        ],
                    },
                }],
                error: None,
                distribution,
            }],
            go_executables: vec![
                go_reading(
                    scope,
                    "/usr/bin/goimports".into(),
                    vec![4243],
                    Ok(&std::fs::read(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../domain/tests/fixtures/inventory/go/goimports.buildinfo"
                    ))
                    .unwrap_or_default()),
                ),
                go_reading(
                    RootScope::Host,
                    "/usr/bin/elsewhere".into(),
                    vec![9],
                    Ok(&std::fs::read(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../domain/tests/fixtures/inventory/go/replaced.buildinfo"
                    ))
                    .unwrap_or_default()),
                ),
            ],
            ..InventorySweep::default()
        }
    }

    fn debian() -> Distribution {
        Distribution {
            id: "debian".into(),
            version_id: Some("12".into()),
        }
    }

    fn document(distribution: Option<Distribution>, format: SbomFormat) -> Value {
        bill_of_materials(
            &sweep(distribution),
            1_733_000_000_123_000_000,
            4242,
            format,
        )
        .unwrap_or_default()
    }

    fn str_at<'a>(v: &'a Value, pointer: &str) -> &'a str {
        v.pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// The syntax of a package URL: `pkg:`, a lower-case type, a name, an
    /// optional version, qualifiers in key order, nothing a URL must
    /// encode left raw.
    fn assert_purl(purl: &str) {
        let rest = purl
            .strip_prefix("pkg:")
            .unwrap_or_else(|| panic!("{purl}"));
        let (kind, rest) = rest.split_once('/').unwrap_or_else(|| panic!("{purl}"));
        assert!(
            !kind.is_empty()
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)),
            "{purl}"
        );
        let (path, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
        let (path, version) = path.split_once('@').unwrap_or((path, ""));
        assert!(!path.is_empty() && !path.ends_with('/'), "{purl}");
        let raw = |s: &str, extra: &[u8]| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_~%".contains(&b) || extra.contains(&b))
        };
        assert!(raw(path, b"/"), "{purl}");
        assert!(raw(version, b":"), "{purl}");
        if !qualifiers.is_empty() {
            let keys: Vec<&str> = qualifiers
                .split('&')
                .map(|q| {
                    let (k, v) = q.split_once('=').unwrap_or_else(|| panic!("{purl}"));
                    assert!(!v.is_empty() && raw(v, b""), "{purl}");
                    k
                })
                .collect();
            let mut sorted = keys.clone();
            sorted.sort_unstable();
            assert_eq!(keys, sorted, "{purl}");
        }
    }

    #[test]
    fn a_format_is_named_cyclonedx_or_spdx() {
        assert_eq!(SbomFormat::parse("cyclonedx"), Some(SbomFormat::CycloneDx));
        assert_eq!(SbomFormat::parse("spdx"), Some(SbomFormat::Spdx));
        assert_eq!(SbomFormat::parse("CycloneDX"), None);
        assert_eq!(SbomFormat::parse("syft"), None);
    }

    #[test]
    fn a_pid_no_root_was_read_through_has_no_document() {
        assert!(bill_of_materials(&sweep(Some(debian())), 1, 1, SbomFormat::CycloneDx).is_none());
    }

    #[test]
    fn the_cyclonedx_document_carries_every_required_field() {
        let bom = document(Some(debian()), SbomFormat::CycloneDx);
        assert_eq!(str_at(&bom, "/bomFormat"), "CycloneDX");
        assert_eq!(str_at(&bom, "/specVersion"), "1.6");
        assert_eq!(bom["version"], json!(1));
        let serial = str_at(&bom, "/serialNumber");
        let uuid = serial.strip_prefix("urn:uuid:").unwrap_or_default();
        assert!(uuid::Uuid::parse_str(uuid).is_ok(), "{serial}");
        assert_eq!(
            str_at(&bom, "/metadata/timestamp"),
            "2024-11-30T20:53:20.123Z"
        );
        assert_eq!(str_at(&bom, "/metadata/tools/components/0/name"), TOOL);
        assert_eq!(str_at(&bom, "/metadata/component/type"), "container");
        assert_eq!(str_at(&bom, "/metadata/component/name"), "ab".repeat(32));

        let components = bom["components"].as_array().cloned().unwrap_or_default();
        let types = [
            "application",
            "framework",
            "library",
            "container",
            "platform",
            "operating-system",
        ];
        let mut refs = BTreeSet::new();
        for c in &components {
            assert!(types.contains(&str_at(c, "/type")), "{c}");
            assert!(!str_at(c, "/name").is_empty(), "{c}");
            assert!(
                refs.insert(str_at(c, "/bom-ref").to_string()),
                "bom-ref twice: {c}"
            );
            if str_at(c, "/type") == "library" {
                assert_purl(str_at(c, "/purl"));
            }
        }
        let os = &components[0];
        assert_eq!(
            (
                str_at(os, "/type"),
                str_at(os, "/name"),
                str_at(os, "/version")
            ),
            ("operating-system", "debian", "12")
        );
        let purls: Vec<&str> = components.iter().map(|c| str_at(c, "/purl")).collect();
        assert!(
            purls.contains(&"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12")
        );
        assert!(
            purls.contains(&"pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12")
        );
        assert!(
            purls
                .iter()
                .any(|p| p.starts_with("pkg:golang/golang.org/x/"))
        );
        // The host's executable is not in the container's document.
        assert!(!purls.iter().any(|p| p.contains("example.com/lib")));

        // Every reference a dependency names is a component or the root.
        refs.insert("root-4242".to_string());
        for d in bom["dependencies"].as_array().cloned().unwrap_or_default() {
            assert!(refs.contains(str_at(&d, "/ref")), "{d}");
            for on in d["dependsOn"].as_array().cloned().unwrap_or_default() {
                assert!(refs.contains(on.as_str().unwrap_or_default()), "{on}");
            }
        }
        let os_deps = bom["dependencies"]
            .as_array()
            .and_then(|a| a.iter().find(|d| d["ref"] == json!("operating-system")))
            .and_then(|d| d["dependsOn"].as_array())
            .map_or(0, Vec::len);
        assert_eq!(os_deps, 3, "the distribution depends on its three packages");
    }

    #[test]
    fn the_spdx_document_carries_every_required_field() {
        let doc = document(Some(debian()), SbomFormat::Spdx);
        assert_eq!(str_at(&doc, "/spdxVersion"), "SPDX-2.3");
        assert_eq!(str_at(&doc, "/dataLicense"), "CC0-1.0");
        assert_eq!(str_at(&doc, "/SPDXID"), "SPDXRef-DOCUMENT");
        assert!(!str_at(&doc, "/name").is_empty());
        let namespace = str_at(&doc, "/documentNamespace");
        assert!(
            namespace.starts_with("https://") && !namespace.contains('#'),
            "{namespace}"
        );
        assert_eq!(
            str_at(&doc, "/creationInfo/created"),
            "2024-11-30T20:53:20Z"
        );
        assert!(str_at(&doc, "/creationInfo/creators/0").starts_with("Tool: "));

        let packages = doc["packages"].as_array().cloned().unwrap_or_default();
        let mut ids = BTreeSet::from(["SPDXRef-DOCUMENT".to_string()]);
        let mut purls = Vec::new();
        for p in &packages {
            let id = str_at(p, "/SPDXID");
            assert!(
                id.strip_prefix("SPDXRef-")
                    .is_some_and(|rest| !rest.is_empty()
                        && rest
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))),
                "{id}"
            );
            assert!(ids.insert(id.to_string()), "SPDXID twice: {id}");
            assert!(!str_at(p, "/name").is_empty(), "{p}");
            assert_eq!(str_at(p, "/downloadLocation"), "NOASSERTION");
            assert_eq!(p["filesAnalyzed"], json!(false));
            for r in p["externalRefs"].as_array().cloned().unwrap_or_default() {
                assert_eq!(str_at(&r, "/referenceCategory"), "PACKAGE-MANAGER");
                assert_eq!(str_at(&r, "/referenceType"), "purl");
                assert_purl(str_at(&r, "/referenceLocator"));
                purls.push(str_at(&r, "/referenceLocator").to_string());
            }
        }
        assert!(purls.contains(
            &"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12".to_string()
        ));
        let relationships = doc["relationships"].as_array().cloned().unwrap_or_default();
        for r in &relationships {
            assert!(ids.contains(str_at(r, "/spdxElementId")), "{r}");
            assert!(ids.contains(str_at(r, "/relatedSpdxElement")), "{r}");
        }
        assert!(
            relationships
                .iter()
                .any(|r| r["relationshipType"] == json!("DESCRIBES")
                    && r["relatedSpdxElement"] == json!("SPDXRef-Root"))
        );
        let os = packages
            .iter()
            .find(|p| p["primaryPackagePurpose"] == json!("OPERATING-SYSTEM"));
        assert_eq!(
            os.map(|p| (str_at(p, "/name"), str_at(p, "/versionInfo"))),
            Some(("debian", "12"))
        );
    }

    #[test]
    fn a_root_naming_no_distribution_gives_packages_no_namespace() {
        for format in [SbomFormat::CycloneDx, SbomFormat::Spdx] {
            let text = document(None, format).to_string();
            assert!(
                text.contains("pkg:deb/openssl@3.0.11-1~deb12u2?arch=amd64"),
                "{text}"
            );
            assert!(!text.contains("distro="), "{text}");
            assert!(!text.contains("\"operating-system\""), "{text}");
        }
    }

    /// Where `tests/fixtures/sbom/make-scanner-fixtures.sh` keeps the
    /// documents it handed the scanners and what each scanner found.
    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sbom")
            .join(name)
    }

    fn purls(doc: &Value) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for c in doc["components"].as_array().into_iter().flatten() {
            if let Some(p) = c["purl"].as_str() {
                out.insert(p.to_string());
            }
        }
        for p in doc["packages"].as_array().into_iter().flatten() {
            for r in p["externalRefs"].as_array().into_iter().flatten() {
                if let Some(p) = r["referenceLocator"].as_str() {
                    out.insert(p.to_string());
                }
            }
        }
        out
    }

    /// The documents the generation script hands Trivy and Grype: a Debian
    /// 12 container carrying an openssl older than a published fix. Written
    /// only when `EBPFSENTINEL_WRITE_SBOM_DIR` names a directory.
    #[test]
    fn writes_the_scanner_input() {
        let cdx = document(Some(debian()), SbomFormat::CycloneDx);
        let spdx = document(Some(debian()), SbomFormat::Spdx);
        let openssl = "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12";
        assert!(purls(&cdx).contains(openssl));
        assert_eq!(purls(&cdx), purls(&spdx));
        if let Some(dir) = std::env::var_os("EBPFSENTINEL_WRITE_SBOM_DIR") {
            let dir = std::path::PathBuf::from(dir);
            for (name, doc) in [("debian-12.cdx.json", &cdx), ("debian-12.spdx.json", &spdx)] {
                let mut text = serde_json::to_string_pretty(doc).unwrap();
                text.push('\n');
                std::fs::write(dir.join(name), text).unwrap();
            }
        }
    }

    /// What the scanners were handed is what the agent writes today, and
    /// each scanner found the advisory the script looked for in openssl.
    /// The fixtures are absent until the script has run against the real
    /// scanners; from then on, a change to the documents that the scanners
    /// have not read fails here until the script runs again.
    #[test]
    fn the_documents_the_scanners_read_are_the_ones_written_today() {
        let Ok(handed) = std::fs::read_to_string(fixture("debian-12.cdx.json")) else {
            return;
        };
        let handed: Value = serde_json::from_str(&handed).unwrap();
        assert_eq!(
            purls(&handed),
            purls(&document(Some(debian()), SbomFormat::CycloneDx)),
            "the documents changed since the scanners read them: run make-scanner-fixtures.sh"
        );
        for report in [
            "trivy-cdx.json",
            "trivy-spdx.json",
            "grype-cdx.json",
            "grype-spdx.json",
        ] {
            let text = std::fs::read_to_string(fixture(report)).unwrap();
            let report_doc: Value = serde_json::from_str(&text).unwrap();
            let wanted = report_doc["looked_for"].as_str().unwrap();
            assert!(
                report_doc["findings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|f| {
                        f["id"].as_str() == Some(wanted) && f["package"].as_str() == Some("openssl")
                    }),
                "{report} does not hold {wanted} on openssl"
            );
        }
    }

    #[test]
    fn no_field_names_a_vulnerability_a_severity_or_a_score() {
        for format in [SbomFormat::CycloneDx, SbomFormat::Spdx] {
            let text = document(Some(debian()), format).to_string().to_lowercase();
            for word in ["vulnerab", "severity", "score", "cvss"] {
                assert!(!text.contains(&format!("\"{word}")), "{word}");
            }
        }
    }
}
