//! The distribution a root says it is, and the package URL each package
//! read in it carries.
//!
//! A root names its distribution in `os-release`: `/etc/os-release`, else
//! `/usr/lib/os-release`, relative to that root. The file is shell-style
//! `KEY=value` lines; `ID` and `VERSION_ID` are the two a scanner needs to
//! pick the right advisory feed. Those bytes come from inside a container
//! and are parsed as untrusted input: a value outside the characters the
//! format allows is dropped rather than carried.
//!
//! A package URL is `pkg:<type>/<namespace>/<name>@<version>?<qualifiers>`,
//! the namespace being the distribution's `ID` and the `distro` qualifier
//! `<ID>-<VERSION_ID>`. A root whose distribution is unknown gives URLs
//! with neither, which a scanner reads as a package of no known feed
//! rather than as a package of the wrong one.

use serde::{Deserialize, Serialize};

use super::entity::{Package, PackageManager};
use super::gobuild::GoModule;

/// The longest `ID` or `VERSION_ID` carried.
const FIELD_MAX: usize = 64;

/// What a root's `os-release` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Distribution {
    /// `debian`, `ubuntu`, `alpine`, `rhel` and the like: lower-case
    /// letters, digits, `.`, `_` and `-`.
    pub id: String,
    /// `12`, `24.04`, `3.21.3`; absent on rolling distributions.
    pub version_id: Option<String>,
}

impl Distribution {
    /// The `distro` qualifier of a package URL: `debian-12`, or the bare
    /// `ID` when there is no version.
    #[must_use]
    pub fn qualifier(&self) -> String {
        match &self.version_id {
            Some(version) => format!("{}-{version}", self.id),
            None => self.id.clone(),
        }
    }
}

/// Read `ID` and `VERSION_ID` out of an `os-release` file.
///
/// `None` when the file names no `ID` the format allows. A `VERSION_ID`
/// outside the format is dropped and the `ID` kept.
#[must_use]
pub fn parse_os_release(text: &str) -> Option<Distribution> {
    let mut id = None;
    let mut version_id = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ID" => id = unquote(raw.trim()).filter(|v| valid_id(v)),
            "VERSION_ID" => version_id = unquote(raw.trim()).filter(|v| valid_version(v)),
            _ => {}
        }
    }
    id.map(|id| Distribution { id, version_id })
}

/// The value of one assignment, its quotes and backslash escapes undone.
/// `None` for an unterminated quote.
fn unquote(raw: &str) -> Option<String> {
    let mut chars = raw.chars();
    let quote = match raw.chars().next() {
        Some(q @ ('"' | '\'')) => {
            chars.next();
            Some(q)
        }
        _ => None,
    };
    let mut out = String::new();
    loop {
        match chars.next() {
            None => return if quote.is_some() { None } else { Some(out) },
            Some(c) if Some(c) == quote => return Some(out),
            Some('\\') if quote != Some('\'') => out.push(chars.next()?),
            Some(c) => out.push(c),
        }
        if out.len() > FIELD_MAX {
            return None;
        }
    }
}

/// `ID`: lower-case letters, digits, `.`, `_` and `-`, as the format says.
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= FIELD_MAX
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `VERSION_ID`: the same, upper-case letters allowed.
fn valid_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= FIELD_MAX
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The package URL of one package read in a root of distribution
/// `distribution`.
///
/// dpkg gives `pkg:deb`, rpm `pkg:rpm` and apk `pkg:apk`. A dpkg version
/// keeps its epoch, as Debian's feeds write it; an rpm epoch moves to the
/// `epoch` qualifier, as rpm's purl type asks.
#[must_use]
pub fn package_url(package: &Package, distribution: Option<&Distribution>) -> String {
    let kind = match package.manager {
        PackageManager::Dpkg => "deb",
        PackageManager::Rpm => "rpm",
        PackageManager::Apk => "apk",
    };
    let (epoch, version) = match package.manager {
        PackageManager::Rpm => match package.version.split_once(':') {
            Some((epoch, rest))
                if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (Some(epoch), rest)
            }
            _ => (None, package.version.as_str()),
        },
        PackageManager::Dpkg | PackageManager::Apk => (None, package.version.as_str()),
    };
    let mut url = format!("pkg:{kind}/");
    if let Some(d) = distribution {
        url.push_str(&encode(&d.id, false));
        url.push('/');
    }
    url.push_str(&encode(&package.name, false));
    if !version.is_empty() {
        url.push('@');
        url.push_str(&encode(version, true));
    }
    // Qualifiers in key order, as the canonical form wants them.
    let mut qualifiers = Vec::new();
    if let Some(arch) = package.arch.as_deref().filter(|a| !a.is_empty()) {
        qualifiers.push(("arch", arch.to_owned()));
    }
    if let Some(d) = distribution {
        qualifiers.push(("distro", d.qualifier()));
    }
    if let Some(epoch) = epoch {
        qualifiers.push(("epoch", epoch.to_owned()));
    }
    push_qualifiers(&mut url, &qualifiers);
    url
}

/// The package URL of one Go module, `pkg:golang/<path>@<version>`: the
/// module that took its place when a `replace` directive names one, and no
/// version for a module built from a working tree.
#[must_use]
pub fn go_module_url(module: &GoModule) -> String {
    let (path, version) = match &module.replaced_by {
        Some(r) if !r.path.starts_with('.') && !r.path.starts_with('/') => {
            (r.path.as_str(), r.version.as_str())
        }
        _ => (module.path.as_str(), module.version.as_str()),
    };
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| encode(s, false))
        .collect();
    let mut url = format!("pkg:golang/{}", segments.join("/"));
    if !version.is_empty() && version != "(devel)" {
        url.push('@');
        url.push_str(&encode(version, true));
    }
    url
}

fn push_qualifiers(url: &mut String, qualifiers: &[(&str, String)]) {
    for (i, (key, value)) in qualifiers.iter().enumerate() {
        url.push(if i == 0 { '?' } else { '&' });
        url.push_str(key);
        url.push('=');
        url.push_str(&encode(value, false));
    }
}

/// Percent-encode everything but the characters a package URL leaves bare:
/// letters, digits, `.`, `-`, `_`, `~`, and `:` in a version.
fn encode(value: &str, version: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'-' | b'_' | b'~')
            || (version && b == b':')
        {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::entity::PackageState;
    use super::super::gobuild::GoReplacement;
    use super::*;

    fn package(manager: PackageManager, name: &str, version: &str, arch: Option<&str>) -> Package {
        Package {
            manager,
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch.map(str::to_owned),
            state: PackageState::Installed,
            files: None,
        }
    }

    fn debian() -> Distribution {
        Distribution {
            id: "debian".to_owned(),
            version_id: Some("12".to_owned()),
        }
    }

    #[test]
    fn debian_os_release_names_debian_12() {
        let text = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\n\
                    VERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nID=debian\n";
        assert_eq!(parse_os_release(text), Some(debian()));
    }

    #[test]
    fn single_quotes_comments_and_escapes_are_undone() {
        let text = "# a comment\nID='alpine'\nVERSION_ID=\"3.21\\.3\"\n";
        assert_eq!(
            parse_os_release(text),
            Some(Distribution {
                id: "alpine".to_owned(),
                version_id: Some("3.21.3".to_owned()),
            })
        );
    }

    #[test]
    fn a_rolling_distribution_has_no_version() {
        let parsed = parse_os_release("ID=arch\nBUILD_ID=rolling\n");
        assert_eq!(
            parsed,
            Some(Distribution {
                id: "arch".to_owned(),
                version_id: None,
            })
        );
        assert_eq!(parsed.map(|d| d.qualifier()), Some("arch".to_owned()));
    }

    #[test]
    fn an_id_outside_the_format_names_no_distribution() {
        assert_eq!(parse_os_release("ID=\"Debian GNU\"\nVERSION_ID=12\n"), None);
        assert_eq!(parse_os_release("ID=deb/../ian\n"), None);
        assert_eq!(parse_os_release("ID=\"debian\n"), None);
        assert_eq!(parse_os_release(&format!("ID={}\n", "a".repeat(65))), None);
        assert_eq!(parse_os_release("NAME=nothing\n"), None);
        assert_eq!(parse_os_release(""), None);
    }

    #[test]
    fn a_version_outside_the_format_is_dropped_and_the_id_kept() {
        assert_eq!(
            parse_os_release("ID=debian\nVERSION_ID=\"12 bookworm\"\n"),
            Some(Distribution {
                id: "debian".to_owned(),
                version_id: None,
            })
        );
    }

    #[test]
    fn a_dpkg_package_keeps_its_epoch_in_the_version() {
        let p = package(
            PackageManager::Dpkg,
            "openssl",
            "3.0.11-1~deb12u2",
            Some("amd64"),
        );
        assert_eq!(
            package_url(&p, Some(&debian())),
            "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"
        );
        let p = package(
            PackageManager::Dpkg,
            "libc6",
            "1:2.36-9+deb12u4",
            Some("amd64"),
        );
        assert_eq!(
            package_url(&p, Some(&debian())),
            "pkg:deb/debian/libc6@1:2.36-9%2Bdeb12u4?arch=amd64&distro=debian-12"
        );
    }

    #[test]
    fn an_rpm_epoch_moves_to_its_qualifier() {
        let rocky = Distribution {
            id: "rocky".to_owned(),
            version_id: Some("9.4".to_owned()),
        };
        let p = package(
            PackageManager::Rpm,
            "openssl-libs",
            "1:3.0.7-27.el9",
            Some("x86_64"),
        );
        assert_eq!(
            package_url(&p, Some(&rocky)),
            "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-9.4&epoch=1"
        );
    }

    #[test]
    fn an_apk_package_without_a_known_distribution_has_no_namespace() {
        let p = package(PackageManager::Apk, "musl", "1.2.5-r9", Some("x86_64"));
        assert_eq!(package_url(&p, None), "pkg:apk/musl@1.2.5-r9?arch=x86_64");
        assert_eq!(
            package_url(
                &package(PackageManager::Apk, "musl", "1.2.5-r9", None),
                None
            ),
            "pkg:apk/musl@1.2.5-r9"
        );
    }

    #[test]
    fn characters_a_url_cannot_carry_are_encoded() {
        let p = package(PackageManager::Dpkg, "g++", "4:12.2.0-3", None);
        assert_eq!(
            package_url(&p, Some(&debian())),
            "pkg:deb/debian/g%2B%2B@4:12.2.0-3?distro=debian-12"
        );
    }

    #[test]
    fn a_go_module_reads_as_its_replacement_and_a_working_tree_has_no_version() {
        let plain = GoModule {
            path: "golang.org/x/net".to_owned(),
            version: "v0.23.0".to_owned(),
            replaced_by: None,
        };
        assert_eq!(go_module_url(&plain), "pkg:golang/golang.org/x/net@v0.23.0");
        let replaced = GoModule {
            replaced_by: Some(GoReplacement {
                path: "github.com/fork/net".to_owned(),
                version: "v0.24.0".to_owned(),
            }),
            ..plain.clone()
        };
        assert_eq!(
            go_module_url(&replaced),
            "pkg:golang/github.com/fork/net@v0.24.0"
        );
        let local = GoModule {
            replaced_by: Some(GoReplacement {
                path: "../net".to_owned(),
                version: "(devel)".to_owned(),
            }),
            ..plain.clone()
        };
        assert_eq!(go_module_url(&local), "pkg:golang/golang.org/x/net@v0.23.0");
        let main = GoModule {
            path: "example.com/app".to_owned(),
            version: "(devel)".to_owned(),
            replaced_by: None,
        };
        assert_eq!(go_module_url(&main), "pkg:golang/example.com/app");
    }
}
