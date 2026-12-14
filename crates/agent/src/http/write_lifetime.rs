//! How long what a write changed lasts, said on the answer to the write.
//!
//! The configuration file is what a restart reads and what a reload reads
//! again. Some writes change only the running agent and are taken back by the
//! next reload; some survive a reload and end at a restart; some are written
//! down and come back after a restart; some change the file itself; some leave
//! nothing behind. A caller should not have to learn which from the
//! documentation alone, so every accepted write answers with one header,
//! [`HEADER`], whose value is one of the [`Lifetime`] names.
//!
//! [`WRITE_LIFETIMES`] is the one place the decision is made: the router
//! asserts that every route it mounts outside `GET` has exactly one row here
//! and that every row is mounted, the `OpenAPI` document carries the header on
//! the success answers of every row, and the documentation's lifetime table
//! is read off it.

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

/// The header every accepted write answers with.
pub const HEADER: &str = "ebpfsentinel-lifetime";

/// How long what a write changed lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// The next configuration reload puts back what the configuration file
    /// says, and so does a restart.
    UntilReload,
    /// A configuration reload keeps it; a restart drops it and starts from
    /// the configuration file.
    UntilRestart,
    /// Written down with its time to live: a reload keeps it, and a restart
    /// puts it back for the time it has left, when the agent has a storage
    /// path. It ends when its time runs out.
    UntilExpiry,
    /// Written to the agent's own store: a reload and a restart both keep it.
    /// A setting kept this way is in the configuration overlay, laid over
    /// the configuration file until it is dropped.
    Stored,
    /// Written to the configuration file: a reload and a restart both apply
    /// it.
    ConfigFile,
    /// An action that leaves no setting behind.
    None,
}

impl Lifetime {
    /// Every lifetime, in the order the documentation lists them.
    pub const ALL: [Self; 6] = [
        Self::UntilReload,
        Self::UntilRestart,
        Self::UntilExpiry,
        Self::Stored,
        Self::ConfigFile,
        Self::None,
    ];

    /// The header value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UntilReload => "until-reload",
            Self::UntilRestart => "until-restart",
            Self::UntilExpiry => "until-expiry",
            Self::Stored => "stored",
            Self::ConfigFile => "config-file",
            Self::None => "none",
        }
    }

    /// What the value means, in the words the `OpenAPI` document uses.
    pub fn meaning(self) -> &'static str {
        match self {
            Self::UntilReload => {
                "the next configuration reload puts back what the configuration file says, and so does a restart"
            }
            Self::UntilRestart => {
                "a configuration reload keeps it; a restart drops it and starts from the configuration file"
            }
            Self::UntilExpiry => {
                "written down with its time to live: a reload keeps it, a restart puts it back for the time it has left when the agent has a storage path, and it ends when its time runs out"
            }
            Self::Stored => "written to the agent's store: a reload and a restart both keep it",
            Self::ConfigFile => {
                "written to the configuration file: a reload and a restart both apply it"
            }
            Self::None => "an action that leaves no setting behind",
        }
    }
}

/// The lifetime of every write route, by method and mounted path.
pub const WRITE_LIFETIMES: &[(&str, &str, Lifetime)] = &[
    // A rule written through the API is kept by a reload beside the file's
    // rules. Deleting a rule the file gave lasts until the next reload, which
    // installs the file's rules again; deleting one the API wrote is not
    // undone by a reload or a restart, so the handler answers that one with
    // `until-restart` itself. The row holds the file rule's lifetime, the
    // shorter of the two.
    ("POST", "/api/v1/firewall/rules", Lifetime::UntilRestart),
    (
        "DELETE",
        "/api/v1/firewall/rules/{id}",
        Lifetime::UntilReload,
    ),
    ("POST", "/api/v1/firewall/l7-rules", Lifetime::Stored),
    ("DELETE", "/api/v1/firewall/l7-rules/{id}", Lifetime::Stored),
    ("POST", "/api/v1/learning/sessions", Lifetime::Stored),
    (
        "POST",
        "/api/v1/learning/sessions/{id}/stop",
        Lifetime::Stored,
    ),
    ("POST", "/api/v1/netpol/replay", Lifetime::None),
    ("POST", "/api/v1/trace", Lifetime::None),
    ("PATCH", "/api/v1/ips/rules/{id}", Lifetime::UntilReload),
    // The blacklist is shared across reloads and written to the mitigation
    // store, which puts an entry back after a restart for the time it has
    // left; a removal is written there too.
    ("POST", "/api/v1/ips/blacklist", Lifetime::UntilExpiry),
    ("DELETE", "/api/v1/ips/blacklist/{ip}", Lifetime::Stored),
    // The writes below are kept in the configuration overlay, laid over the
    // file by every reload and every start. An agent with no storage path, or
    // a write the file could not carry, answers `until-reload` itself; one
    // set to `agent.api_writes: refuse` refuses them.
    ("POST", "/api/v1/ratelimit/rules", Lifetime::Stored),
    ("DELETE", "/api/v1/ratelimit/rules/{id}", Lifetime::Stored),
    (
        "POST",
        "/api/v1/alerts/{id}/false-positive",
        Lifetime::Stored,
    ),
    ("PATCH", "/api/v1/alerts/{id}/triage", Lifetime::Stored),
    ("POST", "/api/v1/alerts/triage", Lifetime::Stored),
    ("POST", "/api/v1/threatintel/feeds/refresh", Lifetime::None),
    ("POST", "/api/v1/nat/nptv6", Lifetime::Stored),
    ("DELETE", "/api/v1/nat/nptv6/{id}", Lifetime::Stored),
    // External content stays while the alias stays external.
    (
        "PUT",
        "/api/v1/aliases/{id}/content",
        Lifetime::UntilRestart,
    ),
    ("POST", "/api/v1/ddos/policies", Lifetime::Stored),
    ("DELETE", "/api/v1/ddos/policies/{id}", Lifetime::Stored),
    ("POST", "/api/v1/config/reload", Lifetime::None),
    // Dropping an overlay entry is itself kept: the store no longer holds
    // it, so a reload and a restart both run what the file says.
    ("DELETE", "/api/v1/config/overlay", Lifetime::Stored),
    ("POST", "/api/v1/agent/stop", Lifetime::None),
    ("PUT", "/api/v1/config/{section}", Lifetime::ConfigFile),
    ("POST", "/api/v1/config/{section}/validate", Lifetime::None),
    ("POST", "/api/v1/conntrack/flush", Lifetime::None),
    ("DELETE", "/api/v1/dns/cache", Lifetime::None),
    ("POST", "/api/v1/domains/blocklist", Lifetime::Stored),
    (
        "DELETE",
        "/api/v1/domains/blocklist/{domain}",
        Lifetime::Stored,
    ),
    ("POST", "/api/v1/routing/gateways", Lifetime::Stored),
    ("DELETE", "/api/v1/routing/gateways/{id}", Lifetime::Stored),
    ("POST", "/api/v1/zones", Lifetime::Stored),
    ("DELETE", "/api/v1/zones/{id}", Lifetime::Stored),
    ("POST", "/api/v1/zones/policies", Lifetime::Stored),
    ("DELETE", "/api/v1/zones/policies/{id}", Lifetime::Stored),
    ("POST", "/api/v1/lb/services", Lifetime::Stored),
    ("DELETE", "/api/v1/lb/services/{id}", Lifetime::Stored),
    ("POST", "/api/v1/lb/vips", Lifetime::Stored),
    // The grant also ends when its seconds run out, and a reload that
    // changes the elected role takes it back.
    ("POST", "/api/v1/lb/vips/grant", Lifetime::UntilRestart),
    ("POST", "/api/v1/qos/pipes", Lifetime::Stored),
    ("DELETE", "/api/v1/qos/pipes/{id}", Lifetime::Stored),
    ("POST", "/api/v1/qos/queues", Lifetime::Stored),
    ("DELETE", "/api/v1/qos/queues/{id}", Lifetime::Stored),
    ("POST", "/api/v1/qos/classifiers", Lifetime::Stored),
    ("DELETE", "/api/v1/qos/classifiers/{id}", Lifetime::Stored),
    ("POST", "/api/v1/responses/manual", Lifetime::UntilExpiry),
    ("DELETE", "/api/v1/responses/{id}", Lifetime::Stored),
    // A capture also ends at its duration.
    ("POST", "/api/v1/captures/manual", Lifetime::UntilRestart),
    ("DELETE", "/api/v1/captures/{id}", Lifetime::None),
    (
        "POST",
        "/api/v1/attestation/activate-credential",
        Lifetime::None,
    ),
];

/// The lifetime of a write, or `None` for a route this table does not know.
#[must_use]
pub fn lifetime_of(method: &str, path: &str) -> Option<Lifetime> {
    WRITE_LIFETIMES
        .iter()
        .find(|(m, p, _)| *m == method && *p == path)
        .map(|(_, _, lifetime)| *lifetime)
}

/// Say on every accepted write how long what it changed lasts.
///
/// A refusal changed nothing and carries no header; a handler that already
/// set one is left alone.
pub async fn stamp(request: Request, next: Next) -> Response {
    let lifetime = request
        .extensions()
        .get::<MatchedPath>()
        .and_then(|path| lifetime_of(request.method().as_str(), path.as_str()));
    let mut response = next.run(request).await;
    if let Some(lifetime) = lifetime
        && response.status().is_success()
        && !response.headers().contains_key(HEADER)
    {
        response.headers_mut().insert(
            HeaderName::from_static(HEADER),
            HeaderValue::from_static(lifetime.as_str()),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_is_a_valid_header_value_and_names_one_lifetime() {
        let mut seen = std::collections::HashSet::new();
        for lifetime in Lifetime::ALL {
            assert!(HeaderValue::from_str(lifetime.as_str()).is_ok());
            assert!(seen.insert(lifetime.as_str()));
            assert!(!lifetime.meaning().is_empty());
        }
    }

    #[test]
    fn a_write_is_found_by_method_and_mounted_path() {
        assert_eq!(
            lifetime_of("POST", "/api/v1/firewall/rules"),
            Some(Lifetime::UntilRestart)
        );
        assert_eq!(
            lifetime_of("DELETE", "/api/v1/firewall/rules/{id}"),
            Some(Lifetime::UntilReload)
        );
        assert_eq!(lifetime_of("GET", "/api/v1/firewall/rules"), None);
    }

    #[test]
    fn no_route_has_two_rows() {
        let mut seen = std::collections::HashSet::new();
        for (method, path, _) in WRITE_LIFETIMES {
            assert!(seen.insert((*method, *path)), "{method} {path} twice");
        }
    }
}
