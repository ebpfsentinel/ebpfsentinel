//! The one OTLP transport this agent exports through.
//!
//! Alerts and flow records are two signals on one wire: an estate running a
//! collector configures it once, and both reach it with the same protocol,
//! the same credential and the same trust decision. That is why the exporter,
//! the resource and the scope are built here rather than once per sender -
//! two copies of this would be two places for an endpoint, a certificate
//! authority or a timeout to drift apart, and the drift would only show on
//! the signal nobody was watching.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::Uri;
use domain::common::error::DomainError;
use domain::egress::EgressPolicy;
use hyper_util::rt::TokioIo;
use infrastructure::config::{OtlpExportConfig, OtlpProtocol, PqMode};
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{LogExporter, SdkLoggerProvider};
use tokio::net::TcpStream;
use tokio_rustls::rustls::ClientConfig;
use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint};

use crate::alert::otlp_record::{OtlpResourceEnv, resource_attributes};
use crate::egress::EgressGuardResolver;
use crate::tls::{self, LINK_OTLP, PeerTrust};

/// A logger provider on the collector the configuration names.
///
/// The block is taken whole rather than field by field because what the
/// exporter needs is the protocol, the credential and the trust decision
/// together: which of them applies depends on the other two. `destination` is
/// the label the caller counts under, and is used here only to say which
/// signal an unverified collector is being accepted for.
///
/// A collector behind `https://` is dialled through [`crate::tls`] under the
/// `otlp` link, whichever protocol carries the records, so its handshakes
/// are counted in the posture and held to `outbound_pq_mode`.
///
/// Every dial is held to `egress`: the collector's name is resolved by the
/// agent and refused when any address it resolves to is one the policy
/// closes, on each connection rather than once at start, and no proxy is
/// read from the environment.
///
/// # Errors
///
/// Returns [`DomainError::EngineError`] when the protocol is not one of the
/// two accepted words, when a configured certificate authority cannot be
/// read, or when the exporter itself refuses to start.
pub fn build_logger_provider(
    config: &OtlpExportConfig,
    egress: &EgressPolicy,
    destination: &str,
) -> Result<SdkLoggerProvider, DomainError> {
    let protocol = config
        .protocol()
        .map_err(|e| DomainError::EngineError(e.to_string()))?;
    let timeout = Duration::from_millis(config.timeout_ms);
    let headers: Vec<(String, String)> = config
        .headers
        .iter()
        .flatten()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let collector = tls_collector(&config.endpoint);
    let guard = EgressGuardResolver::new(egress.clone());
    if collector.is_some() && !config.verify_tls {
        tracing::warn!(
            destination,
            "TLS certificate verification disabled, the collector is not authenticated"
        );
    }

    let exporter = match protocol {
        OtlpProtocol::Http => {
            let builder = opentelemetry_otlp::LogExporter::builder()
                .with_http()
                .with_endpoint(http_logs_endpoint(&config.endpoint))
                .with_timeout(timeout)
                .with_headers(headers.into_iter().collect())
                .with_http_client(http_client(config, collector.is_some(), &guard, timeout)?);
            builder.build().map_err(|e| {
                DomainError::EngineError(format!("OTLP HTTP exporter init failed: {e}"))
            })?
        }
        OtlpProtocol::Grpc => {
            let tls = collector.is_some();
            let target = match collector {
                Some(collector) => collector,
                None => plain_collector(&config.endpoint)?,
            };
            opentelemetry_otlp::LogExporter::builder()
                .with_tonic()
                .with_endpoint(&config.endpoint)
                .with_timeout(timeout)
                .with_metadata(metadata(&headers)?)
                .with_channel(grpc_channel(config, &target, tls, guard, timeout)?)
                .build()
                .map_err(|e| {
                    DomainError::EngineError(format!("OTLP gRPC exporter init failed: {e}"))
                })?
        }
    };

    Ok(build_provider(exporter))
}

/// Under `outbound_pq_mode: require`, dial the collector once and refuse
/// when it offers no post-quantum key exchange. A collector on plain HTTP,
/// or one that does not answer, is left to the exporter.
///
/// # Errors
///
/// Returns [`DomainError::EngineError`] naming the collector and the reason
/// when it turned down every group offered, or when the configuration that
/// would dial it does not load.
pub async fn check_policy(config: &OtlpExportConfig) -> Result<(), DomainError> {
    let mode = tls::installed_outbound_mode();
    let Some(collector) = tls_collector(&config.endpoint) else {
        return Ok(());
    };
    if mode != PqMode::Require {
        return Ok(());
    }
    let protocol = config
        .protocol()
        .map_err(|e| DomainError::EngineError(e.to_string()))?;
    let alpn: &[&[u8]] = match protocol {
        OtlpProtocol::Grpc => &[b"h2"],
        OtlpProtocol::Http => &[],
    };
    let tls = Arc::new(client_config(config, mode, alpn)?);
    tls::check_link_policy(
        LINK_OTLP,
        tls,
        mode,
        &collector.host,
        collector.port,
        &collector.host,
    )
    .await
    .map_err(|reason| {
        DomainError::EngineError(format!(
            "the OTLP collector at {}:{}: {reason}",
            collector.host, collector.port
        ))
    })
}

/// A collector reached over TLS: the address it is dialled at.
struct Collector {
    host: String,
    port: u16,
    authority: String,
}

/// The collector an `https://` endpoint names, or `None` for any other
/// endpoint, which the exporter dials in clear.
fn tls_collector(endpoint: &str) -> Option<Collector> {
    let uri: Uri = endpoint.trim().parse().ok()?;
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let authority = uri.authority()?.as_str().to_owned();
    Some(Collector {
        host: uri.host()?.to_owned(),
        port: uri.port_u16().unwrap_or(443),
        authority,
    })
}

/// The collector an `http://` endpoint names, dialled in clear.
fn plain_collector(endpoint: &str) -> Result<Collector, DomainError> {
    let invalid = || DomainError::EngineError(format!("OTLP endpoint '{endpoint}' names no host"));
    let uri: Uri = endpoint.trim().parse().map_err(|_| invalid())?;
    let authority = uri.authority().ok_or_else(invalid)?.as_str().to_owned();
    Ok(Collector {
        host: uri.host().ok_or_else(invalid)?.to_owned(),
        port: uri.port_u16().unwrap_or(80),
        authority,
    })
}

/// Resolve `host`, keep the addresses `guard` admits or refuse the name
/// when any is closed, and connect to the first that answers.
async fn dial(guard: &EgressGuardResolver, host: &str, port: u16) -> io::Result<TcpStream> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((bare, port)).await?.collect();
    let admitted = guard
        .admit(bare, addrs)
        .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        format!("'{host}' resolved to nothing"),
    );
    for addr in admitted {
        match TcpStream::connect(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The client configuration the collector is dialled with, under the `otlp`
/// link: the platform roots and the configured authority, or any certificate
/// where verification was turned off.
fn client_config(
    config: &OtlpExportConfig,
    mode: PqMode,
    alpn: &[&[u8]],
) -> Result<ClientConfig, DomainError> {
    let trust = if config.verify_tls {
        let extra = match config.ca_cert.as_deref() {
            Some(ca_cert) => tls::read_roots(Path::new(ca_cert)).map_err(|e| {
                DomainError::EngineError(format!(
                    "OTLP certificate authority '{ca_cert}' could not be read: {e}"
                ))
            })?,
            None => Vec::new(),
        };
        PeerTrust::Platform(extra)
    } else {
        PeerTrust::Unverified
    };
    tls::client_config(LINK_OTLP, mode, trust, alpn)
        .map_err(|e| DomainError::EngineError(format!("OTLP TLS configuration failed: {e}")))
}

/// The configured headers as gRPC metadata, since a header on this transport
/// is a metadata entry rather than an HTTP header.
pub(crate) fn metadata(headers: &[(String, String)]) -> Result<MetadataMap, DomainError> {
    let mut map = MetadataMap::with_capacity(headers.len());
    for (name, value) in headers {
        let key = MetadataKey::from_bytes(name.to_ascii_lowercase().as_bytes()).map_err(|_| {
            DomainError::EngineError(format!(
                "OTLP header name '{name}' is not a valid gRPC metadata key"
            ))
        })?;
        let value = MetadataValue::try_from(value.as_str()).map_err(|_| {
            DomainError::EngineError(format!("value of OTLP header '{name}' is not sendable"))
        })?;
        map.insert(key, value);
    }
    Ok(map)
}

/// The gRPC channel to the collector, every connection dialled by the agent
/// under the egress policy and, behind `https://`, completed under the `otlp`
/// link offering `h2`, as a gRPC server expects.
///
/// The channel is lazy: nothing is dialled until the first export, and a
/// refusal or a handshake refused there says why in the exporter's error.
fn grpc_channel(
    config: &OtlpExportConfig,
    collector: &Collector,
    tls_on: bool,
    guard: EgressGuardResolver,
    timeout: Duration,
) -> Result<Channel, DomainError> {
    let mode = tls::installed_outbound_mode();
    let tls = if tls_on {
        Some(Arc::new(client_config(config, mode, &[b"h2"])?))
    } else {
        None
    };
    let invalid =
        |e: &dyn std::fmt::Display| DomainError::EngineError(format!("OTLP endpoint: {e}"));
    let scheme = if tls_on { "https" } else { "http" };
    let origin: Uri = format!("{scheme}://{}", collector.authority)
        .parse()
        .map_err(|e| invalid(&e))?;
    let host = collector.host.clone();
    let port = collector.port;
    // The address in the endpoint is never dialled by tonic: the connector
    // decides where the bytes go, held to the egress policy, and TLS is
    // already inside the stream it returns. The origin is what the requests
    // name.
    let channel = Endpoint::from_shared(format!("http://{}", collector.authority))
        .map_err(|e| invalid(&e))?
        .origin(origin)
        .timeout(timeout)
        .connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
            let tls = tls.clone();
            let host = host.clone();
            let guard = guard.clone();
            async move {
                let tcp = dial(&guard, &host, port).await?;
                if let Some(tls) = tls {
                    tls::handshake(tls, tcp, &host)
                        .await
                        .map(|stream| TokioIo::new(Box::new(stream) as Box<dyn Stream>))
                        .map_err(|e| {
                            io::Error::new(e.kind(), tls::explain_handshake_failure(mode, &e))
                        })
                } else {
                    let _ = tcp.set_nodelay(true);
                    Ok(TokioIo::new(Box::new(tcp) as Box<dyn Stream>))
                }
            }
        }));
    Ok(channel)
}

/// A connection the gRPC channel reads and writes, in clear or under TLS.
trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Stream for T {}

/// The HTTP client the exporter posts through: names resolved under the
/// egress policy, no redirect followed, no proxy read from the environment,
/// and behind `https://` its TLS built under the `otlp` link.
///
/// It is a blocking client on purpose. The batch processor exports from a
/// dedicated thread of its own, which carries no Tokio reactor, so an async
/// client would reach the connector and find nothing to register the socket
/// with. A blocking client owns the runtime it drives, so it answers from any
/// thread, and the export is already off the path that produced the record.
/// An address literal is never resolved, so the configuration refuses one the
/// policy closes before this client exists.
fn http_client(
    config: &OtlpExportConfig,
    tls_on: bool,
    guard: &EgressGuardResolver,
    timeout: Duration,
) -> Result<reqwest::blocking::Client, DomainError> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(guard.clone()));
    if tls_on {
        let tls = client_config(config, tls::installed_outbound_mode(), &[])?;
        builder = builder.tls_backend_preconfigured(tls);
    }
    // A blocking client refuses to be built from inside a runtime, which is
    // where the agent wires its sinks: the build runs on a thread of its own.
    std::thread::scope(|scope| scope.spawn(|| builder.build()).join())
        .map_err(|_| DomainError::EngineError("OTLP HTTP client init panicked".to_owned()))?
        .map_err(|e| DomainError::EngineError(format!("OTLP HTTP client init failed: {e}")))
}

/// The scope every record this agent exports is written under.
pub(crate) fn scope() -> InstrumentationScope {
    InstrumentationScope::builder("ebpfsentinel")
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}

/// Build the provider with the resource that says which agent a record came
/// from, so a collector holding a fleet can tell two of them apart.
pub(crate) fn build_provider<E: LogExporter + 'static>(exporter: E) -> SdkLoggerProvider {
    let attributes = resource_attributes(&OtlpResourceEnv::from_process());
    let resource = Resource::builder_empty()
        .with_attributes(
            attributes
                .into_iter()
                .map(|(key, value)| KeyValue::new(key, value)),
        )
        .build();

    SdkLoggerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build()
}

/// Resolve the OTLP/HTTP logs URL from a configured endpoint.
///
/// The SDK only appends the signal path (`/v1/logs`) when the endpoint comes
/// from the generic `OTEL_EXPORTER_OTLP_ENDPOINT` variable; an endpoint passed
/// programmatically is used verbatim. Configuration here names a collector
/// (`http://otel-collector:4318`), so without this the exporter would POST to
/// `/` and every spec-compliant collector would reject it. An endpoint that
/// already carries a path is left untouched, so a full signal URL still works.
fn http_logs_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    // Everything after the scheme; a remaining '/' means a path was given.
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    if after_scheme.contains('/') {
        endpoint.to_string()
    } else {
        format!("{trimmed}/v1/logs")
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::http_logs_endpoint;

    #[test]
    fn bare_collector_endpoint_gains_the_signal_path() {
        assert_eq!(
            http_logs_endpoint("http://otel-collector:4318"),
            "http://otel-collector:4318/v1/logs"
        );
    }

    #[test]
    fn trailing_slash_does_not_double_up() {
        assert_eq!(
            http_logs_endpoint("http://otel-collector:4318/"),
            "http://otel-collector:4318/v1/logs"
        );
    }

    #[test]
    fn explicit_signal_url_is_left_alone() {
        assert_eq!(
            http_logs_endpoint("http://otel-collector:4318/v1/logs"),
            "http://otel-collector:4318/v1/logs"
        );
    }

    #[test]
    fn custom_path_is_left_alone() {
        assert_eq!(
            http_logs_endpoint("https://gateway.example/otlp/v1/logs"),
            "https://gateway.example/otlp/v1/logs"
        );
    }

    #[test]
    fn host_without_scheme_still_resolves() {
        assert_eq!(
            http_logs_endpoint("otel-collector:4318"),
            "otel-collector:4318/v1/logs"
        );
    }
}

#[cfg(test)]
mod egress_tests {
    use super::{EgressGuardResolver, dial};
    use domain::egress::EgressPolicy;

    #[tokio::test]
    async fn a_collector_the_policy_closes_is_never_dialled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback listener");
        let port = listener.local_addr().expect("its address").port();

        let closed = EgressGuardResolver::new(EgressPolicy::default());
        let refused = dial(&closed, "127.0.0.1", port)
            .await
            .expect_err("loopback is closed by default");
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            refused.to_string().contains("egress.allow_private"),
            "{refused}"
        );

        let listed = EgressGuardResolver::new(
            EgressPolicy::from_entries(&["127.0.0.1".to_string()]).expect("a valid entry"),
        );
        assert!(dial(&listed, "127.0.0.1", port).await.is_ok());
    }
}
