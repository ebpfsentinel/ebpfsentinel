//! The Kubernetes API client, dialled through [`crate::tls`] under the
//! `kubernetes` link, so its handshakes are counted in the posture and held
//! to `outbound_pq_mode` like every other link the agent opens.
//!
//! The service stack is the one `kube` builds for itself (base URI, retry on
//! a server error, service-account token, extra headers) over a connector of
//! ours instead of the one `kube`'s `rustls-tls` feature would bring.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use infrastructure::config::PqMode;
use kube::client::ConfigExt;
use kube::client::retry::RetryPolicy;
use kube::{Client, Config};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tower::retry::RetryLayer;
use tower::{BoxError, ServiceBuilder};

use crate::tls::{self, LINK_KUBERNETES, PeerTrust};

/// The client configuration for the API server `config` names: its
/// authority, read again from the service-account file once a minute as
/// `kube` itself does, or the platform store where the configuration names
/// none.
fn tls_config(config: &Config, mode: PqMode) -> Result<ClientConfig, String> {
    let initial: Vec<CertificateDer<'static>> = config
        .root_cert
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let trust = match &config.root_cert_file {
        Some(path) => PeerTrust::RootsFile {
            path: path.clone(),
            initial,
        },
        None if initial.is_empty() => PeerTrust::Platform(Vec::new()),
        None => PeerTrust::Roots(initial),
    };
    tls::client_config(LINK_KUBERNETES, mode, trust, &[]).map_err(|e| e.to_string())
}

/// A client for the API server in `config`, dialling under the `kubernetes`
/// link with the policy `mode`.
pub(super) fn client(config: &Config, mode: PqMode) -> Result<Client, String> {
    let dialer = Dialer {
        tls: Arc::new(tls_config(config, mode)?),
        mode,
        connect_timeout: config.connect_timeout,
    };
    let http: hyper_util::client::legacy::Client<Dialer, kube::client::Body> =
        hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build(dialer);
    let service = ServiceBuilder::new()
        .layer(config.base_uri_layer())
        .option_layer(
            config
                .default_retry
                .then(|| RetryLayer::new(RetryPolicy::server_retry())),
        )
        .option_layer(config.auth_layer().map_err(|e| e.to_string())?)
        .layer(config.extra_headers_layer().map_err(|e| e.to_string())?)
        .map_err(BoxError::from)
        .service(http);
    Ok(Client::new(service, config.default_namespace.clone()))
}

/// Under `require`, dial the in-cluster API server once and refuse when it
/// offers no post-quantum key exchange. Outside a cluster, or under another
/// mode, nothing is dialled.
///
/// # Errors
///
/// Returns the explanation [`tls::explain_handshake_failure`] gives when the
/// API server turned down every group offered.
pub async fn check_kubernetes_policy() -> Result<(), String> {
    let mode = tls::installed_outbound_mode();
    if mode != PqMode::Require || !super::k8s_enricher::is_running_in_kubernetes() {
        return Ok(());
    }
    let config = match Config::incluster() {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!(%error, "the in-cluster configuration did not load; the API server is checked on its first connection");
            return Ok(());
        }
    };
    let tls = match tls_config(&config, mode) {
        Ok(tls) => tls,
        Err(error) => {
            tracing::warn!(%error, "the API server authority did not load; the API server is checked on its first connection");
            return Ok(());
        }
    };
    let Some(host) = config.cluster_url.host() else {
        return Ok(());
    };
    let port = config.cluster_url.port_u16().unwrap_or(443);
    tls::check_link_policy(LINK_KUBERNETES, Arc::new(tls), mode, host, port, host)
        .await
        .map_err(|reason| format!("the Kubernetes API server at {host}:{port}: {reason}"))
}

/// Opens one TLS connection to the API server per call, under the
/// `kubernetes` link.
#[derive(Clone)]
struct Dialer {
    tls: Arc<ClientConfig>,
    mode: PqMode,
    connect_timeout: Option<Duration>,
}

impl tower::Service<Uri> for Dialer {
    type Response = TokioIo<ApiServerStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = Arc::clone(&self.tls);
        let mode = self.mode;
        let limit = self.connect_timeout;
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the API server address names no host",
                    )
                })?
                .to_owned();
            let port = uri.port_u16().unwrap_or(443);
            let connecting = tls::connect(tls, &host, port, &host);
            let connected = match limit {
                Some(limit) => tokio::time::timeout(limit, connecting).await.map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("the API server at {host}:{port} did not answer in time"),
                    )
                })?,
                None => connecting.await,
            };
            let stream = connected
                .map_err(|e| io::Error::new(e.kind(), tls::explain_handshake_failure(mode, &e)))?;
            Ok(TokioIo::new(ApiServerStream(stream)))
        })
    }
}

/// A TLS stream to the API server, which the HTTP client asks for connection
/// details a bare `tokio-rustls` stream does not give.
struct ApiServerStream(TlsStream<TcpStream>);

impl Connection for ApiServerStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl AsyncRead for ApiServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ApiServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}
