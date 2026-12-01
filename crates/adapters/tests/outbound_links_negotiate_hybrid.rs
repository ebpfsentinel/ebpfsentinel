//! The links the agent dials without a TLS configuration of its own - threat
//! intelligence feeds, `CrowdSec`, `GeoIP` downloads, webhooks, OIDC discovery
//! and JWKS, the anonymous heartbeat, alias resolution and SMTP alerts - all
//! take the process-default provider the agent installs at start-up. These
//! tests complete a real handshake through the same two client stacks those
//! adapters use, `reqwest` and `lettre`, against a local server, and read the
//! group that was negotiated on both ends.
//!
//! The OTLP exporter and the Kubernetes client cannot take the default: the
//! gRPC channel and the API client each need a configuration in hand. They
//! build it from `adapters::tls` under links of their own, `otlp` and
//! `kubernetes`, and the tests here dial a local server with that same
//! configuration, read the group back under the link's name, and check that
//! `require` refuses a peer that offers no hybrid group.
//!
//! The last test is what makes one wire test stand for every adapter: it
//! reads the sources and fails if any of them gives its client a TLS backend
//! of its own, or lets a client library build one, outside `adapters::tls`.

use std::path::Path;
use std::sync::Arc;

use adapters::tls::{
    LINK_KUBERNETES, LINK_OTLP, LINK_OUTBOUND, PeerTrust, build_crypto_provider, check_link_policy,
    client_config, connect, handshake_counts, install_pq_provider, last_handshake,
};
use infrastructure::config::PqMode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{NamedGroup, ServerConfig};

struct Peer {
    cert: CertificateDer<'static>,
    port: u16,
}

/// A TLS server on loopback that answers each connection with `greeting`
/// after the handshake, counted under `link`.
async fn peer(link: &'static str, greeting: &'static [u8]) -> Peer {
    peer_in_mode(link, PqMode::Prefer, greeting).await
}

/// As [`peer`], offering the groups `mode` orders.
async fn peer_in_mode(link: &'static str, mode: PqMode, greeting: &'static [u8]) -> Peer {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate for the test peer");
    let cert = generated.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(generated.signing_key.serialize_der().into());
    let config = ServerConfig::builder_with_provider(Arc::new(build_crypto_provider(link, mode)))
        .with_safe_default_protocol_versions()
        .expect("TLS 1.3 is available")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("the certificate matches its key");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let port = listener.local_addr().expect("a bound address").port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut stream) = acceptor.accept(socket).await {
                    let mut request = [0_u8; 1024];
                    let _ = stream.write_all(greeting).await;
                    let _ = stream.read(&mut request).await;
                    let _ = stream.write_all(greeting).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    Peer { cert, port }
}

fn outbound_count(group: NamedGroup) -> u64 {
    handshake_counts()
        .iter()
        .filter(|c| c.link == LINK_OUTBOUND && c.group == group)
        .map(|c| c.count)
        .sum()
}

#[tokio::test]
async fn the_default_clients_negotiate_the_hybrid_group() {
    install_pq_provider(PqMode::Prefer);

    // reqwest, as every HTTP adapter builds it.
    let before = outbound_count(NamedGroup::X25519MLKEM768);
    let web = peer(
        "test-http-peer",
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
    )
    .await;
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(&web.cert).expect("a DER certificate"))
        .build()
        .expect("a reqwest client");
    let body = client
        .get(format!("https://localhost:{}/", web.port))
        .send()
        .await
        .expect("the request reaches the peer")
        .text()
        .await
        .expect("a body");
    assert_eq!(body, "ok");
    assert_eq!(
        last_handshake("test-http-peer").map(|l| l.group),
        Some(NamedGroup::X25519MLKEM768),
        "the HTTP peer did not negotiate the hybrid group with a default client"
    );
    assert!(outbound_count(NamedGroup::X25519MLKEM768) > before);

    // lettre, as the SMTP alert sender builds it: implicit TLS on the relay.
    let before = outbound_count(NamedGroup::X25519MLKEM768);
    let mail = peer("test-smtp-peer", b"220 localhost ESMTP\r\n").await;
    let tls = lettre::transport::smtp::client::TlsParameters::builder("localhost".to_owned())
        .add_root_certificate(
            lettre::transport::smtp::client::Certificate::from_der(mail.cert.to_vec())
                .expect("a DER certificate"),
        )
        .build_rustls()
        .expect("TLS parameters");
    let transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor> =
        lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::builder_dangerous("localhost")
            .port(mail.port)
            .tls(lettre::transport::smtp::client::Tls::Wrapper(tls))
            .build();
    // The peer greets and hangs up, so the test connection fails after the
    // handshake; the handshake is what is under test.
    let _ = transport.test_connection().await;
    assert_eq!(
        last_handshake("test-smtp-peer").map(|l| l.group),
        Some(NamedGroup::X25519MLKEM768),
        "the SMTP peer did not negotiate the hybrid group with the alert sender's client"
    );
    assert!(outbound_count(NamedGroup::X25519MLKEM768) > before);
}

/// Dial `peer` with the configuration `adapters::tls` builds for `link`, as
/// the link's own client does, and return the group both ends agreed on.
async fn dial(link: &'static str, peer: &Peer, alpn: &[&[u8]]) -> Option<NamedGroup> {
    let config = client_config(
        link,
        PqMode::Prefer,
        PeerTrust::Roots(vec![peer.cert.clone()]),
        alpn,
    )
    .expect("a client configuration");
    let mut stream = connect(Arc::new(config), "localhost", peer.port, "localhost")
        .await
        .expect("the handshake completes");
    let mut greeting = [0_u8; 16];
    let _ = stream.read(&mut greeting).await;
    stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(tokio_rustls::rustls::crypto::SupportedKxGroup::name)
}

/// The handshake record is per link and process-wide: tests that dial the
/// same named link take turns, or one reads the other's last handshake.
static NAMED_LINKS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn the_otlp_exporter_negotiates_the_hybrid_group_under_its_own_link() {
    let _turn = NAMED_LINKS.lock().await;
    // The gRPC channel offers `h2`; the HTTP exporter offers nothing.
    let collector = peer("test-otlp-collector", b"ok").await;
    let negotiated = dial(LINK_OTLP, &collector, &[b"h2"]).await;
    assert_eq!(negotiated, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        last_handshake(LINK_OTLP).map(|l| l.group),
        Some(NamedGroup::X25519MLKEM768),
        "the OTLP link did not count its handshake"
    );
    assert_eq!(
        last_handshake("test-otlp-collector").map(|l| l.group),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn the_kubernetes_client_negotiates_the_hybrid_group_under_its_own_link() {
    let _turn = NAMED_LINKS.lock().await;
    let api_server = peer("test-kube-apiserver", b"ok").await;
    let negotiated = dial(LINK_KUBERNETES, &api_server, &[]).await;
    assert_eq!(negotiated, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        last_handshake(LINK_KUBERNETES).map(|l| l.group),
        Some(NamedGroup::X25519MLKEM768),
        "the Kubernetes link did not count its handshake"
    );
}

#[tokio::test]
async fn require_refuses_a_classical_peer_on_both_links_and_names_the_setting() {
    let _turn = NAMED_LINKS.lock().await;
    let classical = peer_in_mode("test-classical-peer", PqMode::Disable, b"ok").await;
    for link in [LINK_OTLP, LINK_KUBERNETES] {
        let config = client_config(
            link,
            PqMode::Require,
            PeerTrust::Roots(vec![classical.cert.clone()]),
            &[],
        )
        .expect("a client configuration");
        let refusal = check_link_policy(
            link,
            Arc::new(config),
            PqMode::Require,
            "localhost",
            classical.port,
            "localhost",
        )
        .await
        .expect_err("a classical peer is refused under require");
        assert!(
            refusal.contains("outbound_pq_mode: require"),
            "{link}: {refusal}"
        );
    }

    // The same peer is admitted under prefer, on a classical group.
    let config = client_config(
        LINK_OTLP,
        PqMode::Prefer,
        PeerTrust::Roots(vec![classical.cert.clone()]),
        &[],
    )
    .expect("a client configuration");
    let stream = connect(Arc::new(config), "localhost", classical.port, "localhost")
        .await
        .expect("prefer falls back to a classical group");
    assert_eq!(
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(tokio_rustls::rustls::crypto::SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );
}

fn rust_sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a readable source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_adapter_gives_its_client_a_tls_backend_of_its_own() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_sources(&root.join("src"), &mut files);
    rust_sources(&root.join("../agent/src"), &mut files);
    // A client that brings its own rustls configuration must build it from
    // `adapters::tls`, so it is counted under a link of its own rather than
    // escaping the policy: handing a client a configuration is allowed only
    // in a file that builds it with `tls::client_config`. The names after the
    // rustls builders are the calls by which tonic, hyper-rustls and kube
    // build a TLS configuration of their own. Turning certificate
    // verification off, which the OTLP exporter allows, changes who is
    // trusted and not which groups go on the wire, so it is not an escape.
    let escapes = [
        "ServerConfig::builder()",
        "ClientConfig::builder()",
        "aws_lc_rs::default_provider()",
        "ring::default_provider()",
        "ClientTlsConfig::new()",
        "with_enabled_roots",
        "with_native_roots",
        "with_webpki_roots",
        "HttpsConnectorBuilder",
        "rustls_client_config",
        "rustls_https_connector",
        "Client::try_default",
    ];
    let handed_over = ["use_preconfigured_tls", "tls_backend_preconfigured"];
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a readable source file");
        let production = text
            .split_once("#[cfg(test)]")
            .map_or(text.as_str(), |(before, _)| before);
        if file.ends_with("src/tls.rs") {
            continue;
        }
        for escape in escapes {
            if production.contains(escape) {
                found.push(format!("{} uses {escape}", file.display()));
            }
        }
        for escape in handed_over {
            if production.contains(escape) && !production.contains("tls::client_config(") {
                found.push(format!(
                    "{} hands its client a configuration not built by tls::client_config",
                    file.display()
                ));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}
