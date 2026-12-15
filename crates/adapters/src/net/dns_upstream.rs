//! Forwarding a DNS query to the resolvers the agent's own resolver sits in
//! front of.
//!
//! Each upstream is tried in order with its own deadline. The query leaves
//! under an id of the agent's choosing, not the container's, and an answer is
//! taken only when it carries that id, the response bit and the query's own
//! question (RFC 5452): a datagram forged at the ephemeral port has to guess
//! the id, and one for another name is never relayed to a container. The
//! container gets its own id back.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use domain::dns::error::DnsError;
use domain::dns::parser::first_question;
use ports::secondary::dns_upstream_port::{DnsTransport, DnsUpstreamPort};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Largest answer read over UDP; an EDNS answer past it comes back
/// truncated and the client retries over TCP, as it would with any resolver.
const UDP_ANSWER_MAX: usize = 4096;

/// Length of the DNS header, after which the question section starts.
const HEADER_LEN: usize = 12;

/// The id a query leaves under: a keyed hash of a counter, the key drawn at
/// random by the process, so nobody outside it can tell the next one.
fn upstream_id() -> [u8; 2] {
    static SENT: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(SENT.fetch_add(1, Ordering::Relaxed));
    let [a, b, ..] = hasher.finish().to_be_bytes();
    [a, b]
}

/// Whether `answer` answers `sent`, which ends its first question at
/// `question_end`: the same id, the response bit, the same question count
/// and the first question byte for byte. A question name is never compressed,
/// nothing precedes it to point at, so the bytes are the comparison.
fn answers(sent: &[u8], question_end: usize, answer: &[u8]) -> bool {
    answer.len() >= question_end
        && answer[..2] == sent[..2]
        && answer[2] & 0x80 != 0
        && answer[4..6] == sent[4..6]
        && answer[HEADER_LEN..question_end] == sent[HEADER_LEN..question_end]
}

/// Forwards to a fixed list of upstream resolvers.
pub struct UpstreamResolver {
    upstreams: Vec<SocketAddr>,
    deadline: Duration,
}

impl UpstreamResolver {
    #[must_use]
    pub fn new(upstreams: Vec<SocketAddr>, deadline: Duration) -> Self {
        Self {
            upstreams,
            deadline,
        }
    }

    async fn over_udp(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        question_end: usize,
    ) -> std::io::Result<Vec<u8>> {
        let local: SocketAddr = if upstream.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(upstream).await?;
        socket.send(query).await?;
        let mut buf = vec![0u8; UDP_ANSWER_MAX];
        loop {
            let len = socket.recv(&mut buf).await?;
            if answers(query, question_end, &buf[..len]) {
                buf.truncate(len);
                return Ok(buf);
            }
        }
    }

    async fn over_tcp(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        question_end: usize,
    ) -> std::io::Result<Vec<u8>> {
        let length = u16::try_from(query.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "query past 65535 bytes")
        })?;
        let mut stream = TcpStream::connect(upstream).await?;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(query);
        stream.write_all(&framed).await?;
        let answer_len = stream.read_u16().await?;
        let mut answer = vec![0u8; usize::from(answer_len)];
        stream.read_exact(&mut answer).await?;
        if !answers(query, question_end, &answer) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "an answer that does not answer the query",
            ));
        }
        Ok(answer)
    }
}

#[async_trait]
impl DnsUpstreamPort for UpstreamResolver {
    async fn resolve(&self, query: &[u8], transport: DnsTransport) -> Result<Vec<u8>, DnsError> {
        let (_, question_end) = first_question(query)?;
        let mut sent = query.to_vec();
        let mut last = String::from("no upstream configured");
        for upstream in &self.upstreams {
            // Each attempt under a fresh id, so an answer late from the one
            // before is not taken for this one's.
            sent[..2].copy_from_slice(&upstream_id());
            let attempt = match transport {
                DnsTransport::Udp => {
                    timeout(self.deadline, self.over_udp(*upstream, &sent, question_end)).await
                }
                DnsTransport::Tcp => {
                    timeout(self.deadline, self.over_tcp(*upstream, &sent, question_end)).await
                }
            };
            match attempt {
                Ok(Ok(mut answer)) => {
                    answer[..2].copy_from_slice(&query[..2]);
                    return Ok(answer);
                }
                Ok(Err(e)) => last = format!("{upstream}: {e}"),
                Err(_) => last = format!("{upstream}: no answer within {:?}", self.deadline),
            }
        }
        Err(DnsError::Upstream(last))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    const QUERY: &[u8] = &[0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];

    /// An upstream that first sends a datagram with the wrong id, then the
    /// real answer.
    async fn udp_upstream() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&[0, 0, 0x81, 0x80], peer).await.unwrap();
            let mut answer = buf[..len].to_vec();
            answer[2] |= 0x80;
            socket.send_to(&answer, peer).await.unwrap();
        });
        address
    }

    #[tokio::test]
    async fn a_udp_answer_is_taken_only_with_the_query_id() {
        let resolver = UpstreamResolver::new(vec![udp_upstream().await], Duration::from_secs(2));
        let answer = resolver.resolve(QUERY, DnsTransport::Udp).await.unwrap();
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(answer[2] & 0x80, 0x80);
    }

    /// An upstream that answers first for another name under the right id,
    /// then with the query echoed as a response, and reports the id it saw.
    async fn upstream_answering_another_name_first()
    -> (SocketAddr, tokio::sync::oneshot::Receiver<[u8; 2]>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let _ = seen_tx.send([buf[0], buf[1]]);
            let mut other = vec![buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            other.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
            socket.send_to(&other, peer).await.unwrap();
            let mut answer = buf[..len].to_vec();
            answer[2] |= 0x80;
            socket.send_to(&answer, peer).await.unwrap();
        });
        (address, seen_rx)
    }

    #[tokio::test]
    async fn an_answer_for_another_question_is_not_taken() {
        let (address, _) = upstream_answering_another_name_first().await;
        let resolver = UpstreamResolver::new(vec![address], Duration::from_secs(2));
        let answer = resolver.resolve(QUERY, DnsTransport::Udp).await.unwrap();
        assert_eq!(&answer[12..], &QUERY[12..]);
    }

    #[tokio::test]
    async fn the_query_leaves_under_the_agents_id_and_comes_back_under_the_clients() {
        let (address, seen) = upstream_answering_another_name_first().await;
        let resolver = UpstreamResolver::new(vec![address], Duration::from_secs(2));
        let answer = resolver.resolve(QUERY, DnsTransport::Udp).await.unwrap();
        assert_eq!(&answer[..2], &QUERY[..2]);
        // A fixed client id is replaced; the chance of drawing it back is 1 in 65536,
        // so two draws are asked before concluding.
        let first = seen.await.unwrap();
        if first == [0xab, 0xcd] {
            let (address, seen) = upstream_answering_another_name_first().await;
            let resolver = UpstreamResolver::new(vec![address], Duration::from_secs(2));
            resolver.resolve(QUERY, DnsTransport::Udp).await.unwrap();
            assert_ne!(seen.await.unwrap(), [0xab, 0xcd]);
        }
    }

    #[test]
    fn a_datagram_without_the_response_bit_answers_nothing() {
        assert!(!answers(QUERY, QUERY.len(), QUERY));
        let mut answer = QUERY.to_vec();
        answer[2] |= 0x80;
        assert!(answers(QUERY, QUERY.len(), &answer));
        assert!(!answers(QUERY, QUERY.len(), &answer[..QUERY.len() - 1]));
    }

    #[tokio::test]
    async fn a_silent_upstream_is_passed_over_for_the_next() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = UpstreamResolver::new(
            vec![silent.local_addr().unwrap(), udp_upstream().await],
            Duration::from_millis(200),
        );
        assert!(resolver.resolve(QUERY, DnsTransport::Udp).await.is_ok());
    }

    #[tokio::test]
    async fn no_answer_anywhere_is_an_upstream_error() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = UpstreamResolver::new(
            vec![silent.local_addr().unwrap()],
            Duration::from_millis(100),
        );
        assert!(matches!(
            resolver.resolve(QUERY, DnsTransport::Udp).await,
            Err(DnsError::Upstream(_))
        ));
    }

    #[tokio::test]
    async fn a_tcp_query_is_framed_with_its_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut query = vec![0u8; usize::from(len)];
            stream.read_exact(&mut query).await.unwrap();
            query[2] |= 0x80;
            stream.write_u16(len).await.unwrap();
            stream.write_all(&query).await.unwrap();
        });
        let resolver = UpstreamResolver::new(vec![address], Duration::from_secs(2));
        let answer = resolver.resolve(QUERY, DnsTransport::Tcp).await.unwrap();
        assert_eq!(answer.len(), QUERY.len());
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
    }
}
