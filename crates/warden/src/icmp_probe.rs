//! One ICMP echo, sent for the Multi-WAN gateway monitor.
//!
//! The agent in its own user namespace holds no `CAP_NET_RAW` over the host
//! network namespace, and a host whose `net.ipv4.ping_group_range` leaves its
//! group out (the default on most servers) refuses it a ping socket too, so
//! `ping` run from the agent fails before it sends anything and every gateway
//! reads down. The warden holds `CAP_NET_RAW` for the gratuitous ARP, so it
//! sends the echo on a raw socket bound to the gateway's interface and answers
//! whether the reply came back.
//!
//! The packet builder and the reply matcher are pure and unit-tested; the
//! socket path is exercised on its error paths here and on a real gateway in
//! the VM lane.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

/// The longest wait the warden accepts for one reply: a probe blocks the
/// connection it came on, so an agent asking for more is held to this.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(10);

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;
const PAYLOAD_LEN: usize = 16;
const ECHO_LEN: usize = 8 + PAYLOAD_LEN;

static SEQUENCE: AtomicU16 = AtomicU16::new(0);

/// Send one echo request to `target` out of `iface` (unbound when empty) and
/// wait at most `timeout` (clamped to [`MAX_TIMEOUT`]) for its reply.
///
/// # Errors
///
/// The target is not an IP literal, the interface name is invalid, the socket
/// could not be opened or bound, the send failed, or no matching reply came
/// back in time.
pub fn probe(iface: &str, target: &str, timeout: Duration) -> Result<(), String> {
    let addr: IpAddr = target
        .parse()
        .map_err(|_| format!("probe target '{target}' is not an IP address"))?;
    let timeout = timeout.clamp(Duration::from_millis(1), MAX_TIMEOUT);
    let sock = raw_socket(addr)?;
    if !iface.is_empty() {
        bind_to_device(&sock, iface)?;
    }
    let ident = identifier();
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let payload = nonce(seq);
    let packet = build_echo(addr.is_ipv6(), ident, seq, &payload);
    send_to(&sock, addr, &packet)?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "no echo reply from {target} within {} ms",
                timeout.as_millis()
            ));
        }
        if !readable(&sock, left)? {
            continue;
        }
        let Some((len, from)) = recv_from(&sock, &mut buf)? else {
            continue;
        };
        if from == addr && is_reply(addr.is_ipv6(), &buf[..len], ident, seq, &payload) {
            return Ok(());
        }
    }
}

/// The echo identifier: the low bits of the process id, as `ping` uses, so a
/// capture reads it as the warden's.
fn identifier() -> u16 {
    (std::process::id() & 0xffff) as u16
}

/// A payload no other sender's echo carries by chance.
fn nonce(seq: u16) -> [u8; PAYLOAD_LEN] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut out = [0u8; PAYLOAD_LEN];
    out[..14].copy_from_slice(&nanos.to_be_bytes()[2..]);
    out[14..].copy_from_slice(&seq.to_be_bytes());
    out
}

/// The echo request: type, code, checksum, identifier, sequence, payload. The
/// kernel fills the checksum of an IPv6 echo itself (it covers a pseudo-header the
/// sender does not see), so it stays zero there.
#[must_use]
pub fn build_echo(v6: bool, ident: u16, seq: u16, payload: &[u8; PAYLOAD_LEN]) -> [u8; ECHO_LEN] {
    let mut pkt = [0u8; ECHO_LEN];
    pkt[0] = if v6 {
        ICMPV6_ECHO_REQUEST
    } else {
        ICMP_ECHO_REQUEST
    };
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..].copy_from_slice(payload);
    if !v6 {
        let sum = checksum(&pkt);
        pkt[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    pkt
}

/// The internet checksum (RFC 1071) over `data`.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Whether `datagram` is the reply to this probe. An IPv4 raw socket hands the
/// IP header over with the message, an IPv6 one does not.
#[must_use]
pub fn is_reply(
    v6: bool,
    datagram: &[u8],
    ident: u16,
    seq: u16,
    payload: &[u8; PAYLOAD_LEN],
) -> bool {
    let icmp = if v6 {
        datagram
    } else {
        let Some(first) = datagram.first() else {
            return false;
        };
        let header = usize::from(first & 0x0f) * 4;
        if header < 20 {
            return false;
        }
        datagram.get(header..).unwrap_or_default()
    };
    let reply = if v6 {
        ICMPV6_ECHO_REPLY
    } else {
        ICMP_ECHO_REPLY
    };
    icmp.len() >= ECHO_LEN
        && icmp[0] == reply
        && icmp[1] == 0
        && icmp[4..6] == ident.to_be_bytes()
        && icmp[6..8] == seq.to_be_bytes()
        && icmp[8..ECHO_LEN] == payload[..]
}

fn raw_socket(addr: IpAddr) -> Result<OwnedFd, String> {
    let (family, proto) = match addr {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
    };
    // SAFETY: plain socket(2) with integer arguments; the fd is wrapped below.
    let fd = unsafe { libc::socket(family, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(format!(
            "socket(SOCK_RAW, ICMP) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid, freshly-created descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bind_to_device(sock: &OwnedFd, iface: &str) -> Result<(), String> {
    if iface.len() >= libc::IFNAMSIZ || iface.bytes().any(|b| b == 0 || b == b'/') {
        return Err(format!("invalid interface name '{iface}'"));
    }
    let len = libc::socklen_t::try_from(iface.len()).map_err(|e| e.to_string())?;
    // SAFETY: `sock` is a valid socket; the option value is `iface`'s bytes,
    // readable for `len` bytes, which the kernel copies before returning.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface.as_ptr().cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(format!(
            "SO_BINDTODEVICE {iface} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn send_to(sock: &OwnedFd, addr: IpAddr, packet: &[u8]) -> Result<(), String> {
    let (storage, len) = sockaddr(addr);
    // SAFETY: `packet` is readable for its length; `storage` holds a complete
    // sockaddr of `len` bytes for the socket's family.
    let sent = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            std::ptr::addr_of!(storage).cast(),
            len,
        )
    };
    if sent < 0 {
        return Err(format!(
            "send echo to {addr} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn sockaddr(addr: IpAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid value; the family and
    // address are written below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        IpAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large and aligned enough for any
            // sockaddr, sockaddr_in included.
            let sin = unsafe { &mut *std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            std::mem::size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(v6) => {
            // SAFETY: as above, for sockaddr_in6.
            let sin6 =
                unsafe { &mut *std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = v6.octets();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    // Both sizes are a few dozen bytes.
    (storage, len as libc::socklen_t)
}

fn readable(sock: &OwnedFd, wait: Duration) -> Result<bool, String> {
    let mut pfd = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(wait.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
    // SAFETY: one valid pollfd, count 1.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(format!("poll on the probe socket failed: {err}"));
    }
    Ok(rc > 0)
}

fn recv_from(sock: &OwnedFd, buf: &mut [u8]) -> Result<Option<(usize, IpAddr)>, String> {
    // SAFETY: an all-zero sockaddr_storage is a valid value for the kernel to
    // fill.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `buf` is writable for its length; `storage` and `len` describe a
    // writable sockaddr buffer the kernel fills.
    let got = unsafe {
        libc::recvfrom(
            sock.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            std::ptr::addr_of_mut!(storage).cast(),
            &raw mut len,
        )
    };
    if got < 0 {
        let err = std::io::Error::last_os_error();
        return match err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => Ok(None),
            _ => Err(format!("receive on the probe socket failed: {err}")),
        };
    }
    let got = usize::try_from(got).unwrap_or(0);
    let from = match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the kernel wrote a sockaddr_in, as the family says.
            let sin = unsafe { &*std::ptr::addr_of!(storage).cast::<libc::sockaddr_in>() };
            IpAddr::from(sin.sin_addr.s_addr.to_ne_bytes())
        }
        libc::AF_INET6 => {
            // SAFETY: the kernel wrote a sockaddr_in6, as the family says.
            let sin6 = unsafe { &*std::ptr::addr_of!(storage).cast::<libc::sockaddr_in6>() };
            IpAddr::from(sin6.sin6_addr.s6_addr)
        }
        _ => return Ok(None),
    };
    Ok(Some((got, from)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: [u8; PAYLOAD_LEN] = *b"0123456789abcdef";

    #[test]
    fn an_ipv4_echo_checksums_to_zero() {
        let pkt = build_echo(false, 0x1234, 7, &PAYLOAD);
        assert_eq!(pkt[0], ICMP_ECHO_REQUEST);
        assert_eq!(checksum(&pkt), 0);
    }

    #[test]
    fn an_ipv6_echo_leaves_the_checksum_to_the_kernel() {
        let pkt = build_echo(true, 0x1234, 7, &PAYLOAD);
        assert_eq!(pkt[0], ICMPV6_ECHO_REQUEST);
        assert_eq!(&pkt[2..4], &[0, 0]);
    }

    fn ipv4_reply(ident: u16, seq: u16, payload: &[u8; PAYLOAD_LEN]) -> Vec<u8> {
        let mut icmp = build_echo(false, ident, seq, payload);
        icmp[0] = ICMP_ECHO_REPLY;
        let mut datagram = vec![0x45u8];
        datagram.extend_from_slice(&[0u8; 19]);
        datagram.extend_from_slice(&icmp);
        datagram
    }

    #[test]
    fn only_the_reply_to_this_probe_matches() {
        let reply = ipv4_reply(1, 2, &PAYLOAD);
        assert!(is_reply(false, &reply, 1, 2, &PAYLOAD));
        assert!(!is_reply(false, &reply, 9, 2, &PAYLOAD));
        assert!(!is_reply(false, &reply, 1, 3, &PAYLOAD));
        assert!(!is_reply(false, &reply, 1, 2, b"fedcba9876543210"));
        // Our own request, looped back on a raw socket, is not a reply.
        let mut request = vec![0x45u8];
        request.extend_from_slice(&[0u8; 19]);
        request.extend_from_slice(&build_echo(false, 1, 2, &PAYLOAD));
        assert!(!is_reply(false, &request, 1, 2, &PAYLOAD));
        assert!(!is_reply(false, &reply[..30], 1, 2, &PAYLOAD));
        assert!(!is_reply(false, &[], 1, 2, &PAYLOAD));
    }

    #[test]
    fn an_ipv6_reply_carries_no_ip_header() {
        let mut icmp = build_echo(true, 1, 2, &PAYLOAD);
        icmp[0] = ICMPV6_ECHO_REPLY;
        assert!(is_reply(true, &icmp, 1, 2, &PAYLOAD));
        assert!(!is_reply(false, &icmp, 1, 2, &PAYLOAD));
    }

    #[test]
    fn a_target_that_is_not_an_address_is_refused_before_a_socket() {
        let err = probe("lo", "gateway.example", Duration::from_millis(10)).expect_err("refused");
        assert!(err.contains("not an IP address"), "{err}");
    }

    #[test]
    fn an_invalid_interface_name_is_refused() {
        // Without CAP_NET_RAW the socket itself is refused first; either way
        // the probe fails rather than reporting a reply.
        assert!(probe("bad/name", "127.0.0.1", Duration::from_millis(10)).is_err());
        assert!(
            probe(
                "a-name-far-too-long",
                "127.0.0.1",
                Duration::from_millis(10)
            )
            .is_err()
        );
    }
}
