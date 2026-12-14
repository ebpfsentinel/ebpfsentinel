use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::error::EgressRefusal;

/// Host names of cloud metadata services. Never opened, and an
/// `egress.allow_private` entry naming one or covering one is refused.
pub const METADATA_HOSTS: &[&str] = &["metadata.google.internal"];

/// The cloud metadata address over IPv6 (AWS).
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// One line of `egress.allow_private`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressEntry {
    /// A range, its host bits cleared. A full prefix is one address.
    Network { addr: IpAddr, prefix_len: u8 },
    /// A host name matched exactly, lowercase, without a trailing dot.
    Host(String),
    /// `*.corp`, kept as `corp`: matches `misp.corp` and `a.misp.corp`,
    /// never `corp` itself.
    DomainSuffix(String),
}

impl EgressEntry {
    /// Read one entry: an address, a CIDR, a host name, or `*.` followed by a
    /// domain.
    ///
    /// # Errors
    ///
    /// Refuses what is none of those, an entry covering link-local addresses
    /// or a metadata endpoint, a loopback range wider than one address, and an
    /// unspecified, multicast or broadcast address.
    pub fn parse(raw: &str) -> Result<Self, EgressRefusal> {
        let text = raw.trim();
        let invalid = || EgressRefusal::InvalidEntry(raw.to_string());
        if text.is_empty() {
            return Err(invalid());
        }
        let entry = if let Some((addr, prefix)) = text.split_once('/') {
            let addr = parse_address(addr).ok_or_else(invalid)?;
            let prefix_len: u8 = prefix.parse().map_err(|_| invalid())?;
            network(addr, prefix_len).ok_or_else(invalid)?
        } else if let Some(addr) = parse_address(text) {
            let addr = unmap(addr);
            let full = if addr.is_ipv4() { 32 } else { 128 };
            Self::Network {
                addr,
                prefix_len: full,
            }
        } else if let Some(domain) = text.strip_prefix("*.") {
            Self::DomainSuffix(host_name(domain).ok_or_else(invalid)?)
        } else {
            Self::Host(host_name(text).ok_or_else(invalid)?)
        };
        entry.refuse_what_never_opens(raw)?;
        Ok(entry)
    }

    fn refuse_what_never_opens(&self, raw: &str) -> Result<(), EgressRefusal> {
        match self {
            Self::Network { addr, prefix_len } => {
                let (metadata_ranges, loopback): (&[(IpAddr, u8)], (IpAddr, u8)) = match addr {
                    IpAddr::V4(_) => (
                        &[(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16)],
                        (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
                    ),
                    IpAddr::V6(_) => (
                        &[
                            (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
                            (IpAddr::V6(METADATA_V6), 128),
                        ],
                        (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
                    ),
                };
                if metadata_ranges
                    .iter()
                    .any(|(net, len)| overlaps(*addr, *prefix_len, *net, *len))
                {
                    return Err(EgressRefusal::CoversMetadata(raw.to_string()));
                }
                let full = if addr.is_ipv4() { 32 } else { 128 };
                if overlaps(*addr, *prefix_len, loopback.0, loopback.1) && *prefix_len != full {
                    return Err(EgressRefusal::LoopbackRange(raw.to_string()));
                }
                if never_opened(*addr) {
                    return Err(EgressRefusal::NeverOpenedEntry(raw.to_string()));
                }
                Ok(())
            }
            Self::Host(name) => {
                if METADATA_HOSTS.contains(&name.as_str()) {
                    return Err(EgressRefusal::CoversMetadata(raw.to_string()));
                }
                Ok(())
            }
            Self::DomainSuffix(domain) => {
                if METADATA_HOSTS
                    .iter()
                    .any(|m| m.ends_with(&format!(".{domain}")))
                {
                    return Err(EgressRefusal::CoversMetadata(raw.to_string()));
                }
                Ok(())
            }
        }
    }

    fn covers_address(&self, ip: IpAddr) -> bool {
        match self {
            Self::Network { addr, prefix_len } => contains(*addr, *prefix_len, ip),
            Self::Host(_) | Self::DomainSuffix(_) => false,
        }
    }

    fn names(&self, host: &str) -> bool {
        match self {
            Self::Host(name) => name == host,
            Self::DomainSuffix(domain) => host
                .strip_suffix(domain.as_str())
                .is_some_and(|head| head.len() > 1 && head.ends_with('.')),
            Self::Network { .. } => false,
        }
    }
}

/// What the agent may reach on its own initiative.
///
/// The default refuses every loopback, private (RFC 1918 and IPv6 unique
/// local), link-local, unspecified, multicast and broadcast address,
/// `localhost` and every `*.internal` name; the entries open what they list.
/// A name exempted with [`EgressPolicy::exempting`] (the proxy, the
/// `CrowdSec` local API) is the operator's own and is admitted wherever it
/// resolves, short of what is never opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    entries: Vec<EgressEntry>,
    exempt: Vec<String>,
}

impl EgressPolicy {
    /// The policy `egress.allow_private` describes.
    ///
    /// # Errors
    ///
    /// The first entry refused by [`EgressEntry::parse`].
    pub fn from_entries(entries: &[String]) -> Result<Self, EgressRefusal> {
        let entries = entries
            .iter()
            .map(String::as_str)
            .map(EgressEntry::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            entries,
            exempt: Vec::new(),
        })
    }

    /// The entries, in the order they were written.
    #[must_use]
    pub fn entries(&self) -> &[EgressEntry] {
        &self.entries
    }

    /// The same policy, with `host` admitted wherever it resolves short of a
    /// link-local address or a metadata endpoint. For a destination the
    /// operator wrote and that is not a fetched target: the proxy, the
    /// `CrowdSec` local API.
    #[must_use]
    pub fn exempting(&self, host: &str) -> Self {
        let mut policy = self.clone();
        let host = normalise_host(host);
        if !host.is_empty() && !policy.exempt.contains(&host) {
            policy.exempt.push(host);
        }
        policy
    }

    /// Whether the agent may connect to `ip`.
    #[must_use]
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        if never_opened(ip) {
            return false;
        }
        if !closed_by_default(ip) {
            return true;
        }
        if ip.is_loopback() {
            let full = if ip.is_ipv4() { 32 } else { 128 };
            return self.entries.iter().any(|e| {
                matches!(e, EgressEntry::Network { addr, prefix_len } if *prefix_len == full && *addr == ip)
            });
        }
        self.entries.iter().any(|e| e.covers_address(ip))
    }

    /// Whether a URL may name `host`, read as written: an address literal is
    /// asked of [`EgressPolicy::allows`], a name is refused when it is a
    /// metadata endpoint, or `localhost` or `*.internal` that no entry lists.
    /// Any other name passes here; where it resolves is asked at connect time
    /// through [`EgressPolicy::allows_resolved`].
    #[must_use]
    pub fn allows_host(&self, host: &str) -> bool {
        self.check_host(host).is_ok()
    }

    /// Whether `name`, resolved to `ip`, may be connected to.
    #[must_use]
    pub fn allows_resolved(&self, name: &str, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        if never_opened(ip) {
            return false;
        }
        if self.allows(ip) {
            return true;
        }
        let name = normalise_host(name);
        if self.exempt.contains(&name) {
            return true;
        }
        if ip.is_loopback() {
            return name == "localhost" && self.lists_exactly("localhost");
        }
        self.entries.iter().any(|e| e.names(&name))
    }

    /// Check a URL as written: the scheme, then the host as
    /// [`EgressPolicy::allows_host`] reads it.
    ///
    /// # Errors
    ///
    /// The reason the URL is refused.
    pub fn check_url(&self, url: &str) -> Result<(), EgressRefusal> {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .ok_or(EgressRefusal::Scheme)?;
        self.check_host(url_host(rest))
    }

    fn check_host(&self, host: &str) -> Result<(), EgressRefusal> {
        if host.is_empty() {
            return Err(EgressRefusal::EmptyHost);
        }
        let lower = normalise_host(host);
        // Reject non-canonical numeric host encodings that slip past
        // `IpAddr` parsing yet still resolve to a numeric address through the
        // libc `inet_aton` path (decimal `2130706433`, octal, short `127.1`,
        // hex `0x7f000001`): never a legitimate DNS name.
        let numericish = lower.starts_with("0x")
            || (!lower.contains(':') && lower.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        let literal = lower.parse::<IpAddr>().ok();
        if numericish && literal.is_none() {
            return Err(EgressRefusal::NumericEncoding);
        }
        if let Some(ip) = literal {
            if never_opened(unmap(ip)) {
                return Err(EgressRefusal::NeverOpened);
            }
            return if self.allows(ip) {
                Ok(())
            } else {
                Err(EgressRefusal::PrivateAddress)
            };
        }
        if METADATA_HOSTS.contains(&lower.as_str()) {
            return Err(EgressRefusal::NeverOpened);
        }
        if self.exempt.contains(&lower) {
            return Ok(());
        }
        let closed = lower == "localhost" || lower == "internal" || lower.ends_with(".internal");
        if closed && !self.lists_host(&lower) {
            return Err(EgressRefusal::PrivateName);
        }
        Ok(())
    }

    /// Whether an entry names `host`, exactly or through a `*.` suffix.
    #[must_use]
    pub fn lists_host(&self, host: &str) -> bool {
        let host = normalise_host(host);
        self.entries.iter().any(|e| e.names(&host))
    }

    fn lists_exactly(&self, host: &str) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e, EgressEntry::Host(name) if name == host))
    }

    /// Whether `host` (an address literal or a name) is one no entry can ever
    /// open: link-local, unspecified, multicast, broadcast, or a cloud
    /// metadata endpoint.
    #[must_use]
    pub fn never_opens_host(host: &str) -> bool {
        let lower = normalise_host(host);
        match lower.parse::<IpAddr>() {
            Ok(ip) => never_opened(unmap(ip)),
            Err(_) => METADATA_HOSTS.contains(&lower.as_str()),
        }
    }
}

/// The host of the part of a URL after its scheme, without user, port,
/// path, query or fragment, IPv6 brackets removed.
#[must_use]
pub fn url_host(rest: &str) -> &str {
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = host_port.rsplit_once('@').map_or(host_port, |(_, hp)| hp);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else {
        host_port.rsplit_once(':').map_or(host_port, |(h, _)| h)
    }
}

fn normalise_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_address(text: &str) -> Option<IpAddr> {
    let text = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(text);
    text.parse().ok()
}

fn host_name(text: &str) -> Option<String> {
    let name = text.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // A name made of digits and dots is an address written oddly.
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    valid.then_some(name)
}

/// An IPv4 address carried in IPv6 (`::ffff:a.b.c.d`, `::a.b.c.d`) is read
/// as the IPv4 address it carries, so it cannot smuggle a refused target past
/// the IPv6 rules.
fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if v6.is_loopback() || v6.is_unspecified() => ip,
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .or_else(|| v6.to_ipv4())
            .map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn network(addr: IpAddr, prefix_len: u8) -> Option<EgressEntry> {
    let (addr, prefix_len) = match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) if prefix_len >= 96 => (IpAddr::V4(v4), prefix_len - 96),
            _ => (addr, prefix_len),
        },
        IpAddr::V4(_) => (addr, prefix_len),
    };
    let addr = match addr {
        IpAddr::V4(v4) if prefix_len <= 32 => {
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(prefix_len)))
        }
        IpAddr::V6(v6) if prefix_len <= 128 => {
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(prefix_len)))
        }
        _ => return None,
    };
    Some(EgressEntry::Network { addr, prefix_len })
}

fn mask_v4(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len))
        .unwrap_or(0)
}

fn mask_v6(prefix_len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix_len))
        .unwrap_or(0)
}

fn contains(net: IpAddr, prefix_len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let m = mask_v4(prefix_len);
            u32::from(n) & m == u32::from(i) & m
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let m = mask_v6(prefix_len);
            u128::from(n) & m == u128::from(i) & m
        }
        _ => false,
    }
}

/// Two ranges overlap when one holds the other's first address.
fn overlaps(a: IpAddr, a_len: u8, b: IpAddr, b_len: u8) -> bool {
    contains(a, a_len, b) || contains(b, b_len, a)
}

/// Link-local (the cloud metadata ranges among them), the IPv6 metadata
/// address, unspecified, multicast and broadcast: refused whatever is
/// listed.
fn never_opened(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == METADATA_V6,
    }
}

/// Loopback, RFC 1918 and IPv6 unique local: closed unless listed.
fn closed_by_default(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn policy(entries: &[&str]) -> EgressPolicy {
        let entries: Vec<String> = entries.iter().map(|e| (*e).to_string()).collect();
        EgressPolicy::from_entries(&entries).unwrap()
    }

    #[test]
    fn the_default_is_the_rule_feeds_were_held_to() {
        let p = EgressPolicy::default();
        for refused in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
        ] {
            assert!(!p.allows(ip(refused)), "{refused} must be refused");
        }
        for allowed in ["1.2.3.4", "8.8.8.8", "2001:db8::1", "100.64.0.1"] {
            assert!(p.allows(ip(allowed)), "{allowed} must be allowed");
        }
    }

    #[test]
    fn a_listed_range_opens_what_it_covers_and_nothing_else() {
        let p = policy(&["10.20.0.0/16", "fd12:3456::/32"]);
        assert!(p.allows(ip("10.20.3.4")));
        assert!(!p.allows(ip("10.21.0.1")));
        assert!(p.allows(ip("fd12:3456::9")));
        assert!(!p.allows(ip("fd12:3457::9")));
        assert!(!p.allows(ip("192.168.1.1")));
    }

    #[test]
    fn a_mapped_address_is_judged_as_the_ipv4_it_carries() {
        let p = policy(&["10.0.0.0/8"]);
        assert!(p.allows(ip("::ffff:10.1.2.3")));
        assert!(!p.allows(ip("::ffff:192.168.1.1")));
        assert!(!p.allows(ip("::ffff:169.254.169.254")));
        assert!(
            policy(&["::ffff:10.0.0.0/104"]).allows(ip("10.9.9.9")),
            "a mapped range is read as its IPv4 range"
        );
    }

    #[test]
    fn metadata_is_never_opened_and_an_entry_covering_it_is_refused() {
        for entry in [
            "169.254.169.254",
            "169.254.0.0/16",
            "169.0.0.0/8",
            "0.0.0.0/0",
            "fe80::/10",
            "fe80::1",
            "fd00:ec2::254",
            "fd00::/8",
            "::/0",
            "metadata.google.internal",
            "*.google.internal",
            "*.internal",
        ] {
            assert!(
                matches!(
                    EgressEntry::parse(entry),
                    Err(EgressRefusal::CoversMetadata(_))
                ),
                "{entry} must be refused as covering metadata"
            );
        }
        let p = policy(&["10.0.0.0/8", "*.corp"]);
        assert!(!p.allows(ip("169.254.169.254")));
        assert!(!p.allows_resolved("misp.corp", ip("169.254.169.254")));
        assert!(!p.allows_host("metadata.google.internal"));
        assert!(
            !p.exempting("misp.corp")
                .allows_resolved("misp.corp", ip("fe80::1"))
        );
    }

    #[test]
    fn loopback_opens_only_by_an_exact_entry() {
        assert!(matches!(
            EgressEntry::parse("127.0.0.0/8"),
            Err(EgressRefusal::LoopbackRange(_))
        ));
        assert!(matches!(
            EgressEntry::parse("127.0.0.0/31"),
            Err(EgressRefusal::LoopbackRange(_))
        ));
        let p = policy(&["127.0.0.1"]);
        assert!(p.allows(ip("127.0.0.1")));
        assert!(!p.allows(ip("127.0.0.2")));
        assert!(policy(&["::1"]).allows(ip("::1")));

        let by_name = policy(&["localhost"]);
        assert!(by_name.allows_host("localhost"));
        assert!(by_name.allows_resolved("localhost", ip("127.0.0.1")));
        assert!(!by_name.allows(ip("127.0.0.1")));

        let wide = policy(&["*.corp", "10.0.0.0/8"]);
        assert!(!wide.allows_resolved("misp.corp", ip("127.0.0.1")));
        assert!(!wide.allows_host("localhost"));
    }

    #[test]
    fn unspecified_multicast_and_broadcast_entries_are_refused() {
        for entry in [
            "0.0.0.0",
            "224.0.0.0/4",
            "255.255.255.255",
            "::",
            "ff00::/8",
        ] {
            assert!(
                matches!(
                    EgressEntry::parse(entry),
                    Err(EgressRefusal::NeverOpenedEntry(_))
                ),
                "{entry}"
            );
        }
    }

    #[test]
    fn a_suffix_matches_names_under_it_and_not_itself() {
        let p = policy(&["*.corp"]);
        assert!(p.lists_host("misp.corp"));
        assert!(p.lists_host("a.misp.corp"));
        assert!(p.lists_host("MISP.Corp."));
        assert!(!p.lists_host("corp"));
        assert!(!p.lists_host("evilcorp"));
        assert!(!p.lists_host("misp.corp.example"));
        assert!(p.allows_resolved("misp.corp", ip("10.1.2.3")));
        assert!(!p.allows_resolved("misp.example", ip("10.1.2.3")));
    }

    #[test]
    fn an_exact_name_opens_that_name_and_internal_names_open_when_listed() {
        let p = policy(&["misp.internal"]);
        assert!(p.allows_host("misp.internal"));
        assert!(!p.allows_host("siem.internal"));
        assert!(p.allows_resolved("misp.internal", ip("192.168.4.4")));
        assert!(!p.allows_resolved("siem.internal", ip("192.168.4.4")));
        assert!(policy(&["*.corp.internal"]).allows_host("misp.corp.internal"));
    }

    #[test]
    fn a_public_resolution_needs_no_entry() {
        let p = EgressPolicy::default();
        assert!(p.allows_resolved("example.com", ip("93.184.216.34")));
        assert!(!p.allows_resolved("example.com", ip("10.0.0.1")));
    }

    #[test]
    fn invalid_entries_are_refused() {
        for entry in [
            "",
            "  ",
            "*.",
            "*",
            "a..b",
            "-a.b",
            "10.0.0.0/33",
            "fd00::/129",
            "x/8",
            "a b",
        ] {
            assert!(
                matches!(
                    EgressEntry::parse(entry),
                    Err(EgressRefusal::InvalidEntry(_))
                ),
                "{entry:?}"
            );
        }
    }

    #[test]
    fn a_range_is_kept_with_its_host_bits_cleared() {
        assert_eq!(
            EgressEntry::parse("10.1.2.3/8").unwrap(),
            EgressEntry::Network {
                addr: ip("10.0.0.0"),
                prefix_len: 8
            }
        );
    }

    #[test]
    fn check_url_reads_scheme_and_host_as_feeds_did() {
        let p = EgressPolicy::default();
        assert_eq!(
            p.check_url("ftp://example.com/x"),
            Err(EgressRefusal::Scheme)
        );
        assert_eq!(p.check_url("https:///x"), Err(EgressRefusal::EmptyHost));
        assert_eq!(
            p.check_url("http://127.0.0.1/feed"),
            Err(EgressRefusal::PrivateAddress)
        );
        assert_eq!(
            p.check_url("http://localhost/feed"),
            Err(EgressRefusal::PrivateName)
        );
        assert_eq!(
            p.check_url("http://169.254.169.254/latest/meta-data/"),
            Err(EgressRefusal::NeverOpened)
        );
        assert_eq!(
            p.check_url("http://metadata.google.internal/computeMetadata/v1/"),
            Err(EgressRefusal::NeverOpened)
        );
        for numeric in ["2130706433", "0x7f000001", "127.1", "017700000001"] {
            assert_eq!(
                p.check_url(&format!("http://{numeric}/x")),
                Err(EgressRefusal::NumericEncoding),
                "{numeric}"
            );
        }
        assert_eq!(
            p.check_url("http://[::ffff:7f00:0001]/feed"),
            Err(EgressRefusal::PrivateAddress)
        );
        assert!(p.check_url("https://example.com/iocs.csv").is_ok());
        assert!(p.check_url("https://user:pw@1.2.3.4:8443/x?y#z").is_ok());
        assert!(p.check_url("https://misp.internal.corp/x").is_ok());
    }

    #[test]
    fn check_url_admits_what_is_listed() {
        let p = policy(&["10.0.0.0/8", "127.0.0.1", "localhost", "*.internal.corp"]);
        assert!(p.check_url("https://10.4.4.4/feed").is_ok());
        assert!(p.check_url("http://127.0.0.1:8080/feed").is_ok());
        assert!(p.check_url("http://localhost:8080/feed").is_ok());
        assert!(p.check_url("http://[::1]/feed").is_err());
        assert!(p.check_url("https://192.168.0.1/feed").is_err());
    }

    #[test]
    fn an_exempt_name_is_admitted_where_it_resolves_short_of_metadata() {
        let p = EgressPolicy::default().exempting("Proxy.Corp");
        assert!(p.allows_resolved("proxy.corp", ip("10.0.0.3")));
        assert!(p.allows_resolved("proxy.corp", ip("127.0.0.1")));
        assert!(!p.allows_resolved("proxy.corp", ip("169.254.169.254")));
        assert!(!p.allows_resolved("other.corp", ip("10.0.0.3")));
        assert!(p.allows_host("proxy.corp"));
    }

    #[test]
    fn never_opens_host_reads_literals_and_metadata_names() {
        assert!(EgressPolicy::never_opens_host("169.254.169.254"));
        assert!(EgressPolicy::never_opens_host("[fe80::1]"));
        assert!(EgressPolicy::never_opens_host("metadata.google.internal"));
        assert!(!EgressPolicy::never_opens_host("127.0.0.1"));
        assert!(!EgressPolicy::never_opens_host("host.docker.internal"));
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn link_local_is_never_allowed_whatever_is_listed(
                c in 0u8..=255u8,
                d in 0u8..=255u8,
                first in 1u8..=223u8,
                len in 1u8..=32u8,
            ) {
                let target = IpAddr::V4(Ipv4Addr::new(169, 254, c, d));
                let entry = format!("{first}.0.0.0/{len}");
                if let Ok(p) = EgressPolicy::from_entries(&[entry]) {
                    prop_assert!(!p.allows(target));
                    prop_assert!(!p.allows_resolved("misp.corp", target));
                    let mapped = IpAddr::V6(Ipv4Addr::new(169, 254, c, d).to_ipv6_mapped());
                    prop_assert!(!p.allows(mapped));
                }
            }

            #[test]
            fn a_mapped_address_gets_the_ipv4_verdict(
                a in 0u8..=255u8,
                b in 0u8..=255u8,
                c in 0u8..=255u8,
                d in 0u8..=255u8,
            ) {
                let v4 = Ipv4Addr::new(a, b, c, d);
                let p = policy(&["10.0.0.0/8", "192.168.0.0/16"]);
                prop_assert_eq!(
                    p.allows(IpAddr::V4(v4)),
                    p.allows(IpAddr::V6(v4.to_ipv6_mapped()))
                );
            }

            #[test]
            fn loopback_never_opens_through_a_range(
                b in 0u8..=255u8,
                c in 0u8..=255u8,
                d in 0u8..=255u8,
                len in 0u8..=31u8,
            ) {
                let entry = format!("127.{b}.{c}.{d}/{len}");
                prop_assert!(EgressEntry::parse(&entry).is_err());
            }
        }
    }
}
