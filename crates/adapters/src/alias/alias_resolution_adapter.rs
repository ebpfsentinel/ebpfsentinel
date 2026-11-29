use std::sync::{Arc, OnceLock};

use domain::common::error::DomainError;
use domain::firewall::entity::IpNetwork;
use ports::secondary::alias_resolution_port::AliasResolutionPort;
use tracing::{debug, warn};

use crate::geoip::MaxMindGeoIpAdapter;

/// Adapter implementing `AliasResolutionPort` using HTTP + DNS resolution.
///
/// Handles external lookups for URL table aliases, dynamic DNS aliases,
/// and `GeoIP` country-based CIDR extraction (when a `MaxMindGeoIpAdapter`
/// is configured).
pub struct AliasResolutionAdapter {
    http_client: reqwest::Client,
    /// Shared with whoever installs the database after this adapter was
    /// built, so the resolver handed out at start answers country and ASN
    /// aliases from the moment the database is open.
    geoip_adapter: Arc<OnceLock<Arc<MaxMindGeoIpAdapter>>>,
}

impl AliasResolutionAdapter {
    /// Create a new adapter.
    pub fn new() -> Self {
        Self::with_geoip_slot(Arc::new(OnceLock::new()))
    }

    /// Create an adapter reading the `GeoIP` database from `slot`, which
    /// another holder fills once the database is open.
    pub fn with_geoip_slot(slot: Arc<OnceLock<Arc<MaxMindGeoIpAdapter>>>) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("ebpfsentinel-agent/1.0")
            .build()
            .unwrap_or_default();

        Self {
            http_client,
            geoip_adapter: slot,
        }
    }

    /// Set the `GeoIP` adapter for country-based CIDR extraction.
    /// The first adapter set stays: the slot is filled once, as the
    /// database is opened once and reloaded in place after.
    pub fn set_geoip_adapter(&mut self, adapter: Arc<MaxMindGeoIpAdapter>) {
        let _ = self.geoip_adapter.set(adapter);
    }
}

impl Default for AliasResolutionAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl AliasResolutionPort for AliasResolutionAdapter {
    fn fetch_url_table(&self, url: &str) -> Result<Vec<IpNetwork>, DomainError> {
        // Use tokio's block_in_place for sync context
        let url = url.to_string();
        let client = self.http_client.clone();

        let body = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let response = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| DomainError::EngineError(format!("HTTP fetch failed: {e}")))?;

                if !response.status().is_success() {
                    return Err(DomainError::EngineError(format!(
                        "HTTP {} for {}",
                        response.status(),
                        url
                    )));
                }

                response
                    .text()
                    .await
                    .map_err(|e| DomainError::EngineError(format!("body read failed: {e}")))
            })
        })?;

        let mut ips = Vec::new();
        for line in body.lines() {
            let line = line.trim();
            // Skip comments and empty lines
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }

            // Take the first whitespace-separated token (some lists have metadata after)
            let token = line.split_whitespace().next().unwrap_or(line);

            match parse_ip_network(token) {
                Some(net) => ips.push(net),
                None => {
                    debug!(line = token, "skipping unparseable line in URL table");
                }
            }
        }

        debug!(url, count = ips.len(), "URL table fetched");
        Ok(ips)
    }

    fn resolve_dns(&self, hostname: &str) -> Result<Vec<IpNetwork>, DomainError> {
        use std::net::ToSocketAddrs;

        let addr_str = format!("{hostname}:0");
        let addrs = addr_str.to_socket_addrs().map_err(|e| {
            DomainError::EngineError(format!("DNS resolution failed for {hostname}: {e}"))
        })?;

        let mut ips = Vec::new();
        for addr in addrs {
            match addr.ip() {
                std::net::IpAddr::V4(v4) => {
                    ips.push(IpNetwork::V4 {
                        addr: u32::from(v4),
                        prefix_len: 32,
                    });
                }
                std::net::IpAddr::V6(v6) => {
                    ips.push(IpNetwork::V6 {
                        addr: v6.octets(),
                        prefix_len: 128,
                    });
                }
            }
        }

        debug!(hostname, count = ips.len(), "DNS resolved");
        Ok(ips)
    }

    fn fetch_url_table_json(
        &self,
        url: &str,
        json_path: &str,
    ) -> Result<Vec<IpNetwork>, DomainError> {
        let url = url.to_string();
        let client = self.http_client.clone();

        let body = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let response = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| DomainError::EngineError(format!("HTTP fetch failed: {e}")))?;

                if !response.status().is_success() {
                    return Err(DomainError::EngineError(format!(
                        "HTTP {} for {}",
                        response.status(),
                        url
                    )));
                }

                response
                    .text()
                    .await
                    .map_err(|e| DomainError::EngineError(format!("body read failed: {e}")))
            })
        })?;

        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| DomainError::EngineError(format!("JSON parse failed: {e}")))?;

        let target = json.pointer(json_path).ok_or_else(|| {
            DomainError::EngineError(format!("JSONPointer '{json_path}' not found in response"))
        })?;

        let mut ips = Vec::new();
        match target {
            serde_json::Value::Array(arr) => {
                for val in arr {
                    if let Some(s) = val.as_str() {
                        if let Some(net) = parse_ip_network(s) {
                            ips.push(net);
                        } else {
                            debug!(value = s, "skipping unparseable IP in JSON array");
                        }
                    }
                }
            }
            serde_json::Value::String(s) => {
                // Single value at path
                if let Some(net) = parse_ip_network(s) {
                    ips.push(net);
                }
            }
            _ => {
                return Err(DomainError::EngineError(format!(
                    "JSONPointer '{json_path}' resolved to non-array/string type"
                )));
            }
        }

        debug!(url, json_path, count = ips.len(), "URL table JSON fetched");
        Ok(ips)
    }

    fn lookup_geoip(&self, country_codes: &[String]) -> Result<Vec<IpNetwork>, DomainError> {
        let Some(adapter) = self.geoip_adapter.get() else {
            warn!(
                codes = ?country_codes,
                "GeoIP lookup requested but no adapter configured"
            );
            return Ok(Vec::new());
        };
        Ok(adapter.networks_by_country(country_codes))
    }

    fn lookup_bgp_asn(&self, asn_numbers: &[u32]) -> Result<Vec<IpNetwork>, DomainError> {
        let Some(adapter) = self.geoip_adapter.get() else {
            warn!(
                asns = ?asn_numbers,
                "BGP ASN lookup requested but no GeoIP adapter configured"
            );
            return Ok(Vec::new());
        };
        Ok(adapter.networks_by_asn(asn_numbers))
    }

    fn resolve_interfaces(&self, interfaces: &[String]) -> Result<Vec<IpNetwork>, DomainError> {
        let addrs = crate::net::iface_addrs::resolve_interface_addrs(interfaces)?;
        debug!(
            interfaces = ?interfaces,
            addresses = addrs.len(),
            "interface group resolved"
        );
        Ok(addrs)
    }
}

/// Parse a CIDR or bare IP into an `IpNetwork`.
fn parse_ip_network(s: &str) -> Option<IpNetwork> {
    if s.contains(':') {
        parse_ip_network_v6(s)
    } else {
        parse_ip_network_v4(s)
    }
}

fn parse_ip_network_v4(s: &str) -> Option<IpNetwork> {
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, prefix)) => (ip, prefix.parse::<u8>().ok()?),
        None => (s, 32),
    };

    if prefix_len > 32 {
        return None;
    }

    let addr: std::net::Ipv4Addr = ip_str.parse().ok()?;
    Some(IpNetwork::V4 {
        addr: u32::from(addr),
        prefix_len,
    })
}

fn parse_ip_network_v6(s: &str) -> Option<IpNetwork> {
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, prefix)) => (ip, prefix.parse::<u8>().ok()?),
        None => (s, 128),
    };

    if prefix_len > 128 {
        return None;
    }

    let addr: std::net::Ipv6Addr = ip_str.parse().ok()?;
    Some(IpNetwork::V6 {
        addr: addr.octets(),
        prefix_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_cidr() {
        let net = parse_ip_network("192.168.1.0/24").unwrap();
        match net {
            IpNetwork::V4 { prefix_len, .. } => assert_eq!(prefix_len, 24),
            IpNetwork::V6 { .. } => panic!("expected V4"),
        }
    }

    #[test]
    fn parse_ipv4_host() {
        let net = parse_ip_network("10.0.0.1").unwrap();
        match net {
            IpNetwork::V4 { prefix_len, .. } => assert_eq!(prefix_len, 32),
            IpNetwork::V6 { .. } => panic!("expected V4"),
        }
    }

    #[test]
    fn parse_ipv6_cidr() {
        let net = parse_ip_network("2001:db8::/32").unwrap();
        match net {
            IpNetwork::V6 { prefix_len, .. } => assert_eq!(prefix_len, 32),
            IpNetwork::V4 { .. } => panic!("expected V6"),
        }
    }

    #[test]
    fn parse_ipv6_host() {
        let net = parse_ip_network("::1").unwrap();
        match net {
            IpNetwork::V6 { prefix_len, .. } => assert_eq!(prefix_len, 128),
            IpNetwork::V4 { .. } => panic!("expected V6"),
        }
    }

    #[test]
    fn parse_invalid() {
        assert!(parse_ip_network("not-an-ip").is_none());
        assert!(parse_ip_network("192.168.0.0/33").is_none());
        assert!(parse_ip_network("::1/129").is_none());
    }

    #[test]
    fn adapter_default() {
        let adapter = AliasResolutionAdapter::default();
        // Just verify it doesn't panic
        let _ = adapter;
    }
}
