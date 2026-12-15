use serde::{Deserialize, Serialize};

use crate::common::entity::{Protocol, RuleId};
use ebpf_common::firewall::{
    ACTION_DROP, ACTION_LOG, ACTION_PASS, ACTION_REJECT, CT_MATCH_ESTABLISHED, CT_MATCH_INVALID,
    CT_MATCH_NEW, CT_MATCH_RELATED, DSCP_MARK_NONE, FirewallRuleEntry, FirewallRuleEntryV6,
    ICMP_WILDCARD, MATCH_CT_STATE, MATCH_DST_IP, MATCH_DST_PORT, MATCH_DST_SET, MATCH_PROTO,
    MATCH_SRC_IP, MATCH_SRC_PORT, MATCH_SRC_SET, MATCH2_DSCP, MATCH2_DST_MAC, MATCH2_ICMP_CODE,
    MATCH2_ICMP_TYPE, MATCH2_NEGATE_DST, MATCH2_NEGATE_SRC, MATCH2_SRC_MAC, MATCH2_TCP_FLAGS,
    VLAN_ANY,
};

use super::error::FirewallError;
use super::workload::WorkloadMatch;
use super::workload_peer::PeerSelector;

// ── Actions ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallAction {
    Allow,
    Deny,
    Log,
    /// Reject: drop the packet and send TCP RST (for TCP) or ICMP Unreachable (for UDP).
    Reject,
}

// ── IP Network ──────────────────────────────────────────────────────

/// IP address with CIDR prefix for subnet matching (IPv4 or IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpNetwork {
    /// IPv4 address as host-byte-order u32, prefix 0-32.
    V4 { addr: u32, prefix_len: u8 },
    /// IPv6 address as 16 bytes in network order, prefix 0-128.
    V6 { addr: [u8; 16], prefix_len: u8 },
}

impl IpNetwork {
    /// Check if the given IPv4 address falls within this network (V4 only).
    /// Returns `false` if this is a V6 network.
    pub fn contains_v4(&self, ip: u32) -> bool {
        match *self {
            Self::V4 {
                addr, prefix_len, ..
            } => cidr_match_v4(addr, prefix_len, ip),
            Self::V6 { .. } => false,
        }
    }

    /// Check if the given IPv6 address falls within this network (V6 only).
    /// Returns `false` if this is a V4 network.
    pub fn contains_v6(&self, ip: &[u8; 16]) -> bool {
        match *self {
            Self::V4 { .. } => false,
            Self::V6 {
                addr, prefix_len, ..
            } => cidr_match_v6(&addr, prefix_len, ip),
        }
    }

    /// Check whether the given address (v4 u32 or v6 `[u32; 4]`) falls
    /// within this network, selecting v4/v6 comparison by `is_ipv6`.
    pub fn contains_addr(&self, addr: &[u32; 4], is_ipv6: bool) -> bool {
        if is_ipv6 {
            let bytes = u32x4_to_bytes(addr);
            self.contains_v6(&bytes)
        } else {
            self.contains_v4(addr[0])
        }
    }

    /// Returns `true` if this is an IPv6 network.
    pub fn is_v6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    /// Check whether every address of `other` falls within this network.
    /// Networks of different families never contain each other.
    pub fn contains_network(&self, other: &Self) -> bool {
        match (*self, *other) {
            (
                Self::V4 { addr, prefix_len },
                Self::V4 {
                    addr: inner,
                    prefix_len: inner_len,
                },
            ) => inner_len >= prefix_len && cidr_match_v4(addr, prefix_len, inner),
            (
                Self::V6 { addr, prefix_len },
                Self::V6 {
                    addr: inner,
                    prefix_len: inner_len,
                },
            ) => inner_len >= prefix_len && cidr_match_v6(&addr, prefix_len, &inner),
            _ => false,
        }
    }

    pub fn validate(&self) -> Result<(), FirewallError> {
        match *self {
            Self::V4 { prefix_len, .. } => {
                if prefix_len > 32 {
                    return Err(FirewallError::InvalidCidr { prefix_len });
                }
            }
            Self::V6 { prefix_len, .. } => {
                if prefix_len > 128 {
                    return Err(FirewallError::InvalidCidr { prefix_len });
                }
            }
        }
        Ok(())
    }

    /// Convert an IPv6 address stored as `[u8; 16]` to `[u32; 4]` for eBPF maps.
    pub fn v6_addr_to_u32x4(addr: &[u8; 16]) -> [u32; 4] {
        [
            u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]),
            u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]),
            u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]),
            u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]),
        ]
    }
}

/// Backward-compatible alias for IPv4 CIDR.
pub type IpCidr = IpNetwork;

/// Construct a V4 `IpNetwork` from the legacy `IpCidr` fields.
pub fn ip_cidr(addr: u32, prefix_len: u8) -> IpNetwork {
    IpNetwork::V4 { addr, prefix_len }
}

pub fn cidr_match_v4(net_addr: u32, prefix_len: u8, ip: u32) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 32 {
        return net_addr == ip;
    }
    let mask = !0u32 << (32 - prefix_len);
    (net_addr & mask) == (ip & mask)
}

pub fn cidr_match_v6(net_addr: &[u8; 16], prefix_len: u8, ip: &[u8; 16]) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 128 {
        return net_addr == ip;
    }
    let full_bytes = (prefix_len / 8) as usize;
    if net_addr[..full_bytes] != ip[..full_bytes] {
        return false;
    }
    let remaining_bits = prefix_len % 8;
    if remaining_bits > 0 {
        let mask = !0u8 << (8 - remaining_bits);
        if (net_addr[full_bytes] & mask) != (ip[full_bytes] & mask) {
            return false;
        }
    }
    true
}

/// Convert `[u32; 4]` (eBPF representation) to `[u8; 16]` for domain matching.
pub fn u32x4_to_bytes(addr: &[u32; 4]) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    for (i, &word) in addr.iter().enumerate() {
        let b = word.to_be_bytes();
        bytes[i * 4] = b[0];
        bytes[i * 4 + 1] = b[1];
        bytes[i * 4 + 2] = b[2];
        bytes[i * 4 + 3] = b[3];
    }
    bytes
}

// ── CIDR mask helpers ───────────────────────────────────────────────

/// Convert an IPv4 prefix length (0-32) to a bitmask.
/// e.g. 24 -> `0xFFFF_FF00`, 0 -> `0`, 32 -> `0xFFFF_FFFF`.
fn prefix_to_mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix_len)
    }
}

/// Convert an IPv6 prefix length (0-128) to a `[u32; 4]` mask.
fn prefix_to_mask_v6(prefix_len: u8) -> [u32; 4] {
    let mut mask = [0u32; 4];
    let mut remaining = u32::from(prefix_len);
    for word in &mut mask {
        if remaining >= 32 {
            *word = !0u32;
            remaining -= 32;
        } else if remaining > 0 {
            *word = !0u32 << (32 - remaining);
            remaining = 0;
        }
    }
    mask
}

/// Pre-mask an IPv6 address with a prefix mask: `addr[i] & mask[i]`.
fn apply_mask_v6(addr: &[u32; 4], mask: &[u32; 4]) -> [u32; 4] {
    [
        addr[0] & mask[0],
        addr[1] & mask[1],
        addr[2] & mask[2],
        addr[3] & mask[3],
    ]
}

// ── TCP flags ───────────────────────────────────────────────────

/// TCP flags match specification (e.g. `flags S/SA`).
///
/// `match_bits`: flags that must be SET.
/// `mask_bits`: which flag bits to inspect.
/// Example: `S/SA` → match=SYN(0x02), mask=SYN|ACK(0x12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpFlagsMatch {
    pub match_bits: u8,
    pub mask_bits: u8,
}

/// TCP flag bit constants.
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

/// Parse a TCP flags specification like `"S/SA"` or `"SA/SA"`.
///
/// Format: `match_flags/mask_flags` where each character is one of
/// `F`(FIN), `S`(SYN), `R`(RST), `P`(PSH), `A`(ACK), `U`(URG).
pub fn parse_tcp_flags(s: &str) -> Result<TcpFlagsMatch, FirewallError> {
    let (match_str, mask_str) = s.split_once('/').ok_or(FirewallError::InvalidTcpFlags {
        value: s.to_string(),
    })?;
    let match_bits = flags_str_to_bits(match_str).ok_or(FirewallError::InvalidTcpFlags {
        value: s.to_string(),
    })?;
    let mask_bits = flags_str_to_bits(mask_str).ok_or(FirewallError::InvalidTcpFlags {
        value: s.to_string(),
    })?;
    Ok(TcpFlagsMatch {
        match_bits,
        mask_bits,
    })
}

fn flags_str_to_bits(s: &str) -> Option<u8> {
    let mut bits = 0u8;
    for c in s.chars() {
        bits |= match c {
            'F' | 'f' => TCP_FLAG_FIN,
            'S' | 's' => TCP_FLAG_SYN,
            'R' | 'r' => TCP_FLAG_RST,
            'P' | 'p' => TCP_FLAG_PSH,
            'A' | 'a' => TCP_FLAG_ACK,
            'U' | 'u' => TCP_FLAG_URG,
            _ => return None,
        };
    }
    Some(bits)
}

// ── MAC address ─────────────────────────────────────────────────

/// A 6-byte MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacAddress(pub [u8; 6]);

/// Parse a MAC address string like `"aa:bb:cc:dd:ee:ff"`.
pub fn parse_mac_address(s: &str) -> Result<MacAddress, FirewallError> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(FirewallError::InvalidMacAddress {
            value: s.to_string(),
        });
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(part, 16).map_err(|_| FirewallError::InvalidMacAddress {
            value: s.to_string(),
        })?;
    }
    Ok(MacAddress(bytes))
}

// ── Port range ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    pub fn validate(&self) -> Result<(), FirewallError> {
        if self.start > self.end {
            return Err(FirewallError::InvalidPortRange {
                start: self.start,
                end: self.end,
            });
        }
        Ok(())
    }
}

// ── Scope ───────────────────────────────────────────────────────────

/// Rule scope for segmentation: every interface, one interface, or one
/// namespace's rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    /// Applies to all interfaces, owned by nobody in particular.
    Global,
    /// Applies to one network interface. The datapath never sees the name:
    /// the interface is given a group bit of its own and the rule is installed
    /// narrowed to it.
    Interface(String),
    /// Owned by an eBPFsentinel namespace. It names who may write the rule
    /// (an operator's `namespaces` claim) and does not narrow the traffic:
    /// one interface carries several namespaces.
    Namespace(String),
}

impl Scope {
    /// Maximum interface name length, `IFNAMSIZ - 1` as the kernel defines it.
    pub const MAX_INTERFACE_NAME_LENGTH: usize = 15;

    /// Maximum namespace length, as RFC 1123 label rules give it.
    pub const MAX_NAMESPACE_NAME_LENGTH: usize = 63;

    /// Parse a scope from the textual form used by both the API and a
    /// configuration file: `global`, `interface:<name>`, `namespace:<name>`,
    /// or a bare name, which is taken as an interface.
    ///
    /// The length and character rules live here so that a value the API
    /// refuses is refused in a YAML file too.
    pub fn parse(value: &str) -> Result<Self, FirewallError> {
        if value.eq_ignore_ascii_case("global") {
            return Ok(Self::Global);
        }
        if let Some(iface) = value.strip_prefix("interface:") {
            Self::check_interface_name(iface)?;
            return Ok(Self::Interface(iface.to_string()));
        }
        if let Some(namespace) = value.strip_prefix("namespace:") {
            Self::check_namespace_name(namespace)?;
            return Ok(Self::Namespace(namespace.to_string()));
        }
        Self::check_interface_name(value)?;
        Ok(Self::Interface(value.to_string()))
    }

    /// Linux interface name: 1 to 15 characters, alphanumeric plus `_-.:`.
    fn check_interface_name(name: &str) -> Result<(), FirewallError> {
        if name.is_empty() || name.len() > Self::MAX_INTERFACE_NAME_LENGTH {
            return Err(FirewallError::InvalidScope {
                reason: format!(
                    "interface name must be 1-{} characters, got '{name}'",
                    Self::MAX_INTERFACE_NAME_LENGTH
                ),
            });
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b':')
        {
            return Err(FirewallError::InvalidScope {
                reason: format!("interface name contains invalid characters: '{name}'"),
            });
        }
        Ok(())
    }

    /// Kubernetes namespace: 1 to 63 characters, lowercase alphanumeric plus `-`.
    pub fn check_namespace_name(name: &str) -> Result<(), FirewallError> {
        if name.is_empty() || name.len() > Self::MAX_NAMESPACE_NAME_LENGTH {
            return Err(FirewallError::InvalidScope {
                reason: format!(
                    "namespace must be 1-{} characters, got '{name}'",
                    Self::MAX_NAMESPACE_NAME_LENGTH
                ),
            });
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(FirewallError::InvalidScope {
                reason: format!("namespace contains invalid characters: '{name}'"),
            });
        }
        Ok(())
    }
}

// ── Firewall rule ───────────────────────────────────────────────────

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: RuleId,
    pub priority: u32,
    pub action: FirewallAction,
    pub protocol: Protocol,
    pub src_ip: Option<IpNetwork>,
    pub dst_ip: Option<IpNetwork>,
    pub src_port: Option<PortRange>,
    pub dst_port: Option<PortRange>,
    pub scope: Scope,
    pub enabled: bool,
    /// Optional 802.1Q VLAN ID filter: `None` = match any VLAN, `Some(0)` =
    /// untagged traffic only, `Some(vid)` = that tag only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    /// Optional alias reference for source IP matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_alias: Option<String>,
    /// Optional alias reference for destination IP matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_alias: Option<String>,
    /// Optional alias reference for source port matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_port_alias: Option<String>,
    /// Optional alias reference for destination port matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port_alias: Option<String>,
    /// Optional alias reference for source MAC matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_mac_alias: Option<String>,
    /// Optional alias reference for destination MAC matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_mac_alias: Option<String>,
    /// Conntrack state filter (None = match any state).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct_states: Option<Vec<ConnState>>,
    // ── Extended fields (Epics 24-31) ───────────────────────────────
    /// TCP flags match specification (e.g. `S/SA`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<TcpFlagsMatch>,
    /// ICMP type to match (None = wildcard).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// ICMP code to match (None = wildcard).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    /// Negate source IP match (match if CIDR does NOT match).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negate_src: bool,
    /// Negate destination IP match (match if CIDR does NOT match).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negate_dst: bool,
    /// DSCP value to match (None = wildcard, 0-63).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp_match: Option<u8>,
    /// DSCP value to mark on matched packets (None = no marking, 0-63).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp_mark: Option<u8>,
    /// Maximum concurrent states for this rule (None = unlimited).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_states: Option<u16>,
    /// Source MAC address for L2 matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_mac: Option<MacAddress>,
    /// Destination MAC address for L2 matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_mac: Option<MacAddress>,
    /// Schedule name for time-based activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// System-generated rule flag (anti-lockout, etc). Cannot be deleted via API.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub system: bool,
    /// Interface group bitmask for multi-interface rule scoping.
    /// 0 = floating (applies to all interfaces). Bit 31 = invert.
    #[serde(default)]
    pub group_mask: u32,
    /// Tenant this rule belongs to. 0 = global: the rule applies whichever
    /// tenant the packet resolves to, which is the only behaviour a standalone
    /// agent can produce. A non-zero value makes the kernel skip the rule for
    /// traffic resolved to any other tenant.
    #[serde(default)]
    pub tenant_id: u32,
    /// Which workload the rule is about, when it is about one.
    ///
    /// A rule carrying this is decided in the socket hooks rather than on the
    /// packet path, because the task behind a frame is no longer knowable by
    /// the time the frame exists. The address matchers beside it still apply
    /// and narrow it: a rule naming a workload and a destination is the
    /// intersection of the two, and one naming a workload alone is that
    /// workload anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadMatch>,
    /// Whether the rule decides traffic or only counts what it would decide.
    #[serde(default, skip_serializing_if = "RuleMode::is_enforce")]
    pub mode: RuleMode,
    /// Why the rule exists, in the words of whoever wrote it. Never read by
    /// the datapath.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Whether a rule takes part in the verdict.
///
/// A shadow rule is read after the verdict is taken and never changes it: it
/// counts the packets and flows it would have allowed or denied, and keeps a
/// bounded sample of the flows it would have decided otherwise, so a rule can
/// be watched against real traffic before it is trusted with any.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    /// The rule decides the packets it matches.
    #[default]
    Enforce,
    /// The rule decides nothing and counts what it would have decided.
    Shadow,
}

impl RuleMode {
    /// `true` for the default mode, which is left out of serialized rules.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn is_enforce(&self) -> bool {
        *self == Self::Enforce
    }

    /// The name the configuration and the API use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Shadow => "shadow",
        }
    }
}

/// Connection state names for stateful rule matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnState {
    New,
    Established,
    Related,
    Invalid,
}

impl FirewallRule {
    /// Returns `true` if this rule targets IPv6 addresses.
    pub fn is_v6(&self) -> bool {
        self.src_ip.as_ref().is_some_and(IpNetwork::is_v6)
            || self.dst_ip.as_ref().is_some_and(IpNetwork::is_v6)
    }

    /// Returns `true` if the rule can only match traffic with at least one
    /// end inside `networks`.
    ///
    /// A side counts only when it is a literal address: a negated side
    /// matches everything outside it, and an alias side is resolved later
    /// from a set the rule's author does not own, so neither bounds what
    /// the rule reaches.
    pub fn stays_within(&self, networks: &[IpNetwork]) -> bool {
        let bounded = |ip: Option<&IpNetwork>, negated: bool, alias: Option<&String>| {
            !negated
                && alias.is_none()
                && ip.is_some_and(|ip| networks.iter().any(|net| net.contains_network(ip)))
        };
        bounded(
            self.src_ip.as_ref(),
            self.negate_src,
            self.src_alias.as_ref(),
        ) || bounded(
            self.dst_ip.as_ref(),
            self.negate_dst,
            self.dst_alias.as_ref(),
        )
    }

    /// Validate all fields of this rule.
    pub fn validate(&self) -> Result<(), FirewallError> {
        self.id
            .validate()
            .map_err(|reason| FirewallError::InvalidRuleId { reason })?;

        if self.priority == 0 && !self.system {
            return Err(FirewallError::InvalidPriority);
        }

        if let Some(ref cidr) = self.src_ip {
            cidr.validate()?;
        }
        if let Some(ref cidr) = self.dst_ip {
            cidr.validate()?;
        }
        if let Some(ref range) = self.src_port {
            range.validate()?;
        }
        if let Some(ref range) = self.dst_port {
            range.validate()?;
        }

        // Reject mixed address families
        if let (Some(src), Some(dst)) = (&self.src_ip, &self.dst_ip)
            && src.is_v6() != dst.is_v6()
        {
            return Err(FirewallError::MixedAddressFamilies);
        }

        // VLAN ID must be 0-4094
        if let Some(vid) = self.vlan_id
            && vid > 4094
        {
            return Err(FirewallError::InvalidVlanId { vlan_id: vid });
        }

        // TCP flags only valid with TCP protocol
        if self.tcp_flags.is_some() && self.protocol != Protocol::Tcp {
            return Err(FirewallError::TcpFlagsWithNonTcp);
        }

        // ICMP type/code only valid with ICMP protocol
        if (self.icmp_type.is_some() || self.icmp_code.is_some()) && self.protocol != Protocol::Icmp
        {
            return Err(FirewallError::IcmpFieldsWithNonIcmp);
        }

        // ICMP type/code and port ranges are mutually exclusive
        if (self.icmp_type.is_some() || self.icmp_code.is_some())
            && (self.src_port.is_some() || self.dst_port.is_some())
        {
            return Err(FirewallError::IcmpWithPorts);
        }

        // DSCP must be 0-63
        if let Some(dscp) = self.dscp_match
            && dscp > 63
        {
            return Err(FirewallError::InvalidDscp { value: dscp });
        }
        if let Some(dscp) = self.dscp_mark
            && dscp > 63
        {
            return Err(FirewallError::InvalidDscp { value: dscp });
        }

        self.validate_workload()?;
        self.validate_shadow()?;

        Ok(())
    }

    /// A shadow rule may carry only what can be read after the verdict
    /// without acting on the packet.
    ///
    /// A workload rule is decided at the socket hooks, where no packet verdict
    /// exists to be read against; a DSCP mark and a state ceiling both act on
    /// the traffic; and a system rule exists to protect access, which a rule
    /// that decides nothing cannot do.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::ShadowMatcherUnsupported`] naming the field.
    pub fn validate_shadow(&self) -> Result<(), FirewallError> {
        if self.mode != RuleMode::Shadow {
            return Ok(());
        }
        let refused: [(&'static str, bool, &'static str); 4] = [
            (
                "workload",
                self.workload.is_some(),
                "a workload rule is decided at the socket hooks, where there is no packet \
                 verdict to read it against",
            ),
            (
                "dscp_mark",
                self.dscp_mark.is_some(),
                "a mark rewrites the packet, and a shadow rule acts on nothing",
            ),
            (
                "max_states",
                self.max_states.is_some(),
                "a state ceiling refuses connections, and a shadow rule refuses nothing",
            ),
            (
                "system",
                self.system,
                "a system rule protects access, which a rule that decides nothing cannot do",
            ),
        ];
        match refused.into_iter().find(|(_, set, _)| *set) {
            Some((matcher, _, reason)) => {
                Err(FirewallError::ShadowMatcherUnsupported { matcher, reason })
            }
            None => Ok(()),
        }
    }

    /// Check the workload half of the rule, and that nothing the socket hooks
    /// cannot decide was written beside it.
    ///
    /// The hooks run inside the task's own `connect()`, `sendmsg()` or
    /// `bind()`. At that point the kernel has not picked a source address or a
    /// source port, there is no frame and so no VLAN tag, no MAC address, no
    /// DSCP field and no TCP flags, and there is no connection and so no
    /// conntrack state. A rule pairing any of those with a workload would
    /// match nothing for a reason no log would ever give, so it is refused
    /// when the rule is read.
    ///
    /// `reject` is refused for a different reason: it means forging a TCP
    /// reset or an ICMP unreachable at the packet path, and the socket hooks
    /// have no packet to answer. What they do instead is fail the syscall
    /// with `EPERM`, which is what `deny` means here.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError::WorkloadMatcherUnsupported`] for a matcher the
    /// hooks cannot decide, or whatever the selector itself refuses.
    pub fn validate_workload(&self) -> Result<(), FirewallError> {
        let Some(workload) = self.workload.as_ref() else {
            return Ok(());
        };
        workload.selector.validate()?;
        if workload.selector.names_guest() {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "workload.guest",
                reason: "a workload rule is decided at the socket hooks of a host task, and a \
                         guest's sockets are in its own kernel; scope an IDS rule to the guest \
                         instead, which is decided on its tap or macvtap device",
            });
        }

        let unsupported: [(&'static str, bool, &'static str); 10] = [
            (
                "src_ip",
                self.src_ip.is_some() || self.src_alias.is_some(),
                "the kernel has not chosen a source address when connect() is called",
            ),
            (
                "src_port",
                self.src_port.is_some() || self.src_port_alias.is_some(),
                "the kernel has not bound a source port when connect() is called",
            ),
            (
                "vlan_id",
                self.vlan_id.is_some(),
                "there is no frame at the socket layer and so no tag",
            ),
            (
                "src_mac",
                self.src_mac.is_some() || self.src_mac_alias.is_some(),
                "there is no frame at the socket layer and so no address",
            ),
            (
                "dst_mac",
                self.dst_mac.is_some() || self.dst_mac_alias.is_some(),
                "there is no frame at the socket layer and so no address",
            ),
            (
                "state",
                self.ct_states.is_some(),
                "the connection does not exist yet when connect() is called",
            ),
            (
                "tcp_flags",
                self.tcp_flags.is_some(),
                "there is no segment at the socket layer and so no flags",
            ),
            (
                "icmp",
                self.icmp_type.is_some() || self.icmp_code.is_some(),
                "an ICMP socket carries no destination port the hooks decide on",
            ),
            (
                "dscp",
                self.dscp_match.is_some() || self.dscp_mark.is_some(),
                "there is no header at the socket layer to read or to mark",
            ),
            (
                "interfaces",
                self.group_mask != 0,
                "the kernel has not routed the connection when connect() is called, so no \
                 interface is chosen yet",
            ),
        ];
        for (matcher, present, reason) in unsupported {
            if present {
                return Err(FirewallError::WorkloadMatcherUnsupported { matcher, reason });
            }
        }

        if self.action == FirewallAction::Reject {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "action: reject",
                reason: "a refused connect() fails with EPERM rather than being answered, so the action is deny",
            });
        }
        if self.negate_src || self.negate_dst {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "negate",
                reason: "a negated address on a workload rule reads as an exception and is written as a second rule at a lower priority",
            });
        }
        if !workload.fqdn.is_empty() {
            self.validate_workload_fqdn(workload)?;
        }
        if let Some(peer) = workload.peer.as_ref() {
            self.validate_workload_peer(workload, peer)?;
        }

        Ok(())
    }

    /// A destination named by remote workload: alone, and over a socket
    /// that reaches one.
    fn validate_workload_peer(
        &self,
        workload: &WorkloadMatch,
        peer: &PeerSelector,
    ) -> Result<(), FirewallError> {
        peer.validate()?;
        if self.dst_ip.is_some() || self.dst_alias.is_some() || !workload.fqdn.is_empty() {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "peer",
                reason: "a rule names its destination by address, by name or by remote \
                         workload, one of the three; write one rule per form",
            });
        }
        if self.protocol != Protocol::Any
            && self.protocol != Protocol::Tcp
            && self.protocol != Protocol::Udp
        {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "peer",
                reason: "a remote workload is reached over a stream or a datagram socket, \
                         so the protocol is tcp, udp or any",
            });
        }
        Ok(())
    }

    /// The constraints on a workload rule naming its destinations by DNS
    /// name, each of which would otherwise make it mean less than it reads.
    fn validate_workload_fqdn(&self, workload: &WorkloadMatch) -> Result<(), FirewallError> {
        if self.action != FirewallAction::Allow {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "fqdn",
                reason: "a name opens the addresses the workload was answered and nothing else, \
                         so it can only allow; refuse everything else with a deny rule below it",
            });
        }
        if self.dst_ip.is_some() || self.dst_alias.is_some() {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "fqdn",
                reason: "a rule names its destination by address or by name, not both; write \
                         two rules",
            });
        }
        if workload.selector.names_executable() {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "fqdn",
                reason: "an answer is attributed to the cgroup that asked, not to one executable \
                         inside it, so the selector names a cgroup, a unit or a container",
            });
        }
        if workload.selector.names_lineage() {
            return Err(FirewallError::WorkloadMatcherUnsupported {
                matcher: "fqdn",
                reason: "an answer is attributed to the cgroup that asked, not to the tasks a \
                         parent started inside it, so the selector names no parent or ancestor",
            });
        }
        Ok(())
    }

    /// Convert to an array-based IPv4 eBPF rule entry.
    ///
    /// - Wildcard fields have their `MATCH_*` flag unset.
    /// - CIDR addresses are pre-masked (`addr & mask`).
    /// - Port ranges encode both start and end.
    pub fn to_ebpf_entry(&self) -> FirewallRuleEntry {
        self.to_ebpf_entry_with_sets(0, 0)
    }

    /// Convert to an IPv4 eBPF rule entry that matches its source and/or
    /// destination against a kernel IP set instead of a literal CIDR.
    ///
    /// A set id of 0 means "no set on that side", which is what
    /// [`Self::to_ebpf_entry`] passes. The ids come from the alias service,
    /// which owns the set contents; the rule itself only names the alias.
    #[allow(clippy::too_many_lines)]
    pub fn to_ebpf_entry_with_sets(&self, src_set_id: u8, dst_set_id: u8) -> FirewallRuleEntry {
        let mut flags: u8 = 0;

        if src_set_id != 0 {
            flags |= MATCH_SRC_SET;
        }
        if dst_set_id != 0 {
            flags |= MATCH_DST_SET;
        }

        // Source IP
        let (src_ip, src_mask) = match self.src_ip {
            Some(IpNetwork::V4 { addr, prefix_len }) => {
                let mask = prefix_to_mask_v4(prefix_len);
                flags |= MATCH_SRC_IP;
                (addr & mask, mask)
            }
            _ => (0, 0),
        };

        // Destination IP
        let (dst_ip, dst_mask) = match self.dst_ip {
            Some(IpNetwork::V4 { addr, prefix_len }) => {
                let mask = prefix_to_mask_v4(prefix_len);
                flags |= MATCH_DST_IP;
                (addr & mask, mask)
            }
            _ => (0, 0),
        };

        // Source port range
        let (src_port_start, src_port_end) = match self.src_port {
            Some(range) => {
                flags |= MATCH_SRC_PORT;
                (range.start, range.end)
            }
            None => (0, 0),
        };

        // Destination port range
        let (dst_port_start, dst_port_end) = match self.dst_port {
            Some(range) => {
                flags |= MATCH_DST_PORT;
                (range.start, range.end)
            }
            None => (0, 0),
        };

        // Protocol
        let protocol = self.protocol.to_u8();
        if self.protocol != Protocol::Any {
            flags |= MATCH_PROTO;
        }

        // Build conntrack state mask
        let ct_state_mask = build_ct_state_mask(self.ct_states.as_ref());
        if ct_state_mask != 0 {
            flags |= MATCH_CT_STATE;
        }

        // Extended match_flags2
        let mut flags2: u8 = 0;
        let (tcp_flags_match, tcp_flags_mask) = match self.tcp_flags {
            Some(tf) => {
                flags2 |= MATCH2_TCP_FLAGS;
                (tf.match_bits, tf.mask_bits)
            }
            None => (0, 0),
        };

        let icmp_type = match self.icmp_type {
            Some(t) => {
                flags2 |= MATCH2_ICMP_TYPE;
                t
            }
            None => ICMP_WILDCARD,
        };
        let icmp_code = match self.icmp_code {
            Some(c) => {
                flags2 |= MATCH2_ICMP_CODE;
                c
            }
            None => ICMP_WILDCARD,
        };

        if self.negate_src {
            flags2 |= MATCH2_NEGATE_SRC;
        }
        if self.negate_dst {
            flags2 |= MATCH2_NEGATE_DST;
        }

        let dscp_match_val = match self.dscp_match {
            Some(d) => {
                flags2 |= MATCH2_DSCP;
                d
            }
            None => 0xFF,
        };

        let src_mac = match self.src_mac {
            Some(m) => {
                flags2 |= MATCH2_SRC_MAC;
                m.0
            }
            None => [0; 6],
        };
        let dst_mac = match self.dst_mac {
            Some(m) => {
                flags2 |= MATCH2_DST_MAC;
                m.0
            }
            None => [0; 6],
        };

        FirewallRuleEntry {
            src_ip,
            src_mask,
            dst_ip,
            dst_mask,
            src_port_start,
            src_port_end,
            dst_port_start,
            dst_port_end,
            protocol,
            match_flags: flags,
            vlan_id: self.vlan_id.unwrap_or(VLAN_ANY),
            action: action_to_u8(self.action),
            ct_state_mask,
            src_set_id,
            dst_set_id,
            tcp_flags_match,
            tcp_flags_mask,
            icmp_type,
            icmp_code,
            match_flags2: flags2,
            dscp_match: dscp_match_val,
            max_states: self.max_states.unwrap_or(0),
            src_mac,
            dst_mac,
            dscp_mark: self.dscp_mark.unwrap_or(DSCP_MARK_NONE),
            _reserved: [0; 3],
            group_mask: self.group_mask,
            tenant_id: self.tenant_id,
        }
    }

    /// Convert to an array-based IPv6 eBPF rule entry.
    ///
    /// Same semantics as `to_ebpf_entry()` but with 128-bit addresses.
    pub fn to_ebpf_entry_v6(&self) -> FirewallRuleEntryV6 {
        self.to_ebpf_entry_v6_with_sets(0, 0)
    }

    /// Convert to an IPv6 eBPF rule entry matching a side against a kernel IP
    /// set, as [`Self::to_ebpf_entry_with_sets`] does for IPv4: a set holds
    /// prefixes of both families, so a rule naming one is held in both arrays.
    #[allow(clippy::too_many_lines)]
    pub fn to_ebpf_entry_v6_with_sets(
        &self,
        src_set_id: u8,
        dst_set_id: u8,
    ) -> FirewallRuleEntryV6 {
        let mut flags: u8 = 0;
        if src_set_id != 0 {
            flags |= MATCH_SRC_SET;
        }
        if dst_set_id != 0 {
            flags |= MATCH_DST_SET;
        }

        // Source IPv6
        let (src_addr, src_mask) = match self.src_ip {
            Some(IpNetwork::V6 { addr, prefix_len }) => {
                let addr_u32 = IpNetwork::v6_addr_to_u32x4(&addr);
                let mask = prefix_to_mask_v6(prefix_len);
                flags |= MATCH_SRC_IP;
                (apply_mask_v6(&addr_u32, &mask), mask)
            }
            _ => ([0; 4], [0; 4]),
        };

        // Destination IPv6
        let (dst_addr, dst_mask) = match self.dst_ip {
            Some(IpNetwork::V6 { addr, prefix_len }) => {
                let addr_u32 = IpNetwork::v6_addr_to_u32x4(&addr);
                let mask = prefix_to_mask_v6(prefix_len);
                flags |= MATCH_DST_IP;
                (apply_mask_v6(&addr_u32, &mask), mask)
            }
            _ => ([0; 4], [0; 4]),
        };

        // Source port range
        let (src_port_start, src_port_end) = match self.src_port {
            Some(range) => {
                flags |= MATCH_SRC_PORT;
                (range.start, range.end)
            }
            None => (0, 0),
        };

        // Destination port range
        let (dst_port_start, dst_port_end) = match self.dst_port {
            Some(range) => {
                flags |= MATCH_DST_PORT;
                (range.start, range.end)
            }
            None => (0, 0),
        };

        // Protocol
        let protocol = self.protocol.to_u8();
        if self.protocol != Protocol::Any {
            flags |= MATCH_PROTO;
        }

        // Build conntrack state mask
        let ct_state_mask = build_ct_state_mask(self.ct_states.as_ref());
        if ct_state_mask != 0 {
            flags |= MATCH_CT_STATE;
        }

        // Extended match_flags2
        let mut flags2: u8 = 0;
        let (tcp_flags_match, tcp_flags_mask) = match self.tcp_flags {
            Some(tf) => {
                flags2 |= MATCH2_TCP_FLAGS;
                (tf.match_bits, tf.mask_bits)
            }
            None => (0, 0),
        };

        let icmp_type = match self.icmp_type {
            Some(t) => {
                flags2 |= MATCH2_ICMP_TYPE;
                t
            }
            None => ICMP_WILDCARD,
        };
        let icmp_code = match self.icmp_code {
            Some(c) => {
                flags2 |= MATCH2_ICMP_CODE;
                c
            }
            None => ICMP_WILDCARD,
        };

        if self.negate_src {
            flags2 |= MATCH2_NEGATE_SRC;
        }
        if self.negate_dst {
            flags2 |= MATCH2_NEGATE_DST;
        }

        let dscp_match_val = match self.dscp_match {
            Some(d) => {
                flags2 |= MATCH2_DSCP;
                d
            }
            None => 0xFF,
        };

        let src_mac = match self.src_mac {
            Some(m) => {
                flags2 |= MATCH2_SRC_MAC;
                m.0
            }
            None => [0; 6],
        };
        let dst_mac = match self.dst_mac {
            Some(m) => {
                flags2 |= MATCH2_DST_MAC;
                m.0
            }
            None => [0; 6],
        };

        FirewallRuleEntryV6 {
            src_addr,
            src_mask,
            dst_addr,
            dst_mask,
            src_port_start,
            src_port_end,
            dst_port_start,
            dst_port_end,
            protocol,
            match_flags: flags,
            vlan_id: self.vlan_id.unwrap_or(VLAN_ANY),
            action: action_to_u8(self.action),
            ct_state_mask,
            src_set_id,
            dst_set_id,
            tcp_flags_match,
            tcp_flags_mask,
            icmp_type,
            icmp_code,
            match_flags2: flags2,
            dscp_match: dscp_match_val,
            max_states: self.max_states.unwrap_or(0),
            src_mac,
            dst_mac,
            dscp_mark: self.dscp_mark.unwrap_or(DSCP_MARK_NONE),
            _reserved: [0; 3],
            group_mask: self.group_mask,
            tenant_id: self.tenant_id,
        }
    }
}

/// Map a domain `FirewallAction` to the eBPF action constant.
fn action_to_u8(action: FirewallAction) -> u8 {
    match action {
        FirewallAction::Allow => ACTION_PASS,
        FirewallAction::Deny => ACTION_DROP,
        FirewallAction::Log => ACTION_LOG,
        FirewallAction::Reject => ACTION_REJECT,
    }
}

/// Build a bitmask from the optional conntrack states list.
fn build_ct_state_mask(ct_states: Option<&Vec<ConnState>>) -> u8 {
    let Some(states) = ct_states else {
        return 0;
    };
    let mut mask = 0u8;
    for state in states {
        mask |= match state {
            ConnState::New => CT_MATCH_NEW,
            ConnState::Established => CT_MATCH_ESTABLISHED,
            ConnState::Related => CT_MATCH_RELATED,
            ConnState::Invalid => CT_MATCH_INVALID,
        };
    }
    mask
}

// ── Packet info (evaluation input) ──────────────────────────────────

/// Domain-level packet information used for rule evaluation.
/// Converted from `PacketEvent` by the adapter layer.
#[derive(Debug, Clone)]
pub struct PacketInfo {
    /// Source address: `[v4, 0, 0, 0]` for IPv4, full 128-bit for IPv6.
    pub src_addr: [u32; 4],
    /// Destination address: same encoding as `src_addr`.
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub interface: String,
    /// `true` if the packet is IPv6.
    pub is_ipv6: bool,
    /// 802.1Q VLAN ID (None if no VLAN tag).
    pub vlan_id: Option<u16>,
}

impl PacketInfo {
    /// Returns the source IPv4 address (first element of `src_addr`).
    pub fn src_ip(&self) -> u32 {
        self.src_addr[0]
    }

    /// Returns the destination IPv4 address (first element of `dst_addr`).
    pub fn dst_ip(&self) -> u32 {
        self.dst_addr[0]
    }
}

#[cfg(test)]
mod tests {

    // ── Scope ─────────────────────────────────────────────────────

    #[test]
    fn a_scope_is_parsed_from_each_of_its_written_forms() {
        assert_eq!(Scope::parse("global").expect("global"), Scope::Global);
        assert_eq!(
            Scope::parse("interface:eth0").expect("interface"),
            Scope::Interface("eth0".to_string())
        );
        assert_eq!(
            Scope::parse("namespace:prod").expect("namespace"),
            Scope::Namespace("prod".to_string())
        );
        assert_eq!(
            Scope::parse("wlan0").expect("bare name"),
            Scope::Interface("wlan0".to_string())
        );
    }

    #[test]
    fn an_interface_name_past_the_kernel_limit_is_refused() {
        let name = "e".repeat(Scope::MAX_INTERFACE_NAME_LENGTH + 1);
        assert!(Scope::parse(&name).is_err());
        assert!(Scope::parse(&format!("interface:{name}")).is_err());
    }

    #[test]
    fn a_scope_carrying_a_path_is_refused() {
        assert!(Scope::parse("../etc").is_err());
        assert!(Scope::parse("interface:../../../etc").is_err());
        assert!(Scope::parse("namespace:../../etc").is_err());
    }

    #[test]
    fn a_namespace_outside_the_lowercase_alphabet_is_refused() {
        assert!(Scope::parse("namespace:UPPER").is_err());
        assert!(Scope::parse("namespace:has space").is_err());
        assert!(Scope::parse("namespace:has_underscore").is_err());
        assert!(
            Scope::parse(&format!(
                "namespace:{}",
                "n".repeat(Scope::MAX_NAMESPACE_NAME_LENGTH + 1)
            ))
            .is_err()
        );
    }
    use super::*;
    use crate::common::entity::RuleId;

    // ── IpNetwork V4 tests (backward compat) ────────────────────────

    #[test]
    fn cidr_exact_match() {
        let cidr = IpNetwork::V4 {
            addr: 0xC0A8_0001, // 192.168.0.1
            prefix_len: 32,
        };
        assert!(cidr.contains_v4(0xC0A8_0001));
        assert!(!cidr.contains_v4(0xC0A8_0002));
    }

    #[test]
    fn cidr_subnet_match() {
        // 192.168.1.0/24
        let cidr = IpNetwork::V4 {
            addr: 0xC0A8_0100,
            prefix_len: 24,
        };
        assert!(cidr.contains_v4(0xC0A8_0100)); // 192.168.1.0
        assert!(cidr.contains_v4(0xC0A8_01FF)); // 192.168.1.255
        assert!(!cidr.contains_v4(0xC0A8_0200)); // 192.168.2.0
    }

    #[test]
    fn cidr_wildcard_matches_all() {
        let cidr = IpNetwork::V4 {
            addr: 0,
            prefix_len: 0,
        };
        assert!(cidr.contains_v4(0));
        assert!(cidr.contains_v4(0xFFFF_FFFF));
        assert!(cidr.contains_v4(0xC0A8_0001));
    }

    #[test]
    fn cidr_validate_ok() {
        let cidr = IpNetwork::V4 {
            addr: 0,
            prefix_len: 32,
        };
        assert!(cidr.validate().is_ok());
    }

    #[test]
    fn cidr_validate_invalid_prefix() {
        let cidr = IpNetwork::V4 {
            addr: 0,
            prefix_len: 33,
        };
        assert!(cidr.validate().is_err());
    }

    // ── IpNetwork V6 tests ──────────────────────────────────────────

    #[test]
    fn v6_exact_match() {
        // ::1
        let mut addr = [0u8; 16];
        addr[15] = 1;
        let net = IpNetwork::V6 {
            addr,
            prefix_len: 128,
        };
        assert!(net.contains_v6(&addr));

        let mut other = [0u8; 16];
        other[15] = 2;
        assert!(!net.contains_v6(&other));
    }

    #[test]
    fn v6_subnet_match() {
        // 2001:db8::/32
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        let net = IpNetwork::V6 {
            addr,
            prefix_len: 32,
        };

        // 2001:db8::1 should match
        let mut test = [0u8; 16];
        test[0] = 0x20;
        test[1] = 0x01;
        test[2] = 0x0d;
        test[3] = 0xb8;
        test[15] = 1;
        assert!(net.contains_v6(&test));

        // 2001:db9::1 should NOT match
        let mut test2 = [0u8; 16];
        test2[0] = 0x20;
        test2[1] = 0x01;
        test2[2] = 0x0d;
        test2[3] = 0xb9;
        test2[15] = 1;
        assert!(!net.contains_v6(&test2));
    }

    #[test]
    fn v6_wildcard_matches_all() {
        let net = IpNetwork::V6 {
            addr: [0u8; 16],
            prefix_len: 0,
        };
        assert!(net.contains_v6(&[0u8; 16]));
        assert!(net.contains_v6(&[0xFF; 16]));
    }

    #[test]
    fn v6_validate_ok() {
        let net = IpNetwork::V6 {
            addr: [0u8; 16],
            prefix_len: 128,
        };
        assert!(net.validate().is_ok());
    }

    #[test]
    fn v6_validate_invalid_prefix() {
        let net = IpNetwork::V6 {
            addr: [0u8; 16],
            prefix_len: 129,
        };
        assert!(net.validate().is_err());
    }

    #[test]
    fn v6_does_not_match_v4() {
        let net = IpNetwork::V6 {
            addr: [0u8; 16],
            prefix_len: 0,
        };
        assert!(!net.contains_v4(0xC0A8_0001));

        let v4 = IpNetwork::V4 {
            addr: 0,
            prefix_len: 0,
        };
        assert!(!v4.contains_v6(&[0u8; 16]));
    }

    #[test]
    fn v6_addr_to_u32x4_roundtrip() {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        addr[15] = 1;
        let u32s = IpNetwork::v6_addr_to_u32x4(&addr);
        let back = u32x4_to_bytes(&u32s);
        assert_eq!(addr, back);
    }

    // ── PortRange tests ────────────────────────────────────────────

    #[test]
    fn port_range_contains() {
        let range = PortRange {
            start: 80,
            end: 443,
        };
        assert!(range.contains(80));
        assert!(range.contains(443));
        assert!(range.contains(200));
        assert!(!range.contains(79));
        assert!(!range.contains(444));
    }

    #[test]
    fn port_range_single_port() {
        let range = PortRange { start: 22, end: 22 };
        assert!(range.contains(22));
        assert!(!range.contains(21));
        assert!(!range.contains(23));
    }

    #[test]
    fn port_range_validate_ok() {
        let range = PortRange {
            start: 80,
            end: 443,
        };
        assert!(range.validate().is_ok());
    }

    #[test]
    fn port_range_validate_inverted() {
        let range = PortRange {
            start: 443,
            end: 80,
        };
        assert!(range.validate().is_err());
    }

    // ── FirewallRule validation tests ──────────────────────────────

    #[test]
    fn a_shadow_rule_refuses_what_acts_on_traffic() {
        let mut rule = make_rule("watched", 10);
        rule.mode = RuleMode::Shadow;
        assert!(rule.validate().is_ok());
        rule.dscp_mark = Some(10);
        assert!(matches!(
            rule.validate(),
            Err(FirewallError::ShadowMatcherUnsupported {
                matcher: "dscp_mark",
                ..
            })
        ));
        rule.dscp_mark = None;
        rule.max_states = Some(5);
        assert!(rule.validate().is_err());
    }

    #[test]
    fn the_mode_is_written_only_when_it_is_shadow() {
        let mut rule = make_rule("watched", 10);
        let json = serde_json::to_value(&rule).unwrap();
        assert!(json.get("mode").is_none());
        rule.mode = RuleMode::Shadow;
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["mode"], "shadow");
        let back: FirewallRule = serde_json::from_value(json).unwrap();
        assert_eq!(back.mode, RuleMode::Shadow);
    }

    fn make_rule(id: &str, priority: u32) -> FirewallRule {
        FirewallRule {
            mode: RuleMode::Enforce,
            id: RuleId(id.to_string()),
            priority,
            action: FirewallAction::Deny,
            protocol: Protocol::Tcp,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            scope: Scope::Global,
            enabled: true,
            vlan_id: None,
            src_alias: None,
            dst_alias: None,
            src_port_alias: None,
            dst_port_alias: None,
            src_mac_alias: None,
            dst_mac_alias: None,
            ct_states: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            negate_src: false,
            negate_dst: false,
            dscp_match: None,
            dscp_mark: None,
            max_states: None,
            src_mac: None,
            dst_mac: None,
            schedule: None,
            system: false,
            group_mask: 0,
            tenant_id: 0,
            workload: None,
            description: None,
        }
    }

    #[test]
    fn rule_validate_ok() {
        let rule = make_rule("rule-1", 10);
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn ebpf_entries_carry_the_rule_tenant() {
        let mut rule = make_rule("rule-tenant", 10);
        rule.tenant_id = 4;
        assert_eq!(rule.to_ebpf_entry().tenant_id, 4);
        assert_eq!(rule.to_ebpf_entry_v6().tenant_id, 4);
    }

    #[test]
    fn a_rule_without_a_tenant_is_written_global() {
        let rule = make_rule("rule-global", 10);
        assert_eq!(rule.tenant_id, 0);
        assert_eq!(rule.to_ebpf_entry().tenant_id, 0);
        assert_eq!(rule.to_ebpf_entry_v6().tenant_id, 0);
    }

    #[test]
    fn rule_validate_empty_id() {
        let rule = make_rule("", 10);
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_zero_priority() {
        let rule = make_rule("rule-1", 0);
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_invalid_src_cidr() {
        let mut rule = make_rule("rule-1", 10);
        rule.src_ip = Some(IpNetwork::V4 {
            addr: 0,
            prefix_len: 33,
        });
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_invalid_dst_cidr() {
        let mut rule = make_rule("rule-1", 10);
        rule.dst_ip = Some(IpNetwork::V4 {
            addr: 0,
            prefix_len: 40,
        });
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_invalid_src_port() {
        let mut rule = make_rule("rule-1", 10);
        rule.src_port = Some(PortRange {
            start: 1000,
            end: 80,
        });
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_invalid_dst_port() {
        let mut rule = make_rule("rule-1", 10);
        rule.dst_port = Some(PortRange {
            start: 500,
            end: 100,
        });
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_special_chars_in_id() {
        let rule = make_rule("rule with spaces", 10);
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_mixed_address_families() {
        let mut rule = make_rule("rule-1", 10);
        rule.src_ip = Some(IpNetwork::V4 {
            addr: 0xC0A8_0001,
            prefix_len: 32,
        });
        rule.dst_ip = Some(IpNetwork::V6 {
            addr: [0u8; 16],
            prefix_len: 128,
        });
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_vlan_id_too_large() {
        let mut rule = make_rule("rule-1", 10);
        rule.vlan_id = Some(4095);
        assert!(rule.validate().is_err());
    }

    #[test]
    fn rule_validate_vlan_id_ok() {
        let mut rule = make_rule("rule-1", 10);
        rule.vlan_id = Some(100);
        assert!(rule.validate().is_ok());
    }

    // ── prefix_to_mask helpers ───────────────────────────────────────

    #[test]
    fn prefix_to_mask_v4_values() {
        assert_eq!(prefix_to_mask_v4(0), 0);
        assert_eq!(prefix_to_mask_v4(8), 0xFF00_0000);
        assert_eq!(prefix_to_mask_v4(16), 0xFFFF_0000);
        assert_eq!(prefix_to_mask_v4(24), 0xFFFF_FF00);
        assert_eq!(prefix_to_mask_v4(32), 0xFFFF_FFFF);
    }

    #[test]
    fn prefix_to_mask_v6_values() {
        assert_eq!(prefix_to_mask_v6(0), [0, 0, 0, 0]);
        assert_eq!(prefix_to_mask_v6(32), [!0u32, 0, 0, 0]);
        assert_eq!(prefix_to_mask_v6(64), [!0u32, !0u32, 0, 0]);
        assert_eq!(prefix_to_mask_v6(128), [!0u32, !0u32, !0u32, !0u32]);
        // /48: first 32 bits all 1s, next 16 bits all 1s
        assert_eq!(prefix_to_mask_v6(48), [!0u32, 0xFFFF_0000, 0, 0]);
    }

    // ── to_ebpf_entry() tests ───────────────────────────────────────

    #[test]
    fn to_ebpf_entry_full_wildcard() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, 0, "all wildcards -> no flags");
        assert_eq!(entry.src_ip, 0);
        assert_eq!(entry.src_mask, 0);
        assert_eq!(entry.dst_ip, 0);
        assert_eq!(entry.dst_mask, 0);
        assert_eq!(entry.src_port_start, 0);
        assert_eq!(entry.dst_port_start, 0);
        assert_eq!(entry.protocol, 0);
    }

    #[test]
    fn to_ebpf_entry_with_protocol_only() {
        let rule = make_rule("r", 1); // TCP
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, MATCH_PROTO);
        assert_eq!(entry.protocol, 6);
    }

    #[test]
    fn to_ebpf_entry_cidr_24() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        // 192.168.1.123/24 - addr should be pre-masked to 192.168.1.0
        rule.src_ip = Some(IpNetwork::V4 {
            addr: 0xC0A8_017B, // 192.168.1.123
            prefix_len: 24,
        });
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, MATCH_SRC_IP);
        assert_eq!(entry.src_mask, 0xFFFF_FF00);
        assert_eq!(entry.src_ip, 0xC0A8_0100); // pre-masked!
    }

    #[test]
    fn to_ebpf_entry_host_32() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        rule.dst_ip = Some(IpNetwork::V4 {
            addr: 0x0A00_0001, // 10.0.0.1
            prefix_len: 32,
        });
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, MATCH_DST_IP);
        assert_eq!(entry.dst_ip, 0x0A00_0001);
        assert_eq!(entry.dst_mask, 0xFFFF_FFFF);
    }

    #[test]
    fn to_ebpf_entry_port_range() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        rule.dst_port = Some(PortRange {
            start: 80,
            end: 443,
        });
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, MATCH_DST_PORT);
        assert_eq!(entry.dst_port_start, 80);
        assert_eq!(entry.dst_port_end, 443);
    }

    #[test]
    fn to_ebpf_entry_single_port() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        rule.src_port = Some(PortRange { start: 22, end: 22 });
        let entry = rule.to_ebpf_entry();
        assert_eq!(entry.match_flags, MATCH_SRC_PORT);
        assert_eq!(entry.src_port_start, 22);
        assert_eq!(entry.src_port_end, 22);
    }

    #[test]
    fn to_ebpf_entry_all_fields() {
        let mut rule = make_rule("r", 1);
        rule.action = FirewallAction::Allow;
        rule.protocol = Protocol::Tcp;
        rule.src_ip = Some(IpNetwork::V4 {
            addr: 0xC0A8_0000,
            prefix_len: 16,
        });
        rule.dst_ip = Some(IpNetwork::V4 {
            addr: 0x0A00_0001,
            prefix_len: 32,
        });
        rule.src_port = Some(PortRange {
            start: 1024,
            end: 65535,
        });
        rule.dst_port = Some(PortRange { start: 80, end: 80 });
        rule.vlan_id = Some(100);

        let entry = rule.to_ebpf_entry();
        assert_eq!(
            entry.match_flags,
            MATCH_SRC_IP | MATCH_DST_IP | MATCH_SRC_PORT | MATCH_DST_PORT | MATCH_PROTO
        );
        assert_eq!(entry.src_ip, 0xC0A8_0000);
        assert_eq!(entry.src_mask, 0xFFFF_0000);
        assert_eq!(entry.dst_ip, 0x0A00_0001);
        assert_eq!(entry.dst_mask, 0xFFFF_FFFF);
        assert_eq!(entry.src_port_start, 1024);
        assert_eq!(entry.src_port_end, 65535);
        assert_eq!(entry.dst_port_start, 80);
        assert_eq!(entry.dst_port_end, 80);
        assert_eq!(entry.protocol, 6);
        assert_eq!(entry.vlan_id, 100);
        assert_eq!(entry.action, ACTION_PASS);
    }

    #[test]
    fn to_ebpf_entry_vlan_wildcard_and_untagged() {
        let mut rule = make_rule("r", 1);

        rule.vlan_id = None;
        assert_eq!(rule.to_ebpf_entry().vlan_id, VLAN_ANY);
        assert_eq!(rule.to_ebpf_entry_v6().vlan_id, VLAN_ANY);

        rule.vlan_id = Some(0);
        assert_eq!(rule.to_ebpf_entry().vlan_id, 0);
        assert_eq!(rule.to_ebpf_entry_v6().vlan_id, 0);
    }

    #[test]
    fn to_ebpf_entry_actions() {
        let mut rule = make_rule("r", 1);

        rule.action = FirewallAction::Allow;
        assert_eq!(rule.to_ebpf_entry().action, ACTION_PASS);

        rule.action = FirewallAction::Deny;
        assert_eq!(rule.to_ebpf_entry().action, ACTION_DROP);

        rule.action = FirewallAction::Log;
        assert_eq!(rule.to_ebpf_entry().action, ACTION_LOG);

        rule.action = FirewallAction::Reject;
        assert_eq!(rule.to_ebpf_entry().action, ACTION_REJECT);
    }

    #[test]
    fn an_ipv6_entry_carries_its_set_ids_and_their_flags() {
        let entry = make_rule("r", 1).to_ebpf_entry_v6_with_sets(3, 0);
        assert_eq!(entry.src_set_id, 3);
        assert_eq!(entry.dst_set_id, 0);
        assert_ne!(entry.match_flags & MATCH_SRC_SET, 0);
        assert_eq!(entry.match_flags & MATCH_DST_SET, 0);
        assert_eq!(
            make_rule("r", 1).to_ebpf_entry_v6().match_flags & MATCH_SRC_SET,
            0
        );
    }

    #[test]
    fn to_ebpf_entry_without_sets_leaves_set_flags_clear() {
        let entry = make_rule("r", 1).to_ebpf_entry();
        assert_eq!(entry.src_set_id, 0);
        assert_eq!(entry.dst_set_id, 0);
        assert_eq!(entry.match_flags & MATCH_SRC_SET, 0);
        assert_eq!(entry.match_flags & MATCH_DST_SET, 0);
    }

    #[test]
    fn to_ebpf_entry_with_sets_raises_the_set_flags() {
        let rule = make_rule("r", 1);

        let src_only = rule.to_ebpf_entry_with_sets(3, 0);
        assert_eq!(src_only.src_set_id, 3);
        assert_ne!(src_only.match_flags & MATCH_SRC_SET, 0);
        assert_eq!(src_only.match_flags & MATCH_DST_SET, 0);

        let both = rule.to_ebpf_entry_with_sets(3, 7);
        assert_eq!(both.dst_set_id, 7);
        assert_ne!(both.match_flags & MATCH_SRC_SET, 0);
        assert_ne!(both.match_flags & MATCH_DST_SET, 0);
    }

    // ── to_ebpf_entry_v6() tests ────────────────────────────────────

    #[test]
    fn to_ebpf_entry_v6_wildcard() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        let entry = rule.to_ebpf_entry_v6();
        assert_eq!(entry.match_flags, 0);
        assert_eq!(entry.src_addr, [0; 4]);
        assert_eq!(entry.src_mask, [0; 4]);
    }

    #[test]
    fn to_ebpf_entry_v6_with_addr() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        // 2001:db8::1/128
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        addr[15] = 1;
        rule.src_ip = Some(IpNetwork::V6 {
            addr,
            prefix_len: 128,
        });
        let entry = rule.to_ebpf_entry_v6();
        assert_eq!(entry.match_flags, MATCH_SRC_IP);
        assert_eq!(entry.src_addr[0], 0x2001_0db8);
        assert_eq!(entry.src_addr[3], 1);
        assert_eq!(entry.src_mask, [!0u32; 4]);
    }

    #[test]
    fn to_ebpf_entry_v6_subnet_premasked() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Any;
        // 2001:db8:1234:5678::1/32 - should mask to 2001:db8::
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        addr[4] = 0x12;
        addr[5] = 0x34;
        addr[15] = 1;
        rule.src_ip = Some(IpNetwork::V6 {
            addr,
            prefix_len: 32,
        });
        let entry = rule.to_ebpf_entry_v6();
        assert_eq!(entry.src_addr[0], 0x2001_0db8); // first 32 bits kept
        assert_eq!(entry.src_addr[1], 0); // masked away
        assert_eq!(entry.src_addr[2], 0);
        assert_eq!(entry.src_addr[3], 0);
        assert_eq!(entry.src_mask, [!0u32, 0, 0, 0]);
    }

    #[test]
    fn to_ebpf_entry_v6_with_ports() {
        let mut rule = make_rule("r", 1);
        rule.protocol = Protocol::Tcp;
        rule.dst_port = Some(PortRange {
            start: 443,
            end: 443,
        });
        let entry = rule.to_ebpf_entry_v6();
        assert_eq!(entry.match_flags, MATCH_DST_PORT | MATCH_PROTO);
        assert_eq!(entry.dst_port_start, 443);
        assert_eq!(entry.dst_port_end, 443);
        assert_eq!(entry.protocol, 6);
    }

    // ── Namespace containment ──────────────────────────────────────

    fn v4(addr: u32, prefix_len: u8) -> IpNetwork {
        IpNetwork::V4 { addr, prefix_len }
    }

    #[test]
    fn a_network_contains_only_the_narrower_networks_inside_it() {
        let ten_one = v4(0x0A01_0000, 16); // 10.1.0.0/16
        assert!(ten_one.contains_network(&v4(0x0A01_0200, 24)));
        assert!(ten_one.contains_network(&ten_one));
        assert!(!ten_one.contains_network(&v4(0x0A00_0000, 8)));
        assert!(!ten_one.contains_network(&v4(0x0A02_0000, 24)));

        let mut prefix = [0u8; 16];
        prefix[0] = 0xfd;
        let v6 = IpNetwork::V6 {
            addr: prefix,
            prefix_len: 8,
        };
        let mut host = prefix;
        host[15] = 7;
        assert!(v6.contains_network(&IpNetwork::V6 {
            addr: host,
            prefix_len: 128
        }));
        assert!(!v6.contains_network(&ten_one));
        assert!(!ten_one.contains_network(&v6));
    }

    #[test]
    fn a_rule_stays_within_a_namespace_through_either_literal_side() {
        let nets = [v4(0x0A01_0000, 16)];
        let mut rule = make_rule("r", 10);
        assert!(!rule.stays_within(&nets), "a rule matching any address");

        rule.dst_ip = Some(v4(0x0A01_0005, 32));
        assert!(rule.stays_within(&nets));

        rule.dst_ip = None;
        rule.src_ip = Some(v4(0x0A01_0100, 24));
        assert!(rule.stays_within(&nets));

        rule.src_ip = Some(v4(0x0B00_0000, 8));
        assert!(!rule.stays_within(&nets));
    }

    #[test]
    fn a_negated_or_aliased_side_does_not_bound_a_rule() {
        let nets = [v4(0x0A01_0000, 16)];
        let mut rule = make_rule("r", 10);
        rule.dst_ip = Some(v4(0x0A01_0005, 32));
        rule.negate_dst = true;
        assert!(!rule.stays_within(&nets));

        rule.negate_dst = false;
        rule.dst_alias = Some("anything".to_string());
        assert!(!rule.stays_within(&nets));
    }
}
