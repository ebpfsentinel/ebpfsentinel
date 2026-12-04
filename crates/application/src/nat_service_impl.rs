use std::net::Ipv6Addr;
use std::sync::Arc;

use domain::common::error::DomainError;
use domain::nat::entity::{NatRule, NptV6Rule};
use ports::secondary::metrics_port::MetricsPort;
use ports::secondary::nat_map_port::NatMapPort;

/// The datapath scans a rule array from index 0 and stops at the first rule
/// that matches, so the array is written lowest priority first. The sort is
/// stable: rules sharing a priority keep the order the file lists them in,
/// which is the order they are tried in.
fn in_evaluation_order(rules: &mut [NatRule]) {
    rules.sort_by_key(|rule| rule.priority);
}

/// Application-level NAT service.
///
/// Orchestrates NAT rules and eBPF map synchronisation.
/// Designed to be wrapped in `RwLock` for shared access from HTTP handlers.
pub struct NatAppService {
    dnat_rules: Vec<NatRule>,
    snat_rules: Vec<NatRule>,
    nptv6_rules: Vec<NptV6Rule>,
    map_port: Option<Box<dyn NatMapPort + Send>>,
    metrics: Arc<dyn MetricsPort>,
    enabled: bool,
    hairpin: Option<ebpf_common::nat::HairpinConfig>,
}

impl NatAppService {
    pub fn new(metrics: Arc<dyn MetricsPort>) -> Self {
        Self {
            dnat_rules: Vec::new(),
            snat_rules: Vec::new(),
            nptv6_rules: Vec::new(),
            map_port: None,
            metrics,
            enabled: false,
            hairpin: None,
        }
    }

    /// Return whether NAT is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Set the enabled state. Disabling sets rule counts to 0 in eBPF.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        tracing::info!(enabled, "NAT service toggled");
        if !enabled
            && let Some(ref mut port) = self.map_port
            && let Err(e) = port.set_enabled(false)
        {
            tracing::warn!("failed to disable NAT in eBPF: {e}");
        }
    }

    /// Set the eBPF map port for kernel map synchronisation.
    ///
    /// The maps of a freshly loaded program are empty, so the rules and the
    /// hairpin configuration this service already holds are pushed at once:
    /// these are the rules after alias expansion, which a caller re-reading
    /// the configuration file would not have.
    pub fn set_map_port(&mut self, port: Box<dyn NatMapPort + Send>) {
        self.map_port = Some(port);
        self.sync_ebpf_dnat();
        self.sync_ebpf_snat();
        self.sync_ebpf_nptv6();
        if let Some(hp) = self.hairpin
            && let Some(ref mut port) = self.map_port
            && let Err(e) = port.load_hairpin_config(&hp)
        {
            tracing::warn!("failed to load hairpin NAT config into eBPF: {e}");
        }
    }

    /// Clear the eBPF map port (program unloaded).
    pub fn clear_map_port(&mut self) {
        self.map_port = None;
    }

    /// Reload DNAT rules. Validates, puts them in evaluation order and syncs
    /// to eBPF.
    pub fn reload_dnat_rules(&mut self, mut rules: Vec<NatRule>) -> Result<(), DomainError> {
        for rule in &rules {
            rule.validate()
                .map_err(|e| DomainError::InvalidRule(e.to_string()))?;
        }
        in_evaluation_order(&mut rules);
        let count = rules.len();
        self.dnat_rules = rules;
        self.sync_ebpf_dnat();
        self.update_metrics();
        tracing::info!(count, "DNAT rules reloaded");
        Ok(())
    }

    /// Reload SNAT rules. Validates, puts them in evaluation order and syncs
    /// to eBPF.
    pub fn reload_snat_rules(&mut self, mut rules: Vec<NatRule>) -> Result<(), DomainError> {
        for rule in &rules {
            rule.validate()
                .map_err(|e| DomainError::InvalidRule(e.to_string()))?;
        }
        in_evaluation_order(&mut rules);
        let count = rules.len();
        self.snat_rules = rules;
        self.sync_ebpf_snat();
        self.update_metrics();
        tracing::info!(count, "SNAT rules reloaded");
        Ok(())
    }

    /// List all DNAT rules.
    pub fn dnat_rules(&self) -> &[NatRule] {
        &self.dnat_rules
    }

    /// List all SNAT rules.
    pub fn snat_rules(&self) -> &[NatRule] {
        &self.snat_rules
    }

    /// List all `NPTv6` rules.
    pub fn nptv6_rules(&self) -> &[NptV6Rule] {
        &self.nptv6_rules
    }

    /// Reload `NPTv6` rules. Validates, computes adjustments, and syncs to eBPF.
    pub fn reload_nptv6_rules(&mut self, rules: Vec<NptV6Rule>) -> Result<(), DomainError> {
        for rule in &rules {
            rule.validate()
                .map_err(|e| DomainError::InvalidRule(e.to_string()))?;
        }
        let count = rules.len();
        self.nptv6_rules = rules;
        self.sync_ebpf_nptv6();
        self.update_metrics();
        tracing::info!(count, "NPTv6 rules reloaded");
        Ok(())
    }

    /// Add a single `NPTv6` rule at runtime.
    pub fn add_nptv6_rule(&mut self, rule: NptV6Rule) -> Result<(), DomainError> {
        rule.validate()
            .map_err(|e| DomainError::InvalidRule(e.to_string()))?;
        if self.nptv6_rules.iter().any(|r| r.id == rule.id) {
            return Err(DomainError::DuplicateRule(rule.id));
        }
        self.nptv6_rules.push(rule);
        self.sync_ebpf_nptv6();
        self.update_metrics();
        Ok(())
    }

    /// Remove an `NPTv6` rule by ID.
    pub fn remove_nptv6_rule(&mut self, id: &str) -> Result<(), DomainError> {
        let before = self.nptv6_rules.len();
        self.nptv6_rules.retain(|r| r.id != id);
        if self.nptv6_rules.len() == before {
            return Err(DomainError::RuleNotFound(id.to_string()));
        }
        self.sync_ebpf_nptv6();
        self.update_metrics();
        Ok(())
    }

    /// Load hairpin NAT (NAT reflection) configuration into the eBPF map.
    pub fn load_hairpin_config(
        &mut self,
        config: &ebpf_common::nat::HairpinConfig,
    ) -> Result<(), DomainError> {
        self.hairpin = Some(*config);
        let Some(ref mut port) = self.map_port else {
            return Ok(());
        };
        port.load_hairpin_config(config)
    }

    /// Return the total number of active NAT rules.
    pub fn rule_count(&self) -> usize {
        self.dnat_rules.len() + self.snat_rules.len() + self.nptv6_rules.len()
    }

    fn sync_ebpf_dnat(&mut self) {
        let Some(ref mut port) = self.map_port else {
            return;
        };

        let enabled_rules: Vec<&NatRule> = self.dnat_rules.iter().filter(|r| r.enabled).collect();

        let v4_entries: Vec<ebpf_common::nat::NatRuleEntry> = enabled_rules
            .iter()
            .filter(|r| !r.is_v6())
            .map(|r| nat_rule_to_ebpf_entry(r))
            .collect();

        let v6_entries: Vec<ebpf_common::nat::NatRuleEntryV6> = enabled_rules
            .iter()
            .filter(|r| r.is_v6())
            .map(|r| nat_rule_to_ebpf_entry_v6(r))
            .collect();

        if let Err(e) = port.load_dnat_rules(&v4_entries) {
            tracing::warn!("failed to load DNAT V4 rules into eBPF: {e}");
        }
        if let Err(e) = port.load_dnat_rules_v6(&v6_entries) {
            tracing::warn!("failed to load DNAT V6 rules into eBPF: {e}");
        }
    }

    fn sync_ebpf_snat(&mut self) {
        let Some(ref mut port) = self.map_port else {
            return;
        };

        let enabled_rules: Vec<&NatRule> = self.snat_rules.iter().filter(|r| r.enabled).collect();

        let v4_entries: Vec<ebpf_common::nat::NatRuleEntry> = enabled_rules
            .iter()
            .filter(|r| !r.is_v6())
            .map(|r| nat_rule_to_ebpf_entry(r))
            .collect();

        let v6_entries: Vec<ebpf_common::nat::NatRuleEntryV6> = enabled_rules
            .iter()
            .filter(|r| r.is_v6())
            .map(|r| nat_rule_to_ebpf_entry_v6(r))
            .collect();

        if let Err(e) = port.load_snat_rules(&v4_entries) {
            tracing::warn!("failed to load SNAT V4 rules into eBPF: {e}");
        }
        if let Err(e) = port.load_snat_rules_v6(&v6_entries) {
            tracing::warn!("failed to load SNAT V6 rules into eBPF: {e}");
        }
    }

    fn sync_ebpf_nptv6(&mut self) {
        let Some(ref mut port) = self.map_port else {
            return;
        };

        let entries: Vec<ebpf_common::nat::NptV6RuleEntry> = self
            .nptv6_rules
            .iter()
            .filter(|r| r.enabled)
            .map(nptv6_rule_to_ebpf_entry)
            .collect();

        if let Err(e) = port.load_nptv6_rules(&entries) {
            tracing::warn!("failed to load NPTv6 rules into eBPF: {e}");
        }
    }

    fn update_metrics(&self) {
        self.metrics
            .set_rules_loaded("nat", self.rule_count() as u64);
        self.metrics
            .set_rules_loaded("nat-dnat", self.dnat_rules.len() as u64);
        self.metrics
            .set_rules_loaded("nat-snat", self.snat_rules.len() as u64);
        self.metrics
            .set_rules_loaded("nat-nptv6", self.nptv6_rules.len() as u64);
    }
}

/// Convert a domain `NatRule` to an eBPF `NatRuleEntry`.
#[allow(clippy::too_many_lines)]
fn nat_rule_to_ebpf_entry(rule: &NatRule) -> ebpf_common::nat::NatRuleEntry {
    use domain::nat::entity::NatType;
    use ebpf_common::nat::{
        NAT_MATCH_DST_IP, NAT_MATCH_DST_PORT, NAT_MATCH_PROTO, NAT_MATCH_SRC_IP, NAT_MATCH_XFRM,
        NAT_TYPE_DNAT, NAT_TYPE_MASQUERADE, NAT_TYPE_NONE, NAT_TYPE_ONETOONE, NAT_TYPE_REDIRECT,
        NAT_TYPE_SNAT, NatRuleEntry,
    };
    use std::net::IpAddr;

    let mut entry = NatRuleEntry {
        match_src_ip: 0,
        match_src_mask: 0,
        match_dst_ip: 0,
        match_dst_mask: 0,
        match_dst_port_start: 0,
        match_dst_port_end: 0,
        match_protocol: 0,
        match_flags: 0,
        nat_type: NAT_TYPE_NONE,
        _pad: 0,
        nat_addr: 0,
        nat_port_start: 0,
        nat_port_end: 0,
        nat_interface: 0,
        group_mask: 0,
        tenant_id: 0,
        xfrm_if_id: 0,
        xfrm_link: 0,
        fou_sport: 0,
        fou_dport: 0,
        fou_type: 0,
        _pad2: [0; 3],
    };

    // Set match criteria
    if let Some(ref src_cidr) = rule.match_src
        && let Some((ip, mask)) = parse_cidr_to_ip_mask(src_cidr)
    {
        entry.match_src_ip = ip;
        entry.match_src_mask = mask;
        entry.match_flags |= NAT_MATCH_SRC_IP;
    }

    if let Some(ref dst_cidr) = rule.match_dst
        && let Some((ip, mask)) = parse_cidr_to_ip_mask(dst_cidr)
    {
        entry.match_dst_ip = ip;
        entry.match_dst_mask = mask;
        entry.match_flags |= NAT_MATCH_DST_IP;
    }

    if let Some(ref port_range) = rule.match_dst_port {
        entry.match_dst_port_start = port_range.start;
        entry.match_dst_port_end = port_range.end;
        entry.match_flags |= NAT_MATCH_DST_PORT;
    }

    if let Some(ref proto_str) = rule.match_protocol {
        // `icmp` and `icmpv6` both mean "the ICMP of this rule's family", so
        // either spelling reaches the number the v4 data plane compares.
        let proto = match proto_str.to_lowercase().as_str() {
            "tcp" => 6,
            "udp" => 17,
            "icmp" | "icmpv6" => 1,
            _ => 0,
        };
        if proto > 0 {
            entry.match_protocol = proto;
            entry.match_flags |= NAT_MATCH_PROTO;
        }
    }

    // Set NAT type and translated values
    match &rule.nat_type {
        NatType::Snat { addr, port_range } => {
            entry.nat_type = NAT_TYPE_SNAT;
            if let IpAddr::V4(v4) = addr {
                entry.nat_addr = u32::from(*v4);
            }
            if let Some(range) = port_range {
                entry.nat_port_start = range.start;
                entry.nat_port_end = range.end;
            }
        }
        NatType::Dnat { addr, port } => {
            entry.nat_type = NAT_TYPE_DNAT;
            if let IpAddr::V4(v4) = addr {
                entry.nat_addr = u32::from(*v4);
            }
            if let Some(p) = port {
                entry.nat_port_start = *p;
                entry.nat_port_end = *p;
            }
        }
        NatType::Masquerade { port_range, .. } => {
            entry.nat_type = NAT_TYPE_MASQUERADE;
            if let Some(range) = port_range {
                entry.nat_port_start = range.start;
                entry.nat_port_end = range.end;
            }
        }
        NatType::OneToOne {
            external, internal, ..
        } => {
            entry.nat_type = NAT_TYPE_ONETOONE;
            if let IpAddr::V4(v4) = external {
                entry.match_dst_ip = u32::from(*v4);
                entry.match_dst_mask = 0xFFFF_FFFF;
                entry.match_flags |= NAT_MATCH_DST_IP;
            }
            if let IpAddr::V4(v4) = internal {
                entry.nat_addr = u32::from(*v4);
            }
        }
        NatType::Redirect { port } => {
            entry.nat_type = NAT_TYPE_REDIRECT;
            entry.nat_port_start = *port;
            entry.nat_port_end = *port;
        }
        NatType::PortForward {
            ext_port,
            int_addr,
            int_port,
        } => {
            entry.nat_type = NAT_TYPE_DNAT;
            entry.match_dst_port_start = ext_port.start;
            entry.match_dst_port_end = ext_port.end;
            entry.match_flags |= NAT_MATCH_DST_PORT;
            if let IpAddr::V4(v4) = int_addr {
                entry.nat_addr = u32::from(*v4);
            }
            entry.nat_port_start = int_port.start;
            entry.nat_port_end = int_port.end;
        }
    }

    // Copy scoping, IPsec steering + FOU/GUE overlay fields from domain rule.
    entry.group_mask = rule.group_mask;
    entry.tenant_id = rule.tenant_id;
    entry.xfrm_if_id = rule.xfrm_if_id;
    if rule.xfrm_if_id != 0 {
        // Read by the destination-translation scan only: there it limits the
        // rule to packets that arrived through this xfrmi device.
        entry.match_flags |= NAT_MATCH_XFRM;
    }
    entry.xfrm_link = rule.xfrm_link;
    entry.fou_sport = rule.fou_sport;
    entry.fou_dport = rule.fou_dport;
    entry.fou_type = rule.fou_type;

    entry
}

/// Parse a CIDR string like "192.168.0.0/16" to (ip, mask) in host byte order.
fn parse_cidr_to_ip_mask(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let ip: std::net::Ipv4Addr = ip_str.parse().ok()?;
    let prefix_len: u32 = prefix_str.parse().ok()?;
    // A prefix wider than the address is not a v4 CIDR: refusing it here keeps
    // `32 - prefix_len` from underflowing, and the caller already treats
    // `None` as "this rule states no source or destination match".
    if prefix_len > 32 {
        return None;
    }
    let mask = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    };
    Some((u32::from(ip), mask))
}

/// Convert a domain `NatRule` to an eBPF `NatRuleEntryV6`.
#[allow(clippy::too_many_lines)]
fn nat_rule_to_ebpf_entry_v6(rule: &NatRule) -> ebpf_common::nat::NatRuleEntryV6 {
    use domain::nat::entity::NatType;
    use ebpf_common::nat::{
        NAT_MATCH_DST_IP, NAT_MATCH_DST_PORT, NAT_MATCH_PROTO, NAT_MATCH_SRC_IP, NAT_TYPE_DNAT,
        NAT_TYPE_MASQUERADE, NAT_TYPE_NONE, NAT_TYPE_ONETOONE, NAT_TYPE_REDIRECT, NAT_TYPE_SNAT,
        NatRuleEntryV6,
    };
    use std::net::IpAddr;

    let mut entry = NatRuleEntryV6 {
        match_src_addr: [0; 4],
        match_src_mask: [0; 4],
        match_dst_addr: [0; 4],
        match_dst_mask: [0; 4],
        match_dst_port_start: 0,
        match_dst_port_end: 0,
        match_protocol: 0,
        match_flags: 0,
        nat_type: NAT_TYPE_NONE,
        _pad: 0,
        nat_addr: [0; 4],
        nat_port_start: 0,
        nat_port_end: 0,
        nat_interface: 0,
        group_mask: rule.group_mask,
        tenant_id: rule.tenant_id,
        xfrm_if_id: 0,
        xfrm_link: 0,
        fou_sport: 0,
        fou_dport: 0,
        fou_type: 0,
        _pad2: [0; 3],
    };

    // Set match criteria
    if let Some(ref src_cidr) = rule.match_src
        && let Some((addr, mask)) = parse_cidr_to_ipv6_addr_mask(src_cidr)
    {
        entry.match_src_addr = addr;
        entry.match_src_mask = mask;
        entry.match_flags |= NAT_MATCH_SRC_IP;
    }

    if let Some(ref dst_cidr) = rule.match_dst
        && let Some((addr, mask)) = parse_cidr_to_ipv6_addr_mask(dst_cidr)
    {
        entry.match_dst_addr = addr;
        entry.match_dst_mask = mask;
        entry.match_flags |= NAT_MATCH_DST_IP;
    }

    if let Some(ref port_range) = rule.match_dst_port {
        entry.match_dst_port_start = port_range.start;
        entry.match_dst_port_end = port_range.end;
        entry.match_flags |= NAT_MATCH_DST_PORT;
    }

    if let Some(ref proto_str) = rule.match_protocol {
        // Same two spellings as the v4 path, resolved to ICMPv6 here.
        let proto = match proto_str.to_lowercase().as_str() {
            "tcp" => 6,
            "udp" => 17,
            "icmp" | "icmpv6" => 58,
            _ => 0,
        };
        if proto > 0 {
            entry.match_protocol = proto;
            entry.match_flags |= NAT_MATCH_PROTO;
        }
    }

    match &rule.nat_type {
        NatType::Snat { addr, port_range } => {
            entry.nat_type = NAT_TYPE_SNAT;
            if let IpAddr::V6(v6) = addr {
                entry.nat_addr = ipv6_to_u32x4(v6);
            }
            if let Some(range) = port_range {
                entry.nat_port_start = range.start;
                entry.nat_port_end = range.end;
            }
        }
        NatType::Dnat { addr, port } => {
            entry.nat_type = NAT_TYPE_DNAT;
            if let IpAddr::V6(v6) = addr {
                entry.nat_addr = ipv6_to_u32x4(v6);
            }
            if let Some(p) = port {
                entry.nat_port_start = *p;
                entry.nat_port_end = *p;
            }
        }
        NatType::Masquerade { port_range, .. } => {
            entry.nat_type = NAT_TYPE_MASQUERADE;
            if let Some(range) = port_range {
                entry.nat_port_start = range.start;
                entry.nat_port_end = range.end;
            }
        }
        NatType::OneToOne {
            external, internal, ..
        } => {
            entry.nat_type = NAT_TYPE_ONETOONE;
            if let IpAddr::V6(v6) = external {
                entry.match_dst_addr = ipv6_to_u32x4(v6);
                entry.match_dst_mask = [0xFFFF_FFFF; 4];
                entry.match_flags |= NAT_MATCH_DST_IP;
            }
            if let IpAddr::V6(v6) = internal {
                entry.nat_addr = ipv6_to_u32x4(v6);
            }
        }
        NatType::Redirect { port } => {
            entry.nat_type = NAT_TYPE_REDIRECT;
            entry.nat_port_start = *port;
            entry.nat_port_end = *port;
        }
        NatType::PortForward {
            ext_port,
            int_addr,
            int_port,
        } => {
            entry.nat_type = NAT_TYPE_DNAT;
            entry.match_dst_port_start = ext_port.start;
            entry.match_dst_port_end = ext_port.end;
            entry.match_flags |= NAT_MATCH_DST_PORT;
            if let IpAddr::V6(v6) = int_addr {
                entry.nat_addr = ipv6_to_u32x4(v6);
            }
            entry.nat_port_start = int_port.start;
            entry.nat_port_end = int_port.end;
        }
    }

    entry
}

/// Parse an IPv6 CIDR string like `2001:db8::/32` to (addr, mask) as `[u32; 4]`.
fn parse_cidr_to_ipv6_addr_mask(cidr: &str) -> Option<([u32; 4], [u32; 4])> {
    let (ip_str, prefix_str) = cidr.split_once('/').unwrap_or((cidr, "128"));
    let ip: std::net::Ipv6Addr = ip_str.parse().ok()?;
    let prefix_len: u32 = prefix_str.parse().ok()?;
    let addr = ipv6_to_u32x4(&ip);
    let mask = prefix_to_ipv6_mask(prefix_len);
    Some((addr, mask))
}

/// Convert an `Ipv6Addr` to `[u32; 4]` in network byte order words.
fn ipv6_to_u32x4(ip: &std::net::Ipv6Addr) -> [u32; 4] {
    let octets = ip.octets();
    [
        u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]),
        u32::from_be_bytes([octets[4], octets[5], octets[6], octets[7]]),
        u32::from_be_bytes([octets[8], octets[9], octets[10], octets[11]]),
        u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]]),
    ]
}

/// Convert a prefix length (0..128) to an IPv6 mask as `[u32; 4]`.
fn prefix_to_ipv6_mask(prefix_len: u32) -> [u32; 4] {
    let mut mask = [0u32; 4];
    let mut remaining = prefix_len.min(128);
    for word in &mut mask {
        if remaining >= 32 {
            *word = 0xFFFF_FFFF;
            remaining -= 32;
        } else if remaining > 0 {
            *word = !0u32 << (32 - remaining);
            remaining = 0;
        }
    }
    mask
}

/// Compute the `NPTv6` checksum adjustment per RFC 6296 section 3.1.
///
/// `adjustment = ones_complement_sum(external_prefix) - ones_complement_sum(internal_prefix)`
///
/// The result is a 16-bit value used by the eBPF program to adjust the
/// IID (Interface Identifier) word for checksum-neutral translation.
#[allow(clippy::cast_possible_truncation)]
fn compute_nptv6_adjustment(internal: &Ipv6Addr, external: &Ipv6Addr, prefix_len: u8) -> u16 {
    let int_sum = ones_complement_sum_ipv6(internal, prefix_len);
    let ext_sum = ones_complement_sum_ipv6(external, prefix_len);
    // Ones-complement subtraction: ext - int = ext + ~int
    let diff = u32::from(ext_sum) + u32::from(!int_sum);
    let folded = (diff & 0xFFFF) + (diff >> 16);
    let folded = (folded & 0xFFFF) + (folded >> 16);
    folded as u16
}

/// Ones-complement sum of the first `prefix_len` bits of an IPv6 address,
/// computed as 16-bit words.
#[allow(clippy::cast_possible_truncation)]
fn ones_complement_sum_ipv6(addr: &Ipv6Addr, prefix_len: u8) -> u16 {
    let octets = addr.octets();
    let words = usize::from(prefix_len) / 16; // number of full 16-bit words
    let mut sum: u32 = 0;
    for i in 0..words {
        let word = (u32::from(octets[i * 2]) << 8) | u32::from(octets[i * 2 + 1]);
        sum += word;
    }
    // Fold carry
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// Convert a domain `NptV6Rule` to an eBPF `NptV6RuleEntry` with computed adjustment.
fn nptv6_rule_to_ebpf_entry(rule: &NptV6Rule) -> ebpf_common::nat::NptV6RuleEntry {
    let adjustment = compute_nptv6_adjustment(
        &rule.internal_prefix,
        &rule.external_prefix,
        rule.prefix_len,
    );

    ebpf_common::nat::NptV6RuleEntry {
        internal_prefix: ipv6_to_u32x4(&rule.internal_prefix),
        external_prefix: ipv6_to_u32x4(&rule.external_prefix),
        prefix_len: rule.prefix_len,
        enabled: u8::from(rule.enabled),
        adjustment,
        group_mask: rule.group_mask,
        tenant_id: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::common::entity::RuleId;
    use domain::firewall::entity::PortRange;
    use domain::nat::entity::NatType;
    use ports::test_utils::NoopMetrics;

    fn make_service() -> NatAppService {
        NatAppService::new(Arc::new(NoopMetrics))
    }

    fn make_snat_rule(id: &str) -> NatRule {
        NatRule {
            id: RuleId(id.to_string()),
            priority: 10,
            nat_type: NatType::Snat {
                addr: "10.0.0.1".parse().unwrap(),
                port_range: None,
            },
            match_src: Some("192.168.0.0/16".to_string()),
            match_dst: None,
            match_dst_port: None,
            match_protocol: None,
            match_src_alias: None,
            match_dst_alias: None,
            enabled: true,
            group_mask: 0,
            tenant_id: 0,
            xfrm_if_id: 0,
            xfrm_link: 0,
            fou_sport: 0,
            fou_dport: 0,
            fou_type: 0,
        }
    }

    fn make_dnat_rule(id: &str) -> NatRule {
        NatRule {
            id: RuleId(id.to_string()),
            priority: 10,
            nat_type: NatType::Dnat {
                addr: "10.0.1.10".parse().unwrap(),
                port: Some(80),
            },
            match_src: None,
            match_dst: None,
            match_dst_port: Some(PortRange {
                start: 8080,
                end: 8080,
            }),
            match_protocol: Some("tcp".to_string()),
            match_src_alias: None,
            match_dst_alias: None,
            enabled: true,
            group_mask: 0,
            tenant_id: 0,
            xfrm_if_id: 0,
            xfrm_link: 0,
            fou_sport: 0,
            fou_dport: 0,
            fou_type: 0,
        }
    }

    #[test]
    fn default_disabled() {
        let svc = make_service();
        assert!(!svc.enabled());
        assert_eq!(svc.rule_count(), 0);
    }

    #[test]
    fn ebpf_entries_carry_the_rule_tenant() {
        let mut rule = make_snat_rule("snat-tenant");
        rule.tenant_id = 6;
        assert_eq!(nat_rule_to_ebpf_entry(&rule).tenant_id, 6);
        assert_eq!(nat_rule_to_ebpf_entry_v6(&rule).tenant_id, 6);
    }

    #[test]
    fn a_rule_without_a_tenant_is_written_global() {
        let rule = make_snat_rule("snat-global");
        assert_eq!(rule.tenant_id, 0);
        assert_eq!(nat_rule_to_ebpf_entry(&rule).tenant_id, 0);
        assert_eq!(nat_rule_to_ebpf_entry_v6(&rule).tenant_id, 0);
    }

    #[test]
    fn reload_snat_rules() {
        let mut svc = make_service();
        svc.reload_snat_rules(vec![make_snat_rule("snat-1")])
            .unwrap();
        assert_eq!(svc.snat_rules().len(), 1);
        assert_eq!(svc.rule_count(), 1);
    }

    #[test]
    fn reload_dnat_rules() {
        let mut svc = make_service();
        svc.reload_dnat_rules(vec![make_dnat_rule("dnat-1")])
            .unwrap();
        assert_eq!(svc.dnat_rules().len(), 1);
        assert_eq!(svc.rule_count(), 1);
    }

    #[test]
    fn reload_puts_rules_in_priority_order_keeping_file_order_on_a_tie() {
        let mut svc = make_service();
        let mut late = make_snat_rule("late");
        late.priority = 30;
        let mut first_ten = make_snat_rule("first-ten");
        first_ten.priority = 10;
        let mut second_ten = make_snat_rule("second-ten");
        second_ten.priority = 10;
        svc.reload_snat_rules(vec![late, first_ten, second_ten])
            .unwrap();
        let ids: Vec<&str> = svc.snat_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(ids, ["first-ten", "second-ten", "late"]);

        let mut web = make_dnat_rule("web");
        web.priority = 20;
        let mut mail = make_dnat_rule("mail");
        mail.priority = 5;
        svc.reload_dnat_rules(vec![web, mail]).unwrap();
        let ids: Vec<&str> = svc.dnat_rules().iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(ids, ["mail", "web"]);
    }

    #[test]
    fn reload_replaces_rules() {
        let mut svc = make_service();
        svc.reload_snat_rules(vec![make_snat_rule("old")]).unwrap();
        svc.reload_snat_rules(vec![make_snat_rule("new-1"), make_snat_rule("new-2")])
            .unwrap();
        assert_eq!(svc.snat_rules().len(), 2);
    }

    #[test]
    fn enable_disable() {
        let mut svc = make_service();
        svc.set_enabled(true);
        assert!(svc.enabled());
        svc.set_enabled(false);
        assert!(!svc.enabled());
    }

    #[test]
    fn nat_rule_to_entry_snat() {
        let rule = make_snat_rule("test");
        let entry = nat_rule_to_ebpf_entry(&rule);
        assert_eq!(entry.nat_type, ebpf_common::nat::NAT_TYPE_SNAT);
        assert_ne!(entry.match_flags & ebpf_common::nat::NAT_MATCH_SRC_IP, 0);
    }

    #[test]
    fn nat_rule_to_entry_dnat() {
        let rule = make_dnat_rule("test");
        let entry = nat_rule_to_ebpf_entry(&rule);
        assert_eq!(entry.nat_type, ebpf_common::nat::NAT_TYPE_DNAT);
        assert_ne!(entry.match_flags & ebpf_common::nat::NAT_MATCH_DST_PORT, 0);
        assert_ne!(entry.match_flags & ebpf_common::nat::NAT_MATCH_PROTO, 0);
    }

    #[test]
    fn parse_cidr_to_ip_mask_works() {
        let (ip, mask) = parse_cidr_to_ip_mask("192.168.0.0/16").unwrap();
        assert_eq!(ip, u32::from(std::net::Ipv4Addr::new(192, 168, 0, 0)));
        assert_eq!(mask, 0xFFFF_0000);
    }

    #[test]
    fn parse_cidr_to_ip_mask_host() {
        let (ip, mask) = parse_cidr_to_ip_mask("10.0.0.1").unwrap();
        assert_eq!(ip, u32::from(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(mask, 0xFFFF_FFFF);
    }

    #[test]
    fn parse_cidr_to_ip_mask_refuses_prefix_wider_than_the_address() {
        // A /33 has no v4 meaning, and computing `32 - 33` would underflow.
        assert!(parse_cidr_to_ip_mask("10.0.0.0/33").is_none());
        assert!(parse_cidr_to_ip_mask("10.0.0.0/255").is_none());
    }

    #[test]
    fn v6_match_dst_alone_selects_the_v6_map() {
        // A masquerade rule carries no address of its own, so the match CIDR
        // is the only thing that says which family it belongs to.
        let mut rule = make_snat_rule("masq-v6");
        rule.nat_type = NatType::Masquerade {
            interface: "eth0".to_string(),
            port_range: None,
        };
        rule.match_src = None;
        rule.match_dst = Some("2001:db8::/32".to_string());
        assert!(rule.is_v6());
    }

    #[test]
    fn any_protocol_states_no_protocol_match() {
        let mut rule = make_dnat_rule("any-proto");
        rule.match_protocol = Some("any".to_string());
        let entry = nat_rule_to_ebpf_entry(&rule);
        assert_eq!(entry.match_protocol, 0);
        assert_eq!(entry.match_flags & ebpf_common::nat::NAT_MATCH_PROTO, 0);
    }

    #[test]
    fn icmp_spelling_resolves_per_family() {
        let mut rule = make_dnat_rule("icmp-v4");
        rule.match_protocol = Some("icmp".to_string());
        assert_eq!(nat_rule_to_ebpf_entry(&rule).match_protocol, 1);

        rule.match_protocol = Some("icmpv6".to_string());
        assert_eq!(nat_rule_to_ebpf_entry(&rule).match_protocol, 1);

        let mut v6 = make_dnat_rule("icmp-v6");
        v6.nat_type = NatType::Dnat {
            addr: "2001:db8::1".parse().unwrap(),
            port: Some(80),
        };
        v6.match_protocol = Some("icmp".to_string());
        assert_eq!(nat_rule_to_ebpf_entry_v6(&v6).match_protocol, 58);

        v6.match_protocol = Some("icmpv6".to_string());
        assert_eq!(nat_rule_to_ebpf_entry_v6(&v6).match_protocol, 58);
    }

    // ── NPTv6 tests ────────────────────────────────────────────────

    fn make_nptv6_rule(id: &str) -> NptV6Rule {
        NptV6Rule {
            id: id.to_string(),
            enabled: true,
            internal_prefix: "fd00:1::".parse().unwrap(),
            external_prefix: "2001:db8:1::".parse().unwrap(),
            prefix_len: 48,
            group_mask: 0,
        }
    }

    #[test]
    fn reload_nptv6_rules() {
        let mut svc = make_service();
        svc.reload_nptv6_rules(vec![make_nptv6_rule("nptv6-1")])
            .unwrap();
        assert_eq!(svc.nptv6_rules().len(), 1);
        assert_eq!(svc.rule_count(), 1);
    }

    #[test]
    fn add_nptv6_rule() {
        let mut svc = make_service();
        svc.add_nptv6_rule(make_nptv6_rule("nptv6-1")).unwrap();
        assert_eq!(svc.nptv6_rules().len(), 1);
    }

    #[test]
    fn add_nptv6_duplicate_rejected() {
        let mut svc = make_service();
        svc.add_nptv6_rule(make_nptv6_rule("nptv6-1")).unwrap();
        assert!(svc.add_nptv6_rule(make_nptv6_rule("nptv6-1")).is_err());
    }

    #[test]
    fn remove_nptv6_rule() {
        let mut svc = make_service();
        svc.add_nptv6_rule(make_nptv6_rule("nptv6-1")).unwrap();
        svc.remove_nptv6_rule("nptv6-1").unwrap();
        assert!(svc.nptv6_rules().is_empty());
    }

    #[test]
    fn remove_nptv6_not_found() {
        let mut svc = make_service();
        assert!(svc.remove_nptv6_rule("nonexistent").is_err());
    }

    #[test]
    fn nptv6_rule_to_entry() {
        let rule = make_nptv6_rule("test");
        let entry = nptv6_rule_to_ebpf_entry(&rule);
        assert_eq!(entry.prefix_len, 48);
        assert_eq!(entry.enabled, 1);
        // Internal prefix fd00:0001:: -> [0xfd00_0001, 0, 0, 0]
        assert_eq!(entry.internal_prefix[0], 0xfd00_0001);
        // External prefix 2001:0db8:0001:: -> [0x2001_0db8, 0x0001_0000, 0, 0]
        assert_eq!(entry.external_prefix[0], 0x2001_0db8);
    }

    #[test]
    fn ones_complement_sum_ipv6_basic() {
        // fd00:0001:: with /48 = 3 words: 0xfd00 + 0x0001 + 0x0000
        let addr: Ipv6Addr = "fd00:1::".parse().unwrap();
        let sum = ones_complement_sum_ipv6(&addr, 48);
        assert_eq!(sum, 0xfd01);
    }

    #[test]
    fn compute_nptv6_adjustment_basic() {
        let internal: Ipv6Addr = "fd00:1::".parse().unwrap();
        let external: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let adj = compute_nptv6_adjustment(&internal, &external, 48);
        // Should be a non-zero 16-bit value
        assert_ne!(adj, 0);
    }

    #[test]
    fn compute_nptv6_adjustment_same_prefix() {
        let addr: Ipv6Addr = "2001:db8::".parse().unwrap();
        let adj = compute_nptv6_adjustment(&addr, &addr, 48);
        // Same prefix => adjustment should be 0 or 0xFFFF (ones-complement zero)
        // ext_sum - int_sum = 0 in ones-complement, which is 0x0000 or 0xFFFF
        assert!(adj == 0 || adj == 0xFFFF);
    }

    #[test]
    fn nptv6_rule_count_included() {
        let mut svc = make_service();
        svc.reload_snat_rules(vec![make_snat_rule("s1")]).unwrap();
        svc.reload_nptv6_rules(vec![make_nptv6_rule("n1")]).unwrap();
        assert_eq!(svc.rule_count(), 2);
    }

    #[derive(Default)]
    struct Pushed {
        dnat: usize,
        snat: usize,
        nptv6: usize,
        hairpin: Option<ebpf_common::nat::HairpinConfig>,
    }

    struct RecordingPort(Arc<std::sync::Mutex<Pushed>>);

    impl NatMapPort for RecordingPort {
        fn load_dnat_rules(
            &mut self,
            rules: &[ebpf_common::nat::NatRuleEntry],
        ) -> Result<(), DomainError> {
            self.0.lock().unwrap().dnat = rules.len();
            Ok(())
        }
        fn load_snat_rules(
            &mut self,
            rules: &[ebpf_common::nat::NatRuleEntry],
        ) -> Result<(), DomainError> {
            self.0.lock().unwrap().snat = rules.len();
            Ok(())
        }
        fn load_dnat_rules_v6(
            &mut self,
            _rules: &[ebpf_common::nat::NatRuleEntryV6],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        fn load_snat_rules_v6(
            &mut self,
            _rules: &[ebpf_common::nat::NatRuleEntryV6],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        fn load_nptv6_rules(
            &mut self,
            rules: &[ebpf_common::nat::NptV6RuleEntry],
        ) -> Result<(), DomainError> {
            self.0.lock().unwrap().nptv6 = rules.len();
            Ok(())
        }
        fn load_hairpin_config(
            &mut self,
            config: &ebpf_common::nat::HairpinConfig,
        ) -> Result<(), DomainError> {
            self.0.lock().unwrap().hairpin = Some(*config);
            Ok(())
        }
        fn set_enabled(&mut self, _enabled: bool) -> Result<(), DomainError> {
            Ok(())
        }
        fn rule_count(&self) -> Result<usize, DomainError> {
            Ok(0)
        }
    }

    #[test]
    fn a_map_port_set_late_receives_the_rules_already_held() {
        let mut svc = make_service();
        svc.set_enabled(true);
        svc.reload_dnat_rules(vec![make_dnat_rule("d1")]).unwrap();
        svc.reload_snat_rules(vec![make_snat_rule("s1"), make_snat_rule("s2")])
            .unwrap();
        svc.reload_nptv6_rules(vec![make_nptv6_rule("n1")]).unwrap();
        let hp = ebpf_common::nat::HairpinConfig {
            internal_subnet: 0x0A00_0000,
            internal_mask: 0xFF00_0000,
            hairpin_snat_ip: 0x0A00_0001,
            enabled: 1,
            _pad: [0; 3],
        };
        svc.load_hairpin_config(&hp).unwrap();

        let pushed = Arc::new(std::sync::Mutex::new(Pushed::default()));
        svc.set_map_port(Box::new(RecordingPort(Arc::clone(&pushed))));

        let pushed = pushed.lock().unwrap();
        assert_eq!(pushed.dnat, 1);
        assert_eq!(pushed.snat, 2);
        assert_eq!(pushed.nptv6, 1);
        assert_eq!(pushed.hairpin, Some(hp));
    }
}
