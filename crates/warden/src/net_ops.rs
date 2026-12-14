//! Privileged host-network operations the warden performs for the rootless agent.
//!
//! Conntrack teardown and restore, multi-WAN route programming, gratuitous ARP
//! on VIP takeover, and opening an `AF_PACKET` capture socket all need
//! `CAP_NET_ADMIN`/`CAP_NET_RAW` over the host network namespace - capabilities
//! the BPF token can never grant. They therefore live here in the warden, which
//! holds them, rather than in the agent.
//!
//! Conntrack and routes are spoken to over netlink, since the warden image
//! carries no `conntrack` and no `ip`. The message builders and
//! `build_garp_frame` are pure and unit-tested; the socket wrappers around them
//! are exercised on their error paths (a bogus interface fails
//! deterministically) and on the happy path in the VM lane.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use domain::routing::policy::{
    GATEWAY_TABLE_BASE, Ipv4Prefix, MAX_POLICY_PRIORITY, RULE_PREF_BASE, SPECIFIC_ROUTES_PREF,
};
use ebpfsentinel_warden_proto::{
    ConntrackRestore, ConntrackTuple, PolicyRouting, PolicyRuleSpec, RouteSpec,
};

use crate::ctnetlink;
use crate::netlink::{
    self, Message, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
};

// ── interface name / ifindex / MAC ────────────────────────────────────────

/// `SIOCGIFINDEX` - get interface index (stable Linux ioctl).
const SIOCGIFINDEX: libc::Ioctl = 0x8933;
/// `SIOCGIFHWADDR` - get hardware (MAC) address (stable Linux ioctl).
const SIOCGIFHWADDR: libc::Ioctl = 0x8927;

const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_ALL: u16 = 0x0003;
const ARP_HW_ETHERNET: u16 = 1;
const ARP_OP_REPLY: u16 = 2;
const BROADCAST: [u8; 6] = [0xff; 6];

/// Flat 24-byte-tail `struct ifreq` - the stable kernel ABI every ifreq ioctl uses.
#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_ifru: [u8; 24],
}

/// Validate and pack an interface name into a NUL-padded `ifr_name`. Rejects empty,
/// over-long, and non-`[A-Za-z0-9_.:-]` names (defence in depth even though the
/// exec paths pass argv, not a shell line).
fn name_to_cbuf(iface: &str) -> Result<[libc::c_char; libc::IFNAMSIZ], String> {
    let bytes = iface.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(format!(
            "invalid interface name '{iface}' (1..{} bytes)",
            libc::IFNAMSIZ - 1
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b':')
    {
        return Err(format!(
            "interface name '{iface}' has disallowed characters"
        ));
    }
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    for (dst, &src) in buf.iter_mut().zip(bytes) {
        *dst = libc::c_char::from_ne_bytes([src]);
    }
    Ok(buf)
}

/// An `AF_INET`/`SOCK_DGRAM` socket for `SIOCGIF*` ioctls.
fn ioctl_socket() -> Result<OwnedFd, String> {
    // SAFETY: socket() with valid constants; the fd is wrapped in OwnedFd.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid, freshly-created descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Resolve the ifindex of `iface` via `ioctl(SIOCGIFINDEX)`.
fn resolve_ifindex(iface: &str) -> Result<u32, String> {
    let sock = ioctl_socket()?;
    let mut req = IfReq {
        ifr_name: name_to_cbuf(iface)?,
        ifr_ifru: [0u8; 24],
    };
    // SAFETY: `sock` is a valid AF_INET datagram fd; the kernel fills ifr_ifindex
    // (a c_int at offset 0 of the union).
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCGIFINDEX, std::ptr::addr_of_mut!(req)) };
    if rc < 0 {
        return Err(format!(
            "ioctl(SIOCGIFINDEX, {iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let idx = i32::from_ne_bytes([
        req.ifr_ifru[0],
        req.ifr_ifru[1],
        req.ifr_ifru[2],
        req.ifr_ifru[3],
    ]);
    u32::try_from(idx).map_err(|_| format!("ifindex {idx} for {iface} is negative"))
}

/// Resolve the 6-byte MAC of `iface` via `ioctl(SIOCGIFHWADDR)`.
fn resolve_mac(iface: &str) -> Result<[u8; 6], String> {
    let sock = ioctl_socket()?;
    let mut req = IfReq {
        ifr_name: name_to_cbuf(iface)?,
        ifr_ifru: [0u8; 24],
    };
    // SAFETY: `sock` is a valid AF_INET datagram fd; the kernel writes a
    // `struct sockaddr` whose sa_data[0..6] (ifr_ifru[2..8]) is the MAC.
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCGIFHWADDR, std::ptr::addr_of_mut!(req)) };
    if rc < 0 {
        return Err(format!(
            "ioctl(SIOCGIFHWADDR, {iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&req.ifr_ifru[2..8]);
    if mac == [0u8; 6] {
        return Err(format!("interface {iface} has an all-zero MAC"));
    }
    Ok(mac)
}

// ── conntrack ─────────────────────────────────────────────────────────────

/// Delete the flows `tuple` names, over ctnetlink.
pub fn conntrack_delete(tuple: &ConntrackTuple) -> Result<(), String> {
    ctnetlink::delete(tuple).map(|_| ())
}

/// Write one established TCP flow, over ctnetlink.
pub fn conntrack_restore(restore: &ConntrackRestore) -> Result<(), String> {
    ctnetlink::restore(restore).map(|_| ())
}

/// Flush the whole conntrack table, over ctnetlink.
pub fn conntrack_flush() -> Result<(), String> {
    ctnetlink::flush()
}

// ── multi-WAN routes ──────────────────────────────────────────────────────

const RTM_NEWROUTE: u16 = 24;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_TABLE: u16 = 15;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
/// `RT_TABLE_MAIN`: the table the kernel consults for unpolicied traffic.
pub const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;

/// Hold a route to what the agent programs: the default route of the main
/// table, `default`, `0.0.0.0/0` or `::/0`, through the gateway multi-WAN
/// elected. Any narrower destination would let the agent steer one network's
/// traffic past the others, and any other table would let it build a policy
/// path the host's own rules never named.
///
/// # Errors
///
/// Says which half of the route the warden does not program.
pub fn admit_route(spec: &RouteSpec) -> Result<(), String> {
    let (_, prefix) = parse_route_dst(&spec.dst_cidr)
        .ok_or_else(|| format!("invalid route destination '{}'", spec.dst_cidr))?;
    if prefix != 0 {
        return Err(format!(
            "route destination '{}' is not the default route, the only one the warden programs",
            spec.dst_cidr
        ));
    }
    if spec.table != RT_TABLE_MAIN {
        return Err(format!(
            "route table {} is not the main table, the only one the warden programs",
            spec.table
        ));
    }
    Ok(())
}

/// The destination as (address, prefix length); `None` for `default`'s
/// address, which names no address at all.
fn parse_route_dst(dst: &str) -> Option<(Option<IpAddr>, u8)> {
    if dst == "default" {
        return Some((None, 0));
    }
    let (addr, prefix) = match dst.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (dst, None),
    };
    let ip = addr.parse::<IpAddr>().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match prefix {
        None => max,
        Some(p) => p.parse::<u8>().ok().filter(|n| *n <= max)?,
    };
    Some((Some(ip), len))
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The rtnetlink request adding (replacing) `spec` through the interface
/// numbered `ifindex`.
fn route_message(spec: &RouteSpec, ifindex: u32) -> Result<Vec<u8>, String> {
    let (dst, prefix) = parse_route_dst(&spec.dst_cidr)
        .ok_or_else(|| format!("invalid route destination '{}'", spec.dst_cidr))?;
    let gateway = spec
        .gateway
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid route gateway '{}'", spec.gateway))?;
    if dst.is_some_and(|d| d.is_ipv4() != gateway.is_ipv4()) {
        return Err(format!(
            "route destination '{}' and gateway '{}' are of different families",
            spec.dst_cidr, spec.gateway
        ));
    }
    let family = if gateway.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let family = u8::try_from(family).unwrap_or(2);
    // A table past 255 is named only by its attribute.
    let header_table = u8::try_from(spec.table).unwrap_or(0);
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
    // type, flags.
    let mut rtmsg = [0u8; 12];
    rtmsg[..8].copy_from_slice(&[
        family,
        prefix,
        0,
        0,
        header_table,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    ]);
    let mut msg = Message::new(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &rtmsg,
    );
    if let Some(dst) = dst {
        msg.attr(RTA_DST, &octets(dst));
    }
    msg.attr(RTA_GATEWAY, &octets(gateway))
        .attr(RTA_OIF, &ifindex.to_ne_bytes())
        .attr(RTA_TABLE, &spec.table.to_ne_bytes());
    Ok(msg.finish())
}

/// Replace the default route of the main table, over rtnetlink, once
/// [`admit_route`] holds.
pub fn replace_default_route(route_spec: &RouteSpec) -> Result<(), String> {
    name_to_cbuf(&route_spec.iface)?; // reject a malformed interface name early
    admit_route(route_spec)?;
    let ifindex = resolve_ifindex(&route_spec.iface)?;
    let request = route_message(route_spec, ifindex)?;
    let sock = netlink::Socket::open(libc::NETLINK_ROUTE)
        .map_err(|e| format!("open the route netlink socket: {e}"))?;
    sock.exchange(&request).map(|_| ()).map_err(|e| {
        format!(
            "replace route {} via {} dev {} table {}: {e}",
            route_spec.dst_cidr, route_spec.gateway, route_spec.iface, route_spec.table
        )
    })
}

// ── routing policies ──────────────────────────────────────────────────────

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
/// `FR_ACT_TO_TBL`: the selected traffic is routed by the rule's table.
const FR_ACT_TO_TBL: u8 = 1;
/// Size of `struct fib_rule_hdr`.
const FIB_RULE_HDR_LEN: usize = 12;
/// Tables the kernel reserves: unspec, default, main, local.
const RESERVED_TABLES: [u32; 4] = [0, 253, RT_TABLE_MAIN, 255];

/// The preferences the routing policies own: the rule keeping the main
/// table's specific routes first, then one per policy priority. What sits
/// there is removed before a plan is written, and nothing is written
/// anywhere else.
fn owned_pref(pref: u32) -> bool {
    (SPECIFIC_ROUTES_PREF..=RULE_PREF_BASE + MAX_POLICY_PRIORITY).contains(&pref)
}

/// Hold a plan to what a routing policy compiles into, whatever the policy
/// file says: rules at the policies' preferences routing by a table that is
/// not the kernel's own, and default routes in the gateways' tables.
///
/// # Errors
///
/// Names the first rule or route outside that shape.
pub fn admit_policy_routing(plan: &PolicyRouting) -> Result<(), String> {
    for rule in &plan.rules {
        if !owned_pref(rule.pref) || rule.pref == SPECIFIC_ROUTES_PREF {
            return Err(format!(
                "rule preference {} is outside the routing policies' {RULE_PREF_BASE}-{}",
                rule.pref,
                RULE_PREF_BASE + MAX_POLICY_PRIORITY
            ));
        }
        if RESERVED_TABLES.contains(&rule.table) {
            return Err(format!(
                "rule table {} is reserved by the kernel",
                rule.table
            ));
        }
        if rule.from.is_none() && rule.iif.is_none() && rule.fwmark.is_none() && rule.tos.is_none()
        {
            return Err(format!(
                "the rule at preference {} selects every packet",
                rule.pref
            ));
        }
    }
    let gateway_tables = GATEWAY_TABLE_BASE..=GATEWAY_TABLE_BASE + u32::from(u8::MAX);
    for route in &plan.routes {
        let (_, prefix) = parse_route_dst(&route.dst_cidr)
            .ok_or_else(|| format!("invalid route destination '{}'", route.dst_cidr))?;
        if prefix != 0 {
            return Err(format!(
                "route destination '{}' is not a gateway table's default route",
                route.dst_cidr
            ));
        }
        if !gateway_tables.contains(&route.table) {
            return Err(format!(
                "route table {} is not a gateway's table",
                route.table
            ));
        }
    }
    Ok(())
}

/// A `struct fib_rule_hdr` for IPv4: source prefix length, type of service,
/// table (past 255 named by attribute only) and action.
fn rule_header(src_len: u8, tos: u8, table: u32, action: u8) -> [u8; FIB_RULE_HDR_LEN] {
    let family = u8::try_from(libc::AF_INET).unwrap_or(2);
    let mut hdr = [0u8; FIB_RULE_HDR_LEN];
    hdr[0] = family;
    hdr[2] = src_len;
    hdr[3] = tos;
    hdr[4] = u8::try_from(table).unwrap_or(0);
    hdr[7] = action;
    hdr
}

/// The request adding `rule`.
fn rule_message(rule: &PolicyRuleSpec) -> Result<Vec<u8>, String> {
    let from = rule
        .from
        .as_deref()
        .map(Ipv4Prefix::parse)
        .transpose()
        .map_err(|e| format!("rule source: {e}"))?;
    let hdr = rule_header(
        from.map_or(0, |p| p.len),
        rule.tos.unwrap_or(0),
        rule.table,
        FR_ACT_TO_TBL,
    );
    let mut msg = Message::new(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        &hdr,
    );
    msg.attr(FRA_PRIORITY, &rule.pref.to_ne_bytes());
    if let Some(from) = from {
        msg.attr(FRA_SRC, &from.addr.octets());
    }
    if let Some(iif) = &rule.iif {
        name_to_cbuf(iif)?;
        let mut name = iif.as_bytes().to_vec();
        name.push(0);
        msg.attr(FRA_IIFNAME, &name);
    }
    if let Some(mark) = rule.fwmark {
        msg.attr(FRA_FWMARK, &mark.to_ne_bytes());
    }
    msg.attr(FRA_TABLE, &rule.table.to_ne_bytes());
    Ok(msg.finish())
}

/// The request adding the rule that consults the main table with its
/// default route ignored, ahead of every policy: a connected subnet or a
/// more specific route still wins over a policy.
fn specific_routes_message() -> Vec<u8> {
    let hdr = rule_header(0, 0, RT_TABLE_MAIN, FR_ACT_TO_TBL);
    let mut msg = Message::new(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        &hdr,
    );
    msg.attr(FRA_PRIORITY, &SPECIFIC_ROUTES_PREF.to_ne_bytes())
        .attr(FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes())
        .attr(FRA_TABLE, &RT_TABLE_MAIN.to_ne_bytes());
    msg.finish()
}

/// The request removing one IPv4 rule at `pref`: the kernel matches only
/// what the request names.
fn rule_delete_message(pref: u32) -> Vec<u8> {
    let mut msg = Message::new(
        RTM_DELRULE,
        NLM_F_REQUEST | NLM_F_ACK,
        &rule_header(0, 0, 0, 0),
    );
    msg.attr(FRA_PRIORITY, &pref.to_ne_bytes());
    msg.finish()
}

/// The preference of each dumped rule the routing policies own, once per
/// rule.
fn owned_prefs(dump: &[Vec<u8>]) -> Vec<u32> {
    dump.iter()
        .filter_map(|body| {
            let attrs = body.get(FIB_RULE_HDR_LEN..)?;
            let pref = netlink::attribute(attrs, FRA_PRIORITY)?;
            Some(u32::from_ne_bytes(pref.get(..4)?.try_into().ok()?))
        })
        .filter(|p| owned_pref(*p))
        .collect()
}

/// Make the kernel hold exactly `plan`, over rtnetlink, once
/// [`admit_policy_routing`] holds: the rules at the policies' preferences
/// are removed, then the gateway routes, the specific-routes rule (while
/// any rule is written) and the rules are written.
///
/// # Errors
///
/// The plan is outside the shape a policy compiles into, an interface is
/// unknown, or the kernel refused a request.
pub fn apply_policy_routing(plan: &PolicyRouting) -> Result<(), String> {
    admit_policy_routing(plan)?;
    let mut routes = Vec::with_capacity(plan.routes.len());
    for route in &plan.routes {
        name_to_cbuf(&route.iface)?;
        routes.push(route_message(route, resolve_ifindex(&route.iface)?)?);
    }
    let mut rules = Vec::with_capacity(plan.rules.len());
    for rule in &plan.rules {
        rules.push(rule_message(rule)?);
    }
    let sock = netlink::Socket::open(libc::NETLINK_ROUTE)
        .map_err(|e| format!("open the route netlink socket: {e}"))?;
    let dump = sock
        .exchange(
            &Message::new(
                RTM_GETRULE,
                NLM_F_REQUEST | NLM_F_DUMP,
                &rule_header(0, 0, 0, 0),
            )
            .finish(),
        )
        .map_err(|e| format!("list the routing rules: {e}"))?;
    for pref in owned_prefs(&dump) {
        match sock.exchange(&rule_delete_message(pref)) {
            Ok(_) => {}
            // Removed since the dump, by whoever else manages rules.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(format!("remove the rule at preference {pref}: {e}")),
        }
    }
    for (request, route) in routes.iter().zip(&plan.routes) {
        sock.exchange(request).map_err(|e| {
            format!(
                "replace the default route of table {} via {} dev {}: {e}",
                route.table, route.gateway, route.iface
            )
        })?;
    }
    if !plan.rules.is_empty() {
        sock.exchange(&specific_routes_message())
            .map_err(|e| format!("add the rule keeping the main table's specific routes: {e}"))?;
    }
    for (request, rule) in rules.iter().zip(&plan.rules) {
        sock.exchange(request).map_err(|e| {
            format!(
                "add the rule at preference {} to table {}: {e}",
                rule.pref, rule.table
            )
        })?;
    }
    Ok(())
}

// ── QoS departure-time qdisc ──────────────────────────────────────────────

const RTM_NEWQDISC: u16 = 36;
const TCA_KIND: u16 = 1;
/// `TC_H_ROOT`: the parent a root qdisc hangs from.
const TC_H_ROOT: u32 = 0xFFFF_FFFF;

/// The rtnetlink request replacing the root qdisc of the interface
/// numbered `ifindex` with `fq` and its defaults.
fn fq_message(ifindex: u32) -> Vec<u8> {
    // struct tcmsg: family, pad, pad, ifindex, handle, parent, info.
    let mut tcmsg = [0u8; 20];
    tcmsg[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    tcmsg[12..16].copy_from_slice(&TC_H_ROOT.to_ne_bytes());
    let mut msg = Message::new(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &tcmsg,
    );
    msg.attr(TCA_KIND, b"fq\0");
    msg.finish()
}

/// Put `fq` at the root of `iface`, over rtnetlink. Nothing but `fq` and
/// nothing but the root: the policy names which interfaces.
pub fn install_fq(iface: &str) -> Result<(), String> {
    name_to_cbuf(iface)?;
    let ifindex = resolve_ifindex(iface)?;
    let sock = netlink::Socket::open(libc::NETLINK_ROUTE)
        .map_err(|e| format!("open the route netlink socket: {e}"))?;
    sock.exchange(&fq_message(ifindex))
        .map(|_| ())
        .map_err(|e| format!("replace the root qdisc of {iface} with fq: {e}"))
}

// ── gratuitous ARP ────────────────────────────────────────────────────────

/// A complete 42-byte gratuitous-ARP frame (Ethernet + ARP, no padding).
fn build_garp_frame(src_mac: [u8; 6], vip: [u8; 4]) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&BROADCAST);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    f[14..16].copy_from_slice(&ARP_HW_ETHERNET.to_be_bytes());
    f[16..18].copy_from_slice(&ETH_P_IP.to_be_bytes());
    f[18] = 6; // hlen
    f[19] = 4; // plen
    f[20..22].copy_from_slice(&ARP_OP_REPLY.to_be_bytes());
    f[22..28].copy_from_slice(&src_mac);
    f[28..32].copy_from_slice(&vip);
    f[32..38].copy_from_slice(&BROADCAST);
    f[38..42].copy_from_slice(&vip);
    f
}

/// Broadcast a gratuitous ARP for `ip` on `iface`. IPv6 is a no-op (unsolicited
/// neighbour advertisement is out of scope), matching the agent's behaviour.
pub fn arp_announce(iface: &str, ip: &str) -> Result<(), String> {
    let addr: std::net::IpAddr = ip
        .parse()
        .map_err(|_| format!("invalid ARP announce address '{ip}'"))?;
    let std::net::IpAddr::V4(v4) = addr else {
        return Ok(());
    };
    let ifindex = resolve_ifindex(iface)?;
    let mac = resolve_mac(iface)?;
    let frame = build_garp_frame(mac, v4.octets());

    // SAFETY: AF_PACKET/SOCK_RAW with the ARP ethertype; fd wrapped in OwnedFd.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            libc::c_int::from(ETH_P_ARP.to_be()),
        )
    };
    if fd < 0 {
        return Err(format!(
            "socket(AF_PACKET) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid freshly-created descriptor we own.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: zeroed sockaddr_ll is valid; fields set below to a complete address.
    let mut sa: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as u16;
    sa.sll_protocol = ETH_P_ARP.to_be();
    sa.sll_ifindex = ifindex.cast_signed();
    sa.sll_halen = 6;
    sa.sll_addr[..6].copy_from_slice(&BROADCAST);

    // SAFETY: `frame` is readable; `sa` is a fully-initialised sockaddr_ll of the
    // declared length; `sock` is a valid AF_PACKET raw socket.
    let sent = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            frame.as_ptr().cast::<libc::c_void>(),
            frame.len(),
            0,
            std::ptr::addr_of!(sa).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!(
            "sendto(AF_PACKET) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

// ── pcap capture socket ───────────────────────────────────────────────────

/// Whether this process can create an `AF_PACKET` socket at all.
///
/// The warden normally runs as host root and can, which is what makes the
/// on-demand [`open_pcap_fd`] fallback worth trying when the pre-opened pool is
/// spent. A warden inside a user namespace cannot: `CAP_NET_RAW` is checked
/// against the initial user namespace, so every `socket()` there fails with
/// `EPERM` and the pool is the only capture there will ever be. Probed once at
/// startup with a protocol-`0` socket, which is silent and immediately closed,
/// so an exhausted pool can say so instead of failing inside an open that
/// cannot work.
#[must_use]
pub fn af_packet_available() -> bool {
    // SAFETY: protocol 0 keeps the socket silent; the fd is closed right away.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is a valid descriptor this call owns.
    unsafe { libc::close(fd) };
    true
}

/// Open an `AF_PACKET`/`SOCK_RAW` socket bound to `iface` (`ETH_P_ALL`) and return
/// it for fd-passing to the agent. The agent installs its cBPF filter on the
/// received fd (as it already does for the pre-opened pool), so capture stays in
/// the agent's hands once the privileged `socket()`+`bind()` is done here.
pub fn open_pcap_fd(iface: &str) -> Result<OwnedFd, String> {
    let ifindex = resolve_ifindex(iface)?;
    // SAFETY: AF_PACKET/SOCK_RAW with ETH_P_ALL; fd wrapped in OwnedFd.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            libc::c_int::from(ETH_P_ALL.to_be()),
        )
    };
    if fd < 0 {
        return Err(format!(
            "socket(AF_PACKET) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid freshly-created descriptor we own.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: zeroed sockaddr_ll is valid; family/protocol/ifindex set below.
    let mut sa: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as u16;
    sa.sll_protocol = ETH_P_ALL.to_be();
    sa.sll_ifindex = ifindex.cast_signed();

    // SAFETY: `sock` is a valid AF_PACKET fd; `sa` is a fully-initialised
    // sockaddr_ll of the declared length.
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            std::ptr::addr_of!(sa).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(format!(
            "bind(AF_PACKET, {iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST, RT_TABLE_MAIN, RTA_DST, RTA_GATEWAY,
        RTA_OIF, RTA_TABLE, RTM_NEWQDISC, TC_H_ROOT, TCA_KIND, admit_route, build_garp_frame,
        fq_message, install_fq, name_to_cbuf, netlink, route_message,
    };
    use ebpfsentinel_warden_proto::RouteSpec;

    fn policy_rule() -> super::PolicyRuleSpec {
        super::PolicyRuleSpec {
            pref: 20_010,
            from: Some("10.99.0.0/24".into()),
            iif: Some("eth2".into()),
            fwmark: Some(42),
            tos: Some(0xb8),
            table: 2_002,
        }
    }

    fn gateway_route(table: u32, dst: &str) -> RouteSpec {
        RouteSpec {
            dst_cidr: dst.into(),
            gateway: "192.168.56.20".into(),
            iface: "eth1".into(),
            table,
        }
    }

    #[test]
    fn a_policy_rule_names_what_it_selects_and_its_table() {
        let msg = super::rule_message(&policy_rule()).unwrap();
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            super::RTM_NEWRULE
        );
        let hdr = &msg[netlink::NLMSG_HDRLEN..netlink::NLMSG_HDRLEN + super::FIB_RULE_HDR_LEN];
        assert_eq!(hdr[0], 2); // AF_INET
        assert_eq!(hdr[2], 24); // source prefix length
        assert_eq!(hdr[3], 0xb8); // type of service
        assert_eq!(hdr[4], 0); // table past 255 named by attribute only
        assert_eq!(hdr[7], super::FR_ACT_TO_TBL);
        let attrs = &msg[netlink::NLMSG_HDRLEN + super::FIB_RULE_HDR_LEN..];
        assert_eq!(
            netlink::attribute(attrs, super::FRA_PRIORITY),
            Some(&20_010u32.to_ne_bytes()[..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_SRC),
            Some(&[10, 99, 0, 0][..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_IIFNAME),
            Some(&b"eth2\0"[..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_FWMARK),
            Some(&42u32.to_ne_bytes()[..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_TABLE),
            Some(&2_002u32.to_ne_bytes()[..])
        );
    }

    #[test]
    fn the_specific_routes_rule_reads_main_without_its_default_route() {
        let msg = super::specific_routes_message();
        let attrs = &msg[netlink::NLMSG_HDRLEN + super::FIB_RULE_HDR_LEN..];
        assert_eq!(
            netlink::attribute(attrs, super::FRA_PRIORITY),
            Some(&super::SPECIFIC_ROUTES_PREF.to_ne_bytes()[..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_SUPPRESS_PREFIXLEN),
            Some(&0u32.to_ne_bytes()[..])
        );
        assert_eq!(
            netlink::attribute(attrs, super::FRA_TABLE),
            Some(&RT_TABLE_MAIN.to_ne_bytes()[..])
        );
    }

    #[test]
    fn only_the_policies_preferences_are_cleared() {
        let dumped = |pref: u32| {
            let mut body = vec![0u8; super::FIB_RULE_HDR_LEN];
            body.extend_from_slice(&8u16.to_ne_bytes());
            body.extend_from_slice(&super::FRA_PRIORITY.to_ne_bytes());
            body.extend_from_slice(&pref.to_ne_bytes());
            body
        };
        let dump = vec![
            dumped(0),
            dumped(19_999),
            dumped(20_010),
            dumped(20_010),
            dumped(32_766),
        ];
        assert_eq!(super::owned_prefs(&dump), vec![19_999, 20_010, 20_010]);
        let delete = super::rule_delete_message(20_010);
        let attrs = &delete[netlink::NLMSG_HDRLEN + super::FIB_RULE_HDR_LEN..];
        assert_eq!(
            netlink::attribute(attrs, super::FRA_PRIORITY),
            Some(&20_010u32.to_ne_bytes()[..])
        );
        assert_eq!(
            attrs.len(),
            8,
            "the delete names the preference and nothing else"
        );
    }

    #[test]
    fn a_plan_outside_what_a_policy_compiles_into_is_refused() {
        use super::{PolicyRouting, admit_policy_routing};
        let good = PolicyRouting {
            rules: vec![policy_rule()],
            routes: vec![gateway_route(2_002, "0.0.0.0/0")],
        };
        assert_eq!(admit_policy_routing(&good), Ok(()));
        for rule in [
            super::PolicyRuleSpec {
                pref: 100,
                ..policy_rule()
            },
            super::PolicyRuleSpec {
                pref: 19_999,
                ..policy_rule()
            },
            super::PolicyRuleSpec {
                table: 254,
                ..policy_rule()
            },
            super::PolicyRuleSpec {
                from: None,
                iif: None,
                fwmark: None,
                tos: None,
                ..policy_rule()
            },
        ] {
            let plan = PolicyRouting {
                rules: vec![rule],
                routes: Vec::new(),
            };
            assert!(admit_policy_routing(&plan).is_err(), "{plan:?}");
        }
        for route in [
            gateway_route(254, "0.0.0.0/0"),
            gateway_route(2_002, "10.0.0.0/8"),
        ] {
            let plan = PolicyRouting {
                rules: Vec::new(),
                routes: vec![route],
            };
            assert!(admit_policy_routing(&plan).is_err(), "{plan:?}");
        }
    }

    #[test]
    fn the_fq_request_replaces_the_root_qdisc_and_names_only_fq() {
        let msg = fq_message(7);
        // nlmsghdr: length, RTM_NEWQDISC, request + ack + create + replace.
        assert_eq!(
            u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize,
            msg.len()
        );
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            RTM_NEWQDISC
        );
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        // tcmsg after the 16-byte header: ifindex, handle 0, parent root.
        assert_eq!(i32::from_ne_bytes(msg[20..24].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(msg[24..28].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_ne_bytes(msg[28..32].try_into().unwrap()),
            TC_H_ROOT
        );
        // The one attribute: TCA_KIND "fq", NUL-terminated, padded to 8.
        assert_eq!(u16::from_ne_bytes(msg[36..38].try_into().unwrap()), 7);
        assert_eq!(
            u16::from_ne_bytes(msg[38..40].try_into().unwrap()),
            TCA_KIND
        );
        assert_eq!(&msg[40..43], b"fq\0");
        assert_eq!(msg.len(), 44);
    }

    #[test]
    fn fq_on_a_malformed_interface_name_is_refused_before_a_socket() {
        assert!(install_fq("../eth0").is_err());
        assert!(install_fq("").is_err());
    }

    #[test]
    fn a_route_names_its_table_gateway_and_interface() {
        let spec = RouteSpec {
            dst_cidr: "203.0.113.0/24".to_owned(),
            gateway: "10.0.0.254".to_owned(),
            iface: "enp0s2".to_owned(),
            table: 300,
        };
        let msg = route_message(&spec, 7).unwrap();
        let rtmsg = &msg[netlink::NLMSG_HDRLEN..netlink::NLMSG_HDRLEN + 12];
        assert_eq!(rtmsg[0], 2); // AF_INET
        assert_eq!(rtmsg[1], 24); // prefix length
        assert_eq!(rtmsg[4], 0); // table past 255 named by attribute only
        let attrs = &msg[netlink::NLMSG_HDRLEN + 12..];
        assert_eq!(
            netlink::attribute(attrs, RTA_DST),
            Some(&[203, 0, 113, 0][..])
        );
        assert_eq!(
            netlink::attribute(attrs, RTA_GATEWAY),
            Some(&[10, 0, 0, 254][..])
        );
        assert_eq!(
            netlink::attribute(attrs, RTA_OIF),
            Some(&7u32.to_ne_bytes()[..])
        );
        assert_eq!(
            netlink::attribute(attrs, RTA_TABLE),
            Some(&300u32.to_ne_bytes()[..])
        );
    }

    #[test]
    fn a_default_route_names_no_destination() {
        let spec = RouteSpec {
            dst_cidr: "default".to_owned(),
            gateway: "10.0.0.254".to_owned(),
            iface: "enp0s2".to_owned(),
            table: 100,
        };
        let msg = route_message(&spec, 7).unwrap();
        assert_eq!(msg[netlink::NLMSG_HDRLEN + 1], 0);
        assert_eq!(msg[netlink::NLMSG_HDRLEN + 4], 100);
        let attrs = &msg[netlink::NLMSG_HDRLEN + 12..];
        assert!(netlink::attribute(attrs, RTA_DST).is_none());
    }

    #[test]
    fn a_route_mixing_families_is_refused() {
        let spec = RouteSpec {
            dst_cidr: "2001:db8::/32".to_owned(),
            gateway: "10.0.0.254".to_owned(),
            iface: "enp0s2".to_owned(),
            table: 100,
        };
        assert!(route_message(&spec, 7).is_err());
    }

    #[test]
    fn garp_frame_is_well_formed() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let f = build_garp_frame(mac, [192, 0, 2, 10]);
        assert_eq!(&f[0..6], &[0xff; 6]); // dst broadcast
        assert_eq!(&f[6..12], &mac); // src MAC
        assert_eq!(&f[12..14], &0x0806u16.to_be_bytes()); // ARP ethertype
        assert_eq!(&f[20..22], &2u16.to_be_bytes()); // oper = REPLY
        assert_eq!(&f[28..32], &[192, 0, 2, 10]); // spa = VIP
        assert_eq!(&f[38..42], &[192, 0, 2, 10]); // tpa = VIP
    }

    #[test]
    fn only_the_main_default_route_is_programmed() {
        let route = |dst: &str, table: u32| RouteSpec {
            dst_cidr: dst.to_owned(),
            gateway: "10.0.0.254".to_owned(),
            iface: "enp0s2".to_owned(),
            table,
        };
        for dst in ["default", "0.0.0.0/0", "::/0"] {
            assert!(admit_route(&route(dst, RT_TABLE_MAIN)).is_ok(), "{dst}");
        }
        for dst in [
            "10.0.0.0/8",
            "203.0.113.0/24",
            "10.0.0.1",
            "",
            "notanip",
            "0.0.0.0/33",
        ] {
            assert!(admit_route(&route(dst, RT_TABLE_MAIN)).is_err(), "{dst}");
        }
        let other = admit_route(&route("default", 100)).expect_err("table 100");
        assert!(other.contains("main table"), "{other}");
    }

    #[test]
    fn iface_name_validation() {
        assert!(name_to_cbuf("").is_err());
        assert!(name_to_cbuf("eth0;rm -rf").is_err());
        assert!(name_to_cbuf("enp0s2").is_ok());
    }
}
