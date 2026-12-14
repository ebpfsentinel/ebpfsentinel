//! Host-network operations the warden performs that need authority over the
//! **init** network namespace - conntrack teardown, route programming, gratuitous
//! ARP, the gateway ICMP probe - plus the conntrack-table read of the `0440 root` proc file, or of
//! a ctnetlink dump on a kernel that has none.
//!
//! A conntrack/route/ARP op is netlink (or an `AF_PACKET` send), and the kernel
//! re-checks `CAP_NET_ADMIN`/`CAP_NET_RAW` against the init netns on **every**
//! message - a capability held only inside a child user namespace grants no
//! authority over the host's conntrack table or NICs. The rootless agent runs in
//! exactly such a userns (so that `BPF_TOKEN_CREATE` works), and therefore cannot
//! perform these ops itself; it brokers them to the host-root warden.
//!
//! [`HostOps`] abstracts that authority away from the server's `dispatch`.
//! [`LocalHostOps`] runs each op directly, in the warden that lives in the init
//! netns with the capabilities.

use std::fs;
use std::io;

use ebpfsentinel_warden_proto::{
    ConntrackRestore, ConntrackSysctl, ConntrackTuple, PolicyRouting, RouteSpec,
};

use crate::net_ops;

/// Kernel conntrack table the warden reads on the agent's behalf (a `0440 root`
/// file the rootless agent cannot open).
const NF_CONNTRACK_PROC: &str = "/proc/net/nf_conntrack";

/// The init-netns operations the warden server delegates out of `dispatch`. All
/// methods take `&self`: an implementation that needs a mutable connection guards
/// it internally, so the trait object stays shareable across the serve loop.
pub trait HostOps: Send + Sync {
    /// Read the kernel conntrack table (`/proc/net/nf_conntrack`).
    fn conntrack_dump(&self) -> Result<Vec<u8>, String>;
    /// Tear down a single conntrack flow (a `CAP_NET_ADMIN` netlink op).
    fn conntrack_delete(&self, tuple: &ConntrackTuple) -> Result<(), String>;
    /// Flush the whole conntrack table.
    fn conntrack_flush(&self) -> Result<(), String>;
    /// Write one established TCP flow into the conntrack table.
    fn conntrack_restore(&self, restore: &ConntrackRestore) -> Result<(), String>;
    /// Write each conntrack sysctl, every value already inside its range.
    fn conntrack_settings(&self, settings: &[(ConntrackSysctl, u64)]) -> Result<(), String>;
    /// Replace the main table's default route - multi-WAN gateway programming.
    fn route_add(&self, route: &RouteSpec) -> Result<(), String>;
    /// Replace the root qdisc of `iface` with `fq`, which honours the
    /// departure time the `QoS` shaper sets.
    fn install_fq(&self, iface: &str) -> Result<(), String>;
    /// Replace the routing policies' rules and gateway routes with `plan`.
    fn policy_routing_apply(&self, plan: &PolicyRouting) -> Result<(), String>;
    /// Broadcast a gratuitous ARP for `ip` on `iface` (VIP takeover).
    fn arp_announce(&self, iface: &str, ip: &str) -> Result<(), String>;
    /// Send one ICMP echo to `target` out of `iface` and wait for its reply
    /// (Multi-WAN gateway health).
    fn icmp_probe(&self, iface: &str, target: &str, timeout_ms: u32) -> Result<(), String>;
    /// The program ids on `iface`'s TCX ingress or egress hook, in run order.
    fn tcx_chain(&self, iface: &str, egress: bool) -> Result<Vec<u32>, String>;
}

/// Performs each op directly, for the warden that holds the capabilities in the
/// init netns.
pub struct LocalHostOps;

impl HostOps for LocalHostOps {
    fn conntrack_dump(&self) -> Result<Vec<u8>, String> {
        match fs::read(NF_CONNTRACK_PROC) {
            Ok(table) => Ok(table),
            // An absent proc file is either a kernel built without
            // CONFIG_NF_CONNTRACK_PROCFS, where the table is live and only
            // ctnetlink reads it, or conntrack not loaded at all, which the
            // dump answers with an empty table.
            Err(e) if e.kind() == io::ErrorKind::NotFound => crate::ctnetlink::dump(),
            Err(e) => Err(format!("read {NF_CONNTRACK_PROC}: {e}")),
        }
    }
    fn conntrack_delete(&self, tuple: &ConntrackTuple) -> Result<(), String> {
        net_ops::conntrack_delete(tuple)
    }
    fn conntrack_flush(&self) -> Result<(), String> {
        net_ops::conntrack_flush()
    }
    fn conntrack_restore(&self, restore: &ConntrackRestore) -> Result<(), String> {
        net_ops::conntrack_restore(restore)
    }
    fn conntrack_settings(&self, settings: &[(ConntrackSysctl, u64)]) -> Result<(), String> {
        // Every setting is tried: one the kernel lacks (a module not loaded,
        // a key an older release does not carry) does not keep the others
        // from being written, and the answer names each refusal.
        let refused: Vec<String> = settings
            .iter()
            .filter_map(|(setting, value)| {
                fs::write(setting.proc_path(), value.to_string())
                    .err()
                    .map(|e| format!("{}={value}: {e}", setting.key()))
            })
            .collect();
        if refused.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "conntrack settings refused: {}",
                refused.join(", ")
            ))
        }
    }
    fn route_add(&self, route: &RouteSpec) -> Result<(), String> {
        net_ops::replace_default_route(route)
    }
    fn install_fq(&self, iface: &str) -> Result<(), String> {
        net_ops::install_fq(iface)
    }
    fn policy_routing_apply(&self, plan: &PolicyRouting) -> Result<(), String> {
        net_ops::apply_policy_routing(plan)
    }
    fn arp_announce(&self, iface: &str, ip: &str) -> Result<(), String> {
        net_ops::arp_announce(iface, ip)
    }
    fn icmp_probe(&self, iface: &str, target: &str, timeout_ms: u32) -> Result<(), String> {
        crate::icmp_probe::probe(
            iface,
            target,
            std::time::Duration::from_millis(u64::from(timeout_ms)),
        )
    }
    fn tcx_chain(&self, iface: &str, egress: bool) -> Result<Vec<u32>, String> {
        crate::tcx_ops::tcx_chain(iface, egress)
    }
}
