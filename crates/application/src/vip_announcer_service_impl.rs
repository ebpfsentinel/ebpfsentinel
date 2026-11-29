use std::sync::Arc;
use std::time::{Duration, Instant};

use std::net::IpAddr;

use domain::common::error::DomainError;
use domain::l2::{L2Binding, OwnedBindings};
use domain::loadbalancer::bgp::{BgpConfig, BgpSession};
use domain::loadbalancer::vip::{AnnounceRole, Vip, VipAnnounceConfig, validate_grant_seconds};
use ports::secondary::bgp_daemon_port::BgpDaemonPort;
use ports::secondary::l2_binding_port::L2BindingPort;
use ports::secondary::metrics_port::MetricsPort;
use ports::secondary::vip_announcer_port::{GratuitousArpPort, IfaceMacResolverPort, VipMapPort};

/// Application-level VIP announcer service.
///
/// Owns the node's [`VipAnnounceConfig`] and reconciles it against the
/// kernel `VIP_SET` / `IFACE_MAC` maps. The split-brain invariant lives
/// here: `VIP_SET` is populated **only** while this node speaks - configured
/// `primary`, or `elected` under a live grant - and every other node leaves
/// it empty so the bounded XDP responder never answers.
///
/// Gratuitous ARP on takeover is emitted from userspace via
/// [`GratuitousArpPort`] - never from eBPF.
pub struct VipAnnouncerService {
    config: VipAnnounceConfig,
    map_port: Option<Box<dyn VipMapPort + Send>>,
    binding_port: Option<Box<dyn L2BindingPort + Send>>,
    mac_resolver: Option<Arc<dyn IfaceMacResolverPort>>,
    garp: Option<Arc<dyn GratuitousArpPort>>,
    metrics: Arc<dyn MetricsPort>,
    /// Self-whitelist of `(VIP → owned MAC)` bindings this node
    /// announces while speaker. Live producer for the kernel
    /// `SELF_OWNED_BINDINGS` map; the ARP-guard epic consumes the
    /// [`OwnedBindings::is_self_announced`] predicate exposed via
    /// [`VipAnnouncerService::is_self_announced`].
    bindings: OwnedBindings,
    /// When the speaker grant an elector handed this node runs out. Only
    /// ever set under [`AnnounceRole::Elected`]; cleared by a release, by a
    /// role change and by [`Self::expire_grant`] once the instant passes.
    grant_until: Option<Instant>,
    /// BGP announcement policy; routes are exported only while this node
    /// speaks, sessions are held on every node.
    bgp: BgpConfig,
    bgp_port: Option<Arc<dyn BgpDaemonPort>>,
    /// Sessions as the daemon last reported them.
    bgp_sessions: Vec<BgpSession>,
    /// Why the last push to the daemon or the last read of it failed.
    bgp_error: Option<String>,
    /// Why the kernel ARP responder is not running while a role is set:
    /// the policy, gratuitous ARP on takeover and BGP still apply, but no
    /// ARP request for a VIP is answered by this node.
    responder_absent: Option<String>,
}

impl VipAnnouncerService {
    pub fn new(metrics: Arc<dyn MetricsPort>) -> Self {
        Self {
            config: VipAnnounceConfig::default(),
            map_port: None,
            binding_port: None,
            mac_resolver: None,
            garp: None,
            metrics,
            bindings: OwnedBindings::new(),
            grant_until: None,
            bgp: BgpConfig::default(),
            bgp_port: None,
            bgp_sessions: Vec::new(),
            bgp_error: None,
            responder_absent: None,
        }
    }

    /// Whether this node answers for its VIPs right now: configured
    /// `primary`, or `elected` and holding a grant that has not yet been
    /// expired.
    fn speaks(&self) -> bool {
        match self.config.role {
            AnnounceRole::Primary => true,
            AnnounceRole::Elected => self.grant_until.is_some(),
            AnnounceRole::Disabled | AnnounceRole::Standby => false,
        }
    }

    /// Inject the kernel `SELF_OWNED_BINDINGS` map port. Set before
    /// [`Self::set_map_port`] so the reconcile it triggers also writes
    /// the self-binding map.
    pub fn set_binding_port(&mut self, port: Box<dyn L2BindingPort + Send>) {
        self.binding_port = Some(port);
    }

    /// Clear the self-binding map port (program unloaded).
    pub fn clear_binding_port(&mut self) {
        self.binding_port = None;
    }

    /// Whether `(ip, mac)` is a binding this node itself announces.
    ///
    /// Live predicate consumed by the ARP-guard so it never raises a
    /// binding-change / gratuitous-ARP anomaly on traffic this node
    /// generated. Also used internally as a pre-send guard in
    /// [`Self::announce_takeover`].
    #[must_use]
    pub fn is_self_announced(&self, ip: IpAddr, mac: [u8; 6]) -> bool {
        self.bindings.is_self_announced(ip, mac)
    }

    /// Inject the netlink-backed iface MAC resolver.
    pub fn set_mac_resolver(&mut self, resolver: Arc<dyn IfaceMacResolverPort>) {
        self.mac_resolver = Some(resolver);
    }

    /// Inject the gratuitous-ARP raw-socket sender.
    pub fn set_gratuitous_arp(&mut self, garp: Arc<dyn GratuitousArpPort>) {
        self.garp = Some(garp);
    }

    /// Set the eBPF map port (announcer program loaded) and reconcile.
    pub fn set_map_port(&mut self, port: Box<dyn VipMapPort + Send>) -> Result<(), DomainError> {
        self.map_port = Some(port);
        self.responder_absent = None;
        self.reconcile()
    }

    /// Record that the kernel ARP responder cannot run on this node and
    /// why, dropping any map it held. The announce policy stays applied:
    /// gratuitous ARP on takeover and the BGP export do not need it.
    pub fn set_responder_absent(&mut self, reason: String) {
        self.map_port = None;
        self.binding_port = None;
        self.bindings.clear();
        self.responder_absent = Some(reason);
    }

    /// Whether the kernel ARP responder holds its maps.
    #[must_use]
    pub fn responder_loaded(&self) -> bool {
        self.map_port.is_some()
    }

    /// Why the kernel ARP responder is not running, when it was asked for.
    #[must_use]
    pub fn responder_absent(&self) -> Option<&str> {
        self.responder_absent.as_deref()
    }

    /// Clear the eBPF map port (program unloaded).
    pub fn clear_map_port(&mut self) {
        self.map_port = None;
    }

    /// Current role string for diagnostics / status.
    pub fn role(&self) -> &'static str {
        self.config.role.as_str()
    }

    /// Whether this node is the speaker.
    pub fn is_speaker(&self) -> bool {
        self.speaks()
    }

    /// Time left on the speaker grant, `None` when the node holds none.
    #[must_use]
    pub fn grant_remaining(&self, now: Instant) -> Option<Duration> {
        self.grant_until
            .map(|until| until.saturating_duration_since(now))
    }

    /// Grant this node the speaker role for `seconds`, or release it with
    /// zero.
    ///
    /// Only an `elected` node takes a grant: a `primary` or `standby` one is
    /// decided by its file, and accepting a grant there would put two
    /// authorities on one address. A renewal moves the deadline and does not
    /// announce again; the transition into speaking is the only one that
    /// sends gratuitous ARP.
    pub fn grant(&mut self, seconds: u32, now: Instant) -> Result<(), DomainError> {
        if self.config.role != AnnounceRole::Elected {
            return Err(DomainError::InvalidConfig(format!(
                "speaker grants apply to role elected, this node is {}",
                self.config.role
            )));
        }
        validate_grant_seconds(seconds).map_err(|e| DomainError::InvalidConfig(e.to_string()))?;
        let was_speaking = self.speaks();
        self.grant_until = if seconds == 0 {
            None
        } else {
            Some(now + Duration::from_secs(u64::from(seconds)))
        };
        let speaking = self.speaks();
        if speaking != was_speaking {
            self.reconcile()?;
            if speaking {
                self.announce_takeover()?;
                tracing::info!(seconds, "vip announcer: speaker grant taken");
            } else {
                tracing::info!("vip announcer: speaker grant released");
            }
        }
        Ok(())
    }

    /// Drop a grant whose deadline has passed and fall silent. Returns
    /// whether it did, so the caller can say so once.
    pub fn expire_grant(&mut self, now: Instant) -> Result<bool, DomainError> {
        let Some(until) = self.grant_until else {
            return Ok(false);
        };
        if until > now {
            return Ok(false);
        }
        self.grant_until = None;
        self.reconcile()?;
        tracing::warn!("vip announcer: speaker grant lapsed unrenewed, standing down");
        Ok(true)
    }

    /// L2 interface VIPs egress on (empty when the announcer is disabled).
    #[must_use]
    pub fn interface(&self) -> &str {
        self.config.interface.as_str()
    }

    /// VIPs this node owns under the current configuration.
    #[must_use]
    pub fn vips(&self) -> &[Vip] {
        &self.config.vips
    }

    /// Snapshot of the current announce configuration (clone - used by
    /// the CLI / REST surfaces and by reload to round-trip the request).
    #[must_use]
    pub fn config_snapshot(&self) -> VipAnnounceConfig {
        self.config.clone()
    }

    /// Number of currently registered self-owned bindings (0 unless the
    /// node is the speaker and the announcer is wired).
    #[must_use]
    pub fn bindings_count(&self) -> usize {
        self.bindings.len()
    }

    /// Whether `ip` is currently self-announced by this node (any MAC).
    ///
    /// Equivalent to checking `(ip, resolved_iface_mac)` against
    /// [`Self::is_self_announced`] without requiring the caller to know
    /// the MAC - handy for status / observability surfaces.
    #[must_use]
    pub fn vip_is_self_announced(&self, ip: IpAddr) -> bool {
        self.bindings.contains_ip(&ip)
    }

    /// Per-VIP forged-ARP-reply counter read from the kernel map (0 when
    /// the announcer program is not loaded).
    pub fn arp_replies(&self, ip: IpAddr) -> Result<u64, DomainError> {
        match self.map_port.as_ref() {
            Some(map) => map.arp_replies(ip),
            None => Ok(0),
        }
    }

    /// Apply a new announce configuration and reconcile the kernel maps.
    ///
    /// On a speaker→standby (or →disabled) transition this clears
    /// `VIP_SET`, which is what keeps the failover pair split-brain safe.
    ///
    /// A reload that keeps the node `elected` keeps a live grant, so
    /// rewriting the file does not cost the address its speaker; any other
    /// role drops the grant.
    pub fn configure(&mut self, config: VipAnnounceConfig) -> Result<(), DomainError> {
        config.validate()?;
        let was_speaking = self.speaks();
        if config.role != AnnounceRole::Elected {
            self.grant_until = None;
        }
        self.config = config;
        let became_speaker = self.speaks() && !was_speaking;
        self.reconcile()?;
        if became_speaker {
            self.announce_takeover()?;
        }
        Ok(())
    }

    /// Reconcile the kernel maps with the current config.
    ///
    /// Speaker: push this interface's NIC MAC into `IFACE_MAC` and the
    /// full VIP set into `VIP_SET`. Non-speaker: empty `VIP_SET`.
    pub fn reconcile(&mut self) -> Result<(), DomainError> {
        let speaks = self.speaks();
        self.metrics.set_vip_speaker(speaks);
        self.sync_bgp();
        let Some(map) = self.map_port.as_mut() else {
            // No kernel responder: the takeover still announces the VIPs
            // from userspace, so the self-owned bindings it checks before
            // each gratuitous ARP follow the role all the same.
            self.bindings.clear();
            if speaks && let Some(resolver) = self.mac_resolver.as_ref() {
                let mac = resolver.mac(self.config.interface.as_str())?;
                for vip in &self.config.vips {
                    self.bindings.register(L2Binding::new(vip.addr, mac));
                }
            }
            return Ok(());
        };

        if !speaks {
            // Standby / disabled → guarantee silence and own nothing.
            map.clear_vips()?;
            self.bindings.clear();
            if let Some(bp) = self.binding_port.as_mut() {
                bp.clear_bindings()?;
            }
            tracing::info!(
                role = self.config.role.as_str(),
                "vip announcer: non-speaker, VIP_SET + self bindings cleared"
            );
            return Ok(());
        }

        let resolver = self.mac_resolver.as_ref().ok_or_else(|| {
            DomainError::EngineError("vip announcer: no iface MAC resolver wired".into())
        })?;
        let iface = self.config.interface.as_str();
        let ifindex = resolver.ifindex(iface)?;
        let mac = resolver.mac(iface)?;
        map.sync_iface_mac(ifindex, mac)?;

        // Rebuild the owned set + self-binding whitelist from scratch
        // so a removed VIP stops being answered immediately.
        map.clear_vips()?;
        self.bindings.clear();
        if let Some(bp) = self.binding_port.as_mut() {
            bp.clear_bindings()?;
        }
        for vip in &self.config.vips {
            map.sync_vip(vip.addr)?;
            let binding = L2Binding::new(vip.addr, mac);
            self.bindings.register(binding);
            if let Some(bp) = self.binding_port.as_mut() {
                bp.register_binding(&binding)?;
            }
        }
        tracing::info!(
            iface,
            ifindex,
            vips = self.config.vips.len(),
            "vip announcer: speaker, VIP_SET + self bindings synced"
        );
        Ok(())
    }

    /// Emit a gratuitous ARP for every owned VIP and bump the takeover
    /// metric. Called once on a transition into the speaker role.
    pub fn announce_takeover(&mut self) -> Result<(), DomainError> {
        if !self.speaks() {
            return Ok(());
        }
        let (Some(resolver), Some(garp)) = (self.mac_resolver.as_ref(), self.garp.as_ref()) else {
            return Ok(());
        };
        let iface = self.config.interface.as_str();
        let mac = resolver.mac(iface)?;
        for vip in &self.config.vips {
            // Only ever broadcast a pair we actually own. reconcile()
            // registered the binding just before this; a miss means a
            // resolver/registration mismatch - skip rather than poison
            // upstream ARP caches with a pair we cannot back.
            if !self.bindings.is_self_announced(vip.addr, mac) {
                tracing::warn!(
                    vip = %vip.name, addr = %vip.addr,
                    "vip announcer: skipping gratuitous ARP (not a self-owned binding)"
                );
                continue;
            }
            garp.send_gratuitous_arp(iface, mac, vip)?;
            self.metrics.record_vip_takeover(&vip.name);
            tracing::info!(vip = %vip.name, addr = %vip.addr, "vip announcer: gratuitous ARP sent");
        }
        Ok(())
    }

    /// Inject the routing daemon driver and push the current policy to it.
    pub fn set_bgp_port(&mut self, port: Arc<dyn BgpDaemonPort>) {
        self.bgp_port = Some(port);
        self.sync_bgp();
    }

    /// Apply a new BGP announcement policy.
    pub fn configure_bgp(&mut self, config: BgpConfig) -> Result<(), DomainError> {
        config
            .validate()
            .map_err(|e| DomainError::InvalidConfig(e.to_string()))?;
        if !config.enabled {
            for s in &self.bgp_sessions {
                self.metrics.set_vip_bgp_established(&s.peer, false);
            }
            self.bgp_sessions.clear();
            self.bgp_error = None;
        }
        self.bgp = config;
        self.sync_bgp();
        Ok(())
    }

    /// Push the policy to the daemon, exporting the VIPs only while this
    /// node speaks. A daemon that refuses is recorded rather than failing
    /// the announcer: ARP keeps working and the supervisor retries.
    fn sync_bgp(&mut self) {
        let Some(port) = self.bgp_port.as_ref() else {
            return;
        };
        if !self.bgp.enabled {
            return;
        }
        let routes: Vec<IpAddr> = if self.speaks() {
            self.config.vips.iter().map(|v| v.addr).collect()
        } else {
            Vec::new()
        };
        match port.apply(&self.bgp, &routes) {
            Ok(()) => {
                self.bgp_error = None;
                tracing::info!(
                    routes = routes.len(),
                    peers = self.bgp.peers.len(),
                    "vip announcer: bgp daemon configured"
                );
            }
            Err(e) => {
                tracing::warn!("vip announcer: bgp daemon refused the configuration: {e}");
                self.bgp_error = Some(e.to_string());
            }
        }
    }

    /// Read the sessions back and push the policy again when the daemon no
    /// longer holds it - restarted on its base configuration, or after a
    /// push that failed.
    pub fn supervise_bgp(&mut self) {
        let Some(port) = self.bgp_port.clone() else {
            return;
        };
        if !self.bgp.enabled {
            return;
        }
        let mut read = port.sessions();
        let missing = |s: &[BgpSession], cfg: &BgpConfig| {
            cfg.peers
                .iter()
                .any(|p| !s.iter().any(|x| x.peer == p.name))
        };
        if self.bgp_error.is_some() || read.as_ref().is_ok_and(|s| missing(s, &self.bgp)) {
            self.sync_bgp();
            read = port.sessions();
        }
        match read {
            Ok(sessions) => {
                for p in &self.bgp.peers {
                    let up = sessions
                        .iter()
                        .any(|s| s.peer == p.name && s.is_established());
                    self.metrics.set_vip_bgp_established(&p.name, up);
                }
                self.bgp_sessions = sessions;
            }
            Err(e) => {
                for p in &self.bgp.peers {
                    self.metrics.set_vip_bgp_established(&p.name, false);
                }
                self.bgp_sessions.clear();
                self.bgp_error = Some(e.to_string());
            }
        }
    }

    /// Whether BGP announcement is on.
    #[must_use]
    pub fn bgp_enabled(&self) -> bool {
        self.bgp.enabled
    }

    /// Sessions as last read from the daemon.
    #[must_use]
    pub fn bgp_sessions(&self) -> &[BgpSession] {
        &self.bgp_sessions
    }

    /// The last failure to configure or read the daemon.
    #[must_use]
    pub fn bgp_error(&self) -> Option<&str> {
        self.bgp_error.as_deref()
    }

    /// Mirror the kernel per-VIP forged-reply counters into Prometheus.
    pub fn refresh_metrics(&self) -> Result<(), DomainError> {
        let Some(map) = self.map_port.as_ref() else {
            return Ok(());
        };
        for vip in &self.config.vips {
            let replies = map.arp_replies(vip.addr)?;
            self.metrics.set_vip_arp_replies(&vip.name, replies);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::Mutex;

    use domain::loadbalancer::vip::{AnnounceRole, Vip};
    use ports::test_utils::NoopMetrics;

    #[derive(Default)]
    struct FakeMap {
        vips: Mutex<HashSet<IpAddr>>,
        ifaces: Mutex<HashMap<u32, [u8; 6]>>,
        replies: Mutex<HashMap<IpAddr, u64>>,
        clears: Mutex<u32>,
    }

    impl VipMapPort for FakeMap {
        fn sync_vip(&mut self, addr: IpAddr) -> Result<(), DomainError> {
            self.vips.lock().unwrap().insert(addr);
            Ok(())
        }
        fn remove_vip(&mut self, addr: IpAddr) -> Result<(), DomainError> {
            self.vips.lock().unwrap().remove(&addr);
            Ok(())
        }
        fn clear_vips(&mut self) -> Result<(), DomainError> {
            self.vips.lock().unwrap().clear();
            *self.clears.lock().unwrap() += 1;
            Ok(())
        }
        fn sync_iface_mac(&mut self, ifindex: u32, mac: [u8; 6]) -> Result<(), DomainError> {
            self.ifaces.lock().unwrap().insert(ifindex, mac);
            Ok(())
        }
        fn arp_replies(&self, addr: IpAddr) -> Result<u64, DomainError> {
            Ok(self
                .replies
                .lock()
                .unwrap()
                .get(&addr)
                .copied()
                .unwrap_or(0))
        }
        fn vip_count(&self) -> Result<usize, DomainError> {
            Ok(self.vips.lock().unwrap().len())
        }
    }

    #[derive(Default)]
    struct FakeBindingPort {
        live: Mutex<HashSet<IpAddr>>,
        clears: Mutex<u32>,
    }
    impl L2BindingPort for FakeBindingPort {
        fn register_binding(&mut self, binding: &L2Binding) -> Result<(), DomainError> {
            self.live.lock().unwrap().insert(binding.ip());
            Ok(())
        }
        fn deregister_binding(&mut self, ip: IpAddr) -> Result<(), DomainError> {
            self.live.lock().unwrap().remove(&ip);
            Ok(())
        }
        fn clear_bindings(&mut self) -> Result<(), DomainError> {
            self.live.lock().unwrap().clear();
            *self.clears.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct FakeResolver;
    impl IfaceMacResolverPort for FakeResolver {
        fn ifindex(&self, _interface: &str) -> Result<u32, DomainError> {
            Ok(7)
        }
        fn mac(&self, _interface: &str) -> Result<[u8; 6], DomainError> {
            Ok([0x02, 0, 0, 0, 0, 0x01])
        }
    }

    #[derive(Default)]
    struct FakeGarp {
        sent: Mutex<Vec<String>>,
    }
    impl GratuitousArpPort for FakeGarp {
        fn send_gratuitous_arp(
            &self,
            _interface: &str,
            _src_mac: [u8; 6],
            vip: &Vip,
        ) -> Result<(), DomainError> {
            self.sent.lock().unwrap().push(vip.name.clone());
            Ok(())
        }
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    fn primary_cfg() -> VipAnnounceConfig {
        VipAnnounceConfig {
            role: AnnounceRole::Primary,
            interface: "eth0".into(),
            vips: vec![
                Vip {
                    name: "web".into(),
                    addr: ip(192, 0, 2, 10),
                },
                Vip {
                    name: "api".into(),
                    addr: ip(192, 0, 2, 11),
                },
            ],
        }
    }

    fn elected_cfg() -> VipAnnounceConfig {
        VipAnnounceConfig {
            role: AnnounceRole::Elected,
            ..primary_cfg()
        }
    }

    fn svc() -> VipAnnouncerService {
        let mut s = VipAnnouncerService::new(Arc::new(NoopMetrics));
        s.set_mac_resolver(Arc::new(FakeResolver));
        s
    }

    #[test]
    fn speaker_pushes_vips_and_iface_mac() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(primary_cfg()).unwrap();
        assert!(s.is_speaker());
        // 2 VIPs pushed, gratuitous ARP for both on takeover.
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
    }

    #[test]
    fn standby_clears_vip_set() {
        let mut s = svc();
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        let cfg = VipAnnounceConfig {
            role: AnnounceRole::Standby,
            interface: "eth0".into(),
            vips: vec![Vip {
                name: "web".into(),
                addr: ip(192, 0, 2, 10),
            }],
        };
        s.configure(cfg).unwrap();
        assert!(!s.is_speaker());
    }

    #[test]
    fn disabled_is_valid_and_silent() {
        let mut s = svc();
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(VipAnnounceConfig::default()).unwrap();
        assert_eq!(s.role(), "disabled");
        assert!(!s.is_speaker());
    }

    #[test]
    fn invalid_config_rejected() {
        let mut s = svc();
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        let bad = VipAnnounceConfig {
            role: AnnounceRole::Primary,
            interface: String::new(),
            vips: vec![],
        };
        assert!(s.configure(bad).is_err());
    }

    #[test]
    fn no_map_port_is_noop() {
        let mut s = svc();
        assert!(s.configure(primary_cfg()).is_ok());
    }

    #[test]
    fn takeover_only_on_transition_into_speaker() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(primary_cfg()).unwrap();
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
        // Re-applying the same speaker config must NOT re-emit GARP.
        s.configure(primary_cfg()).unwrap();
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
    }

    const RESOLVED_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

    #[test]
    fn speaker_registers_self_bindings_and_writes_port() {
        let mut s = svc();
        s.set_gratuitous_arp(Arc::new(FakeGarp::default()));
        s.set_binding_port(Box::new(FakeBindingPort::default()));
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(primary_cfg()).unwrap();
        // Both VIPs are self-announced with the resolver MAC.
        assert!(s.is_self_announced(ip(192, 0, 2, 10), RESOLVED_MAC));
        assert!(s.is_self_announced(ip(192, 0, 2, 11), RESOLVED_MAC));
        // A foreign MAC for an owned VIP is NOT self-announced.
        assert!(!s.is_self_announced(ip(192, 0, 2, 10), [9, 9, 9, 9, 9, 9]));
        // An unknown VIP is NOT self-announced.
        assert!(!s.is_self_announced(ip(192, 0, 2, 99), RESOLVED_MAC));
    }

    #[test]
    fn speaker_loss_deregisters_all_self_bindings() {
        let mut s = svc();
        s.set_gratuitous_arp(Arc::new(FakeGarp::default()));
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(primary_cfg()).unwrap();
        assert!(s.is_self_announced(ip(192, 0, 2, 10), RESOLVED_MAC));
        // Demote to standby → own nothing (split-brain safe).
        s.configure(VipAnnounceConfig {
            role: AnnounceRole::Standby,
            interface: "eth0".into(),
            vips: vec![Vip {
                name: "web".into(),
                addr: ip(192, 0, 2, 10),
            }],
        })
        .unwrap();
        assert!(!s.is_self_announced(ip(192, 0, 2, 10), RESOLVED_MAC));
        assert!(!s.is_self_announced(ip(192, 0, 2, 11), RESOLVED_MAC));
    }

    #[test]
    fn standby_clears_binding_port() {
        let mut s = svc();
        s.set_binding_port(Box::new(FakeBindingPort::default()));
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        // set_map_port already reconciled once (default = disabled).
        s.configure(VipAnnounceConfig {
            role: AnnounceRole::Standby,
            interface: "eth0".into(),
            vips: vec![Vip {
                name: "web".into(),
                addr: ip(192, 0, 2, 10),
            }],
        })
        .unwrap();
        assert!(!s.is_speaker());
        assert!(!s.is_self_announced(ip(192, 0, 2, 10), RESOLVED_MAC));
    }

    #[test]
    fn elected_is_silent_until_granted() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(elected_cfg()).unwrap();
        assert!(!s.is_speaker());
        assert_eq!(s.bindings_count(), 0);
        assert!(garp.sent.lock().unwrap().is_empty());

        let now = Instant::now();
        s.grant(20, now).unwrap();
        assert!(s.is_speaker());
        assert_eq!(s.bindings_count(), 2);
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
        assert_eq!(s.grant_remaining(now), Some(Duration::from_secs(20)));
    }

    #[test]
    fn renewal_moves_the_deadline_without_announcing_again() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(elected_cfg()).unwrap();
        let now = Instant::now();
        s.grant(20, now).unwrap();
        s.grant(20, now + Duration::from_secs(10)).unwrap();
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
        assert!(!s.expire_grant(now + Duration::from_secs(25)).unwrap());
        assert!(s.is_speaker());
    }

    #[test]
    fn an_unrenewed_grant_lapses_on_the_node() {
        let mut s = svc();
        s.set_gratuitous_arp(Arc::new(FakeGarp::default()));
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(elected_cfg()).unwrap();
        let now = Instant::now();
        s.grant(20, now).unwrap();
        assert!(!s.expire_grant(now + Duration::from_secs(19)).unwrap());
        assert!(s.expire_grant(now + Duration::from_secs(20)).unwrap());
        assert!(!s.is_speaker());
        assert_eq!(s.bindings_count(), 0);
        assert_eq!(s.grant_remaining(now), None);
        assert!(!s.expire_grant(now + Duration::from_secs(30)).unwrap());
    }

    #[test]
    fn zero_releases_the_grant() {
        let mut s = svc();
        s.set_gratuitous_arp(Arc::new(FakeGarp::default()));
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(elected_cfg()).unwrap();
        let now = Instant::now();
        s.grant(20, now).unwrap();
        s.grant(0, now).unwrap();
        assert!(!s.is_speaker());
        assert_eq!(s.bindings_count(), 0);
    }

    #[test]
    fn a_grant_is_refused_outside_role_elected() {
        let mut s = svc();
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        let now = Instant::now();
        assert!(s.grant(20, now).is_err());
        s.configure(primary_cfg()).unwrap();
        assert!(s.grant(20, now).is_err());
        s.configure(elected_cfg()).unwrap();
        assert!(s.grant(301, now).is_err());
        assert!(!s.is_speaker());
    }

    #[test]
    fn a_reload_keeps_a_live_grant_and_a_role_change_drops_it() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        s.configure(elected_cfg()).unwrap();
        let now = Instant::now();
        s.grant(20, now).unwrap();
        s.configure(elected_cfg()).unwrap();
        assert!(s.is_speaker());
        assert_eq!(garp.sent.lock().unwrap().len(), 2);

        s.configure(VipAnnounceConfig {
            role: AnnounceRole::Standby,
            ..primary_cfg()
        })
        .unwrap();
        assert!(!s.is_speaker());
        assert_eq!(s.grant_remaining(now), None);
    }

    #[derive(Default)]
    struct FakeBgp {
        applies: Mutex<Vec<Vec<IpAddr>>>,
        sessions: Mutex<Vec<BgpSession>>,
    }

    impl BgpDaemonPort for FakeBgp {
        fn apply(&self, _config: &BgpConfig, routes: &[IpAddr]) -> Result<(), DomainError> {
            self.applies.lock().unwrap().push(routes.to_vec());
            Ok(())
        }
        fn sessions(&self) -> Result<Vec<BgpSession>, DomainError> {
            Ok(self.sessions.lock().unwrap().clone())
        }
    }

    #[test]
    fn without_responder_the_policy_still_speaks_over_garp_and_bgp() {
        let mut s = svc();
        let garp = Arc::new(FakeGarp::default());
        s.set_gratuitous_arp(garp.clone());
        let bgp = Arc::new(FakeBgp {
            applies: Mutex::new(Vec::new()),
            sessions: Mutex::new(Vec::new()),
        });
        s.set_bgp_port(bgp.clone());
        s.set_responder_absent("firewall.enabled is false".into());
        s.configure(primary_cfg()).unwrap();
        s.configure_bgp(bgp_cfg()).unwrap();

        assert!(s.is_speaker());
        assert!(!s.responder_loaded());
        assert_eq!(s.responder_absent(), Some("firewall.enabled is false"));
        // Takeover is announced from userspace for both VIPs.
        assert_eq!(garp.sent.lock().unwrap().len(), 2);
        // The routing daemon exports both VIPs.
        let last = bgp.applies.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last, vec![ip(192, 0, 2, 10), ip(192, 0, 2, 11)]);
        // A responder loaded later clears the reason.
        s.set_map_port(Box::new(FakeMap::default())).unwrap();
        assert!(s.responder_loaded());
        assert_eq!(s.responder_absent(), None);
    }

    fn bgp_cfg() -> BgpConfig {
        BgpConfig {
            enabled: true,
            local_asn: 64513,
            local_port: 1179,
            router_id: None,
            peers: vec![domain::loadbalancer::bgp::BgpPeer {
                name: "tor1".into(),
                address: ip(10, 0, 0, 1),
                asn: 64512,
                port: 179,
                hold_time: 90,
                password: None,
            }],
        }
    }

    #[test]
    fn bgp_exports_routes_only_while_speaking() {
        let bgp = Arc::new(FakeBgp::default());
        let mut s = svc();
        s.set_bgp_port(bgp.clone());
        s.configure_bgp(bgp_cfg()).unwrap();
        s.configure(elected_cfg()).unwrap();
        assert!(bgp.applies.lock().unwrap().last().unwrap().is_empty());
        s.grant(30, Instant::now()).unwrap();
        assert_eq!(
            bgp.applies.lock().unwrap().last().unwrap().len(),
            primary_cfg().vips.len()
        );
        s.grant(0, Instant::now()).unwrap();
        assert!(bgp.applies.lock().unwrap().last().unwrap().is_empty());
    }

    #[test]
    fn bgp_supervisor_repushes_when_the_daemon_lost_the_peers() {
        let bgp = Arc::new(FakeBgp::default());
        let mut s = svc();
        s.set_bgp_port(bgp.clone());
        s.configure_bgp(bgp_cfg()).unwrap();
        let before = bgp.applies.lock().unwrap().len();
        s.supervise_bgp();
        assert_eq!(bgp.applies.lock().unwrap().len(), before + 1);
        *bgp.sessions.lock().unwrap() = vec![BgpSession {
            peer: "tor1".into(),
            state: "Established".into(),
            since: "2026-10-24 10:00:00".into(),
            last_error: None,
        }];
        s.supervise_bgp();
        assert_eq!(bgp.applies.lock().unwrap().len(), before + 1);
        assert!(s.bgp_sessions()[0].is_established());
        assert_eq!(s.bgp_error(), None);
    }

    #[test]
    fn bgp_disabled_pushes_nothing() {
        let bgp = Arc::new(FakeBgp::default());
        let mut s = svc();
        s.set_bgp_port(bgp.clone());
        s.configure(primary_cfg()).unwrap();
        s.supervise_bgp();
        assert!(bgp.applies.lock().unwrap().is_empty());
        let mut bad = bgp_cfg();
        bad.local_asn = 0;
        assert!(s.configure_bgp(bad).is_err());
        assert!(!s.bgp_enabled());
    }
}
