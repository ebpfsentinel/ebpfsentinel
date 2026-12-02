//! Load balancer domain configuration structs and conversion logic.

use domain::common::entity::RuleId;
use domain::loadbalancer::bgp::{BgpConfig, BgpPeer, DEFAULT_BGP_PORT, DEFAULT_HOLD_TIME_SECS};
use domain::loadbalancer::entity::{
    LbAlgorithm, LbBackend, LbForwardingMode, LbProtocol, LbService,
};
use domain::loadbalancer::vip::{AnnounceRole, Vip, VipAnnounceConfig};
use domain::routing::entity::HealthCheck;
use serde::{Deserialize, Serialize};

use super::common::{ConfigError, default_true};

/// Maximum number of LB services: the engine's ceiling, which sits below
/// what the kernel's service map holds.
pub(super) const MAX_LB_SERVICES: usize = domain::loadbalancer::engine::MAX_SERVICES;

/// Every accepted `algorithm` spelling.
///
/// Single source of truth for what `parse_lb_algorithm` accepts and for
/// what a rejection message advertises, so a value the error offers can
/// never be one the parser refuses. A test walks the list through the
/// parser to keep the two honest.
const LB_ALGORITHM_NAMES: [&str; 5] =
    ["round_robin", "weighted", "ip_hash", "least_conn", "maglev"];

/// Every accepted health-check `protocol` spelling, on the same terms.
const LB_HC_PROTOCOL_NAMES: [&str; 2] = ["tcp", "icmp"];

/// Render an accepted-value list for a rejection message.
fn accepted(names: &[&str]) -> String {
    names.join(", ")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancerConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub services: Vec<LbServiceConfig>,

    /// L2 VIP announcer policy (ARP responder + gratuitous ARP failover).
    #[serde(default)]
    pub announce: AnnounceConfig,

    /// Maglev lookup tables the kernel reserves at start, one per service
    /// using `maglev`. Unset, it is the number of `maglev` services in
    /// `services`, at least one. Set it to leave room for services added
    /// through the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_maglev_services: Option<u32>,

    /// Backend slots the kernel reserves at start, across every service.
    /// Unset, it is the backends listed in `services`, at least
    /// [`LB_MIN_BACKEND_CAPACITY`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_backends: Option<u32>,

    /// Connections in flight the kernel tracks at once, each held on the
    /// backend its first packet was balanced to. Unset, it is
    /// [`LB_DEFAULT_FLOW_CAPACITY`]. Past it the least recently used flow is
    /// forgotten and its next packet balanced afresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_flows: Option<u32>,
}

/// Most Maglev tables the data plane declares room for.
pub const LB_MAX_MAGLEV_CAPACITY: u32 = ebpf_common::loadbalancer::MAX_MAGLEV_SERVICES;
/// Most backends the data plane declares room for.
pub const LB_MAX_BACKEND_CAPACITY: u32 = ebpf_common::loadbalancer::MAX_LB_BACKENDS_TOTAL;
/// Fewest backend slots a running load balancer is created with: one
/// service at its full backend count, so a service added through the API
/// fits without a restart.
pub const LB_MIN_BACKEND_CAPACITY: u32 = ebpf_common::loadbalancer::LB_MAX_BACKENDS_V2;
/// Connections tracked when `max_flows` is unset.
pub const LB_DEFAULT_FLOW_CAPACITY: u32 = ebpf_common::loadbalancer::LB_DEFAULT_FLOWS;
/// Most connections `max_flows` may ask the kernel to track.
pub const LB_MAX_FLOW_CAPACITY: u32 = 1 << 24;

impl LoadBalancerConfig {
    /// The Maglev lookup tables the kernel creates room for.
    ///
    /// Each is a 128 KiB ring, so the table is sized by what is configured
    /// rather than by the 256 the data plane could address: `max_maglev_services`
    /// when set, otherwise the `maglev` services listed. Never zero, which
    /// the kernel refuses, and never above the data plane's ceiling. A load
    /// balancer that is off gets the floor, since its program is not loaded.
    #[must_use]
    pub fn maglev_capacity(&self) -> u32 {
        if !self.enabled {
            return 1;
        }
        let wanted = self.max_maglev_services.unwrap_or_else(|| {
            let n = self
                .services
                .iter()
                .filter(|s| parse_lb_algorithm(&s.algorithm) == Ok(LbAlgorithm::Maglev))
                .count();
            u32::try_from(n).unwrap_or(u32::MAX)
        });
        wanted.clamp(1, LB_MAX_MAGLEV_CAPACITY)
    }

    /// The backend slots the kernel creates room for, shared by
    /// `LB_BACKENDS` and `LB_BACKEND_MAC`.
    ///
    /// `max_backends` when set, otherwise the backends listed across every
    /// service, held at or above [`LB_MIN_BACKEND_CAPACITY`] and at or below
    /// the data plane's ceiling. A load balancer that is off gets one slot.
    #[must_use]
    pub fn backend_capacity(&self) -> u32 {
        if !self.enabled {
            return 1;
        }
        if let Some(n) = self.max_backends {
            return n.clamp(1, LB_MAX_BACKEND_CAPACITY);
        }
        let listed: usize = self.services.iter().map(|s| s.backends.len()).sum();
        u32::try_from(listed)
            .unwrap_or(u32::MAX)
            .clamp(LB_MIN_BACKEND_CAPACITY, LB_MAX_BACKEND_CAPACITY)
    }

    /// The flows `LB_FLOWS` is created to hold.
    ///
    /// The table is an LRU, which the kernel allocates whole at creation, so
    /// a load balancer that is off gets one slot.
    #[must_use]
    pub fn flow_capacity(&self) -> u32 {
        if !self.enabled {
            return 1;
        }
        self.max_flows
            .unwrap_or(LB_DEFAULT_FLOW_CAPACITY)
            .clamp(1, LB_MAX_FLOW_CAPACITY)
    }

    /// Bounds on the explicit capacities, and room in each for what the
    /// file itself lists.
    pub(super) fn validate_capacity(&self) -> Result<(), ConfigError> {
        let maglev = self
            .services
            .iter()
            .filter(|s| parse_lb_algorithm(&s.algorithm) == Ok(LbAlgorithm::Maglev))
            .count();
        if let Some(n) = self.max_maglev_services {
            if !(1..=LB_MAX_MAGLEV_CAPACITY).contains(&n) {
                return Err(ConfigError::Validation {
                    field: "loadbalancer.max_maglev_services".to_string(),
                    message: format!("must be between 1 and {LB_MAX_MAGLEV_CAPACITY}, got {n}"),
                });
            }
            if (n as usize) < maglev {
                return Err(ConfigError::Validation {
                    field: "loadbalancer.max_maglev_services".to_string(),
                    message: format!("{n} is fewer than the {maglev} maglev services listed"),
                });
            }
        } else if maglev > LB_MAX_MAGLEV_CAPACITY as usize {
            return Err(ConfigError::Validation {
                field: "loadbalancer.services".to_string(),
                message: format!(
                    "{maglev} services use maglev; at most {LB_MAX_MAGLEV_CAPACITY} can"
                ),
            });
        }
        let listed: usize = self.services.iter().map(|s| s.backends.len()).sum();
        if let Some(n) = self.max_backends {
            if !(1..=LB_MAX_BACKEND_CAPACITY).contains(&n) {
                return Err(ConfigError::Validation {
                    field: "loadbalancer.max_backends".to_string(),
                    message: format!("must be between 1 and {LB_MAX_BACKEND_CAPACITY}, got {n}"),
                });
            }
            if (n as usize) < listed {
                return Err(ConfigError::Validation {
                    field: "loadbalancer.max_backends".to_string(),
                    message: format!("{n} is fewer than the {listed} backends listed"),
                });
            }
        }
        if let Some(n) = self.max_flows
            && !(1..=LB_MAX_FLOW_CAPACITY).contains(&n)
        {
            return Err(ConfigError::Validation {
                field: "loadbalancer.max_flows".to_string(),
                message: format!("must be between 1 and {LB_MAX_FLOW_CAPACITY}, got {n}"),
            });
        }
        Ok(())
    }
}

/// Maximum number of owned VIPs (matches eBPF `MAX_VIPS` capacity).
pub(super) const MAX_VIPS: usize = 256;

/// Node-level VIP announce configuration.
///
/// Either the file decides the speaker - `primary` on exactly one node of
/// an L2 failover pair, `standby` on the other, promoted by editing it - or
/// `elected` hands the decision to an elector: every node stays silent until
/// `POST /api/v1/lb/vips/grant` names it speaker for a bounded time, and
/// falls silent again when that grant lapses unrenewed. The Kubernetes
/// operator is that elector. `disabled` (default) turns the announcer off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnounceConfig {
    /// `disabled` (default), `primary`, `standby`, or `elected`.
    #[serde(default = "default_announce_role")]
    pub role: String,

    /// L2 interface the VIPs live on (ARP responder egresses here).
    #[serde(default)]
    pub interface: String,

    /// The set of VIPs this node owns.
    #[serde(default)]
    pub vips: Vec<VipConfig>,

    /// BGP announcement of the same VIPs through a BIRD daemon.
    #[serde(default)]
    pub bgp: BgpAnnounceConfig,
}

/// BGP announcement through a BIRD 2 daemon running beside the agent.
///
/// The agent writes the daemon's whole configuration to `config_path` and
/// loads it over the control socket at `socket`. Every node keeps its
/// sessions up; only the speaker exports a route for each VIP.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BgpAnnounceConfig {
    #[serde(default)]
    pub enabled: bool,

    /// BIRD control socket.
    #[serde(default = "default_bird_socket")]
    pub socket: String,

    /// Where the agent writes the configuration BIRD loads.
    #[serde(default = "default_bird_config_path")]
    pub config_path: String,

    /// This node's autonomous system number.
    #[serde(default)]
    pub local_asn: u32,

    /// Port BIRD listens on. Sessions it opens still reach each peer on
    /// the peer's `port`; move this off 179 where another BGP speaker on
    /// the node (a CNI in BGP mode, a load balancer) already holds it.
    #[serde(default = "default_bgp_port")]
    pub local_port: u16,

    /// BGP router ID (IPv4 notation); BIRD derives one when unset.
    #[serde(default)]
    pub router_id: Option<String>,

    #[serde(default)]
    pub peers: Vec<BgpPeerConfig>,
}

impl Default for BgpAnnounceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket: default_bird_socket(),
            config_path: default_bird_config_path(),
            local_asn: 0,
            local_port: DEFAULT_BGP_PORT,
            router_id: None,
            peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BgpPeerConfig {
    /// Lowercase letters, digits and underscores; the `{peer}` metric label.
    pub name: String,
    pub address: String,
    pub asn: u32,
    #[serde(default = "default_bgp_port")]
    pub port: u16,
    #[serde(default = "default_hold_time")]
    pub hold_time: u16,
    /// File holding the TCP MD5 session password.
    #[serde(default)]
    pub password_file: Option<String>,
}

fn default_bird_socket() -> String {
    "/run/bird/bird.ctl".to_string()
}

fn default_bird_config_path() -> String {
    "/run/bird/ebpfsentinel.conf".to_string()
}

fn default_bgp_port() -> u16 {
    DEFAULT_BGP_PORT
}

fn default_hold_time() -> u16 {
    DEFAULT_HOLD_TIME_SECS
}

impl BgpAnnounceConfig {
    /// Convert to the domain [`BgpConfig`]. With `read_secrets` the
    /// password files are read; without, a placeholder stands in so the
    /// shape can be validated before the files are mounted.
    fn convert(&self, read_secrets: bool) -> Result<BgpConfig, ConfigError> {
        let router_id = match self.router_id.as_deref() {
            None | Some("") => None,
            Some(r) => Some(r.parse().map_err(|_| ConfigError::Validation {
                field: "loadbalancer.announce.bgp.router_id".to_string(),
                message: format!("invalid IPv4 router id: {r}"),
            })?),
        };
        let mut peers = Vec::with_capacity(self.peers.len());
        for (idx, p) in self.peers.iter().enumerate() {
            let prefix = format!("loadbalancer.announce.bgp.peers[{idx}]");
            let address = p.address.parse().map_err(|_| ConfigError::Validation {
                field: format!("{prefix}.address"),
                message: format!("invalid IP address: {}", p.address),
            })?;
            let password = match p.password_file.as_deref() {
                None | Some("") => None,
                Some(path) if read_secrets => Some(
                    std::fs::read_to_string(path)
                        .map_err(|e| ConfigError::Validation {
                            field: format!("{prefix}.password_file"),
                            message: format!("cannot read {path}: {e}"),
                        })?
                        .trim_end_matches(['\n', '\r'])
                        .to_string(),
                ),
                Some(_) => Some("placeholder".to_string()),
            };
            peers.push(BgpPeer {
                name: p.name.clone(),
                address,
                asn: p.asn,
                port: p.port,
                hold_time: p.hold_time,
                password,
            });
        }
        let cfg = BgpConfig {
            enabled: self.enabled,
            local_asn: self.local_asn,
            local_port: self.local_port,
            router_id,
            peers,
        };
        cfg.validate().map_err(|e| ConfigError::Validation {
            field: "loadbalancer.announce.bgp".to_string(),
            message: e.to_string(),
        })?;
        Ok(cfg)
    }

    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        self.convert(false).map(|_| ())
    }

    /// Convert to the domain [`BgpConfig`], reading the password files.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] when a field fails to parse, a
    /// password file cannot be read or the policy is invalid.
    pub fn to_domain(&self) -> Result<BgpConfig, ConfigError> {
        self.convert(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VipConfig {
    /// Stable label used as the Prometheus `{vip}` dimension.
    pub name: String,
    /// The virtual IP address this node may claim on the segment.
    pub addr: String,
}

fn default_announce_role() -> String {
    "disabled".to_string()
}

fn parse_announce_role(s: &str) -> Result<AnnounceRole, ()> {
    match s.trim().to_lowercase().as_str() {
        "" | "disabled" | "off" | "none" => Ok(AnnounceRole::Disabled),
        "primary" | "speaker" | "active" => Ok(AnnounceRole::Primary),
        "standby" | "passive" | "backup" => Ok(AnnounceRole::Standby),
        "elected" => Ok(AnnounceRole::Elected),
        _ => Err(()),
    }
}

impl AnnounceConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        let role = parse_announce_role(&self.role).map_err(|()| ConfigError::InvalidValue {
            field: "loadbalancer.announce.role".to_string(),
            value: self.role.clone(),
            expected: "disabled, primary, standby, elected".to_string(),
        })?;

        if self.vips.len() > MAX_VIPS {
            return Err(ConfigError::Validation {
                field: "loadbalancer.announce.vips".to_string(),
                message: format!("at most {MAX_VIPS} VIPs are supported"),
            });
        }

        for (idx, vip) in self.vips.iter().enumerate() {
            let prefix = format!("loadbalancer.announce.vips[{idx}]");
            if vip.name.trim().is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("{prefix}.name"),
                    message: "vip name must not be empty".to_string(),
                });
            }
            vip.addr
                .parse::<std::net::IpAddr>()
                .map_err(|_| ConfigError::Validation {
                    field: format!("{prefix}.addr"),
                    message: format!("invalid IP address: {}", vip.addr),
                })?;
        }

        self.bgp.validate()?;
        if self.bgp.enabled && role == AnnounceRole::Disabled {
            return Err(ConfigError::Validation {
                field: "loadbalancer.announce.bgp".to_string(),
                message: "bgp announcement needs an announce role other than disabled".to_string(),
            });
        }

        // Delegate the role-coupled invariants (interface required,
        // non-empty + unique VIP set for every active role) to the domain.
        if role != AnnounceRole::Disabled {
            self.to_domain()?
                .validate()
                .map_err(|e| ConfigError::Validation {
                    field: "loadbalancer.announce".to_string(),
                    message: e.to_string(),
                })?;
        }

        Ok(())
    }

    /// Convert to the domain [`VipAnnounceConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] when the role string or any
    /// VIP address fails to parse.
    pub fn to_domain(&self) -> Result<VipAnnounceConfig, ConfigError> {
        let role = parse_announce_role(&self.role).map_err(|()| ConfigError::Validation {
            field: "loadbalancer.announce.role".to_string(),
            message: format!("invalid announce role: {}", self.role),
        })?;
        let mut vips = Vec::with_capacity(self.vips.len());
        for (idx, v) in self.vips.iter().enumerate() {
            vips.push(Vip {
                name: v.name.clone(),
                addr: v.addr.parse().map_err(|_| ConfigError::Validation {
                    field: format!("loadbalancer.announce.vips[{idx}].addr"),
                    message: format!("invalid IP address: {}", v.addr),
                })?,
            });
        }
        Ok(VipAnnounceConfig {
            role,
            interface: self.interface.clone(),
            vips,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LbServiceConfig {
    pub id: String,
    pub name: String,

    /// Protocol: `tcp`, `udp`, or `tls_passthrough`.
    #[serde(default = "default_lb_protocol")]
    pub protocol: String,

    /// Destination address the service answers on, a virtual address.
    /// Absent, the service answers on every address on its port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,

    /// Port to listen on for incoming traffic.
    pub listen_port: u16,

    /// Algorithm: see [`LB_ALGORITHM_NAMES`].
    #[serde(default = "default_lb_algorithm")]
    pub algorithm: String,

    /// Forwarding mode: `dnat` (default) or `l2dsr`.
    #[serde(default = "default_lb_mode")]
    pub mode: String,

    #[serde(default)]
    pub backends: Vec<LbBackendConfig>,

    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default)]
    pub health_check: Option<LbHealthCheckConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LbBackendConfig {
    pub id: String,
    pub addr: String,
    pub port: u16,

    #[serde(default = "default_backend_weight")]
    pub weight: u32,

    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Whether this backend is on the same L2 segment as the LB.
    /// Required `true` for all backends of an `l2dsr` service.
    #[serde(default)]
    pub same_segment: bool,
}

/// Active probing applied to every enabled backend of a service.
///
/// The probe target is the backend's own `addr` and `port`, so there is
/// no target field here: one health check describes how to probe, and
/// the service's backend list describes what to probe. A backend that
/// fails `unhealthy_threshold` probes in a row stops receiving traffic
/// until it passes `healthy_threshold` in a row.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LbHealthCheckConfig {
    /// Protocol: see [`LB_HC_PROTOCOL_NAMES`].
    #[serde(default = "default_hc_protocol")]
    pub protocol: String,

    /// Check interval in seconds.
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u64,

    /// Timeout per probe in seconds.
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u64,

    /// Failures before marking unhealthy.
    #[serde(default = "default_hc_threshold", alias = "failure_threshold")]
    pub unhealthy_threshold: u32,

    /// Successes before marking healthy again.
    #[serde(default = "default_hc_threshold", alias = "recovery_threshold")]
    pub healthy_threshold: u32,
}

fn default_lb_protocol() -> String {
    "tcp".to_string()
}
fn default_lb_algorithm() -> String {
    "round_robin".to_string()
}
fn default_lb_mode() -> String {
    "dnat".to_string()
}
fn default_backend_weight() -> u32 {
    1
}
fn default_hc_protocol() -> String {
    "tcp".to_string()
}
fn default_hc_interval() -> u64 {
    10
}
fn default_hc_timeout() -> u64 {
    5
}
fn default_hc_threshold() -> u32 {
    3
}

impl LbServiceConfig {
    pub(super) fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("loadbalancer.services[{idx}]");

        if self.id.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.id"),
                message: "service ID must not be empty".to_string(),
            });
        }

        if self.name.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.name"),
                message: "service name must not be empty".to_string(),
            });
        }

        if let Some(addr) = &self.listen_addr
            && addr.parse::<std::net::IpAddr>().is_err()
        {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.listen_addr"),
                message: format!("invalid IP address: {addr}"),
            });
        }

        if self.listen_port == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.listen_port"),
                message: "listen_port must be > 0".to_string(),
            });
        }

        parse_lb_protocol(&self.protocol).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.protocol"),
            value: self.protocol.clone(),
            expected: "tcp, udp, tls_passthrough".to_string(),
        })?;

        parse_lb_algorithm(&self.algorithm).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.algorithm"),
            value: self.algorithm.clone(),
            expected: accepted(&LB_ALGORITHM_NAMES),
        })?;

        if self.backends.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.backends"),
                message: "service must have at least one backend".to_string(),
            });
        }

        for (bidx, backend) in self.backends.iter().enumerate() {
            backend.validate(idx, bidx)?;
        }

        let mode = parse_lb_mode(&self.mode).map_err(|()| ConfigError::InvalidValue {
            field: format!("{prefix}.mode"),
            value: self.mode.clone(),
            expected: "dnat, l2dsr".to_string(),
        })?;

        if mode == LbForwardingMode::L2Dsr {
            for backend in &self.backends {
                if !backend.same_segment {
                    return Err(ConfigError::Validation {
                        field: format!("{prefix}.mode"),
                        message: format!(
                            "l2dsr requires all backends on the same L2 segment; \
                             backend '{}' is not flagged same_segment",
                            backend.id
                        ),
                    });
                }
            }
        }

        if let Some(hc) = &self.health_check {
            hc.validate(&prefix)?;
        }

        Ok(())
    }

    pub fn to_domain_service(&self) -> Result<LbService, ConfigError> {
        let protocol =
            parse_lb_protocol(&self.protocol).map_err(|()| ConfigError::InvalidValue {
                field: "protocol".to_string(),
                value: self.protocol.clone(),
                expected: "tcp, udp, tls_passthrough".to_string(),
            })?;

        let algorithm =
            parse_lb_algorithm(&self.algorithm).map_err(|()| ConfigError::InvalidValue {
                field: "algorithm".to_string(),
                value: self.algorithm.clone(),
                expected: accepted(&LB_ALGORITHM_NAMES),
            })?;

        let mode = parse_lb_mode(&self.mode).map_err(|()| ConfigError::InvalidValue {
            field: "mode".to_string(),
            value: self.mode.clone(),
            expected: "dnat, l2dsr".to_string(),
        })?;

        let backends: Vec<LbBackend> = self
            .backends
            .iter()
            .map(LbBackendConfig::to_domain_backend)
            .collect::<Result<_, _>>()?;

        let health_check = self
            .health_check
            .as_ref()
            .map(LbHealthCheckConfig::to_domain_health_check)
            .transpose()?;

        let listen_addr = self
            .listen_addr
            .as_deref()
            .map(|addr| {
                addr.parse().map_err(|_| ConfigError::Validation {
                    field: "listen_addr".to_string(),
                    message: format!("invalid IP address: {addr}"),
                })
            })
            .transpose()?;

        Ok(LbService {
            id: RuleId(self.id.clone()),
            name: self.name.clone(),
            protocol,
            listen_addr,
            listen_port: self.listen_port,
            algorithm,
            mode,
            backends,
            enabled: self.enabled,
            health_check,
        })
    }
}

impl LbBackendConfig {
    fn validate(&self, svc_idx: usize, be_idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("loadbalancer.services[{svc_idx}].backends[{be_idx}]");

        if self.id.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.id"),
                message: "backend ID must not be empty".to_string(),
            });
        }

        if self.addr.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.addr"),
                message: "backend address must not be empty".to_string(),
            });
        }

        self.addr
            .parse::<std::net::IpAddr>()
            .map_err(|_| ConfigError::Validation {
                field: format!("{prefix}.addr"),
                message: format!("invalid IP address: {}", self.addr),
            })?;

        if self.port == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.port"),
                message: "port must be > 0".to_string(),
            });
        }

        if self.weight == 0 {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.weight"),
                message: "weight must be > 0".to_string(),
            });
        }

        Ok(())
    }

    fn to_domain_backend(&self) -> Result<LbBackend, ConfigError> {
        let addr: std::net::IpAddr = self.addr.parse().map_err(|_| ConfigError::Validation {
            field: "addr".to_string(),
            message: format!("invalid IP address: {}", self.addr),
        })?;

        Ok(LbBackend {
            id: self.id.clone(),
            addr,
            port: self.port,
            weight: self.weight,
            enabled: self.enabled,
            same_segment: self.same_segment,
        })
    }
}

impl LbHealthCheckConfig {
    /// Reject a health check the probe loop could not run.
    ///
    /// A zero interval would spin the probe loop, a zero timeout would
    /// fail every probe on the spot, and a zero threshold would never
    /// let a backend change state - each one turns active probing into
    /// something that looks configured and does not work.
    fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        if parse_lb_hc_protocol(&self.protocol).is_none() {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.health_check.protocol"),
                value: self.protocol.clone(),
                expected: accepted(&LB_HC_PROTOCOL_NAMES),
            });
        }

        for (field, value) in [
            ("interval_secs", self.interval_secs),
            ("timeout_secs", self.timeout_secs),
            ("unhealthy_threshold", u64::from(self.unhealthy_threshold)),
            ("healthy_threshold", u64::from(self.healthy_threshold)),
        ] {
            if value == 0 {
                return Err(ConfigError::Validation {
                    field: format!("{prefix}.health_check.{field}"),
                    message: format!("{field} must be > 0"),
                });
            }
        }

        if self.timeout_secs > self.interval_secs {
            return Err(ConfigError::Validation {
                field: format!("{prefix}.health_check.timeout_secs"),
                message: format!(
                    "timeout_secs ({}) must not exceed interval_secs ({}); \
                     a probe that outlives its interval never settles",
                    self.timeout_secs, self.interval_secs
                ),
            });
        }

        Ok(())
    }

    fn to_domain_health_check(&self) -> Result<HealthCheck, ConfigError> {
        let protocol =
            parse_lb_hc_protocol(&self.protocol).ok_or_else(|| ConfigError::InvalidValue {
                field: "health_check.protocol".to_string(),
                value: self.protocol.clone(),
                expected: accepted(&LB_HC_PROTOCOL_NAMES),
            })?;

        #[allow(clippy::cast_possible_truncation)]
        let interval_secs = self.interval_secs.min(u64::from(u32::MAX)) as u32;
        #[allow(clippy::cast_possible_truncation)]
        let timeout_secs = self.timeout_secs.min(u64::from(u32::MAX)) as u32;

        Ok(HealthCheck {
            // The LB reuses the routing health-check record, whose
            // `target` and TCP `port` address a single gateway. Here the
            // probe fans out over the service's backends instead, so
            // both stay empty and the probe loop reads each backend's
            // own address and port.
            target: String::new(),
            protocol,
            interval_secs,
            timeout_secs,
            failure_threshold: self.unhealthy_threshold,
            recovery_threshold: self.healthy_threshold,
        })
    }
}

fn parse_lb_protocol(s: &str) -> Result<LbProtocol, ()> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(LbProtocol::Tcp),
        "udp" => Ok(LbProtocol::Udp),
        "tls_passthrough" | "tls" => Ok(LbProtocol::TlsPassthrough),
        _ => Err(()),
    }
}

/// Parse a health-check protocol, accepting exactly [`LB_HC_PROTOCOL_NAMES`].
fn parse_lb_hc_protocol(s: &str) -> Option<domain::routing::entity::HealthCheckProto> {
    use domain::routing::entity::HealthCheckProto;
    match s.to_lowercase().as_str() {
        // Port 0: the probe loop dials each backend's own port.
        "tcp" => Some(HealthCheckProto::Tcp { port: 0 }),
        "icmp" => Some(HealthCheckProto::Icmp),
        _ => None,
    }
}

fn parse_lb_mode(s: &str) -> Result<LbForwardingMode, ()> {
    match s.to_lowercase().as_str() {
        "dnat" => Ok(LbForwardingMode::Dnat),
        "l2dsr" | "l2_dsr" | "dsr" => Ok(LbForwardingMode::L2Dsr),
        _ => Err(()),
    }
}

fn parse_lb_algorithm(s: &str) -> Result<LbAlgorithm, ()> {
    match s.to_lowercase().as_str() {
        "round_robin" | "roundrobin" | "rr" => Ok(LbAlgorithm::RoundRobin),
        "weighted" => Ok(LbAlgorithm::Weighted),
        "ip_hash" | "iphash" => Ok(LbAlgorithm::IpHash),
        "least_conn" | "leastconn" | "least_connections" => Ok(LbAlgorithm::LeastConn),
        "maglev" => Ok(LbAlgorithm::Maglev),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_backend_config(id: &str) -> LbBackendConfig {
        LbBackendConfig {
            id: id.to_string(),
            addr: "10.0.0.1".to_string(),
            port: 8080,
            weight: 1,
            enabled: true,
            same_segment: false,
        }
    }

    fn make_service_config(id: &str) -> LbServiceConfig {
        LbServiceConfig {
            id: id.to_string(),
            name: format!("test-{id}"),
            protocol: "tcp".to_string(),
            listen_addr: None,
            listen_port: 443,
            algorithm: "round_robin".to_string(),
            mode: "dnat".to_string(),
            backends: vec![make_backend_config("be-1")],
            enabled: true,
            health_check: None,
        }
    }

    #[test]
    fn valid_service_config() {
        let cfg = make_service_config("svc-1");
        assert!(cfg.validate(0).is_ok());
    }

    #[test]
    fn reject_empty_id() {
        let mut cfg = make_service_config("svc-1");
        cfg.id = String::new();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_empty_name() {
        let mut cfg = make_service_config("svc-1");
        cfg.name = String::new();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_zero_listen_port() {
        let mut cfg = make_service_config("svc-1");
        cfg.listen_port = 0;
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn default_mode_is_dnat_and_valid() {
        let cfg = make_service_config("svc-1");
        assert_eq!(cfg.mode, "dnat");
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.mode, LbForwardingMode::Dnat);
    }

    #[test]
    fn reject_invalid_mode() {
        let mut cfg = make_service_config("svc-1");
        cfg.mode = "bridge".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn l2dsr_rejects_backend_not_same_segment() {
        let mut cfg = make_service_config("svc-1");
        cfg.mode = "l2dsr".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn l2dsr_accepts_same_segment_backends() {
        let mut be = make_backend_config("be-1");
        be.same_segment = true;
        let mut cfg = make_service_config("svc-1");
        cfg.mode = "l2dsr".to_string();
        cfg.backends = vec![be];
        assert!(cfg.validate(0).is_ok());
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.mode, LbForwardingMode::L2Dsr);
        assert!(svc.backends[0].same_segment);
        // Domain-level validation must also accept it.
        assert!(svc.validate().is_ok());
    }

    #[test]
    fn parse_lb_mode_aliases() {
        assert_eq!(parse_lb_mode("dnat"), Ok(LbForwardingMode::Dnat));
        assert_eq!(parse_lb_mode("l2dsr"), Ok(LbForwardingMode::L2Dsr));
        assert_eq!(parse_lb_mode("DSR"), Ok(LbForwardingMode::L2Dsr));
        assert!(parse_lb_mode("nope").is_err());
    }

    #[test]
    fn reject_invalid_protocol() {
        let mut cfg = make_service_config("svc-1");
        cfg.protocol = "http".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_invalid_algorithm() {
        let mut cfg = make_service_config("svc-1");
        cfg.algorithm = "random".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_empty_backends() {
        let mut cfg = make_service_config("svc-1");
        cfg.backends = vec![];
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_invalid_backend_addr() {
        let mut cfg = make_service_config("svc-1");
        cfg.backends[0].addr = "not-an-ip".to_string();
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_zero_backend_port() {
        let mut cfg = make_service_config("svc-1");
        cfg.backends[0].port = 0;
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn reject_zero_weight() {
        let mut cfg = make_service_config("svc-1");
        cfg.backends[0].weight = 0;
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn to_domain_service_succeeds() {
        let cfg = make_service_config("svc-1");
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.id.0, "svc-1");
        assert_eq!(svc.protocol, LbProtocol::Tcp);
        assert_eq!(svc.algorithm, LbAlgorithm::RoundRobin);
        assert_eq!(svc.listen_port, 443);
        assert_eq!(svc.backends.len(), 1);
    }

    #[test]
    fn listen_addr_is_carried_and_checked() {
        let mut cfg = make_service_config("vip");
        cfg.listen_addr = Some("192.0.2.10".to_string());
        assert!(cfg.validate(0).is_ok());
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.listen_addr, Some("192.0.2.10".parse().unwrap()));

        cfg.listen_addr = Some("not-an-ip".to_string());
        assert!(cfg.validate(0).is_err());
    }

    #[test]
    fn to_domain_service_udp() {
        let mut cfg = make_service_config("dns");
        cfg.protocol = "udp".to_string();
        cfg.listen_port = 53;
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.protocol, LbProtocol::Udp);
    }

    #[test]
    fn to_domain_service_tls() {
        let mut cfg = make_service_config("tls-svc");
        cfg.protocol = "tls_passthrough".to_string();
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(svc.protocol, LbProtocol::TlsPassthrough);
    }

    #[test]
    fn to_domain_service_with_health_check() {
        let mut cfg = make_service_config("svc-1");
        cfg.health_check = Some(LbHealthCheckConfig {
            protocol: "tcp".to_string(),
            interval_secs: 10,
            timeout_secs: 5,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        });
        let svc = cfg.to_domain_service().unwrap();
        let hc = svc.health_check.unwrap();
        assert_eq!(hc.failure_threshold, 3);
        assert_eq!(hc.recovery_threshold, 2);
    }

    fn make_health_check() -> LbHealthCheckConfig {
        LbHealthCheckConfig {
            protocol: "tcp".to_string(),
            interval_secs: 10,
            timeout_secs: 5,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        }
    }

    fn service_with_health_check(hc: LbHealthCheckConfig) -> LbServiceConfig {
        let mut cfg = make_service_config("svc-1");
        cfg.health_check = Some(hc);
        cfg
    }

    #[test]
    fn health_check_defaults_are_accepted() {
        let cfg = service_with_health_check(make_health_check());
        assert!(cfg.validate(0).is_ok());
    }

    #[test]
    fn health_check_icmp_is_accepted() {
        let mut hc = make_health_check();
        hc.protocol = "icmp".to_string();
        let cfg = service_with_health_check(hc);
        assert!(cfg.validate(0).is_ok());
        let svc = cfg.to_domain_service().unwrap();
        assert_eq!(
            svc.health_check.unwrap().protocol,
            domain::routing::entity::HealthCheckProto::Icmp
        );
    }

    #[test]
    fn health_check_unknown_protocol_reports_every_accepted_value() {
        let mut hc = make_health_check();
        hc.protocol = "http".to_string();
        let err = service_with_health_check(hc).validate(0).unwrap_err();
        let msg = err.to_string();
        for name in LB_HC_PROTOCOL_NAMES {
            assert!(msg.contains(name), "{msg} should list '{name}'");
        }
    }

    #[test]
    fn health_check_zero_interval_rejected() {
        let mut hc = make_health_check();
        hc.interval_secs = 0;
        assert!(service_with_health_check(hc).validate(0).is_err());
    }

    #[test]
    fn health_check_zero_timeout_rejected() {
        let mut hc = make_health_check();
        hc.timeout_secs = 0;
        assert!(service_with_health_check(hc).validate(0).is_err());
    }

    #[test]
    fn health_check_zero_thresholds_rejected() {
        let mut unhealthy = make_health_check();
        unhealthy.unhealthy_threshold = 0;
        assert!(service_with_health_check(unhealthy).validate(0).is_err());

        let mut healthy = make_health_check();
        healthy.healthy_threshold = 0;
        assert!(service_with_health_check(healthy).validate(0).is_err());
    }

    #[test]
    fn health_check_timeout_longer_than_interval_rejected() {
        let mut hc = make_health_check();
        hc.timeout_secs = 11;
        assert!(service_with_health_check(hc).validate(0).is_err());
    }

    #[test]
    fn every_listed_algorithm_parses() {
        for name in LB_ALGORITHM_NAMES {
            assert!(
                parse_lb_algorithm(name).is_ok(),
                "advertised algorithm '{name}' is rejected by the parser"
            );
        }
    }

    #[test]
    fn every_listed_health_check_protocol_parses() {
        for name in LB_HC_PROTOCOL_NAMES {
            assert!(
                parse_lb_hc_protocol(name).is_some(),
                "advertised health-check protocol '{name}' is rejected by the parser"
            );
        }
    }

    #[test]
    fn parse_protocols() {
        assert_eq!(parse_lb_protocol("tcp").unwrap(), LbProtocol::Tcp);
        assert_eq!(parse_lb_protocol("udp").unwrap(), LbProtocol::Udp);
        assert_eq!(
            parse_lb_protocol("tls_passthrough").unwrap(),
            LbProtocol::TlsPassthrough
        );
        assert_eq!(
            parse_lb_protocol("tls").unwrap(),
            LbProtocol::TlsPassthrough
        );
        assert!(parse_lb_protocol("http").is_err());
    }

    #[test]
    fn parse_algorithms() {
        assert_eq!(
            parse_lb_algorithm("round_robin").unwrap(),
            LbAlgorithm::RoundRobin
        );
        assert_eq!(parse_lb_algorithm("rr").unwrap(), LbAlgorithm::RoundRobin);
        assert_eq!(
            parse_lb_algorithm("weighted").unwrap(),
            LbAlgorithm::Weighted
        );
        assert_eq!(parse_lb_algorithm("ip_hash").unwrap(), LbAlgorithm::IpHash);
        assert_eq!(
            parse_lb_algorithm("least_conn").unwrap(),
            LbAlgorithm::LeastConn
        );
        assert!(parse_lb_algorithm("random").is_err());
    }

    #[test]
    fn default_config_disabled() {
        let cfg = LoadBalancerConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.services.is_empty());
    }

    fn bgp_announce(yaml: &str) -> AnnounceConfig {
        serde_norway::from_str(yaml).unwrap()
    }

    #[test]
    fn bgp_block_parses_with_defaults_and_reads_the_password() {
        let dir = std::env::temp_dir().join(format!("bgp-pw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pw = dir.join("password");
        std::fs::write(&pw, "s3cret\n").unwrap();
        let a = bgp_announce(&format!(
            "role: elected\ninterface: eth0\nvips: [{{name: web, addr: 192.0.2.10}}]\nbgp:\n  enabled: true\n  local_asn: 64513\n  peers:\n    - {{name: tor1, address: 10.0.0.1, asn: 64512, password_file: {}}}\n",
            pw.display()
        ));
        assert!(a.validate().is_ok());
        assert_eq!(a.bgp.socket, "/run/bird/bird.ctl");
        let d = a.bgp.to_domain().unwrap();
        assert_eq!(d.peers[0].port, 179);
        assert_eq!(d.peers[0].hold_time, 90);
        assert_eq!(d.peers[0].password.as_deref(), Some("s3cret"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bgp_block_is_refused_when_invalid() {
        let no_role = bgp_announce(
            "bgp:\n  enabled: true\n  local_asn: 64513\n  peers: [{name: tor1, address: 10.0.0.1, asn: 64512}]\n",
        );
        assert!(no_role.validate().is_err());
        let no_peers = bgp_announce(
            "role: primary\ninterface: eth0\nvips: [{name: web, addr: 192.0.2.10}]\nbgp:\n  enabled: true\n  local_asn: 64513\n",
        );
        assert!(no_peers.validate().is_err());
        let off = bgp_announce("bgp:\n  enabled: false\n");
        assert!(off.validate().is_ok());
    }

    fn lb_with(services: Vec<LbServiceConfig>) -> LoadBalancerConfig {
        LoadBalancerConfig {
            enabled: true,
            services,
            ..LoadBalancerConfig::default()
        }
    }

    fn maglev_service(id: &str, backends: usize) -> LbServiceConfig {
        let mut s = make_service_config(id);
        s.algorithm = "maglev".to_string();
        s.backends = (0..backends)
            .map(|i| make_backend_config(&format!("be-{i}")))
            .collect();
        s
    }

    #[test]
    fn a_load_balancer_that_is_off_reserves_the_floor() {
        let mut cfg = lb_with(vec![maglev_service("a", 4)]);
        cfg.enabled = false;
        cfg.max_maglev_services = Some(64);
        cfg.max_backends = Some(4_096);
        assert_eq!(cfg.maglev_capacity(), 1);
        assert_eq!(cfg.backend_capacity(), 1);
    }

    #[test]
    fn no_maglev_service_still_reserves_one_table() {
        let cfg = lb_with(Vec::new());
        assert_eq!(cfg.maglev_capacity(), 1);
        assert_eq!(cfg.backend_capacity(), LB_MIN_BACKEND_CAPACITY);
        let cfg = lb_with(vec![make_service_config("rr")]);
        assert_eq!(cfg.maglev_capacity(), 1);
    }

    #[test]
    fn n_maglev_services_reserve_n_tables() {
        let services = (0..5)
            .map(|i| maglev_service(&format!("m{i}"), 2))
            .chain(std::iter::once(make_service_config("rr")))
            .collect();
        assert_eq!(lb_with(services).maglev_capacity(), 5);
    }

    #[test]
    fn listed_backends_size_the_backend_tables_above_one_service() {
        let services = (0..4)
            .map(|i| maglev_service(&format!("m{i}"), 200))
            .collect();
        assert_eq!(lb_with(services).backend_capacity(), 800);
        let services = vec![maglev_service("small", 3)];
        assert_eq!(
            lb_with(services).backend_capacity(),
            LB_MIN_BACKEND_CAPACITY
        );
    }

    #[test]
    fn an_explicit_capacity_wins_and_is_clamped_to_the_data_plane() {
        let mut cfg = lb_with(Vec::new());
        cfg.max_maglev_services = Some(32);
        cfg.max_backends = Some(8);
        assert_eq!(cfg.maglev_capacity(), 32);
        assert_eq!(cfg.backend_capacity(), 8);
        cfg.max_maglev_services = Some(10_000);
        cfg.max_backends = Some(10_000_000);
        assert_eq!(cfg.maglev_capacity(), LB_MAX_MAGLEV_CAPACITY);
        assert_eq!(cfg.backend_capacity(), LB_MAX_BACKEND_CAPACITY);
        cfg.max_maglev_services = Some(0);
        cfg.max_backends = Some(0);
        assert_eq!(cfg.maglev_capacity(), 1);
        assert_eq!(cfg.backend_capacity(), 1);
    }

    #[test]
    fn an_explicit_capacity_is_bounded_and_holds_what_the_file_lists() {
        let mut cfg = lb_with(vec![maglev_service("a", 2), maglev_service("b", 2)]);
        assert!(cfg.validate_capacity().is_ok());
        cfg.max_maglev_services = Some(0);
        assert!(cfg.validate_capacity().is_err());
        cfg.max_maglev_services = Some(LB_MAX_MAGLEV_CAPACITY + 1);
        assert!(cfg.validate_capacity().is_err());
        cfg.max_maglev_services = Some(1);
        let err = cfg
            .validate_capacity()
            .expect_err("one table for two services");
        assert!(err.to_string().contains("max_maglev_services"), "{err}");
        cfg.max_maglev_services = Some(2);
        cfg.max_backends = Some(3);
        let err = cfg
            .validate_capacity()
            .expect_err("three slots for four backends");
        assert!(err.to_string().contains("max_backends"), "{err}");
        cfg.max_backends = Some(LB_MAX_BACKEND_CAPACITY + 1);
        assert!(cfg.validate_capacity().is_err());
        cfg.max_backends = Some(4);
        assert!(cfg.validate_capacity().is_ok());
    }

    #[test]
    fn the_capacities_parse_from_yaml() {
        let cfg: LoadBalancerConfig =
            serde_norway::from_str("enabled: true\nmax_maglev_services: 12\nmax_backends: 2048\n")
                .expect("load balancer block parses");
        assert_eq!(cfg.maglev_capacity(), 12);
        assert_eq!(cfg.backend_capacity(), 2_048);
    }
}
