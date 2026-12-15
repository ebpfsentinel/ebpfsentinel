//! The warden's policy, read off the agent's configuration.
//!
//! `ebpfsentinel-agent warden-policy` is run by the deployment before the
//! warden starts (a systemd `ExecStartPre`, a chart init container, a compose
//! one-shot service), from the same file the agent will read: the families
//! the configuration needs are switched on, fenced by the values it names,
//! and everything else stays off. The agent the warden then serves never
//! writes or reads the policy, so a compromised agent cannot widen it.

use std::net::IpAddr;
use std::path::Path;

use anyhow::Context;
use domain::loadbalancer::vip::AnnounceRole;
use ebpfsentinel_warden::policy::{
    AnnounceFence, ProbeFence, RouteFence, RuntimeFence, TpmFence, WardenPolicy,
};
use ebpfsentinel_warden_client::PolicyRouting;
use infrastructure::config::AgentConfig;

/// The policy `config` needs.
///
/// Public so a downstream agent build derives the same base and adds the
/// families only it uses.
#[must_use]
pub fn derive(config: &AgentConfig) -> WardenPolicy {
    let file_watch = config.file_watch.enabled;
    let container = &config.container;
    WardenPolicy {
        routes: routes(config),
        probes: probes(config),
        announces: announces(config),
        conntrack_restore: false,
        runtimes: RuntimeFence {
            // The DNS allow-list reads the governed containers off Docker,
            // and refuses to load without it.
            docker: container.docker.enabled,
            podman: container.podman.enabled,
            podman_rootless: container.podman.enabled && container.podman.rootless,
        },
        file_watch,
        canaries: if file_watch && config.file_watch.canaries.enabled {
            config.file_watch.canaries.paths()
        } else {
            Vec::new()
        },
        // The refusal runs on its own switch, file watch or not, so the warden
        // answers it on the same one.
        write_refusal: config.file_watch.write_refusal.enabled,
        // The DLP probes, and the crypto-call probes the mass encryption
        // engine reads, which runs with the file watch.
        uprobe: config.dlp.enabled || file_watch,
        resolver: if config.dns.allowlist.enabled {
            config.dns.allowlist.listen.into_iter().collect()
        } else {
            Vec::new()
        },
        hidden_ports: config
            .hidden_checks
            .ports
            .enabled
            .then(|| config.hidden_checks.ports.probed_ports()),
        hidden_processes: config.hidden_checks.processes.enabled,
        package_inventory: config.package_inventory.enabled,
        network_inventory: config.network_inventory.enabled,
        extensions: Vec::new(),
        // The warden opens the TPM only when the agent measures its loads.
        tpm: config.attestation.tpm.enabled.then(|| TpmFence {
            pcr: config.attestation.tpm.pcr,
            device: config.attestation.tpm.device.clone(),
        }),
        // `fq` goes only where the shaper is attached, and only when the
        // configuration asked for it to be installed.
        fq_interfaces: if config.qos.enabled && config.qos.install_fq {
            config.agent.interfaces.clone()
        } else {
            Vec::new()
        },
        // Always-on kernel SYN cookies change every handshake on the host, so
        // only the configuration that answers floods with them asks for it.
        syn_cookies: config.ddos.enabled && config.ddos.syn_protection.enabled,
        policy_routing: policy_routing(config),
    }
}

/// Every rule and gateway route the configured routing policies can compile
/// into. Each policy and gateway is taken enabled and healthy: a gateway
/// going down only withdraws rules, and a policy or gateway switched on
/// through the API is still one the configuration names, so whatever the
/// agent writes later is a subset. A policy added through the API names
/// rules no fence holds, and is refused until the warden restarts.
fn policy_routing(config: &AgentConfig) -> PolicyRouting {
    use domain::routing::entity::GatewayState;
    if !config.routing.enabled {
        return PolicyRouting::default();
    }
    let Ok(mut policies) = config.routing.domain_policies() else {
        return PolicyRouting::default();
    };
    for policy in &mut policies {
        policy.enabled = true;
    }
    let states: Vec<GatewayState> = config
        .routing
        .gateways
        .iter()
        .map(|g| {
            let mut gateway = g.to_domain();
            gateway.enabled = true;
            GatewayState::new(gateway)
        })
        .collect();
    let gateways: Vec<&GatewayState> = states.iter().collect();
    let zones = |id: &str| -> Vec<String> {
        config
            .zones
            .zones
            .iter()
            .find(|z| z.id == id)
            .map_or_else(Vec::new, |z| z.interfaces.clone())
    };
    adapters::net::warden_plan(&domain::routing::policy::compile(
        &policies, &gateways, &zones,
    ))
}

/// Every configured WAN gateway, enabled or not: a gateway switched on
/// through the API is still one the configuration names.
fn routes(config: &AgentConfig) -> Vec<RouteFence> {
    if !config.routing.enabled {
        return Vec::new();
    }
    config
        .routing
        .gateways
        .iter()
        .filter_map(|g| {
            let gateway = g.gateway_ip.parse::<IpAddr>().ok()?;
            Some(RouteFence {
                interface: g.interface.clone(),
                gateway,
            })
        })
        .collect()
}

/// Every ICMP health check the configuration names: the agent cannot send an
/// echo from its user namespace, so the warden sends it, to these targets
/// only. A WAN gateway's check leaves by the gateway's own interface. A
/// load-balancer backend's check has no interface of its own: it leaves by
/// whichever the kernel's route to the backend picks, the way the agent's
/// own `ping` did, so its fence names the backend and an empty interface.
/// A target that is not an IP literal is left out, and its probe is refused.
fn probes(config: &AgentConfig) -> Vec<ProbeFence> {
    let mut fences = Vec::new();
    if config.routing.enabled {
        fences.extend(config.routing.gateways.iter().filter_map(|g| {
            let hc = g.health_check.as_ref()?;
            if !hc.protocol.eq_ignore_ascii_case("icmp") {
                return None;
            }
            Some(ProbeFence {
                interface: g.interface.clone(),
                target: hc.target.trim().parse::<IpAddr>().ok()?,
            })
        }));
    }
    if config.loadbalancer.enabled {
        for service in &config.loadbalancer.services {
            let Some(hc) = service.health_check.as_ref() else {
                continue;
            };
            if !hc.protocol.eq_ignore_ascii_case("icmp") {
                continue;
            }
            for backend in &service.backends {
                let Ok(target) = backend.addr.trim().parse::<IpAddr>() else {
                    continue;
                };
                let fence = ProbeFence {
                    interface: String::new(),
                    target,
                };
                // Two services behind one backend probe it once each, under
                // one fence.
                if !fences.contains(&fence) {
                    fences.push(fence);
                }
            }
        }
    }
    fences
}

/// The VIPs on the announce interface, when this node announces at all.
fn announces(config: &AgentConfig) -> Vec<AnnounceFence> {
    let Ok(announce) = config.loadbalancer.announce.to_domain() else {
        return Vec::new();
    };
    if announce.role == AnnounceRole::Disabled {
        return Vec::new();
    }
    announce
        .vips
        .iter()
        .map(|vip| AnnounceFence {
            interface: announce.interface.clone(),
            address: vip.addr,
        })
        .collect()
}

/// Load the configuration at `config_path` and derive its policy.
///
/// # Errors
///
/// The configuration does not load.
pub fn derive_from_file(config_path: &Path) -> anyhow::Result<WardenPolicy> {
    let config = AgentConfig::load(config_path)
        .with_context(|| format!("load {}", config_path.display()))?;
    Ok(derive(&config))
}

/// Write `policy` to `output`, or to standard output when there is none. The
/// file is replaced in one rename, so a warden starting beside the writer
/// reads the old policy or the new one, never half of one.
///
/// # Errors
///
/// The policy cannot be written.
pub fn write(policy: &WardenPolicy, output: Option<&Path>) -> anyhow::Result<()> {
    let text = serde_json::to_string_pretty(policy).context("encode the warden policy")?;
    let Some(path) = output else {
        println!("{text}");
        return Ok(());
    };
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{text}\n"))
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ebpfsentinel_warden::policy::Family;

    fn config(yaml: &str) -> AgentConfig {
        AgentConfig::from_yaml(&format!("agent:\n  interfaces: [eth0]\n{yaml}")).expect("config")
    }

    #[test]
    fn a_default_configuration_switches_on_only_what_runs_by_default() {
        let policy = derive(&config(""));
        for family in [
            Family::Routing,
            Family::Neighbour,
            Family::ConntrackRestore,
            Family::Runtime,
            Family::FileWatch,
            Family::WriteRefusal,
            Family::Resolver,
            Family::Extension,
            Family::Tpm,
            Family::Shaping,
            Family::PolicyRouting,
        ] {
            assert!(!policy.families().contains(&family), "{family}");
        }
    }

    #[test]
    fn multi_wan_fences_the_route_to_its_own_gateways() {
        let policy = derive(&config(
            "routing:\n  enabled: true\n  gateways:\n    - id: 1\n      name: a\n      interface: wan1\n      gateway_ip: 192.0.2.1\n    - id: 2\n      name: b\n      interface: wan2\n      gateway_ip: 198.51.100.1\n      enabled: false\n",
        ));
        assert_eq!(
            policy.routes,
            vec![
                RouteFence {
                    interface: "wan1".into(),
                    gateway: "192.0.2.1".parse().expect("ip"),
                },
                RouteFence {
                    interface: "wan2".into(),
                    gateway: "198.51.100.1".parse().expect("ip"),
                },
            ]
        );
        assert!(policy.families().contains(&Family::Routing));
        assert!(policy.probes.is_empty(), "no health check, no probe");
    }

    #[test]
    fn multi_wan_fences_the_icmp_probe_to_each_gateway_target() {
        let policy = derive(&config(
            "routing:\n  enabled: true\n  gateways:\n    - id: 1\n      name: a\n      interface: wan1\n      gateway_ip: 192.0.2.1\n      health_check:\n        target: 192.0.2.1\n    - id: 2\n      name: b\n      interface: wan2\n      gateway_ip: 198.51.100.1\n      health_check:\n        target: 198.51.100.1\n        protocol: \"tcp:443\"\n    - id: 3\n      name: c\n      interface: wan3\n      gateway_ip: 203.0.113.1\n      health_check:\n        target: 2001:db8::1\n        protocol: ICMP\n",
        ));
        assert_eq!(
            policy.probes,
            vec![
                ProbeFence {
                    interface: "wan1".into(),
                    target: "192.0.2.1".parse().expect("ip"),
                },
                ProbeFence {
                    interface: "wan3".into(),
                    target: "2001:db8::1".parse().expect("ip"),
                },
            ]
        );
    }

    #[test]
    fn a_load_balancer_icmp_check_fences_each_backend_on_the_route_interface() {
        let policy = derive(&config(
            "loadbalancer:\n  enabled: true\n  services:\n    - id: web\n      name: web\n      listen_port: 80\n      backends:\n        - id: a\n          addr: 10.0.0.11\n          port: 8080\n        - id: b\n          addr: 2001:db8::12\n          port: 8080\n      health_check:\n        protocol: icmp\n    - id: api\n      name: api\n      listen_port: 443\n      backends:\n        - id: a\n          addr: 10.0.0.11\n          port: 8443\n      health_check:\n        protocol: ICMP\n    - id: db\n      name: db\n      listen_port: 5432\n      backends:\n        - id: c\n          addr: 10.0.0.13\n          port: 5432\n      health_check:\n        protocol: tcp\n",
        ));
        assert_eq!(
            policy.probes,
            vec![
                ProbeFence {
                    interface: String::new(),
                    target: "10.0.0.11".parse().expect("ip"),
                },
                ProbeFence {
                    interface: String::new(),
                    target: "2001:db8::12".parse().expect("ip"),
                },
            ]
        );
        assert!(policy.families().contains(&Family::Routing));
        assert!(policy.routes.is_empty(), "a backend probe adds no route");
    }

    #[test]
    fn a_disabled_load_balancer_fences_no_backend() {
        let policy = derive(&config(
            "loadbalancer:\n  enabled: false\n  services:\n    - id: web\n      name: web\n      listen_port: 80\n      backends:\n        - id: a\n          addr: 10.0.0.11\n          port: 8080\n      health_check:\n        protocol: icmp\n",
        ));
        assert!(policy.probes.is_empty());
    }

    #[test]
    fn the_announcer_fences_arp_to_its_vips() {
        let policy = derive(&config(
            "loadbalancer:\n  announce:\n    role: primary\n    interface: eth0\n    vips:\n      - name: web\n        addr: 198.51.100.10\n",
        ));
        assert_eq!(
            policy.announces,
            vec![AnnounceFence {
                interface: "eth0".into(),
                address: "198.51.100.10".parse().expect("ip"),
            }]
        );
    }

    #[test]
    fn the_file_watch_brings_the_crypto_probes_and_nothing_it_does_not_name() {
        let policy = derive(&config("file_watch:\n  enabled: true\n"));
        assert!(policy.file_watch);
        assert!(policy.uprobe);
        assert!(policy.canaries.is_empty());
        assert!(!policy.write_refusal);
        assert!(policy.routes.is_empty());
    }

    #[test]
    fn the_write_refusal_is_answered_on_its_own_switch_without_the_file_watch() {
        let policy = derive(&config(
            "file_watch:\n  write_refusal:\n    enabled: true\n    route: fanotify\n    paths: [/srv/data]\n",
        ));
        assert!(policy.write_refusal);
        assert!(!policy.file_watch);
        assert!(policy.families().contains(&Family::WriteRefusal));
    }

    #[test]
    fn the_allow_list_fences_the_resolver_to_its_address_and_reads_docker() {
        let policy = derive(&config(
            "container:\n  docker:\n    enabled: true\ndns:\n  allowlist:\n    enabled: true\n    listen: 172.17.0.1:53\n    upstream: [9.9.9.9:53]\n",
        ));
        assert_eq!(
            policy.resolver,
            vec!["172.17.0.1:53".parse().expect("addr")]
        );
        assert!(policy.runtimes.docker);
        assert!(!policy.runtimes.podman);
    }

    #[test]
    fn the_hidden_port_sweep_is_fenced_to_its_probed_ports() {
        let cfg = config("hidden_checks:\n  ports:\n    enabled: true\n");
        let policy = derive(&cfg);
        assert_eq!(
            policy.hidden_ports,
            Some(cfg.hidden_checks.ports.probed_ports())
        );
    }

    #[test]
    fn a_written_policy_is_read_back_by_the_warden() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("policy.json");
        let policy = derive(&config(
            "dlp:\n  enabled: true\nnetwork_inventory:\n  enabled: true\n",
        ));
        write(&policy, Some(&path)).expect("write");
        assert_eq!(WardenPolicy::load(&path).expect("load"), policy);
    }

    #[test]
    fn routing_policies_fence_every_rule_and_gateway_table_they_compile_into() {
        let yaml = "routing:\n  enabled: true\n  gateways:\n    - id: 1\n      name: a\n      interface: wan1\n      gateway_ip: 192.0.2.1\n      enabled: false\n  policies:\n    - id: branch\n      priority: 10\n      match:\n        source: 10.20.0.0/16\n      gateway: 1\n      enabled: false\n    - id: voice\n      priority: 20\n      match:\n        zone: lan\n        dscp: 46\n      table: 300\nzones:\n  enabled: true\n  zones:\n    - id: lan\n      interfaces: [eth2, eth3]\n";
        let policy = derive(&config(yaml));
        let fence = &policy.policy_routing;
        // A disabled policy over a disabled gateway is still fenced: either
        // may be switched on through the API.
        assert_eq!(fence.rules.len(), 3, "{fence:?}");
        assert_eq!(fence.rules[0].pref, 20_010);
        assert_eq!(fence.rules[0].from.as_deref(), Some("10.20.0.0/16"));
        assert_eq!(fence.rules[0].table, 2_001);
        assert_eq!(fence.rules[1].iif.as_deref(), Some("eth2"));
        assert_eq!(fence.rules[2].iif.as_deref(), Some("eth3"));
        assert_eq!(fence.rules[2].tos, Some(46 << 2));
        assert_eq!(fence.rules[2].table, 300);
        assert_eq!(fence.routes.len(), 1);
        assert_eq!(fence.routes[0].gateway, "192.0.2.1");
        assert_eq!(fence.routes[0].table, 2_001);
        assert!(policy.families().contains(&Family::PolicyRouting));
        let off = derive(&config(&yaml.replacen(
            "enabled: true",
            "enabled: false",
            1,
        )));
        assert!(off.policy_routing.rules.is_empty());
    }

    #[test]
    fn the_shaper_may_install_fq_only_on_its_interfaces_when_asked() {
        let asked = derive(&config("qos:\n  enabled: true\n  install_fq: true\n"));
        assert_eq!(asked.fq_interfaces, vec!["eth0".to_string()]);
        assert!(asked.families().contains(&Family::Shaping));
        let not_asked = derive(&config("qos:\n  enabled: true\n"));
        assert!(not_asked.fq_interfaces.is_empty());
        let off = derive(&config("qos:\n  enabled: false\n  install_fq: true\n"));
        assert!(off.fq_interfaces.is_empty());
    }

    #[test]
    fn kernel_syn_cookies_are_asked_for_only_by_the_syn_protection() {
        assert!(!derive(&config("")).syn_cookies);
        let on = derive(&config(
            "ratelimit:\n  enabled: true\nddos:\n  enabled: true\n  syn_protection:\n    enabled: true\n",
        ));
        assert!(on.syn_cookies);
        let guard_off = derive(&config(
            "ddos:\n  enabled: false\n  syn_protection:\n    enabled: true\n",
        ));
        assert!(!guard_off.syn_cookies);
    }

    #[test]
    fn tpm_attestation_off_leaves_the_tpm_closed() {
        let policy = derive(&config(
            "attestation:\n  tpm:\n    enabled: false\n    pcr: 14\n",
        ));
        assert_eq!(policy.tpm, None);
        assert!(!policy.families().contains(&Family::Tpm));
    }

    #[test]
    fn tpm_attestation_fences_the_warden_to_its_pcr_and_device() {
        let policy = derive(&config("attestation:\n  tpm:\n    enabled: true\n"));
        assert_eq!(
            policy.tpm,
            Some(TpmFence {
                pcr: 13,
                device: "/dev/tpmrm0".into(),
            })
        );
        assert!(policy.families().contains(&Family::Tpm));

        let policy = derive(&config(
            "attestation:\n  tpm:\n    enabled: true\n    pcr: 15\n    device: /dev/tpmrm1\n",
        ));
        assert_eq!(
            policy.tpm,
            Some(TpmFence {
                pcr: 15,
                device: "/dev/tpmrm1".into(),
            })
        );
    }
}
