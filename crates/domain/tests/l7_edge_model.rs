//! The classifier's first-segment list against the agent's rule engine.
//!
//! Rules are compiled by `domain::l7::edge::compile` and walked by the
//! user-space model of the kernel walk (`ebpf_common::l7edge::judge`, the code
//! the classifier runs); the same rules go into `L7Engine`, which judges what
//! `parse_payload` reads from the same bytes. The kernel refuses a subset of
//! what the agent refuses: a payload the list refuses that the engine does not
//! refuse fails the property.

use domain::common::entity::RuleId;
use domain::firewall::entity::{FirewallAction, IpNetwork, PortRange};
use domain::l7::domain_matcher::DomainMatcher;
use domain::l7::edge::{compile, rule_hash};
use domain::l7::engine::L7Engine;
use domain::l7::entity::{L7Matcher, L7Rule};
use domain::l7::parser::parse_payload;
use ebpf_common::event::{FLAG_IPV6, PacketEvent};
use ebpf_common::l7edge::{EDGE_VERDICT_REFUSED, EdgeFlow, EdgeWork, judge};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

const HOSTS: &[&str] = &[
    "api.example.com",
    "example.com",
    "Example.COM:8080",
    "x.example.org",
    "notexample.com.evil",
    "example.internal",
];
const PATHS: &[&str] = &[
    "/",
    "/admin",
    "/Admin/users",
    "/api/admin",
    "/a%64min",
    "/adminx",
];
const METHODS: &[&str] = &["GET", "get", "POST", "PUT", "DELETE"];

fn domain_pattern() -> impl Strategy<Value = Option<DomainMatcher>> {
    prop::option::of(prop_oneof![
        prop::sample::select(vec![
            "*.example.com",
            "example.*",
            "example",
            "example.com",
            "EXAMPLE.com",
            "evil",
            "~^api\\.",
            ":8080",
        ])
        .prop_map(|p| DomainMatcher::new(p).expect("valid pattern")),
        prop::sample::select(vec!["example.com", "api.example.com"])
            .prop_map(|p| DomainMatcher::exact(p).expect("valid name")),
    ])
}

fn network() -> impl Strategy<Value = Option<IpNetwork>> {
    prop::option::weighted(
        0.3,
        prop_oneof![
            Just(IpNetwork::V4 {
                addr: 0x0a00_0000,
                prefix_len: 8
            }),
            Just(IpNetwork::V4 {
                addr: 0xc0a8_0001,
                prefix_len: 32
            }),
            Just(IpNetwork::V6 {
                addr: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                prefix_len: 8
            }),
        ],
    )
}

fn matcher() -> impl Strategy<Value = L7Matcher> {
    prop_oneof![
        4 => (
            prop::option::of(prop::sample::select(vec!["GET", "post", "Put", ""])),
            prop::option::of(prop::sample::select(vec!["/admin", "admin", "/ADMIN", "", "/api"])),
            domain_pattern(),
            prop::option::weighted(0.05, Just("json".to_string())),
        )
            .prop_map(|(method, path, host, content_type)| L7Matcher::Http {
                method: method.map(str::to_string),
                path_pattern: path.map(str::to_string),
                host_pattern: host,
                content_type,
            }),
        2 => domain_pattern().prop_map(|sni_pattern| L7Matcher::Tls { sni_pattern }),
        1 => Just(L7Matcher::Ssh { software_pattern: None }),
    ]
}

fn rules() -> impl Strategy<Value = Vec<L7Rule>> {
    prop::collection::vec(
        (
            matcher(),
            prop::sample::select(vec![
                FirewallAction::Deny,
                FirewallAction::Reject,
                FirewallAction::Allow,
                FirewallAction::Log,
            ]),
            network(),
            network(),
            prop::option::weighted(
                0.3,
                prop::sample::select(vec![(80u16, 80u16), (443, 443), (1, 1024)]),
            ),
            prop::option::weighted(0.05, Just("servers".to_string())),
            any::<bool>(),
            1u32..20,
        ),
        0..8,
    )
    .prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(
                |(i, (matcher, action, src_ip, dst_ip, port, alias, enabled, priority))| L7Rule {
                    id: RuleId(format!("r{i}")),
                    priority,
                    action,
                    matcher,
                    src_ip,
                    dst_ip,
                    dst_port: port.map(|(start, end)| PortRange { start, end }),
                    src_ip_alias: alias,
                    dst_ip_alias: None,
                    dst_port_alias: None,
                    src_country_codes: None,
                    dst_country_codes: None,
                    enabled: enabled || i % 3 != 0,
                },
            )
            .collect()
    })
}

fn http_payload() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::sample::select(METHODS.to_vec()),
        prop::sample::select(PATHS.to_vec()),
        prop::option::of(prop::sample::select(HOSTS.to_vec())),
        prop::sample::select(vec!["Host", "host", " HOST"]),
        any::<bool>(),
    )
        .prop_map(|(method, path, host, name, accept_first)| {
            let mut out = format!("{method} {path} HTTP/1.1\r\n");
            if accept_first {
                out.push_str("Accept: */*\r\n");
            }
            if let Some(host) = host {
                out.push_str(name);
                out.push_str(": ");
                out.push_str(host);
                out.push_str("\r\n");
            }
            out.push_str("\r\n");
            out.into_bytes()
        })
}

fn client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(name) = sni {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&entry);
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&data);
    }
    let mut hs = vec![0x03, 0x03];
    hs.extend_from_slice(&[0x5a; 32]);
    hs.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    let mut out = vec![0x16, 0x03, 0x01, 0, 0, 0x01];
    out.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&hs);
    let rec = (out.len() - 5) as u16;
    out[3..5].copy_from_slice(&rec.to_be_bytes());
    out
}

fn payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => http_payload(),
        2 => prop::option::of(prop::sample::select(HOSTS.to_vec()))
            .prop_map(|sni| client_hello(sni)),
    ]
}

/// A source address, its family, and a destination port.
fn flow() -> impl Strategy<Value = ([u32; 4], bool, u16)> {
    (
        prop::sample::select(vec![
            ([0x0a00_0001u32, 0, 0, 0], false),
            ([0xc0a8_0001, 0, 0, 0], false),
            ([0xfd00_0000, 0, 0, 1], true),
            ([0x2001_0db8, 0, 0, 1], true),
        ]),
        prop::sample::select(vec![80u16, 443, 8080]),
    )
        .prop_map(|((src, v6), port)| (src, v6, port))
}

fn edge_flow((src, v6, dst_port): ([u32; 4], bool, u16)) -> EdgeFlow {
    EdgeFlow {
        src_addr: src,
        dst_addr: if v6 {
            [0xfd00_0000, 0, 0, 2]
        } else {
            [0x0a00_0002, 0, 0, 0]
        },
        dst_port,
        family: if v6 { 6 } else { 4 },
        _pad: 0,
    }
}

fn header(flow: &EdgeFlow, v6: bool) -> PacketEvent {
    PacketEvent {
        timestamp_ns: 0,
        src_addr: flow.src_addr,
        dst_addr: flow.dst_addr,
        src_port: 40_000,
        dst_port: flow.dst_port,
        protocol: 6,
        event_type: 0,
        action: 0,
        flags: if v6 { FLAG_IPV6 } else { 0 },
        rule_id: 0,
        vlan_id: 0,
        cpu_id: 0,
        socket_cookie: 0,
        cgroup_id: 0,
        cgroup1_id: 0,
        rss_hash: 0,
        rss_hash_type: 0,
        rx_hw_timestamp_ns: 0,
        pkt_len: 0,
        _pad: 0,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8192))]

    #[test]
    fn the_kernel_refuses_only_what_the_agent_refuses(
        rules in rules(),
        payload in payload(),
        spec in flow(),
    ) {
        let (flow, v6) = (edge_flow(spec), spec.1);
        let plan = compile(&rules);
        let mut work = EdgeWork::new();
        let kernel = judge(&mut work, &payload, flow, &plan.rules);
        if kernel.verdict != EDGE_VERDICT_REFUSED {
            return Ok(());
        }
        let mut engine = L7Engine::new();
        engine.reload(rules.clone()).expect("generated rules are valid");
        let parsed = parse_payload(&payload);
        let agent = engine.evaluate(&header(&flow, v6), &parsed);
        let refused = agent.is_some_and(|(_, rule)| {
            matches!(rule.action, FirewallAction::Deny | FirewallAction::Reject)
        });
        prop_assert!(
            refused,
            "kernel refused (rule hash {:#x}), agent decided {:?} on {:?}",
            kernel.rule_hash,
            agent.map(|(_, r)| (&r.id, r.action)),
            String::from_utf8_lossy(&payload)
        );
        let named = rules
            .iter()
            .any(|r| rule_hash(&r.id.0) == kernel.rule_hash && plan.before_server.contains(&r.id));
        prop_assert!(named, "the refusal names a rule the list holds");
    }
}

/// The generators reach a kernel refusal, an allow before a deny, and a stop,
/// so the property is not satisfied by a list that never refuses.
#[test]
fn the_generators_reach_refusals() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strategy = (rules(), payload(), flow());
    let (mut refused, mut cut) = (0, 0);
    for _ in 0..4000 {
        let (rules, payload, spec) = strategy.new_tree(&mut runner).expect("a value").current();
        let flow = edge_flow(spec);
        let plan = compile(&rules);
        if plan.before_server.len() < rules.iter().filter(|r| r.enabled).count() {
            cut += 1;
        }
        let mut work = EdgeWork::new();
        if judge(&mut work, &payload, flow, &plan.rules).verdict == EDGE_VERDICT_REFUSED {
            refused += 1;
        }
    }
    assert!(refused > 200, "only {refused} refusals");
    assert!(cut > 200, "only {cut} lists cut short");
}
