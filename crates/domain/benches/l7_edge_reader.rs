//! The first-segment reader `tc-ids` runs, in user space.
//!
//! `ebpf_common::l7edge::judge` is the same code the classifier runs per
//! byte and per rule under `bpf_loop`, so its cost here is the shape of its
//! cost in the kernel without the loop's call per step. The in-kernel figure
//! is measured on the loaded program by
//! `the_first_segment_cost_in_the_kernel` in
//! `crates/adapters/tests/ebpf_prog_test_run.rs`, which needs the privilege
//! to run programs and skips without it.
//!
//! The payloads are the recorded first segments of real clients the
//! classifier's tests are written against.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

use ebpf_common::l7edge::{
    EDGE_ACTION_ALLOW, EDGE_ACTION_DENY, EDGE_MAX_RULES, EDGE_PROTO_HTTP, EDGE_PROTO_TLS, EdgeFlow,
    EdgeRule, EdgeWork, HOST_ANY, HOST_EXACT, HOST_SUFFIX, judge,
};

const CURL_GET: &[u8] =
    include_bytes!("../../adapters/tests/fixtures/l7-first-segment/curl-get.bin");
const CURL_POST: &[u8] =
    include_bytes!("../../adapters/tests/fixtures/l7-first-segment/curl-post.bin");
const OPENSSL_CLASSICAL: &[u8] =
    include_bytes!("../../adapters/tests/fixtures/l7-first-segment/openssl-classical.bin");
const OPENSSL_HYBRID: &[u8] =
    include_bytes!("../../adapters/tests/fixtures/l7-first-segment/openssl-hybrid.bin");
const CHROME: &[u8] = include_bytes!("../../adapters/tests/fixtures/l7-first-segment/chrome.bin");
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FIXTURES: [(&str, &[u8]); 6] = [
    ("curl-get", CURL_GET),
    ("curl-post", CURL_POST),
    ("openssl-classical", OPENSSL_CLASSICAL),
    ("openssl-hybrid", OPENSSL_HYBRID),
    ("chrome", CHROME),
    ("h2-preface", H2_PREFACE),
];

fn flow() -> EdgeFlow {
    EdgeFlow {
        src_addr: [0x0a00_0001, 0, 0, 0],
        dst_addr: [0x0a00_0002, 0, 0, 0],
        dst_port: 443,
        family: 4,
        _pad: 0,
    }
}

fn rule(kind: u8, action: u8, path: &str, host: (u8, &str), hash: u32) -> EdgeRule {
    let mut r = EdgeRule::any(kind, action, hash);
    r.path[..path.len()].copy_from_slice(path.as_bytes());
    r.path_len = u8::try_from(path.len()).unwrap_or(0);
    r.host_mode = host.0;
    r.host[..host.1.len()].copy_from_slice(host.1.as_bytes());
    r.host_len = u8::try_from(host.1.len()).unwrap_or(0);
    r
}

/// Three rules, as a small deployment writes them.
fn short_list() -> Vec<EdgeRule> {
    vec![
        rule(
            EDGE_PROTO_HTTP,
            EDGE_ACTION_DENY,
            "/admin",
            (HOST_ANY, ""),
            1,
        ),
        rule(
            EDGE_PROTO_TLS,
            EDGE_ACTION_DENY,
            "",
            (HOST_EXACT, "api.example.com"),
            2,
        ),
        rule(
            EDGE_PROTO_TLS,
            EDGE_ACTION_ALLOW,
            "",
            (HOST_SUFFIX, ".example.org"),
            3,
        ),
    ]
}

/// The full list, every rule walked and none matching: the worst case.
fn full_list() -> Vec<EdgeRule> {
    (0..EDGE_MAX_RULES)
        .map(|i| {
            let kind = if i % 2 == 0 {
                EDGE_PROTO_HTTP
            } else {
                EDGE_PROTO_TLS
            };
            let host = format!("host-{i:02}.example.net");
            rule(kind, EDGE_ACTION_DENY, "/never", (HOST_EXACT, &host), i)
        })
        .collect()
}

fn bench_judge(c: &mut Criterion) {
    let mut group = c.benchmark_group("l7_edge_judge");
    for (list_name, rules) in [("3_rules", short_list()), ("64_rules", full_list())] {
        for (name, payload) in FIXTURES {
            group.bench_with_input(BenchmarkId::new(list_name, name), &payload, |b, payload| {
                let mut w = EdgeWork::new();
                b.iter(|| judge(&mut w, black_box(payload), flow(), black_box(&rules)));
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_judge);
criterion_main!(benches);
