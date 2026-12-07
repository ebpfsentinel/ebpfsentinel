#![no_main]

// The kernel's first-segment reader, compiled for user space, on arbitrary
// bytes. Whatever it calls known must be what the agent's parser reads from
// the same payload, and what it calls absent must be absent there: otherwise
// the kernel could refuse a connection the agent lets through. A rule built
// from the input's first bytes then walks the fields, which must neither
// panic nor answer a verdict outside the list.
//
// Layout:
//   [0]    = rule kind, action and host mode
//   [1]    = method, path and host pattern lengths (low, middle, high bits)
//   rest   = the first segment, its first bytes reused as patterns

use domain::l7::entity::ParsedProtocol;
use domain::l7::parser::parse_payload;
use ebpf_common::l7edge::{
    EDGE_FIELD, EDGE_METHOD, EDGE_PROTO_HTTP, EDGE_PROTO_TLS, EDGE_VERDICT_ALLOWED,
    EDGE_VERDICT_LOGGED, EDGE_VERDICT_REFUSED, EDGE_VERDICT_UNMATCHED, EDGE_VERDICT_UNREAD,
    EdgeFlow, EdgeRule, EdgeWork, FIELD_ABSENT, FIELD_KNOWN, judge,
};
use libfuzzer_sys::fuzz_target;

fn rule(head: u8, lens: u8, payload: &[u8]) -> EdgeRule {
    let mut r = EdgeRule::any(1 + head % 3, head >> 2 & 3, 1);
    r.host_mode = (head >> 4) % 5;
    let take = |n: usize, max: usize| payload.iter().take(n.min(max)).map(u8::to_ascii_lowercase);
    for (i, b) in take(usize::from(lens & 7), EDGE_METHOD).enumerate() {
        r.method[i] = b;
        r.method_len += 1;
    }
    for (i, b) in take(usize::from(lens >> 3 & 7) * 3, EDGE_FIELD).enumerate() {
        r.path[i] = b;
        r.path_len += 1;
    }
    for (i, b) in take(usize::from(lens >> 6) * 9, EDGE_FIELD).enumerate() {
        r.host[i] = b;
        r.host_len += 1;
    }
    r
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let payload = &data[2..];
    let rules = [rule(data[0], data[1], payload)];
    let mut w = EdgeWork::new();
    let out = judge(&mut w, payload, EdgeFlow::default(), &rules);
    assert!(matches!(
        out.verdict,
        EDGE_VERDICT_REFUSED
            | EDGE_VERDICT_ALLOWED
            | EDGE_VERDICT_LOGGED
            | EDGE_VERDICT_UNMATCHED
            | EDGE_VERDICT_UNREAD
    ));

    let f = &w.fields;
    let host = &f.host[..usize::from(f.host_len)];
    let agent = parse_payload(payload);
    match f.proto {
        EDGE_PROTO_HTTP => {
            let ParsedProtocol::Http(req) = agent else {
                panic!("reader read HTTP, agent read {agent:?}");
            };
            let method = &f.method[..usize::from(f.method_len)];
            assert!(req.method.as_bytes().eq_ignore_ascii_case(method));
            if f.host_state == FIELD_KNOWN {
                let agent_host = req.host.as_deref().map(str::to_ascii_lowercase);
                assert_eq!(agent_host.as_deref().map(str::as_bytes), Some(host));
            } else if f.host_state == FIELD_ABSENT {
                assert_eq!(req.host, None);
            }
        }
        EDGE_PROTO_TLS => {
            let ParsedProtocol::Tls(hello) = agent else {
                panic!("reader read a ClientHello, agent read {agent:?}");
            };
            if f.host_state == FIELD_KNOWN {
                let sni = hello.sni.as_deref().map(str::to_ascii_lowercase);
                assert_eq!(sni.as_deref().map(str::as_bytes), Some(host));
            } else if f.host_state == FIELD_ABSENT {
                assert_eq!(hello.sni, None);
            }
        }
        _ => {}
    }
});
