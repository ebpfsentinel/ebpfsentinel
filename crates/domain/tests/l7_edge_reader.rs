//! The kernel's first-segment reader against the agent's parser.
//!
//! The reader in `ebpf-common::l7edge` sees at most the first 1024 bytes of
//! a connection's first segment; the agent parses what it captured, which
//! starts with the same bytes and may hold more. Whatever the reader calls
//! known must be what the parser reads from any such longer view, and what it
//! calls absent must be absent there too: otherwise the kernel could refuse a
//! request the agent lets through.

use domain::l7::entity::ParsedProtocol;
use domain::l7::parser::parse_payload;
use ebpf_common::l7edge::{
    EDGE_BUF, EDGE_PROTO_HTTP, EDGE_PROTO_TLS, EdgeWork, FIELD_ABSENT, FIELD_KNOWN, load, read,
};
use proptest::prelude::*;

/// Check the reader against the parser for one payload and one agent view.
fn agrees(payload: &[u8], agent_len: usize) -> Result<(), TestCaseError> {
    let window = payload.len().min(EDGE_BUF);
    let agent_len = agent_len.clamp(window, payload.len());
    let mut w = EdgeWork::new();
    load(&mut w, &payload[..window]);
    read(&mut w);
    let f = &w.fields;
    let host = &f.host[..usize::from(f.host_len)];
    let agent = parse_payload(&payload[..agent_len]);
    match f.proto {
        EDGE_PROTO_HTTP => {
            let ParsedProtocol::Http(req) = agent else {
                return Err(TestCaseError::fail(format!(
                    "reader read HTTP, agent read {agent:?}"
                )));
            };
            let method = &f.method[..usize::from(f.method_len)];
            prop_assert!(req.method.as_bytes().eq_ignore_ascii_case(method));
            let kept = &f.path[..usize::from(f.path_len)];
            let ascii = kept.iter().take_while(|b| b.is_ascii()).count();
            prop_assert!(req.path.as_bytes().starts_with(&kept[..ascii]));
            if f.host_state == FIELD_KNOWN {
                let agent_host = req.host.as_deref().map(str::to_ascii_lowercase);
                prop_assert_eq!(agent_host.as_deref().map(str::as_bytes), Some(host));
            } else if f.host_state == FIELD_ABSENT {
                prop_assert_eq!(req.host, None);
            }
        }
        EDGE_PROTO_TLS => {
            let ParsedProtocol::Tls(hello) = agent else {
                return Err(TestCaseError::fail(format!(
                    "reader read a ClientHello, agent read {agent:?}"
                )));
            };
            if f.host_state == FIELD_KNOWN {
                let sni = hello.sni.as_deref().map(str::to_ascii_lowercase);
                prop_assert_eq!(sni.as_deref().map(str::as_bytes), Some(host));
            } else if f.host_state == FIELD_ABSENT {
                prop_assert_eq!(hello.sni, None);
            }
        }
        _ => {}
    }
    Ok(())
}

fn byte_mix() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop_oneof![
            8 => prop::sample::select(b"abcXYZ019.-:/_ \t".to_vec()),
            1 => prop::sample::select(b"\r\n".to_vec()),
            1 => any::<u8>(),
        ],
        0..40,
    )
}

fn header_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"Host".to_vec()),
        Just(b"hOsT".to_vec()),
        Just(b" Host\t".to_vec()),
        Just(b"Hostname".to_vec()),
        Just(b"Accept".to_vec()),
        byte_mix(),
    ]
}

fn http_request() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::sample::select(vec![
            "GET", "get", "Post", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
            "BREW",
        ]),
        byte_mix(),
        prop::sample::select(vec![" HTTP/1.1", " HTTP/1.0", "", " x y"]),
        prop::collection::vec((header_name(), byte_mix(), any::<bool>()), 0..6),
        any::<bool>(),
        prop::collection::vec(any::<u8>(), 0..1400),
    )
        .prop_map(|(method, path, version, headers, end, body)| {
            let mut out = method.as_bytes().to_vec();
            out.push(b' ');
            out.extend_from_slice(&path);
            out.extend_from_slice(version.as_bytes());
            out.extend_from_slice(b"\r\n");
            for (name, value, colon) in headers {
                out.extend_from_slice(&name);
                if colon {
                    out.push(b':');
                }
                out.extend_from_slice(&value);
                out.extend_from_slice(b"\r\n");
            }
            if end {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(&body);
            out
        })
}

fn sni_extension(name: &[u8], lie: Option<u16>) -> (u16, Vec<u8>) {
    let mut entry = vec![0x00];
    let declared = lie.unwrap_or(name.len() as u16);
    entry.extend_from_slice(&declared.to_be_bytes());
    entry.extend_from_slice(name);
    let mut data = (entry.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&entry);
    (0, data)
}

fn extension() -> impl Strategy<Value = (u16, Vec<u8>)> {
    prop_oneof![
        3 => (prop::collection::vec(prop::sample::select(b"abcXYZ09.-".to_vec()), 0..140),
              prop::option::weighted(0.1, any::<u16>()))
            .prop_map(|(name, lie)| sni_extension(&name, lie)),
        1 => (prop::collection::vec(any::<u8>(), 0..20)).prop_map(|name| sni_extension(&name, None)),
        4 => (1u16..0x40, prop::collection::vec(any::<u8>(), 0..600)),
    ]
}

/// A `ClientHello` whose lengths are right unless `lie` says which to break.
fn client_hello() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(extension(), 0..6),
        0u8..33,
        0usize..40,
        prop::option::weighted(0.2, (0usize..5, any::<u16>())),
    )
        .prop_map(|(extensions, sid, suites, lie)| {
            let mut ext = Vec::new();
            for (kind, data) in extensions {
                ext.extend_from_slice(&kind.to_be_bytes());
                ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext.extend_from_slice(&data);
            }
            let mut hs = vec![0x03, 0x03];
            hs.extend_from_slice(&[0x5a; 32]);
            hs.push(sid);
            hs.extend(std::iter::repeat_n(0x77, usize::from(sid)));
            hs.extend_from_slice(&((suites * 2) as u16).to_be_bytes());
            hs.extend(std::iter::repeat_n(0x13, suites * 2));
            hs.extend_from_slice(&[0x01, 0x00]);
            let ext_len_at = hs.len();
            hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            hs.extend_from_slice(&ext);
            let mut out = vec![0x16, 0x03, 0x01, 0, 0, 0x01];
            out.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
            out.extend_from_slice(&hs);
            let rec = (out.len() - 5) as u16;
            out[3..5].copy_from_slice(&rec.to_be_bytes());
            if let Some((which, value)) = lie {
                let [hi, lo] = value.to_be_bytes();
                match which {
                    0 => out[3..5].copy_from_slice(&[hi, lo]),
                    1 => out[7..9].copy_from_slice(&[hi, lo]),
                    2 => out[9 + ext_len_at..11 + ext_len_at].copy_from_slice(&[hi, lo]),
                    3 => out[6] = hi,
                    _ => out[5] = hi,
                }
            }
            out
        })
}

/// Flip a few bytes so lengths and markers disagree with what follows.
fn mutated(base: impl Strategy<Value = Vec<u8>>) -> impl Strategy<Value = Vec<u8>> {
    (
        base,
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..3),
    )
        .prop_map(|(mut payload, flips)| {
            if !payload.is_empty() {
                for (at, value) in flips {
                    let i = at.index(payload.len());
                    payload[i] = value;
                }
            }
            payload
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn http_reads_agree(payload in http_request(), cut in any::<prop::sample::Index>(), view in any::<usize>()) {
        let n = cut.index(payload.len() + 1);
        agrees(&payload[..n], view)?;
    }

    #[test]
    fn http_reads_agree_on_mutated_requests(payload in mutated(http_request()), view in any::<usize>()) {
        agrees(&payload, view)?;
    }

    #[test]
    fn tls_reads_agree(payload in client_hello(), cut in any::<prop::sample::Index>(), view in any::<usize>()) {
        let n = cut.index(payload.len() + 1);
        agrees(&payload[..n], view)?;
    }

    #[test]
    fn tls_reads_agree_on_mutated_hellos(payload in mutated(client_hello()), view in any::<usize>()) {
        agrees(&payload, view)?;
    }

    #[test]
    fn arbitrary_bytes_agree(payload in prop::collection::vec(any::<u8>(), 0..1500), view in any::<usize>()) {
        agrees(&payload, view)?;
    }
}

/// The generators reach every answer the reader gives, so the properties
/// above are not satisfied by a reader that never commits.
#[test]
fn the_generators_reach_known_and_absent() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut seen = [[false; 3]; 3];
    for strategy in [http_request().boxed(), client_hello().boxed()] {
        for _ in 0..2000 {
            let payload = strategy.new_tree(&mut runner).expect("a value").current();
            let mut w = EdgeWork::new();
            load(&mut w, &payload[..payload.len().min(EDGE_BUF)]);
            read(&mut w);
            seen[usize::from(w.fields.proto)][usize::from(w.fields.host_state)] = true;
        }
    }
    for proto in [EDGE_PROTO_HTTP, EDGE_PROTO_TLS] {
        for state in [FIELD_KNOWN, FIELD_ABSENT] {
            assert!(
                seen[usize::from(proto)][usize::from(state)],
                "never reached proto {proto} state {state}"
            );
        }
    }
}

/// An extension running past the end the list declares: the agent reads its
/// data only up to that end, so a server name beyond it is no server name.
#[test]
fn an_extension_past_the_list_end_is_cut_where_the_agent_cuts_it() {
    let (_, sni) = sni_extension(b"api.example.com", None);
    for declared_short_by in [0usize, 1, 5, 10, sni.len()] {
        let mut ext = vec![0x00, 0x00];
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0x5a; 32]);
        hs.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        hs.extend_from_slice(&((ext.len() - declared_short_by) as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        hs.extend_from_slice(&[0u8; 8]);
        let mut out = vec![0x16, 0x03, 0x01, 0, 0, 0x01];
        out.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&hs);
        let rec = (out.len() - 5) as u16;
        out[3..5].copy_from_slice(&rec.to_be_bytes());
        agrees(&out, out.len()).expect("reader and agent agree");
    }
}
