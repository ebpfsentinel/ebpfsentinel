//! Load every entry program and push a crafted packet through it.
//!
//! The verifier is what decides whether an eBPF change is shippable, and
//! nothing asks it until a program is loaded. This harness loads each built
//! object and runs its entry program with `BPF_PROG_TEST_RUN`, so a rejection
//! and a program that starts answering `XDP_ABORTED` on a well-formed packet
//! both fail `cargo test` rather than coming up as degraded mode on a host.
//!
//! It needs two things the build does not provide: the objects, built by
//! `cargo xtask ebpf-build` into `target/bpfel-unknown-none/release` or
//! wherever `EBPFSENTINEL_EBPF_DIR` points, and the privilege to load a
//! program. Without either it says what is missing and returns, because a
//! contributor running `cargo test` on a laptop is not the audience for a
//! failure about `CAP_BPF`.

use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

use adapters::ebpf::loader::EbpfLoader;
use adapters::ebpf::prog_test_run::{
    self, TC_ACT_OK, TC_ACT_SHOT, XDP_ABORTED, XDP_DROP, XDP_PASS, XDP_REDIRECT, XDP_TX,
};
use aya::maps::lpm_trie::Key;
use aya::maps::{Array, HashMap, LpmTrie, MapData, PerCpuArray};
use ebpf_common::config_flags::ConfigFlags;
use ebpf_common::ids::{L7FlowKey, L7FlowVerdict};
use ebpf_common::l7edge::{
    EDGE_ACTION_ALLOW, EDGE_ACTION_DENY, EDGE_PROTO_HTTP, EDGE_PROTO_TLS, EDGE_STAT_ALLOWED,
    EDGE_STAT_COUNT, EDGE_STAT_REFUSED, EDGE_STAT_RST_RATE_LIMITED, EDGE_STAT_UNMATCHED,
    EDGE_STAT_UNREAD, EDGE_STAT_UNREAD_BASE, EDGE_VERDICT_UNREAD, EdgeFlow, EdgeRule, EdgeWork,
    HOST_ANY, HOST_EXACT, HOST_SUFFIX, UNREAD_SEGMENTED, judge, reason_stat, verdict_stat,
};
use ebpf_common::threatintel::{
    THREATINTEL_ACTION_DROP, THREATINTEL_SLOT_A, THREATINTEL_SLOT_B, ThreatIntelKey,
    ThreatIntelKeyV6, ThreatIntelValue,
};

/// What a program is, for the purpose of reading its return value back.
#[derive(Clone, Copy)]
enum Kind {
    Xdp,
    Tc,
}

/// Object file, entry program, and what kind of action it returns.
const ENTRY_PROGRAMS: &[(&str, &str, Kind)] = &[
    ("xdp-pass", "xdp_pass", Kind::Xdp),
    ("xdp-firewall", "xdp_firewall", Kind::Xdp),
    ("xdp-ratelimit", "xdp_ratelimit", Kind::Xdp),
    ("xdp-loadbalancer", "xdp_loadbalancer", Kind::Xdp),
    ("tc-ids", "tc_ids", Kind::Tc),
    ("tc-threatintel", "tc_threatintel", Kind::Tc),
    ("tc-conntrack", "tc_conntrack", Kind::Tc),
    ("tc-scrub", "tc_scrub", Kind::Tc),
    ("tc-dns", "tc_dns", Kind::Tc),
    ("tc-qos", "tc_qos", Kind::Tc),
    ("tc-nat-ingress", "tc_nat_ingress", Kind::Tc),
    ("tc-nat-egress", "tc_nat_egress", Kind::Tc),
];

/// Where the built objects are.
fn objects_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("EBPFSENTINEL_EBPF_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/bpfel-unknown-none/release")
        .canonicalize()
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/bpfel-unknown-none/release")
        })
}

/// A TCP SYN over IPv4 over Ethernet: the packet every one of these programs
/// has an opinion about, and the shortest one that reaches their parsers.
fn tcp_syn() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(54);
    // Ethernet: destination, source, EtherType IPv4.
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    pkt.extend_from_slice(&[0x08, 0x00]);
    // IPv4: 20-byte header, 40 bytes of total length, TCP.
    pkt.extend_from_slice(&[0x45, 0x00, 0x00, 0x28]);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    pkt.extend_from_slice(&[0x40, 0x06, 0x00, 0x00]);
    pkt.extend_from_slice(&[10, 0, 0, 1]);
    pkt.extend_from_slice(&[10, 0, 0, 2]);
    // TCP: 1024 -> 80, SYN, window 8192.
    pkt.extend_from_slice(&[0x04, 0x00, 0x00, 0x50]);
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.extend_from_slice(&[0x50, 0x02, 0x20, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt
}

/// A TCP SYN over IPv6 over Ethernet, `fd00::1` to `fd00::2`.
fn tcp_syn_v6() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(74);
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    pkt.extend_from_slice(&[0x86, 0xdd]);
    // IPv6: 20 bytes of payload, TCP, hop limit 64.
    pkt.extend_from_slice(&[0x60, 0, 0, 0, 0x00, 0x14, 0x06, 0x40]);
    pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    pkt.extend_from_slice(&[0x04, 0x00, 0x00, 0x50]);
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.extend_from_slice(&[0x50, 0x02, 0x20, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt
}

/// Every action an XDP program is allowed to return.
fn is_xdp_action(retval: u32) -> bool {
    matches!(
        retval,
        XDP_ABORTED | XDP_DROP | XDP_PASS | XDP_TX | XDP_REDIRECT
    )
}

/// `TC_ACT_UNSPEC` is -1 as the kernel reads it, so the window is the defined
/// actions plus that one.
fn is_tc_action(retval: u32) -> bool {
    retval <= TC_ACT_SHOT + 6 || retval == u32::MAX
}

/// Without objects there is nothing to load, which is a skip on a developer's
/// machine and a failure in a job that named where the objects are: there the
/// absence is a broken build step, not a missing capability.
fn no_objects(dir: &std::path::Path) {
    assert!(
        std::env::var_os("EBPFSENTINEL_EBPF_DIR").is_none(),
        "EBPFSENTINEL_EBPF_DIR names {}, which holds no eBPF objects",
        dir.display()
    );
    eprintln!("skipped: no eBPF objects in {}", dir.display());
}

#[test]
fn every_entry_program_loads_and_answers_a_crafted_packet() {
    let dir = objects_dir();
    if !dir.join("xdp-pass").is_file() {
        no_objects(&dir);
        return;
    }

    let packet = tcp_syn();
    let mut ran = 0usize;

    for (object, program, kind) in ENTRY_PROGRAMS {
        let bytes = std::fs::read(dir.join(object))
            .unwrap_or_else(|e| panic!("cannot read the {object} object: {e}"));
        let pin_path = format!("/sys/fs/bpf/ebpfsentinel-test-run/{object}");

        let loaded = match EbpfLoader::load_with_pin_path(&bytes, &pin_path) {
            Ok(loaded) => loaded,
            Err(e) => {
                // The verifier speaking is the regression this harness is
                // for, and the loader puts its log in the message. Anything
                // else is the host: no privilege, no pin filesystem, a driver
                // that will not take a device-bound program. Those are said
                // out loud and skipped, because failing on them would make
                // the harness a test of the machine it runs on.
                let message = e.to_string();
                assert!(
                    !message.contains("verifier log"),
                    "the verifier rejected {object}: {message}"
                );
                if ran == 0 && is_environment(&message) {
                    eprintln!("skipped: cannot load eBPF objects here: {message}");
                    return;
                }
                eprintln!("skipped {object}: {message}");
                continue;
            }
        };

        let fd = loaded
            .program_fd(program)
            .unwrap_or_else(|| panic!("{object} loaded without its {program} entry program"));
        // SAFETY: the descriptor belongs to `loaded`, which outlives the
        // borrow; the wrapper is forgotten below so it is never closed twice.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let outcome = prog_test_run::run(borrow(&owned), &packet, 1);
        std::mem::forget(owned);

        match outcome {
            Ok(outcome) => {
                match kind {
                    Kind::Xdp => {
                        assert!(
                            is_xdp_action(outcome.retval),
                            "{program} returned {}, which is no XDP action",
                            outcome.retval
                        );
                        assert_ne!(
                            outcome.retval, XDP_ABORTED,
                            "{program} aborted on a well-formed TCP SYN"
                        );
                    }
                    Kind::Tc => {
                        assert!(
                            is_tc_action(outcome.retval),
                            "{program} returned {}, which is no TC action",
                            outcome.retval
                        );
                    }
                }
                ran += 1;
            }
            Err(e) if e.is_unavailable() => {
                eprintln!("skipped {program}: {e}");
            }
            Err(e) => panic!("{program} could not be run: {e}"),
        }

        drop(loaded);
        EbpfLoader::cleanup_pin_path(&pin_path);
    }

    if ran == 0 {
        eprintln!("skipped: the kernel ran none of the programs");
        return;
    }
    eprintln!("{ran} entry programs loaded and answered a crafted packet");
}

#[test]
fn a_tc_program_passes_an_unmatched_packet() {
    let dir = objects_dir();
    if !dir.join("tc-ids").is_file() {
        no_objects(&dir);
        return;
    }

    let bytes = std::fs::read(dir.join("tc-ids")).expect("tc-ids object");
    let pin_path = "/sys/fs/bpf/ebpfsentinel-test-run/tc-ids-unmatched";
    let Ok(loaded) = EbpfLoader::load_with_pin_path(&bytes, pin_path) else {
        eprintln!("skipped: cannot load eBPF objects here");
        return;
    };
    let fd = loaded.program_fd("tc_ids").expect("tc_ids entry program");
    // SAFETY: as above - borrowed from a descriptor the loader owns.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let outcome = prog_test_run::run(borrow(&owned), &tcp_syn(), 1);
    std::mem::forget(owned);

    match outcome {
        // A pass is handed on as `TCX_NEXT` (-1) so the programs after this
        // one on the hook still run; `TC_ACT_OK` would end the chain.
        Ok(outcome) => assert!(
            outcome.retval == TC_ACT_OK || outcome.retval == u32::MAX,
            "a SYN matching no signature must be let through, got {}",
            outcome.retval
        ),
        Err(e) if e.is_unavailable() => eprintln!("skipped: {e}"),
        Err(e) => panic!("tc_ids could not be run: {e}"),
    }

    drop(loaded);
    EbpfLoader::cleanup_pin_path(pin_path);
}

/// Borrow a descriptor without taking it over.
fn borrow(fd: &OwnedFd) -> BorrowedFd<'_> {
    fd.as_fd()
}

/// Tell a host that cannot load eBPF at all from an object that broke.
///
/// The loader reports the kernel's errno in its message, so the three that
/// mean "not here" - no privilege, no access to the pin filesystem, no pin
/// filesystem at all - are read back out of it. Anything else is the object.
fn is_environment(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("operation not permitted") {
        return true;
    }
    let Some(tail) = lower.split("errno").nth(1) else {
        return false;
    };
    let digits: String = tail
        .trim_start_matches([' ', ':'])
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    matches!(digits.parse::<i32>(), Ok(1 | 2 | 13))
}

#[test]
fn a_refusal_by_the_host_is_told_apart_from_a_broken_object() {
    assert!(is_environment(
        "pin map at `/sys/fs/bpf/x` failed (errno 13)"
    ));
    assert!(is_environment("load failed: Operation not permitted"));
    assert!(!is_environment(
        "program xdp_firewall rejected by the verifier (errno 22)"
    ));
    assert!(!is_environment("object parse failed"));
}

/// Which address family a threat intelligence indicator is written for.
#[derive(Clone, Copy, Debug)]
enum Family {
    V4,
    V6,
}

/// How the source of the test SYN is listed.
#[derive(Debug, Clone, Copy)]
enum Listing {
    /// `10.0.0.1` or `fd00::1` in the address table.
    Address,
    /// `10.0.0.0/8` or `fd00::/8` in the range trie.
    Range,
}

/// Load `tc-threatintel`, switch it on, list the SYN's source as a blocking
/// indicator in `slot` (`'A'` or `'B'`) the way `listing` says, point the
/// selector at `reads`, and hand back the loaded object with the SYN from that
/// address. `None` means the host cannot load it.
fn threatintel_listing(
    family: Family,
    listing: Listing,
    slot: char,
    reads: u32,
) -> Option<(EbpfLoader, Vec<u8>)> {
    let dir = objects_dir();
    let bytes = std::fs::read(dir.join("tc-threatintel")).ok()?;
    let Ok(mut loaded) = EbpfLoader::load_unpinned(&bytes) else {
        eprintln!("skipped: cannot load eBPF objects here");
        return None;
    };
    let maps = loaded.ebpf_mut();

    let mut flags: Array<MapData, ConfigFlags> =
        Array::try_from(maps.take_map("CONFIG_FLAGS").expect("CONFIG_FLAGS map"))
            .expect("CONFIG_FLAGS typed");
    let on = ConfigFlags {
        firewall_enabled: 0,
        ids_enabled: 0,
        ips_enabled: 0,
        dlp_enabled: 0,
        ratelimit_enabled: 0,
        threatintel_enabled: 1,
        conntrack_enabled: 0,
        nat_enabled: 0,
    };
    flags.set(0, &on, 0).expect("switch threat intelligence on");

    let mut selector: Array<MapData, u32> = Array::try_from(
        maps.take_map("THREATINTEL_SLOT")
            .expect("THREATINTEL_SLOT map"),
    )
    .expect("selector typed");
    selector.set(0, &reads, 0).expect("selector write");

    let block = ThreatIntelValue {
        action: THREATINTEL_ACTION_DROP,
        feed_id: 0,
        confidence: 100,
        threat_type: 0,
    };
    let packet = match (family, listing) {
        (Family::V4, Listing::Address) => {
            let key = ThreatIntelKey {
                ip: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            };
            let name = format!("THREATINTEL_IOCS_{slot}");
            let mut iocs: HashMap<MapData, ThreatIntelKey, ThreatIntelValue> =
                HashMap::try_from(maps.take_map(&name).expect("address table"))
                    .expect("address table typed");
            iocs.insert(&key, &block, 0).expect("address insert");
            tcp_syn()
        }
        (Family::V4, Listing::Range) => {
            let name = format!("THREATINTEL_NETS_{slot}");
            let mut nets: LpmTrie<MapData, [u8; 4], ThreatIntelValue> =
                LpmTrie::try_from(maps.take_map(&name).expect("range trie"))
                    .expect("range trie typed");
            nets.insert(&Key::new(8, [10, 0, 0, 0]), &block, 0)
                .expect("range insert");
            tcp_syn()
        }
        (Family::V6, Listing::Address) => {
            let key = ThreatIntelKeyV6 {
                ip: [0xfd00_0000, 0, 0, 1],
            };
            let name = format!("THREATINTEL_IOCS_V6_{slot}");
            let mut iocs: HashMap<MapData, ThreatIntelKeyV6, ThreatIntelValue> =
                HashMap::try_from(maps.take_map(&name).expect("address table"))
                    .expect("address table typed");
            iocs.insert(&key, &block, 0).expect("address insert");
            tcp_syn_v6()
        }
        (Family::V6, Listing::Range) => {
            let name = format!("THREATINTEL_NETS_V6_{slot}");
            let mut nets: LpmTrie<MapData, [u8; 16], ThreatIntelValue> =
                LpmTrie::try_from(maps.take_map(&name).expect("range trie"))
                    .expect("range trie typed");
            let mut net = [0u8; 16];
            net[0] = 0xfd;
            nets.insert(&Key::new(8, net), &block, 0)
                .expect("range insert");
            tcp_syn_v6()
        }
    };

    Some((loaded, packet))
}

/// Run the listing's SYN through `tc_threatintel` and compare the verdict.
fn assert_threatintel(family: Family, listing: Listing, slot: char, reads: u32, want: u32) {
    let Some((loaded, packet)) = threatintel_listing(family, listing, slot, reads) else {
        return;
    };
    let fd = loaded
        .program_fd_owned("tc_threatintel")
        .expect("tc_threatintel entry program");
    match prog_test_run::run(borrow(&fd), &packet, 1) {
        // The program hands a pass on as `TCX_NEXT` (-1, read back as
        // `u32::MAX`) so the programs after it on the hook still run.
        Ok(outcome) => assert!(
            outcome.retval == want || (want == TC_ACT_OK && outcome.retval == u32::MAX),
            "{family:?} {listing:?} in slot {slot}, selector {reads}: want {want}, got {}",
            outcome.retval
        ),
        Err(e) => {
            assert!(e.is_unavailable(), "tc_threatintel could not be run: {e}");
            eprintln!("skipped: {e}");
        }
    }
}

#[test]
fn a_listed_source_is_dropped_by_threat_intelligence() {
    for family in [Family::V4, Family::V6] {
        assert_threatintel(
            family,
            Listing::Address,
            'A',
            THREATINTEL_SLOT_A,
            TC_ACT_SHOT,
        );
    }
}

/// A feed's CIDR range is matched by longest prefix: an address inside it is
/// dropped though it is listed nowhere on its own.
#[test]
fn a_source_inside_a_listed_range_is_dropped() {
    for family in [Family::V4, Family::V6] {
        assert_threatintel(family, Listing::Range, 'A', THREATINTEL_SLOT_A, TC_ACT_SHOT);
    }
}

/// The datapath reads only the slot the selector names: a set written into
/// the idle slot does nothing until the flip, and everything after it.
#[test]
fn only_the_slot_the_selector_names_is_read() {
    for family in [Family::V4, Family::V6] {
        for listing in [Listing::Address, Listing::Range] {
            assert_threatintel(family, listing, 'B', THREATINTEL_SLOT_A, TC_ACT_OK);
            assert_threatintel(family, listing, 'B', THREATINTEL_SLOT_B, TC_ACT_SHOT);
        }
    }
}

/// Fold a ones' complement sum to the 16 bits a checksum field holds.
fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Ones' complement sum of `bytes` read as big-endian words, odd tail padded.
fn sum_words(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum()
}

/// True when the IPv4 header at `l3` verifies.
fn ipv4_header_verifies(pkt: &[u8], l3: usize) -> bool {
    let ihl = usize::from(pkt[l3] & 0x0f) * 4;
    fold(sum_words(&pkt[l3..l3 + ihl])) == 0xffff
}

/// True when the TCP segment of an IPv4 packet verifies against its
/// pseudo-header.
fn ipv4_tcp_verifies(pkt: &[u8], l3: usize) -> bool {
    let ihl = usize::from(pkt[l3] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([pkt[l3 + 2], pkt[l3 + 3]]));
    let segment = &pkt[l3 + ihl..l3 + total];
    let pseudo =
        sum_words(&pkt[l3 + 12..l3 + 20]) + 6 + u32::try_from(segment.len()).unwrap_or(u32::MAX);
    fold(pseudo + sum_words(segment)) == 0xffff
}

/// An IPv4 TCP segment over Ethernet with `tos`, the TCP byte 12 low nibble
/// (reserved bits and NS), the TCP flags byte and `options` (a multiple of
/// four bytes), both checksums correct.
fn tcp_v4_with(tos: u8, reserved: u8, flags: u8, options: &[u8]) -> Vec<u8> {
    let tcp_len = 20 + options.len();
    let total = u16::try_from(20 + tcp_len).unwrap_or(u16::MAX);
    let doff = u8::try_from(tcp_len / 4).unwrap_or(0);
    let mut pkt = Vec::with_capacity(14 + usize::from(total));
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    pkt.extend_from_slice(&[0x08, 0x00]);
    pkt.extend_from_slice(&[0x45, tos]);
    pkt.extend_from_slice(&total.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    pkt.extend_from_slice(&[0x40, 0x06, 0x00, 0x00]);
    pkt.extend_from_slice(&[10, 0, 0, 1]);
    pkt.extend_from_slice(&[10, 0, 0, 2]);
    pkt.extend_from_slice(&[0x04, 0x00, 0x00, 0x50]);
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.extend_from_slice(&[(doff << 4) | (reserved & 0x0f), flags, 0x20, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(options);
    let ip_csum = !fold(sum_words(&pkt[14..34]));
    pkt[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let pseudo = sum_words(&pkt[26..34]) + 6 + u32::try_from(tcp_len).unwrap_or(u32::MAX);
    let tcp_csum = !fold(pseudo + sum_words(&pkt[34..]));
    pkt[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

/// NOP, NOP, then a timestamp option (kind 8, length 10) with both words set.
const TS_OPTIONS: [u8; 12] = [1, 1, 8, 10, 0, 0, 0x12, 0x34, 0, 0, 0x56, 0x78];

/// Load `tc-scrub`, write `flags` into its configuration, run `packet`
/// through it once and hand back the verdict and the packet as it left.
/// `None` means the objects are absent or the host cannot run them.
fn scrub_run(flags: ebpf_common::scrub::ScrubFlags, packet: &[u8]) -> Option<(u32, Vec<u8>)> {
    let dir = objects_dir();
    if !dir.join("tc-scrub").is_file() {
        no_objects(&dir);
        return None;
    }
    let bytes = std::fs::read(dir.join("tc-scrub")).expect("tc-scrub object");
    let Ok(mut loaded) = EbpfLoader::load_unpinned(&bytes) else {
        eprintln!("skipped: cannot load eBPF objects here");
        return None;
    };
    let mut config: Array<MapData, ebpf_common::scrub::ScrubFlags> = Array::try_from(
        loaded
            .ebpf_mut()
            .take_map("SCRUB_CONFIG")
            .expect("SCRUB_CONFIG map"),
    )
    .expect("SCRUB_CONFIG typed");
    config.set(0, &flags, 0).expect("scrub configuration write");
    let fd = loaded
        .program_fd_owned("tc_scrub")
        .expect("tc_scrub entry program");
    match prog_test_run::run(borrow(&fd), packet, 1) {
        Ok(outcome) => Some((outcome.retval, outcome.data_out)),
        Err(e) => {
            assert!(e.is_unavailable(), "tc_scrub could not be run: {e}");
            eprintln!("skipped: {e}");
            None
        }
    }
}

/// Scrubbing switched on with nothing else asked of it.
fn scrub_on() -> ebpf_common::scrub::ScrubFlags {
    ebpf_common::scrub::ScrubFlags {
        enabled: 1,
        ..ebpf_common::scrub::ScrubFlags::defaults()
    }
}

/// On the handshake, SYN and SYN+ACK alike, the timestamp option is
/// overwritten with NOPs, the options around it are left alone, and the TCP
/// checksum still verifies.
#[test]
fn scrub_strips_the_tcp_timestamp_and_keeps_the_checksum_true() {
    let flags = ebpf_common::scrub::ScrubFlags {
        strip_tcp_timestamps: 1,
        ..scrub_on()
    };
    for (handshake, name) in [(0x02, "SYN"), (0x12, "SYN+ACK")] {
        let packet = tcp_v4_with(0, 0, handshake, &TS_OPTIONS);
        let Some((retval, out)) = scrub_run(flags, &packet) else {
            return;
        };
        // A pass is handed on as `TCX_NEXT` (-1) so the chain keeps running.
        assert_eq!(retval, u32::MAX, "a scrubbed {name} is let through");
        assert_eq!(&out[54..56], &[1, 1], "the leading NOPs are untouched");
        assert_eq!(&out[56..66], &[1; 10], "the {name} timestamp became NOPs");
        assert!(ipv4_tcp_verifies(&out, 14), "TCP checksum after the strip");

        // Off, the same segment leaves exactly as it came.
        let Some((_, untouched)) = scrub_run(scrub_on(), &packet) else {
            return;
        };
        assert_eq!(untouched, packet, "no timestamp strip unless configured");
    }
}

/// Past the handshake the timestamp option stays: a connection that
/// negotiated it, one already open when the scrubber started, has its
/// segments without one dropped by the receiver (RFC 7323).
#[test]
fn scrub_leaves_the_tcp_timestamp_on_a_segment_past_the_handshake() {
    let flags = ebpf_common::scrub::ScrubFlags {
        strip_tcp_timestamps: 1,
        ..scrub_on()
    };
    for (established, name) in [(0x10, "ACK"), (0x18, "PSH+ACK"), (0x11, "FIN+ACK")] {
        let packet = tcp_v4_with(0, 0, established, &TS_OPTIONS);
        let Some((retval, out)) = scrub_run(flags, &packet) else {
            return;
        };
        assert_eq!(retval, u32::MAX, "an {name} segment is let through");
        assert_eq!(out, packet, "an {name} segment keeps its timestamp");
    }
}

/// A hop limit below the floor is raised to it; one above it is not lowered.
#[test]
fn scrub_raises_an_ipv6_hop_limit_below_the_floor() {
    let flags = ebpf_common::scrub::ScrubFlags {
        min_hop_limit: 64,
        ..scrub_on()
    };
    let mut low = tcp_syn_v6();
    low[21] = 2;
    let Some((retval, out)) = scrub_run(flags, &low) else {
        return;
    };
    assert_eq!(retval, u32::MAX, "a scrubbed packet is let through");
    assert_eq!(out[21], 64, "hop limit 2 raised to the floor of 64");

    let mut high = tcp_syn_v6();
    high[21] = 200;
    let Some((_, out)) = scrub_run(flags, &high) else {
        return;
    };
    assert_eq!(out[21], 200, "a hop limit above the floor is kept");
}

/// The two ECN bits are cleared from the IPv4 TOS byte, the DSCP bits kept,
/// and the header checksum still verifies.
#[test]
fn scrub_strips_ecn_and_keeps_dscp() {
    let packet = tcp_v4_with(0xbb, 0, 0x10, &[]);
    let flags = ebpf_common::scrub::ScrubFlags {
        strip_ecn: 1,
        ..scrub_on()
    };
    let Some((_, out)) = scrub_run(flags, &packet) else {
        return;
    };
    assert_eq!(out[15], 0xb8, "ECN bits cleared, DSCP 46 kept");
    assert!(
        ipv4_header_verifies(&out, 14),
        "IPv4 checksum after ECN strip"
    );
}

/// The whole TOS byte is set to the configured value, checksum kept true.
#[test]
fn scrub_normalises_the_tos_byte_to_the_configured_value() {
    let packet = tcp_v4_with(0xb8, 0, 0x10, &[]);
    let flags = ebpf_common::scrub::ScrubFlags {
        normalize_tos: 1,
        tos_value: 0x20,
        ..scrub_on()
    };
    let Some((_, out)) = scrub_run(flags, &packet) else {
        return;
    };
    assert_eq!(out[15], 0x20, "TOS 0xb8 normalised to 0x20");
    assert!(
        ipv4_header_verifies(&out, 14),
        "IPv4 checksum after TOS rewrite"
    );
}

/// Reserved bits and NS are cleared on every segment; CWR and ECE stay on
/// every segment, the SYN that negotiates ECN and the segments that echo it.
#[test]
fn scrub_clears_reserved_tcp_bits_and_keeps_the_ecn_flags_on_every_segment() {
    let flags = ebpf_common::scrub::ScrubFlags {
        scrub_tcp_flags: 1,
        ..scrub_on()
    };

    // ACK with CWR and ECE set, reserved bits and NS set.
    let ack = tcp_v4_with(0, 0x0f, 0xd0, &[]);
    let Some((_, out)) = scrub_run(flags, &ack) else {
        return;
    };
    assert_eq!(
        out[46], 0x50,
        "reserved bits and NS cleared, data offset kept"
    );
    assert_eq!(out[47], 0xd0, "CWR and ECE kept on a non-SYN segment");
    assert!(ipv4_tcp_verifies(&out, 14), "TCP checksum after flag scrub");

    // SYN with CWR and ECE set: ECN negotiation survives.
    let syn = tcp_v4_with(0, 0x01, 0xc2, &[]);
    let Some((_, out)) = scrub_run(flags, &syn) else {
        return;
    };
    assert_eq!(out[46], 0x50, "NS cleared on a SYN too");
    assert_eq!(out[47], 0xc2, "CWR and ECE kept on a SYN");
    assert!(
        ipv4_tcp_verifies(&out, 14),
        "TCP checksum after SYN flag scrub"
    );

    // An ACK echoing a congestion mark with nothing reserved set is left
    // exactly as it came.
    let echo = tcp_v4_with(0, 0, 0x50, &[]);
    let Some((_, out)) = scrub_run(flags, &echo) else {
        return;
    };
    assert_eq!(
        out, echo,
        "an ECE echo with clean reserved bits is untouched"
    );
}

/// What real clients send first on a new connection, recorded by
/// `fixtures/l7-first-segment/make-fixtures.sh`.
fn first_segment(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/l7-first-segment")
        .join(name);
    std::fs::read(&path).expect("a recorded first segment under tests/fixtures/l7-first-segment")
}

/// A TCP segment from `10.0.0.1:40000` (or `fd00::1`) to the service port,
/// carrying `payload`, over Ethernet. Checksums are left at zero: the
/// classifier never verifies them.
fn tcp_segment(v6: bool, dst_port: u16, flags: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(74 + payload.len());
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    let tcp_len = 20 + payload.len();
    if v6 {
        pkt.extend_from_slice(&[0x86, 0xdd]);
        pkt.extend_from_slice(&[0x60, 0, 0, 0]);
        pkt.extend_from_slice(&u16::try_from(tcp_len).expect("fits").to_be_bytes());
        pkt.extend_from_slice(&[0x06, 0x40]);
        pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    } else {
        pkt.extend_from_slice(&[0x08, 0x00]);
        pkt.extend_from_slice(&[0x45, 0x00]);
        pkt.extend_from_slice(&u16::try_from(20 + tcp_len).expect("fits").to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
        pkt.extend_from_slice(&[0x40, 0x06, 0x00, 0x00]);
        pkt.extend_from_slice(&[10, 0, 0, 1]);
        pkt.extend_from_slice(&[10, 0, 0, 2]);
    }
    pkt.extend_from_slice(&40000u16.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.extend_from_slice(&[0x50, flags, 0x20, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(payload);
    pkt
}

const TCP_SYN: u8 = 0x02;
const TCP_PSH_ACK: u8 = 0x18;
const TCP_ACK: u8 = 0x10;

/// `tc-ids` loaded with ports 80 and 443 as L7 services and `rules` in the
/// first-segment list.
fn edge_loaded(rules: &[EdgeRule]) -> Option<EbpfLoader> {
    let dir = objects_dir();
    let Ok(bytes) = std::fs::read(dir.join("tc-ids")) else {
        no_objects(&dir);
        return None;
    };
    let Ok(mut loaded) = EbpfLoader::load_unpinned(&bytes) else {
        eprintln!("skipped: cannot load eBPF objects here");
        return None;
    };
    let maps = loaded.ebpf_mut();
    let mut ports: HashMap<MapData, u16, u8> =
        HashMap::try_from(maps.take_map("L7_PORTS").expect("L7_PORTS map")).expect("typed");
    for port in [80u16, 443] {
        ports.insert(&port, &1, 0).expect("port insert");
    }
    let mut list: Array<MapData, EdgeRule> =
        Array::try_from(maps.take_map("L7_EDGE_RULES").expect("L7_EDGE_RULES map")).expect("typed");
    for (i, rule) in rules.iter().enumerate() {
        list.set(u32::try_from(i).expect("fits"), rule, 0)
            .expect("rule write");
    }
    let mut count: Array<MapData, u32> =
        Array::try_from(maps.take_map("L7_EDGE_COUNT").expect("L7_EDGE_COUNT map")).expect("typed");
    count
        .set(0, &u32::try_from(rules.len()).expect("fits"), 0)
        .expect("count write");
    Some(loaded)
}

/// Run `packets` through `tc_ids` in order and read back the reader's
/// counters, summed over CPUs. `None` when the host cannot run it.
fn edge_counts(loaded: &mut EbpfLoader, packets: &[Vec<u8>]) -> Option<Vec<u64>> {
    let fd = loaded
        .program_fd_owned("tc_ids")
        .expect("tc_ids entry program");
    for packet in packets {
        match prog_test_run::run(borrow(&fd), packet, 1) {
            // A refused request goes on as the server's RST; whatever
            // follows on its connection is shot.
            Ok(outcome) => assert!(
                [TC_ACT_OK, TC_ACT_SHOT, u32::MAX].contains(&outcome.retval),
                "tc_ids returned {}",
                outcome.retval
            ),
            Err(e) => {
                assert!(e.is_unavailable(), "tc_ids could not be run: {e}");
                eprintln!("skipped: {e}");
                return None;
            }
        }
    }
    let stats: PerCpuArray<&MapData, u64> = PerCpuArray::try_from(
        loaded
            .ebpf_mut()
            .map("L7_EDGE_STATS")
            .expect("L7_EDGE_STATS"),
    )
    .expect("typed");
    Some(
        (0..EDGE_STAT_COUNT)
            .map(|slot| stats.get(&slot, 0).expect("stat read").iter().sum())
            .collect(),
    )
}

/// The slot the user-space model counts for `payload` under `rules`.
fn model_slots(payload: &[u8], v6: bool, rules: &[EdgeRule]) -> Vec<u32> {
    let flow = if v6 {
        EdgeFlow {
            src_addr: [0xfd00_0000, 0, 0, 1],
            dst_addr: [0xfd00_0000, 0, 0, 2],
            dst_port: 443,
            family: 6,
            _pad: 0,
        }
    } else {
        EdgeFlow {
            src_addr: [0x0a00_0001, 0, 0, 0],
            dst_addr: [0x0a00_0002, 0, 0, 0],
            dst_port: 443,
            family: 4,
            _pad: 0,
        }
    };
    let mut w = EdgeWork::new();
    let out = judge(&mut w, payload, flow, rules);
    let mut slots: Vec<u32> = verdict_stat(out.verdict).into_iter().collect();
    if out.verdict == EDGE_VERDICT_UNREAD {
        slots.extend(reason_stat(out.reason));
    }
    slots
}

/// A rule of `kind` with `action` and the given patterns, lowercased as the
/// agent compiles them.
fn edge_rule(kind: u8, action: u8, method: &str, path: &str, host: (u8, &str)) -> EdgeRule {
    let mut rule = EdgeRule::any(kind, action, 0x0e0e_0001);
    rule.method[..method.len()].copy_from_slice(method.to_ascii_lowercase().as_bytes());
    rule.method_len = u8::try_from(method.len()).expect("fits");
    rule.path[..path.len()].copy_from_slice(path.to_ascii_lowercase().as_bytes());
    rule.path_len = u8::try_from(path.len()).expect("fits");
    rule.host_mode = host.0;
    rule.host[..host.1.len()].copy_from_slice(host.1.as_bytes());
    rule.host_len = u8::try_from(host.1.len()).expect("fits");
    rule
}

/// The handshake's SYN, then the first data segment, as the client sends
/// them.
fn opening(v6: bool, port: u16, payload: &[u8]) -> Vec<Vec<u8>> {
    vec![
        tcp_segment(v6, port, TCP_SYN, 1000, &[]),
        tcp_segment(v6, port, TCP_PSH_ACK, 1001, payload),
    ]
}

/// Every recorded client, through the kernel and through the user-space
/// reader the agent's parser is checked against: the same counter moves.
#[test]
fn the_kernel_reader_counts_what_the_model_decides_on_real_clients() {
    let rules = [
        edge_rule(
            EDGE_PROTO_HTTP,
            EDGE_ACTION_DENY,
            "",
            "/admin",
            (HOST_ANY, ""),
        ),
        edge_rule(
            EDGE_PROTO_TLS,
            EDGE_ACTION_DENY,
            "",
            "",
            (HOST_EXACT, "api.example.com"),
        ),
        edge_rule(
            EDGE_PROTO_TLS,
            EDGE_ACTION_ALLOW,
            "",
            "",
            (HOST_SUFFIX, ".example.org"),
        ),
    ];
    let fixtures = [
        ("curl-get.bin", 80),
        ("curl-post.bin", 80),
        ("openssl-classical.bin", 443),
        ("openssl-hybrid.bin", 443),
        ("chrome.bin", 443),
    ];
    for v6 in [false, true] {
        for (name, port) in fixtures {
            let payload = first_segment(name);
            let Some(mut loaded) = edge_loaded(&rules) else {
                return;
            };
            let Some(counts) = edge_counts(&mut loaded, &opening(v6, port, &payload)) else {
                return;
            };
            let mut want = vec![0u64; usize::try_from(EDGE_STAT_COUNT).expect("fits")];
            for slot in model_slots(&payload, v6, &rules) {
                want[usize::try_from(slot).expect("fits")] += 1;
            }
            assert_eq!(
                counts, want,
                "{name}, v6 {v6}: kernel counters against the model"
            );
        }
    }
}

/// The verdicts the fixtures were recorded to show, named.
#[test]
fn a_denied_path_and_a_denied_server_name_are_refused_and_an_allowed_one_is_not() {
    let path_deny = [edge_rule(
        EDGE_PROTO_HTTP,
        EDGE_ACTION_DENY,
        "GET",
        "/ADMIN",
        (HOST_EXACT, "app.example.com"),
    )];
    let sni_deny = [edge_rule(
        EDGE_PROTO_TLS,
        EDGE_ACTION_DENY,
        "",
        "",
        (HOST_EXACT, "api.example.com"),
    )];
    let sni_allow = [edge_rule(
        EDGE_PROTO_TLS,
        EDGE_ACTION_ALLOW,
        "",
        "",
        (HOST_SUFFIX, ".example.com"),
    )];
    let cases: [(&str, u16, &[EdgeRule], u32); 5] = [
        ("curl-get.bin", 80, &path_deny, EDGE_STAT_REFUSED),
        ("openssl-hybrid.bin", 443, &sni_allow, EDGE_STAT_ALLOWED),
        ("curl-post.bin", 80, &path_deny, EDGE_STAT_UNMATCHED),
        ("openssl-classical.bin", 443, &sni_deny, EDGE_STAT_REFUSED),
        ("curl-get.bin", 80, &sni_deny, EDGE_STAT_UNMATCHED),
    ];
    for (name, port, rules, slot) in cases {
        let Some(mut loaded) = edge_loaded(rules) else {
            return;
        };
        let Some(counts) = edge_counts(&mut loaded, &opening(false, port, &first_segment(name)))
        else {
            return;
        };
        assert_eq!(
            counts[usize::try_from(slot).expect("fits")],
            1,
            "{name}: counters {counts:?}"
        );
    }
}

/// Only the segment the handshake announced is judged: a later segment, a
/// segment whose handshake was not seen, and a port that is no L7 service
/// move no counter.
#[test]
fn only_the_first_data_segment_of_a_seen_handshake_is_judged() {
    let rules = [edge_rule(
        EDGE_PROTO_HTTP,
        EDGE_ACTION_DENY,
        "",
        "/admin",
        (HOST_ANY, ""),
    )];
    let request = first_segment("curl-get.bin");
    let runs: [(&str, Vec<Vec<u8>>, u64); 4] = [
        ("first segment", opening(false, 80, &request), 1),
        (
            "same request again",
            {
                let mut p = opening(false, 80, &request);
                p.push(tcp_segment(false, 80, TCP_PSH_ACK, 1001, &request));
                p
            },
            1,
        ),
        (
            "no handshake seen",
            vec![tcp_segment(false, 80, TCP_PSH_ACK, 1001, &request)],
            0,
        ),
        (
            "not at the announced sequence",
            vec![
                tcp_segment(false, 80, TCP_SYN, 1000, &[]),
                tcp_segment(false, 80, TCP_ACK, 1001, &[]),
                tcp_segment(false, 80, TCP_PSH_ACK, 1100, &request),
            ],
            0,
        ),
    ];
    for (what, packets, refused) in runs {
        let Some(mut loaded) = edge_loaded(&rules) else {
            return;
        };
        let Some(counts) = edge_counts(&mut loaded, &packets) else {
            return;
        };
        assert_eq!(counts[0], refused, "{what}: counters {counts:?}");
    }
    let Some(mut loaded) = edge_loaded(&rules) else {
        return;
    };
    let Some(counts) = edge_counts(&mut loaded, &opening(false, 8080, &request)) else {
        return;
    };
    assert!(
        counts.iter().all(|c| *c == 0),
        "a port that is no service: {counts:?}"
    );
}

/// A request line cut by the end of the segment is passed and counted unread.
#[test]
fn a_cut_request_line_is_counted_unread_and_passes() {
    let rules = [edge_rule(
        EDGE_PROTO_HTTP,
        EDGE_ACTION_DENY,
        "",
        "/admin",
        (HOST_ANY, ""),
    )];
    let Some(mut loaded) = edge_loaded(&rules) else {
        return;
    };
    let Some(counts) = edge_counts(&mut loaded, &opening(false, 80, b"GET /adm")) else {
        return;
    };
    assert_eq!(
        counts[usize::try_from(EDGE_STAT_UNREAD).expect("fits")],
        1,
        "{counts:?}"
    );
    assert_eq!(
        counts[usize::try_from(EDGE_STAT_UNREAD_BASE + u32::from(UNREAD_SEGMENTED)).expect("fits")],
        1,
        "{counts:?}"
    );
}

/// What came back from refusing a request: the segment as the program let
/// it go, and the frames the loopback device saw meanwhile.
struct Refusal {
    retval: u32,
    to_server: Vec<u8>,
    seen_on_lo: Vec<Vec<u8>>,
}

/// A packet socket on the loopback device, where a test run's clone lands.
/// `None` without the privilege to open one.
fn loopback_tap() -> Option<OwnedFd> {
    let all = i32::from(u16::try_from(libc::ETH_P_ALL).expect("fits").to_be());
    // SAFETY: plain socket creation; the descriptor is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            all,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: a descriptor just returned by `socket` and owned by nobody else.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `sockaddr_ll` is plain data; zero is a valid value for it.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = u16::try_from(libc::AF_PACKET).expect("fits");
    addr.sll_protocol = u16::try_from(all).expect("fits");
    addr.sll_ifindex = 1;
    // SAFETY: `addr` is a valid `sockaddr_ll` of the length given.
    let bound = unsafe {
        libc::bind(
            fd,
            std::ptr::from_ref(&addr).cast(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_ll>()).expect("fits"),
        )
    };
    (bound == 0).then_some(owned)
}

/// Every frame waiting on the tap.
fn drain(tap: &OwnedFd) -> Vec<Vec<u8>> {
    use std::os::fd::AsRawFd;
    let mut frames = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::recv(tap.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let Ok(n) = usize::try_from(n) else {
            return frames;
        };
        frames.push(buf[..n].to_vec());
    }
}

/// Run the handshake and `payload` through `tc_ids` under `rules`, with
/// `bucket` written for the client's source first when given.
fn refuse(
    v6: bool,
    payload: &[u8],
    rules: &[EdgeRule],
    bucket: Option<[u64; 2]>,
) -> Option<(EbpfLoader, Refusal)> {
    let mut loaded = edge_loaded(rules)?;
    if let Some(bucket) = bucket {
        let mut buckets: HashMap<&mut MapData, u32, [u64; 2]> = HashMap::try_from(
            loaded
                .ebpf_mut()
                .map_mut("REJECT_RATELIMIT")
                .expect("REJECT_RATELIMIT"),
        )
        .expect("typed");
        let key: u32 = if v6 { 0xfd00_0000 ^ 1 } else { 0x0a00_0001 };
        buckets.insert(&key, &bucket, 0).expect("bucket write");
    }
    let Some(tap) = loopback_tap() else {
        eprintln!("skipped: no packet socket here");
        return None;
    };
    let fd = loaded
        .program_fd_owned("tc_ids")
        .expect("tc_ids entry program");
    let packets = opening(v6, 80, payload);
    let mut last = None;
    for packet in &packets {
        match prog_test_run::run(borrow(&fd), packet, 1) {
            Ok(outcome) => last = Some(outcome),
            Err(e) => {
                assert!(e.is_unavailable(), "tc_ids could not be run: {e}");
                eprintln!("skipped: {e}");
                return None;
            }
        }
    }
    let last = last.expect("two segments ran");
    let refusal = Refusal {
        retval: last.retval,
        to_server: last.data_out,
        seen_on_lo: drain(&tap),
    };
    Some((loaded, refusal))
}

/// One's complement sum of `bytes` as 16-bit words.
fn ones_sum(bytes: &[u8], mut sum: u32) -> u32 {
    for pair in bytes.chunks(2) {
        let hi = u32::from(pair[0]) << 8;
        sum += hi | pair.get(1).map_or(0, |b| u32::from(*b));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// A RST as the wire carries it: its endpoints, sequence numbers and flags,
/// once both checksums have been checked.
#[derive(Debug, PartialEq, Eq)]
struct Rst {
    src_mac: [u8; 6],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
}

/// Parse `frame` as an Ethernet frame carrying a bare TCP header and check
/// every checksum in it.
fn rst_of(frame: &[u8], v6: bool) -> Rst {
    let l3 = 14;
    let (l4, pseudo) = if v6 {
        assert_eq!(&frame[12..14], &[0x86, 0xdd], "an IPv6 frame");
        assert_eq!(
            u16::from_be_bytes([frame[18], frame[19]]),
            20,
            "payload length"
        );
        let mut p = frame[l3 + 8..l3 + 40].to_vec();
        p.extend_from_slice(&[0, 0, 0, 20, 0, 0, 0, 6]);
        (l3 + 40, p)
    } else {
        assert_eq!(&frame[12..14], &[0x08, 0x00], "an IPv4 frame");
        assert_eq!(
            u16::from_be_bytes([frame[16], frame[17]]),
            40,
            "total length"
        );
        assert_eq!(
            ones_sum(&frame[l3..l3 + 20], 0),
            0xffff,
            "IPv4 header checksum"
        );
        let mut p = frame[l3 + 12..l3 + 20].to_vec();
        p.extend_from_slice(&[0, 6, 0, 20]);
        (l3 + 20, p)
    };
    assert_eq!(
        frame.len(),
        l4 + 20,
        "nothing past the TCP header: {frame:02x?}"
    );
    let tcp = &frame[l4..];
    assert_eq!(tcp[12], 0x50, "a 20-byte header");
    assert_eq!(ones_sum(tcp, ones_sum(&pseudo, 0)), 0xffff, "TCP checksum");
    Rst {
        src_mac: frame[6..12].try_into().expect("six bytes"),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    }
}

fn admin_denied() -> [EdgeRule; 1] {
    [edge_rule(
        EDGE_PROTO_HTTP,
        EDGE_ACTION_DENY,
        "",
        "/admin",
        (HOST_ANY, ""),
    )]
}

/// A refused request: the segment goes on to the server as a RST at the
/// sequence number it expects, the client receives a RST acknowledging its
/// request, both with every checksum right, and both directions of the
/// connection are recorded refused.
#[test]
fn a_refused_request_is_answered_by_a_reset_each_way() {
    let request = first_segment("curl-get.bin");
    let payload_len = u32::try_from(request.len()).expect("fits");
    for v6 in [false, true] {
        let Some((mut loaded, refusal)) = refuse(v6, &request, &admin_denied(), None) else {
            return;
        };
        assert_eq!(
            refusal.retval,
            u32::MAX,
            "v6 {v6}: the server's RST goes on"
        );
        let to_server = rst_of(&refusal.to_server, v6);
        assert_eq!(
            to_server,
            Rst {
                src_mac: [0x02, 0, 0, 0, 0, 0x02],
                src_port: 40000,
                dst_port: 80,
                seq: 1001,
                ack: 0,
                flags: 0x04,
            },
            "v6 {v6}: the server's RST"
        );
        let to_client: Vec<Rst> = refusal
            .seen_on_lo
            .iter()
            .filter(|f| f.len() == 14 + if v6 { 40 } else { 20 } + 20)
            .map(|f| rst_of(f, v6))
            .collect();
        assert_eq!(
            to_client,
            vec![Rst {
                src_mac: [0x02, 0, 0, 0, 0, 0x01],
                src_port: 80,
                dst_port: 40000,
                seq: 0,
                ack: 1001 + payload_len,
                flags: 0x14,
            }],
            "v6 {v6}: the client's RST, among {} frames on lo",
            refusal.seen_on_lo.len()
        );
        let denied: HashMap<&MapData, L7FlowKey, L7FlowVerdict> = HashMap::try_from(
            loaded
                .ebpf_mut()
                .map("L7_DENIED_FLOWS")
                .expect("L7_DENIED_FLOWS"),
        )
        .expect("typed");
        let mut hashes: Vec<(u16, u32)> = denied
            .iter()
            .map(|entry| {
                let (key, verdict) = entry.expect("entry");
                (key.src_port, verdict.rule_hash)
            })
            .collect();
        hashes.sort_unstable();
        assert_eq!(
            hashes,
            vec![(80, 0x0e0e_0001), (40000, 0x0e0e_0001)],
            "v6 {v6}: both directions refused"
        );
    }
}

/// A SYN on the addresses and ports of a refused connection does not lift
/// the refusal: the old connection may still be open at the server, so the
/// SYN is shot like the rest of it and both directions stay refused.
#[test]
fn a_syn_on_a_refused_connection_is_shot_and_the_refusal_stands() {
    let request = first_segment("curl-get.bin");
    for v6 in [false, true] {
        let Some((mut loaded, _)) = refuse(v6, &request, &admin_denied(), None) else {
            return;
        };
        let fd = loaded
            .program_fd_owned("tc_ids")
            .expect("tc_ids entry program");
        let syn = tcp_segment(v6, 80, TCP_SYN, 5000, &[]);
        let outcome = match prog_test_run::run(borrow(&fd), &syn, 1) {
            Ok(outcome) => outcome,
            Err(e) => {
                assert!(e.is_unavailable(), "tc_ids could not be run: {e}");
                eprintln!("skipped: {e}");
                return;
            }
        };
        assert_eq!(outcome.retval, TC_ACT_SHOT, "v6 {v6}: the SYN is shot");
        // The request that follows on the same tuple is shot too.
        let again = tcp_segment(v6, 80, TCP_PSH_ACK, 5001, &request);
        let outcome = prog_test_run::run(borrow(&fd), &again, 1).expect("ran before");
        assert_eq!(
            outcome.retval, TC_ACT_SHOT,
            "v6 {v6}: the request after the SYN is shot"
        );
        let denied: HashMap<&MapData, L7FlowKey, L7FlowVerdict> = HashMap::try_from(
            loaded
                .ebpf_mut()
                .map("L7_DENIED_FLOWS")
                .expect("L7_DENIED_FLOWS"),
        )
        .expect("typed");
        assert_eq!(
            denied.iter().count(),
            2,
            "v6 {v6}: both directions still refused"
        );
    }
}

/// A source whose bucket is empty is refused without an answer: the segment
/// is shot, nothing is sent back, and the withheld answer is counted.
#[test]
fn past_the_bucket_the_request_is_shot_without_an_answer() {
    let request = first_segment("curl-get.bin");
    for v6 in [false, true] {
        let Some((mut loaded, refusal)) =
            refuse(v6, &request, &admin_denied(), Some([0, u64::MAX]))
        else {
            return;
        };
        assert_eq!(refusal.retval, TC_ACT_SHOT, "v6 {v6}");
        assert!(
            refusal.seen_on_lo.iter().all(|f| f.len() > 74 + 20),
            "v6 {v6}: no RST left"
        );
        let stats: PerCpuArray<&MapData, u64> = PerCpuArray::try_from(
            loaded
                .ebpf_mut()
                .map("L7_EDGE_STATS")
                .expect("L7_EDGE_STATS"),
        )
        .expect("typed");
        let held: u64 = stats
            .get(&EDGE_STAT_RST_RATE_LIMITED, 0)
            .expect("stat read")
            .iter()
            .sum();
        assert_eq!(held, 1, "v6 {v6}: the withheld answer counted");
    }
}

/// What reading a first segment costs `tc_ids` in the kernel, against the
/// same segment once the connection's first data was judged (the reader
/// does not run again). Prints the medians over `ROUNDS` openings, the
/// figure the performance record carries, and holds the judged pass under a
/// bound far above it, so a reader that grew a loop per byte squared fails.
#[test]
fn the_first_segment_cost_in_the_kernel() {
    const ROUNDS: usize = 400;
    let rules: Vec<EdgeRule> = (0..64u32)
        .map(|i| {
            let kind = if i % 2 == 0 {
                EDGE_PROTO_HTTP
            } else {
                EDGE_PROTO_TLS
            };
            edge_rule(
                kind,
                EDGE_ACTION_DENY,
                "",
                "/never",
                (HOST_EXACT, &format!("host-{i:02}.example.net")),
            )
        })
        .collect();
    let fixtures = [
        ("curl-get.bin", 80),
        ("openssl-classical.bin", 443),
        ("chrome.bin", 443),
    ];
    for (name, port) in fixtures {
        let Some(loaded) = edge_loaded(&rules) else {
            return;
        };
        let fd = loaded
            .program_fd_owned("tc_ids")
            .expect("tc_ids entry program");
        let payload = first_segment(name);
        let [syn, data] = <[Vec<u8>; 2]>::try_from(opening(false, port, &payload))
            .expect("a SYN and a data segment");
        let mut judged = Vec::with_capacity(ROUNDS);
        let mut later = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            for (packet, into) in [
                (&syn, None),
                (&data, Some(&mut judged)),
                (&data, Some(&mut later)),
            ] {
                match prog_test_run::run(borrow(&fd), packet, 1) {
                    Ok(outcome) => {
                        if let Some(into) = into {
                            into.push(outcome.duration_ns);
                        }
                    }
                    Err(e) => {
                        assert!(e.is_unavailable(), "tc_ids could not be run: {e}");
                        eprintln!("skipped: {e}");
                        return;
                    }
                }
            }
        }
        judged.sort_unstable();
        later.sort_unstable();
        let (judged, later) = (judged[ROUNDS / 2], later[ROUNDS / 2]);
        println!("l7 edge {name}: first segment {judged} ns, later segment {later} ns, 64 rules");
        assert!(
            judged < 100_000,
            "{name}: the first segment took {judged} ns in tc_ids"
        );
    }
}
