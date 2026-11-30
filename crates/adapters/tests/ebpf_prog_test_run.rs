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
use aya::maps::{Array, HashMap, LpmTrie, MapData};
use ebpf_common::config_flags::ConfigFlags;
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

/// The timestamp option is overwritten with NOPs, the options around it are
/// left alone, and the TCP checksum still verifies.
#[test]
fn scrub_strips_the_tcp_timestamp_and_keeps_the_checksum_true() {
    let packet = tcp_v4_with(0, 0, 0x10, &TS_OPTIONS);
    let flags = ebpf_common::scrub::ScrubFlags {
        strip_tcp_timestamps: 1,
        ..scrub_on()
    };
    let Some((retval, out)) = scrub_run(flags, &packet) else {
        return;
    };
    // A pass is handed on as `TCX_NEXT` (-1) so the chain keeps running.
    assert_eq!(retval, u32::MAX, "a scrubbed segment is let through");
    assert_eq!(&out[54..56], &[1, 1], "the leading NOPs are untouched");
    assert_eq!(&out[56..66], &[1; 10], "the timestamp option became NOPs");
    assert!(ipv4_tcp_verifies(&out, 14), "TCP checksum after the strip");

    // Off, the same segment leaves exactly as it came.
    let Some((_, untouched)) = scrub_run(scrub_on(), &packet) else {
        return;
    };
    assert_eq!(untouched, packet, "no timestamp strip unless configured");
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

/// Reserved bits and NS are cleared on every segment; CWR and ECE are cleared
/// on a non-SYN segment and kept on a SYN, where they negotiate ECN.
#[test]
fn scrub_clears_reserved_tcp_bits_and_keeps_ecn_negotiation_on_syn() {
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
    assert_eq!(out[47], 0x10, "CWR and ECE cleared on a non-SYN segment");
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
}
