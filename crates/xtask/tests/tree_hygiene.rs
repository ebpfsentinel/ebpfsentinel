//! Four invariants this tree states about itself, asserted rather than reviewed.
//!
//! The repository's own rules say a dash is a plain hyphen and that a planning
//! identifier belongs in a pull request rather than in a file somebody ships.
//! Both were hand-maintained until an audit found several hundred breaches, so
//! they are read off the tracked files here: a comment that leaks a story
//! number into a runtime log, or a typographic dash pasted out of a document,
//! fails the build that introduced it.
//!
//! The third is the packages: the unit files are written for the tarball,
//! which installs under `/usr/local`, and the package build rewrites them on
//! the way in. A path added to a unit and not to that rewrite table installs
//! cleanly and fails at the first start, which is the one failure a package
//! must not have.
//!
//! The fourth is what the agent reads without linking. It probes the system
//! cryptographic libraries with uprobes, reads the rpm database's SQLite file
//! and the dpkg and apk databases as file formats, and watches files through
//! fanotify. None of that needs an implementation of any of them in this
//! tree, and LICENSING.md says so where a licence reviewer looks; the lock files
//! are where it would stop being true, so they are read here.
//!
//! What the images are built from is read here too: every `FROM` of a tracked
//! Dockerfile names its base by digest, so a tag moved upstream cannot change
//! a shipped image without a commit in this tree.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Dashes that are not the plain hyphen, with the name to print when one is found.
const FORBIDDEN_DASHES: &[(char, &str)] = &[
    ('\u{2012}', "figure dash"),
    ('\u{2013}', "en dash"),
    ('\u{2014}', "em dash"),
    ('\u{2015}', "horizontal bar"),
];

/// Files a scan may not read as text, by extension.
const BINARY_EXTENSIONS: &[&str] = &["onnx", "png", "jpg", "jpeg", "gif", "ico", "pdf", "woff2"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("xtask sits two levels below the workspace root")
        .to_path_buf()
}

/// Every file git tracks, which is exactly the set that reaches a reader.
fn tracked_files(root: &Path) -> Vec<PathBuf> {
    let out = Command::new("git")
        .arg("ls-files")
        .arg("-z")
        .current_dir(root)
        .output()
        .expect("git ls-files runs at the workspace root");
    assert!(
        out.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("git prints paths as UTF-8")
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(|p| root.join(p))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_none_or(|e| !BINARY_EXTENSIONS.contains(&e))
        })
        .collect()
}

fn read_text(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn tracked_files_carry_no_typographic_dash() {
    let root = workspace_root();
    let mut offences: Vec<String> = Vec::new();

    for path in tracked_files(&root) {
        let Some(text) = read_text(&path) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            for (dash, name) in FORBIDDEN_DASHES {
                if line.contains(*dash) {
                    offences.push(format!(
                        "{}:{}: {name}: {}",
                        relative(&root, &path),
                        number + 1,
                        line.trim()
                    ));
                }
            }
        }
    }

    assert!(
        offences.is_empty(),
        "a dash in this tree is the plain hyphen, in code, comments, docs and \
         user-facing copy alike:\n{}",
        offences.join("\n")
    );
}

/// A planning identifier: `E12`, `E12.3`, `E20.S5`, `E9.2-2`, `Epic 12`, `Story 4.5`,
/// `Wave 7`, `W1-S3`, a requirement identifier, `FR30` or `NFR15`, and an
/// acceptance criterion, `AC2`.
///
/// The words epic, story and wave are read in any case and may be joined to
/// their number by a space, a hyphen or nothing; each must start a word, so
/// `history 3` is prose. The shape is otherwise deliberately narrow, because
/// the alternative is a check nobody can add a line of prose past.
fn planning_reference(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();

    if let Some(reference) = numbered_planning_word(line) {
        return Some(reference);
    }

    if let Some(reference) = requirement_reference(line) {
        return Some(reference);
    }

    if let Some(reference) = criterion_reference(line) {
        return Some(reference);
    }

    if let Some(reference) = wave_step_reference(&chars) {
        return Some(reference);
    }

    let mut index = 0;
    while index < chars.len() {
        if chars[index] != 'E' {
            index += 1;
            continue;
        }
        let preceded_by_word = index > 0
            && (chars[index - 1].is_ascii_alphanumeric()
                || chars[index - 1] == '_'
                || chars[index - 1] == '.');
        if preceded_by_word {
            index += 1;
            continue;
        }

        let mut cursor = index + 1;
        let digits = chars[cursor..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if !(1..=2).contains(&digits) {
            index += 1;
            continue;
        }
        cursor += digits;

        // an optional `.3` or `.S5` part, then an optional `-2` part
        for (separator, letter_allowed) in [('.', true), ('-', false)] {
            if chars.get(cursor) != Some(&separator) {
                continue;
            }
            let mut ahead = cursor + 1;
            if letter_allowed && chars.get(ahead).is_some_and(char::is_ascii_uppercase) {
                ahead += 1;
            }
            let part = chars[ahead..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if part > 0 {
                cursor = ahead + part;
            }
        }

        let followed_by_word = chars
            .get(cursor)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
        if !followed_by_word {
            return Some(chars[index..cursor].iter().collect());
        }
        index = cursor;
    }

    None
}

/// Whether a byte belongs to a word.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether a word starts at `at`: the byte before it is not part of one.
fn starts_word(bytes: &[u8], at: usize) -> bool {
    at.checked_sub(1)
        .and_then(|before| bytes.get(before))
        .is_none_or(|b| !is_word_byte(*b))
}

/// How many ASCII digits run from `from`.
fn digits_at(bytes: &[u8], from: usize) -> usize {
    bytes.get(from..).map_or(0, |rest| {
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    })
}

/// Epic, story or wave in any case, then a number: `Epic 12`, `story 34.3`,
/// `Wave-2`, `epic7`.
fn numbered_planning_word(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let lower = line.to_ascii_lowercase();
    let lower = lower.as_bytes();
    for at in 0..bytes.len() {
        if !starts_word(bytes, at) {
            continue;
        }
        let rest = lower.get(at..).unwrap_or_default();
        for word in [&b"epic"[..], &b"story"[..], &b"wave"[..]] {
            if !rest.starts_with(word) {
                continue;
            }
            let mut number = at + word.len();
            if matches!(bytes.get(number), Some(&(b' ' | b'-'))) {
                number += 1;
            }
            let count = digits_at(bytes, number);
            if count > 0 {
                let tail = bytes[number + count..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit() || **b == b'.')
                    .count();
                let end = number + count + tail;
                return Some(String::from_utf8_lossy(&bytes[at..end]).into_owned());
            }
        }
    }
    None
}

/// A requirement identifier, `FR` or `NFR` and a number, standing alone as a
/// word.
fn requirement_reference(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    for at in 0..bytes.len() {
        if !starts_word(bytes, at) {
            continue;
        }
        let rest = bytes.get(at..).unwrap_or_default();
        let number = if rest.starts_with(b"NFR") {
            at + 3
        } else if rest.starts_with(b"FR") {
            at + 2
        } else {
            continue;
        };
        let count = digits_at(bytes, number);
        let end = number + count;
        if count > 0 && !bytes.get(end).is_some_and(|b| is_word_byte(*b)) {
            return Some(String::from_utf8_lossy(&bytes[at..end]).into_owned());
        }
    }
    None
}

/// An acceptance criterion, `AC` and a number, joined by nothing, a space, a
/// hyphen or ` #`, standing alone as a word.
fn criterion_reference(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    for at in 0..bytes.len() {
        if !starts_word(bytes, at) || !bytes[at..].starts_with(b"AC") {
            continue;
        }
        let after = &bytes[at + 2..];
        let number = if after.starts_with(b" #") {
            at + 4
        } else if matches!(after.first(), Some(&(b'-' | b' '))) {
            at + 3
        } else {
            at + 2
        };
        let count = digits_at(bytes, number);
        let end = number + count;
        if count > 0 && !bytes.get(end).is_some_and(|b| is_word_byte(*b)) {
            return Some(String::from_utf8_lossy(&bytes[at..end]).into_owned());
        }
    }
    None
}

/// A wave and step pair, `W1-S3`, standing alone as a word.
fn wave_step_reference(chars: &[char]) -> Option<String> {
    let digits_from = |at: usize| {
        chars[at..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let is_word = |c: &char| c.is_ascii_alphanumeric() || *c == '_';

    for index in 0..chars.len() {
        if chars[index] != 'W' || (index > 0 && is_word(&chars[index - 1])) {
            continue;
        }
        let wave = digits_from(index + 1);
        let dash = index + 1 + wave;
        if wave == 0 || chars.get(dash) != Some(&'-') || chars.get(dash + 1) != Some(&'S') {
            continue;
        }
        let step = digits_from(dash + 2);
        let end = dash + 2 + step;
        if step > 0 && !chars.get(end).is_some_and(is_word) {
            return Some(chars[index..end].iter().collect());
        }
    }

    None
}

#[test]
fn tracked_files_carry_no_planning_reference() {
    let root = workspace_root();
    let mut offences: Vec<String> = Vec::new();

    for path in tracked_files(&root) {
        // this file names the shape it refuses, so it cannot hold to it
        if path.file_name().and_then(|n| n.to_str()) == Some("tree_hygiene.rs") {
            continue;
        }
        let Some(text) = read_text(&path) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            if let Some(reference) = planning_reference(line) {
                offences.push(format!(
                    "{}:{}: {reference}: {}",
                    relative(&root, &path),
                    number + 1,
                    line.trim()
                ));
            }
        }
    }

    assert!(
        offences.is_empty(),
        "an epic, story, requirement or criterion identifier belongs in a pull \
         request, not in a file that ships:\n{}",
        offences.join("\n")
    );
}

#[test]
fn the_reference_shape_is_the_one_this_tree_used() {
    let found: BTreeMap<&str, Option<String>> = [
        "// E12 - Provider Registry",
        "/// Advanced RBAC (E9.1) - per-domain permission model.",
        "info!(\"TLS beaconing bridge enabled (E20.S5)\");",
        "/// Update an existing custom role (E9.2-2).",
        "# Epic 12 covers the AI surface",
        "Story 4.5 adds tenants",
        "// TODO(Wave 7): store link FDs",
        "// TODO(W1-S3): BPF_MAP_FREEZE for read-only config maps.",
        "env_skip \"scapy missing (run story 34.3 provisioner)\"",
        "# tags each Wave-2 attack suite",
        "/// Default-to-pass on error (NFR15).",
        "/// Full-context alert with all FR30 fields.",
        "// see EPIC-7 for the rest",
        "# ── AC2: an isolated record needs no heartbeat tick",
    ]
    .into_iter()
    .map(|line| (line, planning_reference(line)))
    .collect();

    assert_eq!(
        found.values().filter(|r| r.is_some()).count(),
        14,
        "every shape this tree actually used must be caught: {found:#?}"
    );

    for clean in [
        "let mask = 0xE12;",
        "const SCALE: f64 = 1E12;",
        "// the ENOSPC path is handled below",
        "assert_eq!(status.entries, 12);",
        "let e12 = decode(&buf)?;",
        "// EDNS0 padding is not parsed",
        "// the W3C trace context header",
        "let tw1 = W1_S3;",
        "// a wave of SYN packets",
        "// the history 3 entries back",
        "// FRAG_NEEDED and SEGS_TOOBIG",
        "// FRANCE and FRA are not numbers",
        "let nfr = INFR2;",
        "// the story the trail tells",
        "let key = ACCEPT_2;",
        "// the AC-coupled input",
    ] {
        assert_eq!(
            planning_reference(clean),
            None,
            "a line that is not a planning reference must pass: {clean}"
        );
    }
}

/// Paths the unit files name, which the package build has to rewrite.
fn usr_local_paths(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("/usr/local/") {
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || "/-_.".contains(c)))
            .unwrap_or(tail.len());
        found.push(tail[..end].to_string());
        rest = &tail[end..];
    }
    found.sort();
    found.dedup();
    found
}

#[test]
fn the_package_build_rewrites_every_path_the_units_name() {
    let root = workspace_root();
    let script = root.join("dist/packaging/build-packages.sh");
    let table = read_text(&script).expect("the package build script is readable");

    let mut missing: Vec<String> = Vec::new();
    for unit in ["ebpfsentinel.service", "ebpfsentinel-warden.service"] {
        let text = read_text(&root.join("dist").join(unit)).expect("the unit is readable");
        for path in usr_local_paths(&text) {
            // The rewrite is written as a sed expression, so the path appears
            // between the first two separators of its own rule.
            if !table.contains(&format!("s#{path}#")) {
                missing.push(format!("{unit}: {path}"));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "the units name paths the package build does not rewrite, so the packaged units \
         would point into /usr/local, which no package installs into: {missing:#?}"
    );
}

#[test]
fn the_rewrite_table_names_no_path_the_units_dropped() {
    let root = workspace_root();
    let table =
        read_text(&root.join("dist/packaging/build-packages.sh")).expect("the script is readable");

    let units: String = ["ebpfsentinel.service", "ebpfsentinel-warden.service"]
        .iter()
        .filter_map(|unit| read_text(&root.join("dist").join(unit)))
        .collect();

    let mut stale = Vec::new();
    for path in usr_local_paths(&table) {
        if !units.contains(&path) {
            stale.push(path);
        }
    }

    assert!(
        stale.is_empty(),
        "the package build rewrites paths no unit names any more: {stale:#?}"
    );
}

#[test]
fn the_maintainer_scripts_call_the_binaries_where_the_packages_install_them() {
    let root = workspace_root();
    let mut wrong = Vec::new();
    for script in ["preinst.sh", "postinst.sh", "prerm.sh", "postrm.sh"] {
        let text = read_text(&root.join("dist/packaging").join(script))
            .expect("the maintainer script is readable");
        for path in usr_local_paths(&text) {
            if path.starts_with("/usr/local/bin/") {
                wrong.push(format!("{script}: {path}"));
            }
        }
    }

    assert!(
        wrong.is_empty(),
        "the maintainer scripts go into the packages unrewritten, and the packages install \
         the binaries under /usr/bin: {wrong:#?}"
    );
}

/// Crates that would put an implementation of something the agent only reads
/// or probes into this tree: a binding to the crypto libraries the uprobes
/// attach to, an SQLite engine where the rpm database is walked as a file
/// format, a package manager's own library, a fanotify wrapper where the
/// syscalls are made directly.
const IMPLEMENTATIONS_NEVER_LINKED: &[&str] = &[
    "openssl",
    "openssl-sys",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "gcrypt",
    "libgcrypt-sys",
    "libsqlite3-sys",
    "rusqlite",
    "sqlite",
    "sqlite3-sys",
    "rpm",
    "librpm",
    "librpm-sys",
    "debian-packaging",
    "fanotify-rs",
    "fanotify",
];

/// The `name = "..."` of every package a lock file resolves.
fn locked_packages(lock: &str) -> Vec<&str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect()
}

#[test]
fn what_the_agent_reads_or_probes_is_never_linked() {
    let root = workspace_root();
    let locks: Vec<PathBuf> = tracked_files(&root)
        .into_iter()
        .filter(|path| path.file_name().is_some_and(|name| name == "Cargo.lock"))
        .collect();
    assert!(!locks.is_empty(), "no tracked lock file");
    let mut found = Vec::new();
    for lock in &locks {
        let text = std::fs::read_to_string(lock).expect("a tracked lock file reads");
        for name in locked_packages(&text) {
            if IMPLEMENTATIONS_NEVER_LINKED.contains(&name) {
                found.push(format!("{}: {name}", relative(&root, lock)));
            }
        }
    }
    assert!(
        found.is_empty(),
        "an implementation of something the agent only reads entered the tree; LICENSING.md says it does not:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_lock_file_is_read_by_its_package_names() {
    let lock =
        "[[package]]\nname = \"rusqlite\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"tokio\"\n";
    assert_eq!(locked_packages(lock), ["rusqlite", "tokio"]);
}

/// The kernel floor as `kernel_probe.rs` computes it, the one place it is decided.
fn kernel_floor(root: &Path) -> (u32, u32) {
    let source = std::fs::read_to_string(root.join("crates/adapters/src/ebpf/kernel_probe.rs"))
        .expect("kernel_probe.rs is readable");
    let constant = |name: &str| -> u32 {
        let prefix = format!("pub const {name}: u32 = ");
        source
            .lines()
            .find_map(|l| l.trim().strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.trim_end_matches(';').parse().ok())
            .unwrap_or_else(|| panic!("{name} is declared in kernel_probe.rs"))
    };
    (constant("MIN_KERNEL_MAJOR"), constant("MIN_KERNEL_MINOR"))
}

/// What, written after a kernel release, makes it a claim about the floor
/// wherever it stands.
const FLOOR_SUFFIXES: &[&str] = &["%2B", " floor", " minimum", " is required", " required"];

/// What, written before a kernel release, makes it a claim about the floor
/// wherever it stands.
const FLOOR_PREFIXES: &[&str] = &["kernel_min: \"", "floor is ", "floor of ", "minimum "];

/// What, written before a kernel release, makes `X.Y+` or `X.Y or later` a
/// requirement of the agent rather than the release a feature arrived in.
const REQUIREMENT_PREFIXES: &[&str] =
    &["Linux kernel ", "Linux kernel **", "kernel **", "Requires "];

/// What, written after a kernel release, says "this or anything later".
const OPEN_ENDED: &[&str] = &["+", " or later", " or newer"];

/// A release below `floor` that `line` states as what the agent needs.
fn floor_claim_below(line: &str, floor: (u32, u32)) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let starts = bytes[i].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.'));
        if !starts {
            i += 1;
            continue;
        }
        let major_end = (i..bytes.len())
            .find(|&j| !bytes[j].is_ascii_digit())
            .unwrap_or(bytes.len());
        if bytes.get(major_end) != Some(&b'.') {
            i = major_end;
            continue;
        }
        let minor_end = (major_end + 1..bytes.len())
            .find(|&j| !bytes[j].is_ascii_digit())
            .unwrap_or(bytes.len());
        if minor_end == major_end + 1 || bytes.get(minor_end) == Some(&b'.') {
            i = minor_end;
            continue;
        }
        let (Ok(major), Ok(minor)) = (
            line[i..major_end].parse::<u32>(),
            line[major_end + 1..minor_end].parse::<u32>(),
        ) else {
            i = minor_end;
            continue;
        };
        let release = (major, minor);
        let after = &line[minor_end..];
        let before = &line[..i];
        let claimed = FLOOR_SUFFIXES.iter().any(|s| after.starts_with(s))
            || FLOOR_PREFIXES.iter().any(|p| before.ends_with(p))
            || (REQUIREMENT_PREFIXES.iter().any(|p| before.ends_with(p))
                && OPEN_ENDED
                    .iter()
                    .any(|s| after.trim_start_matches("**").starts_with(s)));
        if (4..=6).contains(&major) && release < floor && claimed {
            return Some(format!("{major}.{minor}"));
        }
        i = minor_end;
    }
    None
}

/// The release a shell test of `uname -r` refuses below, where it is below
/// `floor`: `"$major" -eq 6 ] && [ "$minor" -lt 12`, the shape every script
/// that checks the kernel before starting the agent writes. The message such
/// a test prints is caught by [`floor_claim_below`]; the number it compares
/// is not, and is what the script acts on.
fn shell_floor_below(line: &str, floor: (u32, u32)) -> Option<String> {
    let after_major = line.split_once(&format!("-eq {} ]", floor.0))?.1;
    let (_, rest) = after_major.split_once("-lt ")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let minor: u32 = digits.parse().ok()?;
    (minor < floor.1).then(|| format!("{}.{minor}", floor.0))
}

#[test]
fn no_tracked_file_states_a_floor_below_the_one_the_agent_computes() {
    let root = workspace_root();
    let floor = kernel_floor(&root);
    let mut offences: Vec<String> = Vec::new();

    for path in tracked_files(&root) {
        let rel = relative(&root, &path);
        // dated records keep the kernel they ran on, and this file names the shape
        if rel.starts_with("tests/integration/records/") || rel.ends_with("tree_hygiene.rs") {
            continue;
        }
        let Some(text) = read_text(&path) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            if let Some(release) =
                floor_claim_below(line, floor).or_else(|| shell_floor_below(line, floor))
            {
                offences.push(format!("{rel}:{}: {release}: {}", number + 1, line.trim()));
            }
        }
    }

    assert!(
        offences.is_empty(),
        "the agent refuses any kernel below {}.{}; a lower floor written elsewhere is \
         a claim it contradicts at start-up:\n{}",
        floor.0,
        floor.1,
        offences.join("\n")
    );
}

#[test]
fn a_floor_claim_is_told_from_a_fact_about_a_release() {
    let floor = (6, 18);
    assert_eq!(
        floor_claim_below("Linux kernel 6.12+ on x86_64", floor).as_deref(),
        Some("6.12")
    );
    assert_eq!(
        floor_claim_below("kernel-6.9%2B-informational", floor).as_deref(),
        Some("6.9")
    );
    assert_eq!(
        floor_claim_below("kernel >= 6.12 is required", floor).as_deref(),
        Some("6.12")
    );
    assert_eq!(
        floor_claim_below("Linux kernel **5.15 or later**", floor).as_deref(),
        Some("5.15")
    );
    assert_eq!(
        floor_claim_below("needs the 6.12 floor", floor).as_deref(),
        Some("6.12")
    );
    assert_eq!(floor_claim_below("a kfunc of kernel 6.4+", floor), None);
    assert_eq!(floor_claim_below("Under TCX (kernel >= 6.6)", floor), None);
    assert_eq!(
        floor_claim_below("Linux kernel 6.18+ on x86_64", floor),
        None
    );
    assert_eq!(floor_claim_below("UEK 8 is 6.12", floor), None);
    assert_eq!(floor_claim_below("version 0.16.12+", floor), None);
    assert_eq!(floor_claim_below("Ubuntu 22.04+", floor), None);
}

#[test]
fn a_shell_test_of_the_running_kernel_is_held_to_the_floor() {
    let floor = (6, 18);
    assert_eq!(
        shell_floor_below(
            r#"if [ "$major" -lt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -lt 12 ]; }; then"#,
            floor
        )
        .as_deref(),
        Some("6.12")
    );
    assert_eq!(
        shell_floor_below(
            r#"if [[ "$KERNEL_MAJOR" -eq 6 ]] && [[ "$KERNEL_MINOR" -lt 9 ]]; then"#,
            floor
        )
        .as_deref(),
        Some("6.9")
    );
    assert_eq!(
        shell_floor_below(
            r#"if [ "$major" -lt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -lt 18 ]; }; then"#,
            floor
        ),
        None
    );
    assert_eq!(
        shell_floor_below(r#"while [ "$attempt" -lt 10 ]; do"#, floor),
        None
    );
}

/// Every workflow and composite action under `.github`, read from disk so a
/// file not yet committed is held to the rule too.
fn workflow_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            workflow_files(&path, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yml" || e == "yaml")
        {
            out.push(path);
        }
    }
}

/// The reference a `uses:` line names when it is a third-party action not
/// pinned to a commit.
///
/// A `./` path resolves to the calling commit, and our own reusable workflows
/// are called by their `v<major>` tag because the signing identity is that
/// tag; everything else names a 40-hex commit.
fn unpinned_action(line: &str) -> Option<&str> {
    let rest = line
        .trim_start()
        .trim_start_matches('-')
        .trim_start()
        .strip_prefix("uses:")?;
    let reference = rest
        .split_whitespace()
        .next()?
        .trim_matches(|c| c == '"' || c == '\'');
    if reference.starts_with("./") {
        return None;
    }
    let Some((name, version)) = reference.split_once('@') else {
        return Some(reference);
    };
    let pinned = version.len() == 40
        && version
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let our_tag = name.starts_with("ebpfsentinel/")
        && version
            .strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    (!(pinned || our_tag)).then_some(reference)
}

#[test]
fn the_pin_reading_tells_a_commit_from_a_tag() {
    let sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    assert_eq!(
        unpinned_action(&format!("      - uses: actions/checkout@{sha} # v7.0.1")),
        None
    );
    assert_eq!(
        unpinned_action("      - uses: actions/checkout@v7"),
        Some("actions/checkout@v7")
    );
    assert_eq!(
        unpinned_action("        uses: dtolnay/rust-toolchain@stable"),
        Some("dtolnay/rust-toolchain@stable")
    );
    assert_eq!(
        unpinned_action("      - uses: ./.github/actions/stamp-version"),
        None
    );
    let ours = "    uses: ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-image.yml@v1";
    assert_eq!(unpinned_action(ours), None);
    assert_eq!(unpinned_action("      # uses: actions/checkout@v7"), None);
}

#[test]
fn third_party_actions_are_pinned_to_a_commit() {
    let root = workspace_root();
    let github = root.join(".github");
    let mut files = Vec::new();
    workflow_files(&github, &mut files);
    assert!(
        !files.is_empty(),
        "the scan found no workflow under {}, so it was asserting nothing",
        github.display()
    );

    let mut offences: Vec<String> = Vec::new();
    for path in &files {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            if let Some(reference) = unpinned_action(line) {
                offences.push(format!(
                    "{}:{}: {reference}",
                    path.strip_prefix(&root).unwrap_or(path).display(),
                    number + 1
                ));
            }
        }
    }

    assert!(
        offences.is_empty(),
        "a third-party action is pinned to a 40-hex commit with its tag in a \
         comment (`owner/repo@<sha> # vX.Y.Z`), since a tag can be moved under \
         the workflow that names it:\n{}",
        offences.join("\n")
    );
}

/// Whether a tracked path is a container build file.
fn is_dockerfile(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.starts_with("Dockerfile") || n.starts_with("Containerfile") || n.ends_with(".Dockerfile")
    })
}

/// The image a `FROM` line pulls when it is not pinned by digest.
///
/// `scratch` pulls nothing and a stage built earlier in the same file is not a
/// pull, so neither is an offence; every other reference carries
/// `@sha256:<64 hex>`, since a tag is a name its publisher can move.
fn unpinned_base<'a>(line: &'a str, stages: &mut Vec<String>) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("FROM") {
        return None;
    }
    let image = words.find(|w| !w.starts_with("--"))?;
    if let (Some(as_), Some(name)) = (words.next(), words.next())
        && as_.eq_ignore_ascii_case("AS")
    {
        stages.push(name.to_ascii_lowercase());
    }
    if image.eq_ignore_ascii_case("scratch") || stages[..].contains(&image.to_ascii_lowercase()) {
        return None;
    }
    let pinned = image.rsplit_once("@sha256:").is_some_and(|(_, hex)| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    (!pinned).then_some(image)
}

#[test]
fn the_base_reading_tells_a_digest_from_a_tag() {
    let digest = "8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0";
    let mut stages = Vec::new();
    assert_eq!(
        unpinned_base(
            &format!("FROM rust:bookworm@sha256:{digest} AS builder"),
            &mut stages
        ),
        None
    );
    assert_eq!(unpinned_base("FROM builder", &mut stages), None);
    assert_eq!(unpinned_base("FROM scratch AS out", &mut stages), None);
    assert_eq!(unpinned_base("FROM out", &mut stages), None);
    assert_eq!(
        unpinned_base(
            "FROM --platform=$BUILDPLATFORM debian:trixie-slim",
            &mut stages
        ),
        Some("debian:trixie-slim")
    );
    assert_eq!(
        unpinned_base("FROM gcr.io/distroless/static-debian13", &mut stages),
        Some("gcr.io/distroless/static-debian13")
    );
    assert_eq!(
        unpinned_base("FROM rust:bookworm@sha256:0123 AS short", &mut stages),
        Some("rust:bookworm@sha256:0123")
    );
    assert_eq!(unpinned_base("# FROM rust:bookworm", &mut stages), None);
}

#[test]
fn every_base_image_is_pinned_by_digest() {
    let root = workspace_root();
    let files: Vec<PathBuf> = tracked_files(&root)
        .into_iter()
        .filter(|p| is_dockerfile(p))
        .collect();
    assert!(
        !files.is_empty(),
        "the scan found no Dockerfile under {}, so it was asserting nothing",
        root.display()
    );

    let mut offences: Vec<String> = Vec::new();
    for path in &files {
        let Some(text) = read_text(path) else {
            continue;
        };
        let mut stages = Vec::new();
        for (number, line) in text.lines().enumerate() {
            if let Some(image) = unpinned_base(line, &mut stages) {
                offences.push(format!("{}:{}: {image}", relative(&root, path), number + 1));
            }
        }
    }

    assert!(
        offences.is_empty(),
        "a base image is pinned by digest with its tag kept for the reader \
         (`image:tag@sha256:<digest>`), since a tag can be moved under the \
         build that names it:\n{}",
        offences.join("\n")
    );
}
