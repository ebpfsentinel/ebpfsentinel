//! Each program load measured into the TPM, when start-up turned it on.
//!
//! The loader sees the bytes it is handed, which may already be patched; the
//! measurement names the object as the release ships it. The file the bytes
//! were read from is therefore recorded by the digest of those bytes when it
//! is read ([`name_object`]), and every rewrite before the loader carries the
//! name and the original digest forward ([`derived`]), so the loader finds
//! both from whatever bytes it holds ([`identity_of`]). Bytes nobody named
//! are measured under [`UNNAMED_OBJECT`] with their own digest.
//!
//! Nothing here runs until [`install`]: with measuring off, reading, patching
//! and loading cost what they did before.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use domain::prog_measure::{LoadReport, ObjectIdentity, ProgramLoad, UNNAMED_OBJECT};
use ports::secondary::program_measure_port::ProgramMeasurer;
use sha2::{Digest as _, Sha256};

static MEASURER: OnceLock<Arc<dyn ProgramMeasurer>> = OnceLock::new();
static NAMES: LazyLock<Mutex<HashMap<[u8; 32], ObjectIdentity>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Whether the warden's guard was attached when the first load was measured.
static FIRST_UNDER_GUARD: OnceLock<bool> = OnceLock::new();

/// Measure every program loaded from now on through `measurer`. Once per
/// process; a second call is ignored.
pub fn install(measurer: Arc<dyn ProgramMeasurer>) {
    let _ = MEASURER.set(measurer);
}

fn active() -> Option<&'static Arc<dyn ProgramMeasurer>> {
    MEASURER.get()
}

fn names() -> std::sync::MutexGuard<'static, HashMap<[u8; 32], ObjectIdentity>> {
    NAMES.lock().unwrap_or_else(PoisonError::into_inner)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The release name of the object at `name`: its file name, any directory
/// and extension dropped (`xdp-firewall`).
#[must_use]
pub fn release_name(name: &str) -> String {
    Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(UNNAMED_OBJECT)
        .to_owned()
}

/// `bytes` were read from the object file `name`, untouched.
pub fn name_object(name: &str, bytes: &[u8]) {
    if active().is_none() {
        return;
    }
    let sha = digest(bytes);
    names().insert(
        sha,
        ObjectIdentity {
            object: release_name(name),
            object_sha256: sha,
        },
    );
}

/// `to` was made from `from`: it names the object `from` names.
pub fn derived(from: &[u8], to: &[u8]) {
    if active().is_none() {
        return;
    }
    let mut names = names();
    if let Some(identity) = names.get(&digest(from)).cloned() {
        names.insert(digest(to), identity);
    }
}

/// The object `elf` was read as, `None` when measuring is off.
#[must_use]
pub fn identity_of(elf: &[u8]) -> Option<ObjectIdentity> {
    active()?;
    Some(identity_in(&names(), elf))
}

fn identity_in(names: &HashMap<[u8; 32], ObjectIdentity>, elf: &[u8]) -> ObjectIdentity {
    let sha = digest(elf);
    names.get(&sha).cloned().unwrap_or_else(|| ObjectIdentity {
        object: UNNAMED_OBJECT.to_owned(),
        object_sha256: sha,
    })
}

/// Measure that `program` of `identity` is about to be offered to the
/// kernel. The sequence number to report the outcome against, `None` when
/// nothing was measured.
#[must_use]
pub fn before(identity: Option<&ObjectIdentity>, program: &str, signed: bool) -> Option<u64> {
    let measurer = active()?;
    measure(
        measurer.as_ref(),
        identity?,
        program,
        signed,
        &FIRST_UNDER_GUARD,
        ebpfsentinel_warden::load_guard::attached_from_env,
    )
}

fn measure(
    measurer: &dyn ProgramMeasurer,
    identity: &ObjectIdentity,
    program: &str,
    signed: bool,
    first: &OnceLock<bool>,
    guard_attached: impl FnOnce() -> bool,
) -> Option<u64> {
    let seq = measurer.measure_load(&ProgramLoad {
        identity: identity.clone(),
        program: program.to_owned(),
        signed,
    })?;
    first.get_or_init(guard_attached);
    Some(seq)
}

/// Measure how the load [`before`] numbered `seq` ended.
pub fn after(seq: Option<u64>, report: LoadReport) {
    if let (Some(seq), Some(measurer)) = (seq, active()) {
        measurer.report_outcome(seq, report);
    }
}

/// Whether the guard was attached when the first program was measured,
/// `None` when none was.
#[must_use]
pub fn first_measured_under_guard() -> Option<bool> {
    FIRST_UNDER_GUARD.get().copied()
}

#[cfg(test)]
mod tests {
    use ports::test_utils::{MeasuredCall, RecordingMeasurer};

    use super::*;

    fn named(name: &str, bytes: &[u8]) -> ObjectIdentity {
        ObjectIdentity {
            object: name.to_owned(),
            object_sha256: digest(bytes),
        }
    }

    #[test]
    fn the_release_name_is_the_file_stem() {
        assert_eq!(release_name("xdp-firewall"), "xdp-firewall");
        assert_eq!(release_name("/usr/local/lib/ebpfsentinel/tc-ids"), "tc-ids");
        assert_eq!(release_name("tc-ids.o"), "tc-ids");
        assert_eq!(release_name(""), UNNAMED_OBJECT);
    }

    #[test]
    fn patched_bytes_are_measured_under_the_name_and_digest_read_from_disk() {
        let disk = b"object as shipped".to_vec();
        let patched = b"object once patched".to_vec();
        let mut names = HashMap::new();
        names.insert(digest(&disk), named("xdp-firewall", &disk));
        let carried = names.get(&digest(&disk)).cloned().expect("named");
        names.insert(digest(&patched), carried);
        let identity = identity_in(&names, &patched);
        assert_eq!(identity.object, "xdp-firewall");
        assert_eq!(identity.object_sha256, digest(&disk));
    }

    #[test]
    fn bytes_nobody_named_are_measured_unnamed_under_their_own_digest() {
        let identity = identity_in(&HashMap::new(), b"anonymous");
        assert_eq!(identity.object, UNNAMED_OBJECT);
        assert_eq!(identity.object_sha256, digest(b"anonymous"));
    }

    #[test]
    fn the_first_measured_load_records_the_guard_and_later_ones_do_not() {
        let recorder = RecordingMeasurer::default();
        let first = OnceLock::new();
        let identity = named("tc-ids", b"x");
        assert_eq!(
            measure(&recorder, &identity, "tc_ids", true, &first, || false),
            Some(1)
        );
        assert_eq!(
            measure(&recorder, &identity, "tc_ids_egress", false, &first, || {
                true
            }),
            Some(2)
        );
        assert_eq!(first.get(), Some(&false));
        assert_eq!(
            recorder.calls()[1],
            MeasuredCall::Load(ProgramLoad {
                identity,
                program: "tc_ids_egress".to_owned(),
                signed: false,
            })
        );
    }

    #[test]
    fn a_load_nothing_measured_leaves_the_first_measurement_unset() {
        let recorder = RecordingMeasurer::default();
        recorder
            .refuse
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let first = OnceLock::new();
        assert_eq!(
            measure(&recorder, &named("o", b"o"), "p", false, &first, || true),
            None
        );
        assert_eq!(first.get(), None);
        assert!(recorder.calls().is_empty());
    }

    #[test]
    fn with_measuring_off_nothing_is_named_or_measured() {
        // No unit test installs a measurer: the process stays as start-up
        // leaves it with `attestation.tpm.enabled: false`.
        name_object("xdp-firewall", b"bytes");
        assert!(!names().contains_key(&digest(b"bytes")));
        assert_eq!(identity_of(b"bytes"), None);
        assert_eq!(before(Some(&named("o", b"o")), "p", false), None);
        assert_eq!(first_measured_under_guard(), None);
    }
}
