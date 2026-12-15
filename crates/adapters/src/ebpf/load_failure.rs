//! Why a program did not load, as a code a reader can look up.
//!
//! Every program the agent asks the kernel for goes through a loader that
//! answers with an `anyhow::Error`. [`classify`] reads that error back to the
//! code of its catalogue entry, from the typed error underneath where there is
//! one ([`KfuncLoaderError`], [`std::io::Error`], [`Coded`]) and from the
//! words of the message where the failure came from a call that has no type of
//! its own (an attach). [`report`] logs the failure once with its code and
//! link and keeps it, so `/api/v1/ebpf/status` and the kernel features answer
//! with the last failure of each program.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{LazyLock, Mutex, PoisonError};

use domain::error_code::{
    EBPF_ATTACH_REFUSED, EBPF_HELPER_MISSING, EBPF_LOAD_FAILED, EBPF_LOAD_UNSIGNED,
    EBPF_MAP_REFUSED, EBPF_MODULE_NOT_LOADED, EBPF_OBJECT_MALFORMED, EBPF_OBJECT_UNREADABLE,
    EBPF_VERIFIER_REFUSED, ErrorCode,
};

use super::kfunc_loader::KfuncLoaderError;

/// An error whose code its author already knows, such as an object file
/// that could not be read or a helper the probe found missing.
#[derive(Debug)]
pub struct Coded {
    code: ErrorCode,
    message: String,
}

impl Coded {
    /// Carry `message` under `code`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A program the probe found calling helpers this kernel lacks.
    pub fn helper_missing(message: impl Into<String>) -> Self {
        Self::new(EBPF_HELPER_MISSING, message)
    }

    /// A loaded program the kernel would not attach to its hook.
    pub fn attach_refused(message: impl Into<String>) -> Self {
        Self::new(EBPF_ATTACH_REFUSED, message)
    }

    /// An object file that could not be read.
    pub fn object_unreadable(message: impl Into<String>) -> Self {
        Self::new(EBPF_OBJECT_UNREADABLE, message)
    }
}

impl fmt::Display for Coded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Coded {}

/// The code of a loader's typed error.
fn loader_code(error: &KfuncLoaderError) -> ErrorCode {
    match error {
        KfuncLoaderError::ProgLoad { .. } => EBPF_VERIFIER_REFUSED,
        KfuncLoaderError::MapCreate { .. } => EBPF_MAP_REFUSED,
        KfuncLoaderError::ModuleNotLoaded { .. } => EBPF_MODULE_NOT_LOADED,
        KfuncLoaderError::RefusedByLoadGuard { .. } => EBPF_LOAD_UNSIGNED,
        KfuncLoaderError::ParseElf(_)
        | KfuncLoaderError::ParseObject(_)
        | KfuncLoaderError::SanitizeBtf(_)
        | KfuncLoaderError::Relocate(_)
        | KfuncLoaderError::Resolve(_)
        | KfuncLoaderError::BtfLoad(_)
        | KfuncLoaderError::UnsupportedSection { .. }
        | KfuncLoaderError::MissingFunction { .. }
        | KfuncLoaderError::MissingLsmHook { .. } => EBPF_OBJECT_MALFORMED,
        _ => EBPF_LOAD_FAILED,
    }
}

/// The catalogue code of a load failure.
pub fn classify(error: &anyhow::Error) -> ErrorCode {
    for cause in error.chain() {
        if let Some(coded) = cause.downcast_ref::<Coded>() {
            return coded.code;
        }
        if let Some(loader) = cause.downcast_ref::<KfuncLoaderError>() {
            return loader_code(loader);
        }
    }
    let text = format!("{error:#}").to_ascii_lowercase();
    if text.contains("bpf_map_create") || text.contains("map creation") {
        EBPF_MAP_REFUSED
    } else if text.contains("verifier") || text.contains("bpf_prog_load") {
        EBPF_VERIFIER_REFUSED
    } else if text.contains("attach") || text.contains("link_create") {
        EBPF_ATTACH_REFUSED
    } else {
        EBPF_LOAD_FAILED
    }
}

/// The last failure of one program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadFailure {
    /// Published program name, as `/api/v1/ebpf/status` lists it.
    pub program: String,
    /// Catalogue code of the failure.
    pub code: ErrorCode,
    /// The failure as the loader worded it.
    pub message: String,
}

static FAILURES: LazyLock<Mutex<BTreeMap<String, LoadFailure>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Log a program that did not load, with `consequence` saying what runs
/// instead, and keep the failure for the API. Returns its code.
pub fn report(program: &str, consequence: &str, error: &anyhow::Error) -> ErrorCode {
    let code = classify(error);
    tracing::warn!(
        program,
        consequence,
        error.code = code.as_str(),
        error.doc = %code.doc_url(),
        error.message = %format!("{error:#}"),
        "eBPF program not loaded"
    );
    record(program, code, &format!("{error:#}"));
    code
}

/// Keep `message` as the last failure of `program`, without logging.
pub fn record(program: &str, code: ErrorCode, message: &str) {
    let program = super::published_program_name(program);
    // A map of plain values: a writer interrupted midway leaves an entry
    // either written or not, both valid.
    let mut failures = FAILURES.lock().unwrap_or_else(PoisonError::into_inner);
    failures.insert(
        program.clone(),
        LoadFailure {
            program,
            code,
            message: message.to_string(),
        },
    );
}

/// Forget the failure of a program that has since loaded.
pub fn clear(program: &str) {
    let program = super::published_program_name(program);
    FAILURES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&program);
}

/// The last failure of every program that has one, by program name.
pub fn load_failures() -> Vec<LoadFailure> {
    FAILURES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_loader_error_carries_its_code_under_context() {
        let cases = [
            (
                KfuncLoaderError::ProgLoad {
                    name: "xdp_firewall".into(),
                    prog_type: 6,
                    expected_attach_type: 0,
                    errno: 13,
                    log: "invalid mem access".into(),
                },
                EBPF_VERIFIER_REFUSED,
            ),
            (
                KfuncLoaderError::MapCreate {
                    name: "CT".into(),
                    errno: 1,
                },
                EBPF_MAP_REFUSED,
            ),
            (
                KfuncLoaderError::RefusedByLoadGuard { name: "x".into() },
                EBPF_LOAD_UNSIGNED,
            ),
            (
                KfuncLoaderError::ParseElf("bad".into()),
                EBPF_OBJECT_MALFORMED,
            ),
            (
                KfuncLoaderError::Pin {
                    path: "/sys/fs/bpf/x".into(),
                    errno: 17,
                },
                EBPF_LOAD_FAILED,
            ),
        ];
        for (error, code) in cases {
            let wrapped = anyhow::Error::new(error).context("loading xdp-firewall");
            assert_eq!(classify(&wrapped), code, "{wrapped:#}");
        }
    }

    #[test]
    fn a_coded_error_keeps_the_code_its_author_gave() {
        let missing = anyhow::Error::new(Coded::helper_missing("needs bpf_fib_lookup"));
        assert_eq!(classify(&missing), EBPF_HELPER_MISSING);
        let unreadable = anyhow::Error::new(Coded::object_unreadable("no such file"));
        assert_eq!(classify(&unreadable), EBPF_OBJECT_UNREADABLE);
    }

    #[test]
    fn an_untyped_attach_failure_is_read_from_its_words() {
        let attach = anyhow::anyhow!("XDP attach of 'xdp_firewall' on eth9 failed: EBUSY");
        assert_eq!(classify(&attach), EBPF_ATTACH_REFUSED);
        let other = anyhow::anyhow!("ring buffer EVENTS not found");
        assert_eq!(classify(&other), EBPF_LOAD_FAILED);
    }

    #[test]
    fn the_last_failure_of_a_program_is_kept_until_it_loads() {
        let error = anyhow::anyhow!("tc attach on eth0 refused");
        let code = report("load_failure_test_program", "degraded mode", &error);
        assert_eq!(code, EBPF_ATTACH_REFUSED);
        let kept = load_failures()
            .into_iter()
            .find(|f| {
                f.program == super::super::published_program_name("load_failure_test_program")
            })
            .expect("the failure is kept");
        assert_eq!(kept.code, EBPF_ATTACH_REFUSED);
        clear("load_failure_test_program");
        assert!(load_failures().iter().all(
            |f| f.program != super::super::published_program_name("load_failure_test_program")
        ));
    }
}
