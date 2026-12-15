//! Stable error codes, each naming the documentation page that explains it.
//!
//! Every refusal that can reach an operator carries a code `<PREFIX>-<NNN>`
//! from [`CATALOGUE`]. The code never changes meaning: one that stops being
//! emitted stays here marked retired, and its page stays published. The
//! message, the API problem body and the page are all derived from the entry.
//!
//! The link is `https://docs.ebpfsentinel.io/errors/<code>` and nothing else:
//! no query string, no host, version or tenant. It is printed, never fetched.
//!
//! A binary built on these crates adds the codes of its own prefixes through
//! [`ErrorRegistry::register`] once at start-up; the registry refuses a code
//! that is malformed, already known, or under a prefix held here.

mod catalogue;

use std::fmt;
use std::sync::{PoisonError, RwLock};

pub use catalogue::*;

/// Where every error page is published.
pub const DOCS_ERRORS_BASE: &str = "https://docs.ebpfsentinel.io/errors/";

/// The prefixes the catalogue in this crate holds, with the area each names.
pub const AREAS: &[(&str, &str)] = &[
    ("KRN", "kernel"),
    ("CFG", "configuration"),
    ("EBPF", "ebpf"),
    ("API", "api"),
    ("CLI", "cli"),
];

/// A stable error code, such as `CFG-004`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErrorCode(&'static str);

impl ErrorCode {
    /// A code from its text. The catalogue tests and the registry check the
    /// form; this constructor does not, so it can build constants.
    #[must_use]
    pub const fn new(code: &'static str) -> Self {
        Self(code)
    }

    /// The code as text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// The prefix before the dash.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        self.0.split_once('-').map_or(self.0, |(p, _)| p)
    }

    /// The page that explains this code.
    #[must_use]
    pub fn doc_url(self) -> String {
        format!("{DOCS_ERRORS_BASE}{}", self.0)
    }

    /// The suffix a message carries on a terminal or in a text log:
    /// ` (see <url>)`.
    #[must_use]
    pub fn see(self) -> String {
        format!(" (see {})", self.doc_url())
    }

    /// The catalogue entry, from this crate's catalogue or a registered one.
    #[must_use]
    pub fn entry(self) -> Option<ErrorEntry> {
        find(self.0)
    }

    /// Whether `code` has the form `<PREFIX>-<NNN>`: three or four capital
    /// letters, a dash, three digits.
    #[must_use]
    pub fn well_formed(code: &str) -> bool {
        let Some((prefix, number)) = code.split_once('-') else {
            return false;
        };
        (3..=4).contains(&prefix.len())
            && prefix.bytes().all(|b| b.is_ascii_uppercase())
            && number.len() == 3
            && number.bytes().all(|b| b.is_ascii_digit())
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// One entry of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorEntry {
    pub code: ErrorCode,
    /// One fixed line, the page's title. Never a variable part.
    pub title: &'static str,
    /// The area the prefix names.
    pub area: &'static str,
    /// The HTTP status of an API refusal; `None` elsewhere.
    pub status: Option<u16>,
    /// No longer emitted. The entry and its page stay.
    pub retired: bool,
}

impl ErrorEntry {
    /// An entry still emitted.
    #[must_use]
    pub const fn new(code: &'static str, area: &'static str, title: &'static str) -> Self {
        Self {
            code: ErrorCode::new(code),
            title,
            area,
            status: None,
            retired: false,
        }
    }

    /// An API entry with the status it answers.
    #[must_use]
    pub const fn api(code: &'static str, status: u16, title: &'static str) -> Self {
        Self {
            code: ErrorCode::new(code),
            title,
            area: "api",
            status: Some(status),
            retired: false,
        }
    }
}

/// A message carrying a code, rendered as the message then ` (see <url>)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodedMessage {
    pub code: ErrorCode,
    pub message: String,
}

impl CodedMessage {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CodedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.message, self.code.see())
    }
}

impl std::error::Error for CodedMessage {}

/// Split a rendered line into the message and the code its link names, when
/// it ends with one. A printer walking a chain of errors uses it to put the
/// link once, at the end of the top line.
#[must_use]
pub fn split_link(line: &str) -> (&str, Option<ErrorCode>) {
    let Some(rest) = line.strip_suffix(')') else {
        return (line, None);
    };
    let marker = format!(" (see {DOCS_ERRORS_BASE}");
    let Some(at) = rest.rfind(&marker) else {
        return (line, None);
    };
    let code = &rest[at + marker.len()..];
    match find(code) {
        Some(entry) => (&line[..at], Some(entry.code)),
        None => (line, None),
    }
}

/// Why a registration was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    Malformed(&'static str),
    Duplicate(&'static str),
    PrefixHeld(&'static str),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(c) => write!(f, "error code `{c}` is not of the form ABC-123"),
            Self::Duplicate(c) => write!(f, "error code `{c}` is already registered"),
            Self::PrefixHeld(c) => {
                write!(
                    f,
                    "error code `{c}` uses a prefix the agent's catalogue holds"
                )
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// The codes a binary built on these crates adds at start-up.
pub struct ErrorRegistry;

static REGISTERED: RwLock<Vec<ErrorEntry>> = RwLock::new(Vec::new());

impl ErrorRegistry {
    /// Add `entries`, all or none.
    ///
    /// # Errors
    /// A malformed code, a code already known, or a prefix this crate's
    /// catalogue holds.
    pub fn register(entries: &[ErrorEntry]) -> Result<(), RegistryError> {
        // A push is the only write, so a poisoned list is still a valid one.
        let mut registered = REGISTERED.write().unwrap_or_else(PoisonError::into_inner);
        let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
        for entry in entries {
            let code = entry.code.as_str();
            if !ErrorCode::well_formed(code) {
                return Err(RegistryError::Malformed(code));
            }
            if AREAS.iter().any(|(p, _)| *p == entry.code.prefix()) {
                return Err(RegistryError::PrefixHeld(code));
            }
            if seen.contains(&code) || registered.iter().any(|e| e.code == entry.code) {
                return Err(RegistryError::Duplicate(code));
            }
            seen.push(code);
        }
        registered.extend_from_slice(entries);
        Ok(())
    }

    /// Every registered entry.
    #[must_use]
    pub fn registered() -> Vec<ErrorEntry> {
        REGISTERED
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The entry for `code`, in this crate's catalogue or a registered one.
#[must_use]
pub fn find(code: &str) -> Option<ErrorEntry> {
    CATALOGUE
        .iter()
        .find(|e| e.code.as_str() == code)
        .copied()
        .or_else(|| {
            REGISTERED
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .find(|e| e.code.as_str() == code)
                .copied()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_well_formed_and_under_their_area() {
        let mut seen = std::collections::HashSet::new();
        for entry in CATALOGUE {
            let code = entry.code.as_str();
            assert!(ErrorCode::well_formed(code), "{code} is malformed");
            assert!(seen.insert(code), "{code} appears twice");
            let area = AREAS
                .iter()
                .find(|(p, _)| *p == entry.code.prefix())
                .map(|(_, a)| *a);
            assert_eq!(area, Some(entry.area), "{code} sits under the wrong area");
            assert!(!entry.title.is_empty(), "{code} has no title");
            assert_eq!(
                entry.status.is_some(),
                entry.area == "api",
                "{code}: a status belongs to API entries alone"
            );
        }
    }

    #[test]
    fn numbers_run_from_one_per_prefix_without_a_hole() {
        for (prefix, _) in AREAS {
            let mut numbers: Vec<u16> = CATALOGUE
                .iter()
                .filter(|e| e.code.prefix() == *prefix)
                .filter_map(|e| e.code.as_str().split_once('-')?.1.parse().ok())
                .collect();
            numbers.sort_unstable();
            let expected: Vec<u16> = (1..=u16::try_from(numbers.len()).unwrap_or(0)).collect();
            assert_eq!(numbers, expected, "{prefix} numbers have a hole");
        }
    }

    #[test]
    fn every_code_renders_its_link_and_nothing_else() {
        for entry in CATALOGUE {
            let url = entry.code.doc_url();
            assert_eq!(
                url,
                format!("https://docs.ebpfsentinel.io/errors/{}", entry.code)
            );
            assert!(!url.contains('?') && !url.contains('#'));
        }
    }

    #[test]
    fn a_coded_message_ends_with_its_link_and_splits_back() {
        let m = CodedMessage::new(KRN_KERNEL_BELOW_FLOOR, "kernel 6.12 is below 6.18.");
        let line = m.to_string();
        assert_eq!(
            line,
            "kernel 6.12 is below 6.18. (see https://docs.ebpfsentinel.io/errors/KRN-001)"
        );
        assert_eq!(
            split_link(&line),
            ("kernel 6.12 is below 6.18.", Some(KRN_KERNEL_BELOW_FLOOR))
        );
        assert_eq!(split_link("plain (text)"), ("plain (text)", None));
    }

    #[test]
    fn the_registry_refuses_what_it_must_and_finds_what_it_took() {
        let held = [ErrorEntry::new("KRN-900", "kernel", "x")];
        assert_eq!(
            ErrorRegistry::register(&held),
            Err(RegistryError::PrefixHeld("KRN-900"))
        );
        let bad = [ErrorEntry::new("zz-1", "zz", "x")];
        assert_eq!(
            ErrorRegistry::register(&bad),
            Err(RegistryError::Malformed("zz-1"))
        );
        let twice = [
            ErrorEntry::new("TST-001", "test", "x"),
            ErrorEntry::new("TST-001", "test", "y"),
        ];
        assert_eq!(
            ErrorRegistry::register(&twice),
            Err(RegistryError::Duplicate("TST-001"))
        );
        assert!(find("TST-001").is_none(), "a refused batch adds nothing");
        let ok = [ErrorEntry::new("TST-002", "test", "A test code")];
        assert_eq!(ErrorRegistry::register(&ok), Ok(()));
        assert_eq!(find("TST-002").map(|e| e.title), Some("A test code"));
        assert_eq!(
            ErrorRegistry::register(&ok),
            Err(RegistryError::Duplicate("TST-002"))
        );
    }
}
