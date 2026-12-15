//! How a failed run is printed.
//!
//! A refusal carrying an error code ends with ` (see <url>)`. Wrapped in
//! context, the code would land on a `Caused by` line in the middle of the
//! output; this printer puts the link once, at the end of the top line, and
//! takes it off every line below. With two coded errors in the chain, the
//! innermost names the cause and its link is the one printed.

use domain::error_code::{ErrorCode, split_link};

/// The text a failed run prints, without a trailing newline.
#[must_use]
pub fn render(err: &anyhow::Error) -> String {
    let mut code: Option<ErrorCode> = None;
    let mut lines: Vec<String> = Vec::new();
    for cause in err.chain() {
        let rendered = cause.to_string();
        let (message, found) = split_link(&rendered);
        if found.is_some() {
            code = found;
        }
        lines.push(message.to_string());
    }
    let mut out = String::from("Error: ");
    out.push_str(lines.first().map_or("", String::as_str));
    if let Some(code) = code {
        out.push_str(&code.see());
    }
    if lines.len() > 1 {
        out.push_str("\n\nCaused by:");
        for line in &lines[1..] {
            out.push_str("\n    ");
            out.push_str(line);
        }
    }
    out
}

/// Print a failed run on standard error and leave with status 1.
pub fn exit(err: &anyhow::Error) -> ! {
    eprintln!("{}", render(err));
    std::process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::error_code::{CodedMessage, KRN_BPF_TOKEN_UNAVAILABLE, KRN_KERNEL_BELOW_FLOOR};

    #[test]
    fn the_link_goes_once_at_the_end_of_the_top_line() {
        let err = anyhow::Error::new(CodedMessage::new(KRN_KERNEL_BELOW_FLOOR, "too old."))
            .context("start-up refused");
        assert_eq!(
            render(&err),
            "Error: start-up refused (see https://docs.ebpfsentinel.io/errors/KRN-001)\n\n\
             Caused by:\n    too old."
        );
    }

    #[test]
    fn the_innermost_code_wins() {
        let inner = CodedMessage::new(KRN_BPF_TOKEN_UNAVAILABLE, "no token.");
        let err =
            anyhow::Error::new(inner).context(CodedMessage::new(KRN_KERNEL_BELOW_FLOOR, "outer."));
        let out = render(&err);
        assert!(out.starts_with("Error: outer. (see https://docs.ebpfsentinel.io/errors/KRN-003)"));
        assert_eq!(out.matches("(see ").count(), 1);
    }

    #[test]
    fn an_uncoded_error_prints_as_before() {
        let err = anyhow::anyhow!("plain");
        assert_eq!(render(&err), "Error: plain");
    }
}
