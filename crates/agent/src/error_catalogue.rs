//! The published catalogue of error codes, `errors.json` at the tree root.
//!
//! The documentation reads it to hold one page per code; a binary adding its
//! own prefixes writes a file of the same shape for its entries.

use domain::error_code::ErrorEntry;
use serde_json::{Value, json};

/// The document for `entries`, sorted by code.
#[must_use]
pub fn published(entries: &[ErrorEntry]) -> Value {
    let mut rows: Vec<&ErrorEntry> = entries.iter().collect();
    rows.sort_by(|a, b| a.code.as_str().cmp(b.code.as_str()));
    let errors: Vec<Value> = rows
        .into_iter()
        .map(|e| {
            json!({
                "code": e.code.as_str(),
                "title": e.title,
                "area": e.area,
                "status": e.status,
                "retired": e.retired,
            })
        })
        .collect();
    json!({ "errors": errors })
}

/// The text of the file for `entries`, ending in a newline.
///
/// # Errors
///
/// Never in practice: the document is built of strings, numbers and
/// booleans.
pub fn render(entries: &[ErrorEntry]) -> serde_json::Result<String> {
    let mut text = serde_json::to_string_pretty(&published(entries))?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::error_code::CATALOGUE;

    #[test]
    fn the_published_file_is_the_catalogue() {
        let file: Value = serde_json::from_str(include_str!("../../../errors.json"))
            .expect("errors.json is valid JSON");
        assert_eq!(
            file,
            published(CATALOGUE),
            "errors.json is stale: run cargo xtask emit-errors"
        );
    }

    #[test]
    fn the_file_is_sorted_by_code() {
        let doc = published(CATALOGUE);
        let codes: Vec<&str> = doc["errors"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|e| e["code"].as_str().expect("a code"))
            .collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        assert_eq!(codes, sorted);
    }
}
