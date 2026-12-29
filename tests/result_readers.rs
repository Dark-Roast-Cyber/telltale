//! What a tool returned is kept as its source wrote it, for the rules. Text of a cut
//! result can be withheld from display (`ToolObservation::shown_result`), so each place
//! that takes the raw text is listed here with why it may. A new one fails this test:
//! read `shown_result` for whatever is shown, or list the place.

use std::collections::BTreeMap;
use std::path::Path;

const RAW: [&str; 6] = [
    ".result()",
    ".result_or_text()",
    ".searchable_result()",
    "borrow_tool_result_text(",
    "read_evidence(",
    ".text(\"tool_result\")",
];

/// Lines with a raw reader, by file, and why.
const READERS: &[(&str, usize, &str)] = &[
    (
        "crates/telltale-detect/src/v2/actions.rs",
        2,
        "rules: the view that they match; its evidence asks `result_withheld`",
    ),
    (
        "crates/telltale-detect/src/v2/rule_v1.rs",
        5,
        "rules: matching, and digests of matches; `evidence_material` asks `withholds_result`",
    ),
    (
        "crates/telltale-detect/src/v2/selector.rs",
        20,
        "rules: what a selector reads",
    ),
    (
        "crates/telltale-sources/src/sources/codex/canonical.rs",
        3,
        "sources: builds the call",
    ),
    (
        "crates/telltale/src/session_records.rs",
        1,
        "display: only where the call does not withhold its result",
    ),
];

#[test]
fn raw_result_text_is_read_for_matching_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut todo = vec![root.join("src")];
    for package in std::fs::read_dir(root.join("crates")).unwrap() {
        let package = package.unwrap().path();
        // It defines them.
        if !package.ends_with("telltale-schema") {
            todo.push(package.join("src"));
        }
    }
    let mut found = BTreeMap::new();
    while let Some(path) = todo.pop() {
        if path.is_dir() {
            todo.extend(
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        let name = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        if !name.ends_with(".rs") || name.ends_with("tests.rs") || name.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = text.lines().map(str::trim_start);
        let raw = lines.filter(|line| {
            !line.starts_with("//") && RAW.iter().any(|reader| line.contains(reader))
        });
        match raw.count() {
            0 => {}
            count => _ = found.insert(name, count),
        }
    }
    let listed = READERS
        .iter()
        .map(|(name, count, _)| ((*name).to_owned(), *count));
    assert_eq!(found, listed.collect(), "see the head of this file");
}
