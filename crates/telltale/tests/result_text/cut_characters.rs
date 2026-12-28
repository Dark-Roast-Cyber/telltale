//! Half of a UTF-16 pair in a record, as a harness in JavaScript writes it
//! after cutting text by length. It costs that half and nothing beside it.

use super::*;

const HALF: &str = "@half@";

/// Writes the escape of a half where the stores hold [`HALF`].
fn cut(source: &Source, escape: &str) {
    if source.kind == SourceKind::Jsonl {
        let text = std::fs::read_to_string(&source.path).unwrap();
        assert!(text.contains(HALF));
        std::fs::write(&source.path, text.replace(HALF, escape)).unwrap();
    }
    #[cfg(feature = "opencode-sqlite")]
    if source.kind != SourceKind::Jsonl {
        let (table, column) = match source.client {
            ClientId::OpenCode => ("session_message", "data"),
            _ => ("transcript_events", "event_json"),
        };
        let update = format!("UPDATE {table} SET {column} = replace({column}, ?1, ?2)");
        let store = Connection::open(&source.path).unwrap();
        assert!(store.execute(&update, [HALF, escape]).unwrap() > 0);
    }
}

#[test]
fn half_a_character_costs_nothing_beside_it() {
    let pipeline = synthetic();
    let mut missed = Vec::new();
    // The last is a whole pair, and an escaped backslash before plain text.
    for (escape, read) in [
        (r"\ud83d", "\u{fffd}"),
        (r"\uDE00", "\u{fffd}"),
        (r"\ud83d\ud83d\ude00", "\u{fffd}\u{1f600}"),
        (r"\ud83d\ude00\\ud83d", "\u{1f600}\\ud83d"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let blocks = json!([text_block(&format!("result-needle {HALF}."))]);
        for (case, source) in sources(directory.path(), &blocks) {
            cut(&source, escape);
            let mut scans = pipeline
                .scan_sources_detailed(
                    std::slice::from_ref(&source),
                    &DetailedEvaluationOptions::default(),
                )
                .unwrap();
            let scan = scans.remove(0);
            let (evidence, _) = findings(&scan);
            let whole = format!("result-needle {read}.");
            let found = evidence.iter().filter(|text| text.contains(&whole));
            if found.count() != held(case) || !scan.quarantined().is_empty() {
                missed.push(format!("{case}: {escape}"));
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}

/// A secret beside the half is found, and masked in all that is written.
#[test]
fn a_token_beside_half_a_character_is_found_and_redacted() {
    let pipeline = Pipeline::builder().build().unwrap();
    for text in [
        format!("synthetic {TOKEN}{HALF}"),
        format!("synthetic {HALF}{TOKEN}"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for (case, source) in sources(directory.path(), &json!([text_block(&text)])) {
            cut(&source, r"\ud83d");
            let scan = scan(&pipeline, &source, case);
            assert_eq!(findings(&scan).0.len(), held(case), "{case}");
            let events = serde_json::to_string(&scan.events).unwrap();
            let output = format!("{events}{:?}", scan.action_findings);
            assert!(!output.contains(TOKEN), "{case}: token is redacted");
        }
    }
}

/// A half inside a credential leaves none of its parts in what is written: they are
/// as they are beside the character that stands for the half.
#[test]
fn a_token_broken_by_half_a_character_is_not_written() {
    let pipeline = Pipeline::builder().build().unwrap();
    let (start, rest) = TOKEN.split_at(20);
    let text = format!("synthetic api_key={start}{HALF}{rest} end; {TOKEN}");
    let directory = tempfile::tempdir().unwrap();
    for (case, source) in sources(directory.path(), &json!([text_block(&text)])) {
        cut(&source, r"\ud83d");
        let scan = scan(&pipeline, &source, case);
        let events = serde_json::to_string(&scan.events).unwrap();
        let output = format!("{events}{:?}", scan.action_findings);
        for part in [start, rest] {
            assert!(!output.contains(part), "{case}: {part}");
        }
    }
}
