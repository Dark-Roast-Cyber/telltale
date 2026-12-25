//! The positions of a growing store's entries within their sessions.

use serde_json::json;

use super::{entry, fixture, options, rows};
use crate::acquisition::acquire_source;

/// Rows are read by session, so a row of an earlier session moves every later one in
/// the store, but none in its own session. Two stored IDs that are reported as one
/// session share its positions.
#[test]
fn a_row_of_an_earlier_session_changes_no_position() {
    let quiet = |id: &str| entry(id, json!({"role":"user","content":"hello"}));
    let read = |earlier: usize, later: &[(&str, usize)]| {
        let ids = (0..earlier).map(|index| format!("a{index}"));
        let mut stored = rows("a", ids.map(|id| quiet(&id)).collect());
        for (session, count) in later {
            // A row that is not read has a position as well.
            let mut entries = vec![json!("no frame")];
            entries.extend((0..*count).map(|index| quiet(&format!("{session}{index}"))));
            stored.extend(rows(session, entries));
        }
        let (_directory, source) = fixture(&stored);
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.quarantined[0].source_sequence, earlier as u64);
        batch.session_positions.unwrap()
    };
    assert_eq!(read(1, &[("b", 2)]), [0, 0, 1, 2]);
    assert_eq!(read(3, &[("b", 2)]), [0, 1, 2, 0, 1, 2]);
    let one = [("cafe\u{301}", 1), ("caf\u{e9}", 1)];
    assert_eq!(read(1, &one), [0, 0, 1, 2, 3]);
}
