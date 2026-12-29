//! What an entry without an ID is known by in a store that goes on growing.

use serde_json::{Value, json};

use super::{ROW, SESSION, entry, fixture, header, options, rows, transcript_read};
use crate::acquisition::acquire_source;
use crate::sources::openclaw::sqlite::extract_openclaw_sqlite_records;

fn call(command: &str) -> Value {
    let mut entry = entry(
        "",
        json!({"role":"assistant","content":[
            {"type":"toolCall","id":"call","name":"exec","arguments":{"command":command}}]}),
    );
    entry.as_object_mut().unwrap().remove("id");
    entry
}

/// Rows are read by session, so a row of an earlier session moves every later
/// one in the store, but none in its own session.
#[test]
fn a_row_of_an_earlier_session_changes_no_position_and_no_identity() {
    let read = |earlier: usize| {
        let mut stored = vec![header("a")];
        stored.extend((0..earlier).map(|_| call("ls")));
        let mut stored = rows("a", stored);
        // A row that is not an entry has a position as well.
        let later = vec![header("b"), json!([]), call("pwd"), call("pwd")];
        stored.extend(rows("b", later));
        let (_directory, source) = fixture(&stored);
        let positions = extract_openclaw_sqlite_records(&source, false, None).unwrap();
        for record in &positions.records {
            let row = record.source_sequence as usize;
            assert_eq!(record.session_position, positions.session_positions[row]);
        }
        let batch = acquire_source(&source, options()).unwrap();
        let of_later = batch.observations.iter().filter(|observation| {
            observation
                .session_id()
                .is_some_and(|session| session.value() == "b")
        });
        let ids = of_later.map(|observation| observation.observation_id().to_owned());
        let ids = ids.collect::<Vec<_>>();
        (positions.session_positions, ids)
    };
    let (positions, identities) = read(1);
    assert_eq!(positions, [0, 1, 0, 1, 2, 3]);
    // Each of the two is a message and its call.
    let distinct = identities.iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(distinct.len(), 4);
    assert_eq!(read(3), (vec![0, 1, 2, 3, 0, 1, 2, 3], identities));
}

/// Two stored IDs that are reported as one session share its positions, which rows of
/// an earlier session do not move.
#[test]
fn ids_reported_as_one_session_share_its_positions() {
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

/// Bytes that are no text cost the transcript that entry, as they do a scan.
#[test]
fn a_transcript_leaves_out_only_an_entry_that_is_no_text() {
    let said = |id: &str| entry(id, json!({"role":"user","content":id,"timestamp":1}));
    for value in ["cast(x'ff' as text)", "x'ff'", "5"] {
        let (_directory, source) = fixture(&[
            (SESSION, 0, header(SESSION)),
            (SESSION, 1, said("before")),
            (SESSION, 2, said("damaged")),
            (SESSION, 3, said("after")),
        ]);
        let connection = rusqlite::Connection::open(&source.path).unwrap();
        // The store declares its columns strictly; one that does not takes any value.
        connection
            .execute_batch(
                "CREATE TABLE loose AS SELECT * FROM transcript_events; \
                 DROP TABLE transcript_events; ALTER TABLE loose RENAME TO transcript_events;",
            )
            .unwrap();
        let damage = format!("UPDATE transcript_events SET event_json = {value} WHERE seq = 2");
        assert_eq!(connection.execute(&damage, []).unwrap(), 1);
        let batch =
            transcript_read(&source, None, crate::source_read::PRODUCTION_SOURCE_BYTES).unwrap();
        let rows = batch.entries.iter().map(|entry| entry.position >> ROW);
        assert_eq!(rows.collect::<Vec<_>>(), [1, 3], "{value}");
        let [unit] = batch.quarantined.as_slice() else {
            panic!("{value}: {:?}", batch.quarantined)
        };
        assert!(
            unit.is_damage() && unit.source_sequence == 2,
            "{value}: {unit:?}"
        );
    }
}
