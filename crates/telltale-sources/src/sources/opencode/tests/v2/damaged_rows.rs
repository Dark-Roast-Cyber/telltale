//! One damaged row costs only itself: it is left out and reported by its place,
//! hides no other row and never stops the store. A store whose rows are all
//! unreadable has another format and still fails.

use super::*;
use crate::acquisition::{ResumePosition, SourceRead, acquire_opencode_read, resume_descriptor};
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};
use crate::sources::opencode::session_message::{SessionTranscript, read_session_transcript};
use crate::sources::opencode::session_message_canonical::SessionMessageProjector;

const HOUR: i64 = 3_600_000;
const SECRET: &str = "synthetic-secret-marker";
const OVER: &str = "replace(hex(zeroblob(4718592)), '0', 'x')";

/// A store of OpenCode's tables without their constraints, with healthy rows
/// around the row `msg_bad` at `T0 + HOUR`.
fn store() -> Store {
    let store = Store::new(&V2_SCHEMA.replace("NOT NULL", ""));
    store
        .connection
        .execute_batch("pragma foreign_keys = off")
        .unwrap();
    store.session("ses_synthetic");
    store.session("ses_other");
    for (seq, time) in [(1, T0), (3, T0 + HOUR), (4, T0 + 2 * HOUR)] {
        store.message(&format!("msg_{seq}"), seq, time, user("healthy", T0));
    }
    store.message_in("ses_other", "msg_bad", 2, T0 + HOUR, user(SECRET, T0));
    store
}

fn damage(store: &Store, set: &str) {
    let sql = format!("update session_message set {set} where id = 'msg_bad'");
    assert_eq!(store.connection.execute(&sql, []).unwrap(), 1);
}

fn read(store: &Store, from: Option<i64>) -> Result<AcquisitionBatch, AcquisitionError> {
    let descriptor = resume_descriptor(&store.source).unwrap();
    let read = match from {
        None => descriptor.bootstrap(),
        Some(checkpoint) => descriptor.resume(&[ResumePosition {
            stream: "session_part",
            checkpoint,
            draining: false,
            continue_after: None,
        }]),
    };
    let options = AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap());
    acquire_opencode_read(&store.source, options, SourceRead { ..read })
}

fn ids(batch: &AcquisitionBatch) -> Vec<&str> {
    let ids = batch.observations.iter();
    ids.map(|item| item.source().native_id().unwrap()).collect()
}

/// The place and code of the one unit of `batch`.
fn unit(batch: &AcquisitionBatch) -> (String, &'static str) {
    let [unit] = batch.quarantined.as_slice() else {
        panic!("{:?}", batch.quarantined)
    };
    (unit.native_id.clone(), unit.code)
}

#[test]
fn a_damaged_row_costs_only_itself_and_is_named_by_its_place() {
    for damaged in [
        "seq = 'one'",
        "seq = -1",
        "seq = null",
        "data = 'not json synthetic-secret-marker'",
        "data = '[\"synthetic-secret-marker\"]'",
        "data = null",
        "data = '{\"id\":\"other\",\"text\":\"synthetic-secret-marker\"}'",
        "data = '{\"type\":\"user\",\"text\":\"synthetic-secret-marker\"}'",
        "type = null",
        "type = x'00'",
        &format!("type = {OVER}"),
        "session_id = null",
        "session_id = ''",
        "session_id = 'synthetic-secret-marker/x'",
        "session_id = 'synthetic-secret-marker' || char(10)",
        "session_id = replace(hex(zeroblob(2500)), '0', 'x')",
        &format!("session_id = {OVER}"),
    ] {
        let store = store();
        damage(&store, damaged);
        for from in [None, Some(T0), Some(T0 + 2 * HOUR), Some(T0 + HOUR)] {
            let batch = read(&store, from).unwrap();
            assert!(ids(&batch).contains(&"msg_4"), "{damaged}");
            assert_eq!(batch.progress.high_water(), Some(T0 + 2 * HOUR));
            if from == Some(T0 + 2 * HOUR) {
                // The position is past the row.
                assert!(batch.quarantined.is_empty(), "{damaged}");
                continue;
            }
            assert!(ids(&batch).contains(&"msg_3"), "{damaged}");
            let (place, code) = unit(&batch);
            assert!(place.starts_with("row-4-"), "{damaged}: {place}");
            assert_eq!(code, "invalid_native_row", "{damaged}");
            let shown = format!("{:?}", batch.quarantined);
            assert!(!shown.contains(SECRET), "{shown}");
            assert_eq!(
                batch.accounting.coverage,
                crate::acquisition::AccountingCoverage::PartialSource
            );
        }
    }
}

#[test]
fn a_row_with_an_unusable_id_costs_only_itself() {
    for id in ["null", "''", "'synthetic-secret-marker/x'", OVER] {
        let store = store();
        damage(&store, &format!("id = {id}"));
        let batch = read(&store, None).unwrap();
        assert_eq!(ids(&batch), ["msg_1", "msg_3", "msg_4"], "{id:.40}");
        let (place, code) = unit(&batch);
        assert!(place.starts_with("row-4-"));
        assert_eq!(code, "invalid_native_row");
    }
}

/// Its place changes when the row does, so a caller can tell a known row from
/// one that was damaged again.
#[test]
fn an_unchanged_row_keeps_its_place_and_a_changed_one_does_not() {
    let store = store();
    damage(&store, "data = 'not json'");
    let place = |store: &Store| unit(&read(store, None).unwrap()).0;
    let first = place(&store);
    assert_eq!(place(&store), first);
    damage(&store, "data = 'still not json'");
    assert_ne!(place(&store), first);
    damage(&store, "data = '{\"text\":\"repaired\"}'");
    let batch = read(&store, None).unwrap();
    assert!(batch.quarantined.is_empty());
    assert!(ids(&batch).contains(&"msg_bad"));
}

/// It has no place in the order: it is reported by every read that starts a
/// scan, and neither moves the position nor holds it.
#[test]
fn a_row_without_a_time_is_reported_and_does_not_touch_the_position() {
    for time in ["'late'", "null", "0.5", "x'00'", OVER] {
        let store = store();
        damage(&store, &format!("time_updated = {time}"));
        for from in [None, Some(T0), Some(T0 + 2 * HOUR)] {
            let batch = read(&store, from).unwrap();
            assert!(ids(&batch).contains(&"msg_4"), "{time:.20}");
            assert!(!ids(&batch).contains(&"msg_bad"));
            assert_eq!(batch.progress.high_water(), Some(T0 + 2 * HOUR));
            let (place, code) = unit(&batch);
            assert!(place.starts_with("row-4-"));
            assert_eq!(code, "untimed_native_row");
        }
    }
}

/// Real values sort between the integers and text after them, so neither may
/// end a page early.
#[test]
fn rows_without_a_time_end_no_page() {
    let store = store();
    store.connection.execute_batch("begin").unwrap();
    for seq in 10..1_300 {
        let id = format!("msg_x{seq}");
        store.message(&id, seq, T0 + 3 * HOUR, user("untimed", T0));
    }
    store
        .connection
        .execute_batch(&format!(
            "update session_message set time_updated = {}.5 where seq >= 10; commit",
            T0 + HOUR
        ))
        .unwrap();
    store.message("msg_new", 2_000, T0 + 4 * HOUR, user("new", T0));
    let bounds = Bounds {
        named: 1_000,
        ..PRODUCTION
    };
    let batch = with_bounds(bounds, || read(&store, Some(T0)).unwrap());
    assert_eq!(
        ids(&batch),
        ["msg_bad", "msg_1", "msg_3", "msg_4", "msg_new"]
    );
    let named = batch.quarantined.iter();
    let named = named
        .filter(|unit| unit.code == "untimed_native_row")
        .count();
    let rest = batch.quarantined.iter().find_map(|unit| unit.stands_for());
    assert_eq!((named, rest), (1_000, Some(290)));
}

/// The session's row is not a message: its unusable agent or model costs that
/// value, once for the session, and none of its messages.
#[test]
fn an_unusable_agent_or_model_costs_that_value() {
    let large_model = format!("'{{\"id\":\"m\",\"x\":\"' || {OVER} || '\"}}'");
    for set in [
        &format!("agent = {OVER}"),
        "agent = replace(hex(zeroblob(2500)), '0', 'x')",
        "agent = 'a' || char(10)",
        "agent = x'00'",
        &format!("model = {large_model}"),
        "model = 'not json'",
        "model = '[1]'",
        "model = '{\"id\":{\"a\":1},\"providerID\":\"p\"}'",
    ] {
        let store = store();
        let sql = format!("update session_v2 set {set} where id = 'ses_synthetic'");
        store.connection.execute(&sql, []).unwrap();
        let batch = read(&store, None).unwrap();
        assert_eq!(ids(&batch).len(), 4, "{set:.40}");
        let (_, code) = unit(&batch);
        assert_eq!(code, "unusable_session_metadata", "{set:.40}");
        assert_eq!(
            batch.quarantined[0].session_id.as_deref(),
            Some("ses_synthetic")
        );
        let sessions = &batch.accounting.sessions;
        let of = |id: &str| {
            let session = sessions.iter().find(|item| item.session_id.value() == id);
            session.unwrap().metadata.clone()
        };
        assert_eq!(of("ses_other").agent.known(), Some("build"));
        // The other value of the same row stays.
        if set.starts_with("agent") {
            assert_eq!(of("ses_synthetic").model.known(), Some("synthetic-model"));
        } else {
            assert_eq!(of("ses_synthetic").agent.known(), Some("build"));
        }
    }
}

/// A large value of a session is loaded for no message, so it fills no read.
#[test]
fn a_large_model_does_not_fill_a_read_of_many_messages() {
    let store = store();
    store
        .connection
        .execute_batch(
            "update session_v2 set model = '{\"id\":\"m\",\"x\":\"' || \
             replace(hex(zeroblob(500000)), '0', 'x') || '\"}'; begin",
        )
        .unwrap();
    for seq in 10..210 {
        store.message(&format!("msg_x{seq}"), seq, T0 + seq, user("many", T0));
    }
    store.connection.execute_batch("commit").unwrap();
    for from in [None, Some(T0)] {
        assert_eq!(ids(&read(&store, from).unwrap()).len(), 204);
    }
}

/// What a message itself says of its agent or model is one value too.
#[test]
fn an_unusable_agent_in_a_message_costs_that_value() {
    let store = store();
    damage(
        &store,
        "data = '{\"text\":\"kept\",\"agent\":{\"a\":1},\"model\":\"m\"}'",
    );
    let batch = read(&store, None).unwrap();
    assert!(ids(&batch).contains(&"msg_bad"));
    assert_eq!(unit(&batch).1, "unusable_session_metadata");
}

/// The rule for another format: no selected row can be read, and none of the
/// ten rows stored last can be either.
#[test]
fn a_store_fails_when_none_of_its_last_rows_can_be_read() {
    let broken = |store: &Store, count: i64| {
        for seq in 0..count {
            let id = format!("msg_new{seq}");
            store.message(&id, 100 + seq, T0 + 5 * HOUR + seq, user("x", T0));
        }
        store
            .connection
            .execute(
                "update session_message set data = '[]' where seq >= 100",
                [],
            )
            .unwrap();
    };
    // Nine: a healthy row is among the last ten.
    let damaged = store();
    broken(&damaged, 9);
    let batch = read(&damaged, Some(T0 + 5 * HOUR)).unwrap();
    assert_eq!(batch.quarantined.len(), 9);
    assert_eq!(batch.progress.high_water(), Some(T0 + 5 * HOUR + 8));
    // Ten: every new row has this form.
    let changed = store();
    broken(&changed, 10);
    let error = read(&changed, Some(T0 + 5 * HOUR)).err().unwrap();
    assert_eq!(error, AcquisitionError::SourceRead);
    // A read that still selects a healthy row goes on.
    assert_eq!(ids(&read(&changed, Some(T0)).unwrap()).len(), 4);
    // Healthy rows after a long damaged stretch: it was damage.
    let stretch = store();
    broken(&stretch, 30);
    stretch.message("msg_after", 200, T0 + 9 * HOUR, user("after", T0));
    let descriptor = resume_descriptor(&stretch.source).unwrap();
    let mut window = descriptor.resume(&[ResumePosition {
        stream: "session_part",
        checkpoint: T0 + 5 * HOUR,
        draining: true,
        continue_after: Some(T0 + 4 * HOUR),
    }]);
    window.options.message_limit = 5;
    let options = AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap());
    let batch = acquire_opencode_read(&stretch.source, options, window).unwrap();
    assert!(batch.progress.is_cut());
    assert_eq!(batch.quarantined.len(), 5);
}

/// A new release that stores times in another form writes no row that can be
/// placed: that must not look like some damaged rows for good.
#[test]
fn a_store_whose_last_rows_all_lack_a_time_fails() {
    for (count, fails) in [(9, false), (10, true)] {
        let store = store();
        for seq in 0..count {
            let id = format!("msg_new{seq}");
            store.message(&id, 100 + seq, T0, user("x", T0));
        }
        store
            .connection
            .execute(
                "update session_message set time_updated = '2026-01-01' where seq >= 100",
                [],
            )
            .unwrap();
        for from in [None, Some(T0 + 2 * HOUR)] {
            assert_eq!(read(&store, from).is_err(), fails, "{count}");
        }
    }
}

/// A type this release does not know is a format, not damage.
#[test]
fn an_unknown_message_type_still_fails_the_store() {
    let store = store();
    damage(&store, "type = 'future-variant'");
    assert_eq!(
        mapping_code(read(&store, None).err().unwrap()),
        "unknown_message_variant"
    );
}

/// The parts are rows of their own: a call in one is evaluated although the
/// message's own data cannot be read.
#[test]
fn a_message_with_damaged_data_keeps_its_parts() {
    let store = store();
    store
        .connection
        .execute_batch(
            "create table session_part (message_id text, session_id text, ordinal integer, type text, \
               time_updated integer, data text, primary key (message_id, ordinal)); \
             update session_message set type = 'assistant' where id = 'msg_bad'",
        )
        .unwrap();
    let call = completed_tool("call", "bash", json!({"command": "id"}), "ok", T0);
    store
        .connection
        .execute(
            "insert into session_part values ('msg_bad', 'ses_other', 0, 'tool', ?1, ?2)",
            rusqlite::params![T0 + HOUR, call.to_string()],
        )
        .unwrap();
    damage(&store, "data = 'not json'");
    let batch = read(&store, None).unwrap();
    let calls = batch.observations.iter();
    let calls = calls.filter(|item| item.source().native_id() == Some("msg_bad"));
    assert_eq!(calls.count(), 2, "the request and its result");
    let (place, code) = unit(&batch);
    assert!(place.starts_with("row-4-"));
    assert_eq!(code, "invalid_native_row");
}

/// Finding a row without a time takes a look at every row, so a routine read
/// looks at the ones stored last, and one that starts at the beginning at all.
#[test]
fn a_routine_read_looks_for_untimed_rows_among_the_last_ones() {
    let store = store();
    damage(&store, "time_updated = 'late'");
    store.message("msg_5", 5, T0 + 3 * HOUR, user("later", T0));
    let bounds = |recent_rows| Bounds {
        recent_rows,
        ..PRODUCTION
    };
    for (recent_rows, from, found) in [
        (2, Some(T0), 1),
        (1, Some(T0), 0),
        (1, None, 1),
        (1, Some(i64::MIN), 1),
    ] {
        let batch = with_bounds(bounds(recent_rows), || match from {
            Some(i64::MIN) => acquire_opencode_read(
                &store.source,
                AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
                resume_descriptor(&store.source).unwrap().history(),
            ),
            from => read(&store, from),
        });
        assert_eq!(batch.unwrap().quarantined.len(), found, "{recent_rows}");
    }
}

/// A message is reported by its id only where that is one.
#[test]
fn a_message_left_out_for_room_is_not_named_by_what_its_id_holds() {
    let store = store();
    store
        .connection
        .execute_batch(
            "create table session_part (message_id text, session_id text, ordinal integer, type text, \
               time_updated integer, data text, primary key (message_id, ordinal))",
        )
        .unwrap();
    damage(
        &store,
        "id = 'synthetic-secret-marker/x', session_id = 'synthetic-secret-marker/y'",
    );
    let bounds = Bounds {
        sample_bytes: 100,
        ..PRODUCTION
    };
    let batch = with_bounds(bounds, || read(&store, None).unwrap());
    let sampled = batch.quarantined.iter();
    let sampled = sampled.filter(|unit| unit.code == "older_messages_not_sampled");
    assert_eq!(sampled.count(), 1);
    let shown = format!("{:?}", batch.quarantined);
    assert!(shown.contains("\"row-4"), "{shown}");
    assert!(!shown.contains(SECRET), "{shown}");
}

/// The transcript of a session shows its other messages, and says that one is
/// missing.
#[test]
fn a_transcript_leaves_out_only_the_damaged_row() {
    let store = store();
    damage(&store, "session_id = 'ses_synthetic', data = 'not json'");
    let transcript = read_session_transcript(
        &store.source.path,
        "ses_synthetic",
        0,
        10,
        usize::MAX,
        usize::MAX,
    );
    let SessionTranscript::Rows(rows) = transcript.unwrap() else {
        panic!("ordered")
    };
    let observed_at = ObservedAt::new(OBSERVED_AT).unwrap();
    let mut projector = SessionMessageProjector::new(&observed_at);
    let mapped = rows.records.iter().map(|record| {
        let (observations, left_out) = projector.row(record).unwrap();
        let codes = left_out.iter().map(|left| left.code);
        (record.seq, observations.len(), codes.collect::<Vec<_>>())
    });
    assert_eq!(
        mapped.collect::<Vec<_>>(),
        [
            (1, 1, vec![]),
            (2, 0, vec!["invalid_native_row"]),
            (3, 1, vec![]),
            (4, 1, vec![]),
        ]
    );
}
