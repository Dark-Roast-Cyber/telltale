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
        "data = 'not json synthetic-secret-marker'",
        "data = '[\"synthetic-secret-marker\"]'",
        "data = null",
        "type = null",
        "type = x'00'",
        &format!("type = {OVER}"),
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

/// A row without a usable id, session or position still says what happened. It
/// is evaluated as a message of its own, and reported by its place.
#[test]
fn a_row_is_evaluated_without_the_column_that_names_or_places_it() {
    let long_session = "session_id = replace(hex(zeroblob(2500)), '0', 'x')";
    let over_id = format!("id = {OVER}");
    for (set, expected) in [
        ("id = null", "unusable_record_id"),
        ("id = ''", "unusable_record_id"),
        ("id = 'synthetic-secret-marker/x'", "unusable_record_id"),
        ("id = 'a' || char(10)", "unusable_record_id"),
        ("id = x'00'", "unusable_record_id"),
        ("id = 'unusable-record-0'", "unusable_record_id"),
        (over_id.as_str(), "unusable_record_id"),
        (
            "id = replace(hex(zeroblob(2049)), '0', 'x')",
            "unusable_record_id",
        ),
        ("session_id = null", "unusable_session_id"),
        ("session_id = ''", "unusable_session_id"),
        (
            "session_id = 'synthetic-secret-marker/x'",
            "unusable_session_id",
        ),
        ("session_id = 'a' || char(10)", "unusable_session_id"),
        ("session_id = 'unusable-session-0'", "unusable_session_id"),
        (long_session, "unusable_session_id"),
        ("session_id = null, id = null", "unusable_session_id"),
        ("seq = 'one'", "unusable_sequence"),
        ("seq = -1", "unusable_sequence"),
        ("seq = null", "unusable_sequence"),
    ] {
        let store = store();
        damage(&store, set);
        let first = read(&store, None).unwrap();
        let own = |batch: &AcquisitionBatch| {
            let rows = batch.observations.iter();
            let mut rows = rows.filter(|item| {
                let id = item.source().native_id().unwrap();
                !["msg_1", "msg_3", "msg_4"].contains(&id)
            });
            let own = rows.next().unwrap();
            assert!(rows.next().is_none(), "{set}");
            let session = own.session_id().unwrap().value().to_owned();
            (own.observation_id().to_owned(), session)
        };
        let (identity, session) = own(&first);
        assert_eq!(first.observations.len(), 4, "{set}");
        assert_eq!(
            session.starts_with("unusable-session-"),
            expected == "unusable_session_id",
            "{set}"
        );
        assert_ne!(session, "ses_synthetic", "{set}");
        let (place, code) = unit(&first);
        assert!(place.starts_with("row-4-"), "{set}: {place}");
        assert_eq!(code, expected, "{set}");
        assert!(!format!("{:?}", first.quarantined).contains(SECRET));
        assert_eq!(first.progress.high_water(), Some(T0 + 2 * HOUR));
        // Another read, and one after a write of something else, agree.
        store.message("msg_4b", 9, T0 + 2 * HOUR, user("later", T0));
        store
            .connection
            .execute("delete from session_message where id = 'msg_4b'", [])
            .unwrap();
        for from in [None, Some(T0)] {
            assert_eq!(own(&read(&store, from).unwrap()).0, identity, "{set}");
        }
    }
}

/// Messages that state no session are not evaluated as one. Those that state
/// the same unusable one are, as in every other client.
#[test]
fn only_messages_that_state_one_session_are_joined() {
    for (session, count) in [
        ("null", 4),
        ("x'ff'", 4),
        ("cast(x'ff' as text)", 4),
        ("'a/b'", 1),
    ] {
        let store = store();
        store
            .connection
            .execute_batch(&format!(
                "update session_message set session_id = {session}"
            ))
            .unwrap();
        let batch = read(&store, None).unwrap();
        let sessions = batch.observations.iter();
        let sessions = sessions.map(|item| item.session_id().unwrap().value());
        let sessions = sessions.collect::<std::collections::BTreeSet<_>>();
        assert_eq!((batch.observations.len(), sessions.len()), (4, count));
    }
}

/// An id of up to 4,096 bytes that observations can carry is the message's own, however
/// odd: it was read before, and its identity must not change.
#[test]
fn a_usable_id_is_kept_whatever_its_length() {
    for id in [
        "' '",
        "'a' || char(9)",
        "replace(hex(zeroblob(2048)), '0', 'x')",
    ] {
        let store = store();
        damage(&store, &format!("id = {id}"));
        let stored: String = store
            .connection
            .query_row(
                "select id from session_message where rowid = 4",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let batch = read(&store, None).unwrap();
        assert!(batch.quarantined.is_empty());
        assert!(ids(&batch).contains(&stored.as_str()));
    }
}

/// Two ids that are written alike are reported as one, so only the one in the form that
/// is reported is a message's own. Which of them that is, one read tells as another does,
/// though it sees one of the two alone.
#[test]
fn ids_that_are_written_alike_are_two_messages() {
    let (composed, decomposed) = ("msg-\u{e9}", "msg-e\u{301}");
    for (first, second) in [(composed, decomposed), (decomposed, composed)] {
        let store = store();
        damage(&store, &format!("id = '{first}'"));
        store.message(second, 9, T0 + 3 * HOUR, user("later", T0));
        let identities = |from| {
            let batch = read(&store, from).unwrap();
            assert_eq!(unit(&batch).1, "unusable_record_id");
            let rows = batch.observations.iter();
            let rows = rows.filter(|item| {
                let id = item.source().native_id().unwrap();
                !["msg_1", "msg_3", "msg_4"].contains(&id)
            });
            rows.map(|item| {
                let id = item.source().native_id().unwrap().to_owned();
                (item.observation_id().to_owned(), id)
            })
            .collect::<Vec<_>>()
        };
        let both = identities(None);
        let [one, other] = &both[..] else {
            panic!("{both:?}")
        };
        assert_ne!(one.0, other.0);
        let own = |id: &&(String, String)| id.1 == composed;
        assert_eq!(both.iter().filter(own).count(), 1);

        // The same where a read sees one of them.
        for (alone, gone) in [(first, second), (second, first)] {
            let store = self::store();
            damage(&store, &format!("id = '{alone}'"));
            let batch = read(&store, None).unwrap();
            let rows = batch.observations.iter();
            let ids = rows.map(|item| item.observation_id().to_owned());
            let ids = ids.collect::<Vec<_>>();
            assert_eq!(
                both.iter().filter(|id| ids.contains(&id.0)).count(),
                1,
                "{gone}"
            );
            assert_eq!(batch.quarantined.is_empty(), alone == composed);
        }
    }
}

/// No two rows stand for one message: not with ids that are missing, that the
/// store holds twice, or that read alike, and not when a deleted row's place is
/// given to another. A row that moves keeps an id that is its own.
#[test]
fn what_stands_for_an_id_is_never_shared() {
    let identities = |store: &Store| {
        let batch = read(store, None).unwrap();
        let ids = batch.observations.iter();
        let ids = ids.map(|item| item.observation_id().to_owned());
        ids.collect::<Vec<_>>()
    };
    let unique = |ids: &[String]| ids.iter().collect::<std::collections::BTreeSet<_>>().len();
    for id in [
        "null",
        "cast(seq as blob)",
        "cast(case seq when 1 then x'2fff' when 2 then x'2ffe' when 3 then x'2ffd' \
         else x'2ffc' end as text)",
    ] {
        let store = store();
        store
            .connection
            .execute_batch(&format!("update session_message set id = {id}"))
            .unwrap();
        let ids = identities(&store);
        assert_eq!((ids.len(), unique(&ids)), (4, 4), "{id}");
    }
    // Without a key on the id, two rows can hold the same one.
    let schema = V2_SCHEMA.replace("NOT NULL", "").replace(
        "`id` text PRIMARY KEY, `session_id`",
        "`id` text, `session_id`",
    );
    let twice = Store::new(&schema);
    twice.session("ses_synthetic");
    twice.message("a/b", 1, T0, user("one", T0));
    twice.message("a/b", 2, T0, user("two", T0));
    let ids = identities(&twice);
    assert_eq!((ids.len(), unique(&ids)), (2, 2));
    // The rowid of the deleted row is given again.
    let reused = store();
    damage(&reused, "id = null");
    let before = identities(&reused);
    reused
        .connection
        .execute_batch("delete from session_message where id is null")
        .unwrap();
    reused.message_in("ses_other", "msg_bad", 2, T0 + HOUR, user("new", T0 + HOUR));
    damage(&reused, "id = null");
    let after = identities(&reused);
    assert_eq!(after.iter().filter(|id| before.contains(id)).count(), 3);
    // So it is when both messages were created at one time.
    for column in ["session_id", "seq"] {
        let reused = store();
        let mut seen = Vec::new();
        for (session, seq) in match column {
            "seq" => [("ses_other", 7), ("ses_other", 8)],
            _ => [("ses_other", 7), ("ses_new", 7)],
        } {
            reused
                .connection
                .execute_batch("delete from session_message where rowid = 4")
                .unwrap();
            reused.message_in(session, "msg_bad", seq, T0 + HOUR, user("same", T0));
            damage(&reused, "id = null");
            let batch = read(&reused, None).unwrap();
            assert!(batch.quarantined[0].native_id.starts_with("row-4-"));
            let own = batch.observations.iter().find(|item| {
                let id = item.source().native_id().unwrap();
                id.starts_with("unusable-record-")
            });
            seen.push(own.unwrap().observation_id().to_owned());
        }
        assert_ne!(seen[0], seen[1], "{column}");
    }
    // A stated id is the row's own: moving the row does not change it.
    let moved = store();
    damage(&moved, "id = 'a/b'");
    let before = identities(&moved);
    moved
        .connection
        .execute_batch("update session_message set rowid = 900 where id = 'a/b'")
        .unwrap();
    assert_eq!(identities(&moved), before);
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
            assert!(ids(&batch).contains(&"msg_bad"), "it is evaluated");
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
    let (untimed, timed) = ids(&batch)
        .into_iter()
        .partition::<Vec<_>, _>(|id| id.starts_with("msg_x"));
    assert_eq!(timed, ["msg_bad", "msg_1", "msg_3", "msg_4", "msg_new"]);
    // The ones stored last are evaluated, and the others counted.
    assert_eq!(untimed.len(), 1_000);
    assert_eq!((untimed[0], untimed[999]), ("msg_x300", "msg_x1299"));
    let not_named = batch
        .quarantined
        .iter()
        .find(|unit| unit.code == "untimed_native_rows_not_named")
        .unwrap();
    assert_eq!(not_named.stands_for(), Some(290));
    assert!(not_named.is_damage() && not_named.is_unread());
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
        let batch = read(&store, from).unwrap();
        assert_eq!(ids(&batch).len(), 204);
        assert!(batch.quarantined.is_empty());
        let session = batch.accounting.sessions.iter();
        let mut session = session.filter(|item| item.session_id.value() == "ses_synthetic");
        assert_eq!(session.next().unwrap().metadata.model.known(), Some("m"));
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
    assert_eq!(error.code(), "malformed_source");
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

/// What cannot be read of a message costs that alone, wherever it is in it.
#[test]
fn a_malformed_entry_or_text_hides_nothing_beside_it() {
    let shell = |status: Value| json!({"type": "shell", "shellID": "sh", "command": "ls", "status": status});
    let with = |entry: Value| {
        let good = tool_entry(
            "call_good",
            None,
            json!({"status": "running", "input": {"command": "ls"}}),
            json!({"created": T0}),
        );
        assistant(json!([entry, good]), T0)
    };
    for (data, code, left) in [
        (with(json!({"type": "future"})), "unusable_content", 1),
        (
            with(json!({"type": "text", "text": 5})),
            "unusable_content",
            1,
        ),
        (
            with(json!({"type": "tool", "id": "c", "name": "bash", "state": 5})),
            "unusable_content",
            1,
        ),
        (with(json!("text")), "unusable_content", 1),
        (
            json!({"type": "assistant", "content": 5}),
            "unreadable_record",
            0,
        ),
        (
            json!({"type": "user", "text": [SECRET]}),
            "unreadable_record",
            0,
        ),
        // The command was started, whatever the row says of its end.
        (shell(json!(5)), "unusable_content", 1),
        (shell(json!("future")), "unusable_content", 1),
    ] {
        let store = store();
        let before = read(&store, None).unwrap().observations.len();
        store.message("msg_odd", 90, T0 + 4 * HOUR, data.clone());
        let batch = read(&store, None).unwrap();
        assert_eq!(unit(&batch), ("msg_odd".to_owned(), code), "{data}");
        assert!(batch.quarantined[0].is_damage() && batch.quarantined[0].is_unread());
        assert_eq!(batch.observations.len(), before + left, "{data}");
        assert_eq!(batch.progress.high_water(), Some(T0 + 4 * HOUR));
        assert!(!format!("{:?}", batch.quarantined).contains(SECRET));

        // When every one of the rows stored last is like it, it is a format, and
        // so is a status that none of them states as this release knows it.
        for seq in 100..110 {
            store.message(
                &format!("msg_{seq}"),
                seq,
                T0 + 20 * HOUR + seq,
                data.clone(),
            );
        }
        let failed = read(&store, Some(T0 + 20 * HOUR));
        let is_format = left == 0 || data["type"] == "shell";
        assert_eq!(failed.is_err(), is_format, "{data}");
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

/// Finding a row without a time takes a look at every row, which a read does
/// anyway. One that has no room for such a row says so, and reads those after it.
#[test]
fn an_untimed_row_is_found_wherever_it_is_and_hides_no_other() {
    let store = store();
    store.message(
        "msg_run",
        5,
        T0,
        json!({"type": "shell", "command": "id", "status": "running", "time": {"created": T0}}),
    );
    for (id, seq) in [("msg_6", 6), ("msg_7", 7), ("msg_8", 8)] {
        store.message(id, seq, T0 + 3 * HOUR, user(&"x".repeat(600), T0));
    }
    store
        .connection
        .execute_batch(
            "update session_message set time_updated = 'late' \
             where id in ('msg_run', 'msg_6', 'msg_7')",
        )
        .unwrap();
    let bounds = Bounds {
        sample_bytes: 1_000,
        ..PRODUCTION
    };
    for from in [None, Some(T0 + 2 * HOUR)] {
        let batch = with_bounds(bounds, || read(&store, from)).unwrap();
        let codes = batch.quarantined.iter().map(|unit| unit.code);
        let codes = codes.collect::<Vec<_>>();
        assert_eq!(
            codes
                .iter()
                .filter(|code| **code == "untimed_native_row")
                .count(),
            2
        );
        assert_eq!(
            codes
                .iter()
                .filter(|code| **code == "untimed_native_row_not_read")
                .count(),
            1
        );
        let mut found = batch.observations.iter();
        assert!(found.any(|item| item.source().native_id() == Some("msg_run")));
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
    // A transcript refuses a link anywhere in the path; a temporary directory can
    // have one above it.
    let transcript = read_session_transcript(
        &store.source.path.canonicalize().unwrap(),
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
        (
            record.seq.unwrap(),
            observations.len(),
            codes.collect::<Vec<_>>(),
        )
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
