//! Parts whose message is gone, and calls beside something else that a row says.

use super::containment::calls;
use super::*;
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};
use std::collections::BTreeSet;

/// A store whose part table has the key and no other constraint, with one message
/// that holds a call.
fn loose_store() -> Store {
    let store = Store::v2();
    store
        .connection
        .execute_batch(
            "pragma foreign_keys = off;
             create table session_part (message_id, session_id, ordinal, type, time_created,
               time_updated, data, primary key (message_id, ordinal));",
        )
        .unwrap();
    store.message("msg", 1, T0, assistant(json!([]), T0));
    add_part(
        &store,
        "'msg'",
        "'ses_synthetic'",
        "0",
        "tool",
        &call("own"),
    );
    store
}

/// A part whose ids and ordinal are SQL values.
fn add_part(store: &Store, message: &str, session: &str, ordinal: &str, kind: &str, data: &Value) {
    store
        .connection
        .execute(
            &format!(
                "insert into session_part values ({message}, {session}, {ordinal}, ?1, {T0}, {T0}, ?2)"
            ),
            [kind, &data.to_string()],
        )
        .unwrap();
}

/// Two parts of lost messages are never one call, whatever their ids and ordinals
/// are, so none costs the store its other calls. Each keeps its identity.
#[test]
fn parts_without_their_message_share_no_identity() {
    let long = |last: char| format!("'{}{last}'", "x".repeat(5_000));
    let session = "'ses_synthetic'";
    let pairs: [[(String, &str, &str); 2]; 12] = [
        [
            ("x'01'".into(), session, "0"),
            ("x'02'".into(), session, "0"),
        ],
        [(long('a'), session, "0"), (long('b'), session, "0")],
        // One id in two forms, and one that is no text in two others.
        [
            ("'\u{e9}'".into(), session, "0"),
            ("'e\u{301}'".into(), session, "0"),
        ],
        [
            ("cast(x'ff' as text)".into(), session, "0"),
            ("cast(x'fe' as text)".into(), session, "0"),
        ],
        [("null".into(), session, "0"), ("null".into(), session, "0")],
        [("5".into(), session, "0"), ("''".into(), session, "0")],
        // Ordinals that cannot be used.
        [
            ("'gone'".into(), session, "'x'"),
            ("'gone'".into(), session, "'y'"),
        ],
        [
            ("'gone'".into(), session, "null"),
            ("'gone'".into(), session, "null"),
        ],
        [
            ("'gone'".into(), session, "-1"),
            ("'gone'".into(), session, "0.5"),
        ],
        [
            ("'gone'".into(), session, "32768"),
            ("'gone'".into(), session, "0"),
        ],
        // One lost message that two sessions name.
        [
            ("'gone'".into(), session, "0"),
            ("'gone'".into(), "'ses_other'", "1"),
        ],
        [
            ("'gone'".into(), "x'01'", "0"),
            ("'gone'".into(), "x'02'", "1"),
        ],
    ];
    for [first, second] in pairs {
        let store = loose_store();
        for ((message, session, ordinal), id) in [(&first, "first"), (&second, "second")] {
            add_part(&store, message, session, ordinal, "tool", &call(id));
        }
        let batch = store.acquire_default();
        let mut found = calls(&batch)
            .into_iter()
            .map(|(.., id)| id)
            .collect::<Vec<_>>();
        found.sort_unstable();
        assert_eq!(found, ["first", "own", "second"], "{first:?} {second:?}");
        let ids = |batch: &AcquisitionBatch| {
            let ids = batch.observations.iter();
            ids.map(|item| item.observation_id().to_owned())
                .collect::<BTreeSet<_>>()
        };
        let known = ids(&batch);
        assert_eq!(known.len(), batch.observations.len(), "{first:?}");
        assert_eq!(quarantine_codes(&batch), ["orphaned_native_part"; 2]);
        // Another one stored later changes none of them.
        add_part(&store, "'gone'", session, "7", "tool", &call("later"));
        assert!(ids(&store.acquire_default()).is_superset(&known));
    }
}

/// The type of a part says no more about a call when its message is gone, and a
/// part that was not read says so.
#[test]
fn a_part_without_its_message_is_evaluated_by_what_it_holds() {
    let store = loose_store();
    for (ordinal, kind) in [("0", "text"), ("1", "reasoning"), ("2", "other")] {
        add_part(
            &store,
            "'gone'",
            "'ses_synthetic'",
            ordinal,
            kind,
            &call(kind),
        );
    }
    let batch = store.acquire_default();
    assert_eq!(calls(&batch).len(), 4);
    assert_eq!(quarantine_codes(&batch), ["orphaned_native_part"; 3]);

    let text = json!({"type": "text", "text": "words"});
    add_part(&store, "'gone'", "'ses_synthetic'", "3", "text", &text);
    add_part(
        &store,
        "'gone'",
        "'ses_synthetic'",
        "4",
        "tool",
        &json!("no object"),
    );
    let read = |bounds| with_bounds(bounds, || store.acquire_default());
    let not_read = |batch: &AcquisitionBatch| {
        let units = batch.quarantined.iter();
        let units = units.filter(|unit| unit.code == "orphaned_native_part_not_read");
        units
            .map(|unit| {
                assert!(unit.is_damage() && unit.is_unread());
                (unit.native_id.clone(), unit.source_sequence)
            })
            .collect::<Vec<_>>()
    };
    let batch = read(PRODUCTION);
    assert_eq!(not_read(&batch), [("gone".to_owned(), 4)]);
    assert_eq!((calls(&batch).len(), batch.quarantined.len()), (4, 5));
    // The ones stored last come first where there is no room for all.
    let batch = read(Bounds {
        untimed: 3,
        ..PRODUCTION
    });
    let left_out = [0, 1, 4].map(|at| ("gone".to_owned(), at));
    assert_eq!(not_read(&batch), left_out);
    assert_eq!(calls(&batch).len(), 2);
}

/// When there are more such parts than a read looks at, the ones it names are the ones
/// it evaluated, and it says that the others were not read.
#[test]
fn a_part_that_was_not_looked_at_is_not_named_as_evaluated() {
    let store = loose_store();
    for id in ["a", "b", "c", "d", "e"] {
        let message = format!("'{id}'");
        add_part(&store, &message, "'ses_synthetic'", "0", "tool", &call(id));
    }
    let batch = with_bounds(
        Bounds {
            lost: 2,
            ..PRODUCTION
        },
        || store.acquire_default(),
    );
    let evaluated = calls(&batch).into_iter().map(|(.., id)| id);
    let evaluated = evaluated.filter(|id| id != "own").collect::<BTreeSet<_>>();
    assert_eq!(evaluated, BTreeSet::from(["d".to_owned(), "e".to_owned()]));
    let named = batch.quarantined.iter();
    let named = named.filter(|unit| unit.code == "orphaned_native_part");
    let named = named.map(|unit| unit.native_id.clone());
    assert_eq!(named.collect::<BTreeSet<_>>(), evaluated);
    let [unnamed, ..] = batch.quarantined.as_slice() else {
        panic!("nothing listed")
    };
    assert_eq!(unnamed.code, "orphaned_native_parts_not_named");
    assert_eq!(unnamed.stands_for(), Some(3));
    assert!(unnamed.is_damage() && unnamed.is_unread());
}

/// What a row holds beside a call is not hidden by it: neither the text of a user or
/// of an entry, nor the command of a shell row.
#[test]
fn a_call_beside_what_a_row_says_hides_nothing() {
    let held = call("beside");
    let texts = |batch: &AcquisitionBatch| {
        let texts = batch
            .observations
            .iter()
            .filter_map(|item| match item.body() {
                ObservationBody::Message(message) => message.role().map(|role| format!("{role:?}")),
                _ => None,
            });
        texts.collect::<Vec<_>>()
    };
    let mut entry = held.clone();
    entry["type"] = json!("text");
    entry["text"] = json!("words");
    let mut shell = json!({"type": "shell", "shellID": "sh", "command": "ls", "status": "running",
        "time": {"created": T0}});
    shell["content"] = json!([held]);
    let mut asked = user("words", T0);
    asked["content"] = json!([held]);
    let mut ran = user("words", T0);
    ran["command"] = json!("ls");
    let mut said = assistant(json!([{"type": "text", "text": "words"}]), T0);
    said["command"] = json!("ls");
    for (row, role, calls) in [
        (asked, Some("User"), 1),
        (ran, Some("User"), 1),
        (said, Some("Assistant"), 1),
        (assistant(json!([entry]), T0), Some("Assistant"), 1),
        (shell, None, 2),
    ] {
        let store = store();
        store.message("msg", 1, T0, row.clone());
        store.message("later", 2, T0, user("later", T0));
        let batch = store.acquire_default();
        let mut expected = role.into_iter().collect::<Vec<_>>();
        expected.push("User");
        assert_eq!(texts(&batch), expected, "{row}");
        let started = batch.observations.iter().filter(|item| {
            matches!(
                item.stage(),
                ObservationStage::ToolRequested | ObservationStage::ToolExecutionStarted
            )
        });
        assert_eq!(started.count(), calls, "{row}");
        let [unit] = batch.quarantined.as_slice() else {
            panic!("{row}: {:?}", batch.quarantined)
        };
        assert!(unit.is_damage(), "{row}");
    }
    // A text part keeps its text as well.
    let store = store();
    store.message("msg", 1, T0, assistant(json!([]), T0));
    store.part("msg", 0, T0, assistant_text_with(&held));
    let batch = store.acquire_default();
    assert_eq!(
        (texts(&batch), calls(&batch).len()),
        (vec!["Assistant".to_owned()], 1)
    );
}

fn assistant_text_with(call: &Value) -> Value {
    let mut entry = call.clone();
    entry["type"] = json!("text");
    entry["text"] = json!("words");
    entry
}

fn transcript(store: &Store) -> crate::acquisition::TranscriptBatch {
    use crate::acquisition::{TranscriptReadOptions, acquire_transcript};
    let resolved = Source {
        path: store.source.path.canonicalize().unwrap(),
        ..store.source.clone()
    };
    acquire_transcript(
        &resolved,
        AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
        TranscriptReadOptions {
            root: None,
            max_source_bytes: crate::source_read::PRODUCTION_SOURCE_BYTES,
            session_id: Some("ses_synthetic"),
            from_position: None,
        },
    )
    .unwrap()
}

/// A call without a usable place has one that a transcript can show, so it does not
/// cost the session its transcript.
#[test]
fn a_transcript_shows_calls_without_a_place_of_their_own() {
    let store = loose_store();
    let held = call("held");
    add_part(
        &store,
        "'msg'",
        "'ses_synthetic'",
        "-1",
        "tool",
        &call("unplaced"),
    );
    add_part(
        &store,
        "'msg'",
        "'ses_synthetic'",
        "3",
        "text",
        &assistant_text_with(&held),
    );
    let read = transcript(&store);
    let shown = read.entries.iter().map(|entry| entry.position);
    let shown = shown.collect::<Vec<_>>();
    assert_eq!(shown.len(), 7);
    assert!(shown.windows(2).all(|pair| pair[0] < pair[1]), "{shown:?}");
}

/// Nor does a call beside the text of a part with a high ordinal, or beside one of
/// many inline entries.
#[test]
fn a_transcript_shows_calls_beside_texts_wherever_they_are() {
    let ordered = |store: &Store, calls: usize| {
        let read = transcript(store);
        let shown = read.entries.iter().map(|entry| entry.position);
        let shown = shown.collect::<Vec<_>>();
        assert!(shown.windows(2).all(|pair| pair[0] < pair[1]), "{shown:?}");
        let batch = store.acquire_default();
        assert_eq!(super::containment::calls(&batch).len(), calls);
        let ids = batch.observations.iter().map(|item| item.observation_id());
        let ids = ids.collect::<BTreeSet<_>>();
        assert_eq!(ids.len(), batch.observations.len());
    };
    let store = store();
    store.message("msg", 1, T0, assistant(json!([]), T0));
    for ordinal in [0, 16_383, 16_384, 32_767] {
        let held = call(&format!("held-{ordinal}"));
        store.part("msg", ordinal, T0, assistant_text_with(&held));
    }
    ordered(&store, 4);
    let store = self::store();
    let mut content = vec![json!({"type": "text", "text": "."}); 16_390];
    content[16_384] = assistant_text_with(&call("held"));
    content[16_389] = assistant_text_with(&call("last"));
    store.message("msg", 1, T0, assistant(json!(content), T0));
    ordered(&store, 2);
}

/// Reasoning of any stored type fails no read.
#[test]
fn reasoning_that_is_no_text_fails_nothing() {
    let store = loose_store();
    let own = store.acquire_default();
    for (ordinal, data) in ["7", "7.5", "x'ff'", "'{'"].into_iter().enumerate() {
        store
            .connection
            .execute(
                &format!(
                    "insert into session_part (message_id, session_id, ordinal, type, time_created, time_updated, data) \
                     select id, session_id, 1 + {ordinal}, 'reasoning', 0, time_updated, {data} from session_message"
                ),
                [],
            )
            .unwrap();
        let batch = store.acquire_default();
        assert_eq!(shape(&batch), shape(&own));
        assert!(batch.quarantined.is_empty());
    }
}
