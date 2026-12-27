use serde_json::json;

use super::*;

fn unusable_ids() -> Vec<Value> {
    vec![
        json!(5),
        json!(true),
        json!({"a": 1}),
        json!(["a"]),
        json!("a/b"),
        json!("a\\b"),
        json!("../x"),
        json!("a\nb"),
        json!("a\u{1}b"),
        json!("x".repeat(LOCAL_MAX_STRING_BYTES + 1)),
    ]
}

#[test]
fn a_blank_session_states_nothing_and_an_unusable_one_gets_a_marker() {
    for value in [Value::Null, json!(""), json!(" \n")] {
        assert_eq!(stated_session(&value), None, "{value}");
    }
    assert_eq!(
        stated_session(&json!("session-a")),
        Some(("session-a".to_owned(), true))
    );
    let mut markers = std::collections::BTreeSet::new();
    for value in unusable_ids() {
        let (marker, usable) = stated_session(&value).unwrap();
        assert!(!usable, "{value:.40}");
        assert!(is_session_marker(&marker));
        assert!(is_identifier(&marker), "a marker is itself an identifier");
        assert_eq!(stated_session(&value).unwrap().0, marker, "stable");
        assert!(markers.insert(marker), "two values share a marker");
    }
}

/// A number and the text of that number are two values, and a source that
/// states a marker does not join the session the marker stands for.
#[test]
fn no_stated_id_reaches_the_session_of_another() {
    let (number, _) = stated_session(&json!(5)).unwrap();
    assert_eq!(stated_session(&json!("5")), Some(("5".to_owned(), true)));
    let (forged, usable) = stated_session(&json!(number)).unwrap();
    assert!(!usable);
    assert_ne!(forged, number);
}

#[test]
fn a_usable_session_wins_and_two_usable_ones_conflict() {
    let (good, other, bad) = (json!("a"), json!("b"), json!("a/b"));
    for candidates in [[&good, &bad], [&bad, &good]] {
        let mut containment = Containment::new(false);
        let session = containment.session(candidates).unwrap();
        assert_eq!(session.as_deref(), Some("a"));
        assert_eq!(containment.code(), Some(UNUSABLE_SESSION_ID));
    }
    let mut containment = Containment::new(false);
    assert_eq!(
        containment.session([&good, &bad, &other]),
        Err(AcquisitionError::ConflictingSessionOwnership)
    );
}

#[test]
fn a_record_is_reported_by_the_first_thing_left_out() {
    let mut containment = Containment::new(false);
    let (mut id, mut name) = (Some("a/b".to_owned()), Some(String::new()));
    containment.call_id(&mut id);
    containment.tool_name(&mut name);
    assert_eq!((id, name), (None, None));
    assert_eq!(containment.code(), Some(UNUSABLE_CALL_ID));
}

/// A value over a bound of Telltale's is no damage, so it does not hide any.
#[test]
fn a_long_name_or_block_id_is_a_size_and_never_hides_damage() {
    let long = || Some("x".repeat(LOCAL_MAX_STRING_BYTES + 1));
    let mut containment = Containment::new(false);
    let (mut id, mut name) = (long(), long());
    containment.block_call_id(&mut id);
    assert_eq!((id, containment.code()), (None, Some(UNBOUNDED_VALUE)));
    containment.tool_name(&mut name);
    assert_eq!((name, containment.code()), (None, Some(UNBOUNDED_VALUE)));
    // The id of a call can have any length. That of a record is in all it holds.
    let mut id = long();
    containment.call_id(&mut id);
    assert_eq!((&id, containment.code()), (&long(), Some(UNBOUNDED_VALUE)));
    containment.record_id(&mut id);
    assert_eq!((id, containment.code()), (None, Some(UNBOUNDED_VALUE)));
    containment.block_call_id(&mut Some("a/b".to_owned()));
    assert_eq!(containment.code(), Some(UNUSABLE_CALL_ID));
    containment.tool_name(&mut long());
    assert_eq!(containment.code(), Some(UNUSABLE_CALL_ID));
}

#[test]
fn only_a_field_its_format_always_writes_is_counted_when_absent() {
    let mut containment = Containment::new(false);
    containment.optional_call_id(&mut None);
    containment.optional_tool_name(&mut None);
    containment.record_id(&mut None);
    assert_eq!(containment.code(), None);
    containment.call_id(&mut None);
    assert_eq!(containment.code(), Some(UNUSABLE_CALL_ID));
}

#[test]
fn an_unusable_model_leaves_the_other_values() {
    let value = json!({"agent": "build", "model": {"a": 1}, "provider": "p"});
    let read = |strict| {
        let mut containment = Containment::new(strict);
        let metadata = containment.metadata(&value, &["agent"], &["model"], &["provider"]);
        (metadata, containment.code())
    };
    let (metadata, code) = read(false);
    let metadata = metadata.unwrap();
    assert_eq!(metadata.agent, AttestedValue::Known("build".to_owned()));
    assert_eq!(metadata.model, AttestedValue::Missing);
    assert_eq!(metadata.provider, AttestedValue::Known("p".to_owned()));
    assert_eq!(code, Some(UNUSABLE_SESSION_METADATA));
    assert!(read(true).0.is_err());
}

/// A hook journal is read as before: nothing is left out, so what cannot be
/// read still fails.
#[test]
fn a_hook_journal_contains_nothing() {
    let mut containment = Containment::new(true);
    assert!(containment.session([&json!(5)]).is_err());
    let mut id = Some("a/b".to_owned());
    containment.call_id(&mut id);
    containment.optional_tool_name(&mut id);
    assert_eq!(id.as_deref(), Some("a/b"));
    assert_eq!(containment.code(), None);
}

#[test]
fn names_that_become_one_are_listed_with_every_value() {
    let mut value = json!({
        "command": "ls",
        "caf\u{e9}": 1,
        "cafe\u{301}": {"cafe\u{301}": 2},
        "na\u{ef}ve": 3,
        "nested": [{"\u{212b}": "a", "\u{c5}": "b", "A\u{30a}": "c"}],
    });
    assert!(list_colliding_members(&mut value));
    let expected = json!({
        "command": "ls",
        "caf\u{e9}": [{"caf\u{e9}": {"cafe\u{301}": 2}}, {"caf\u{e9}": 1}],
        "na\u{ef}ve": 3,
        "nested": [{"\u{c5}": [{"\u{c5}": "c"}, {"\u{c5}": "b"}, {"\u{c5}": "a"}]}],
    });
    assert_eq!(value, expected);
    // Once listed, no name in it is another one's.
    assert!(!list_colliding_members(&mut value));
    assert_eq!(value, expected);
    for alone in [
        json!({"cafe\u{301}": 1, "cafe": 2}),
        json!([{"cafe\u{301}": 1}, {"caf\u{e9}": 1}]),
        json!("caf\u{e9}"),
    ] {
        let mut unchanged = alone.clone();
        assert!(!list_colliding_members(&mut unchanged));
        assert_eq!(unchanged, alone);
    }
}

#[test]
fn a_result_read_as_its_text_and_a_hook_journal_keep_their_names() {
    let twins = || json!({"caf\u{e9}": 1, "cafe\u{301}": 2});
    let mut text = twins();
    text["type"] = json!("text");
    text["text"] = json!("output");
    for (strict, results, value, code) in [
        (false, true, json!([text.clone()]), None),
        (
            false,
            true,
            json!([text.clone(), twins()]),
            Some(COLLIDING_NAMES),
        ),
        (false, false, json!([text]), Some(COLLIDING_NAMES)),
        (true, false, twins(), None),
    ] {
        let mut containment = Containment::new(strict);
        let mut changed = Some(value.clone());
        if results {
            containment.result_names(&mut changed);
        } else {
            containment.names(&mut changed);
        }
        assert_eq!(containment.code(), code, "{value}");
        assert_eq!(changed == Some(value), code.is_none());
    }
}
