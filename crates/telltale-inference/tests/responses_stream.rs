//! Characterization of the Responses SSE content-part protocol: every part
//! must be added in order, have its text closed, then the part closed, before
//! its item closes. Each case asserts the exact failure class.

use serde_json::{Value, json};
use telltale_inference::*;
use telltale_schema::observation::*;

const MSG: &str = "msg-1";

fn at() -> ObservedAt {
    ObservedAt::new("2026-10-01T00:00:00Z").unwrap()
}
fn run(limits: Limits, events: &[Value]) -> Result<Vec<CanonicalObservationV2>, Failure> {
    let mut n = Normalizer::with_profile(
        Profile::OpenAiResponses,
        Identity {
            verified_installation: Some("11111111111111111111111111111111"),
            native_coordinate: Some("attempt-1"),
            stable_sequence: None,
            request_id: None,
        },
        CapturePolicy::LocalSensitive,
        limits,
    )
    .unwrap();
    n.accept_request(br#"{"model":"requested","stream":true,"input":"hi"}"#, at())?;
    n.begin_response(ResponseFormat::Sse)?;
    let wire: String = events
        .iter()
        .map(|v| format!("event: {}\ndata: {v}\n\n", v["type"].as_str().unwrap()))
        .collect();
    n.push_response(wire.as_bytes(), 1)?;
    n.finish(EndReason::Complete, at(), 2)
}
fn check(events: &[Value]) -> Result<Vec<CanonicalObservationV2>, Failure> {
    run(Limits::default(), events)
}

fn part(text: &str) -> Value {
    json!({"type":"output_text","text":text,"annotations":[]})
}
fn message(status: &str, texts: &[&str]) -> Value {
    let content: Vec<Value> = texts.iter().map(|t| part(t)).collect();
    json!({"type":"message","id":MSG,"role":"assistant","status":status,"content":content})
}
fn created() -> Value {
    json!({"type":"response.created","response":{"id":"resp-1","object":"response","model":"resolved","status":"in_progress","output":[]}})
}
fn item_added() -> Value {
    json!({"type":"response.output_item.added","output_index":0,"item":message("in_progress", &[])})
}
fn part_added(ci: u64) -> Value {
    json!({"type":"response.content_part.added","output_index":0,"item_id":MSG,"content_index":ci,"part":part("")})
}
fn delta(ci: u64, text: &str) -> Value {
    json!({"type":"response.output_text.delta","output_index":0,"item_id":MSG,"content_index":ci,"delta":text})
}
fn text_done(ci: u64, text: &str) -> Value {
    json!({"type":"response.output_text.done","output_index":0,"item_id":MSG,"content_index":ci,"text":text})
}
fn part_done(ci: u64, text: &str) -> Value {
    json!({"type":"response.content_part.done","output_index":0,"item_id":MSG,"content_index":ci,"part":part(text)})
}
fn item_done(texts: &[&str]) -> Value {
    json!({"type":"response.output_item.done","output_index":0,"item":message("completed", texts)})
}
fn completed(texts: &[&str]) -> Value {
    json!({"type":"response.completed","response":{"id":"resp-1","object":"response","model":"resolved","status":"completed","output":[message("completed", texts)]}})
}

/// Two interleaved parts with text "a" and "bc", then an empty third part.
fn interleaved() -> Vec<Value> {
    vec![
        created(),
        item_added(),
        part_added(0),
        part_added(1),
        delta(1, "b"),
        delta(0, "a"),
        text_done(0, "a"),
        delta(1, "c"),
        part_done(0, "a"),
        text_done(1, "bc"),
        part_done(1, "bc"),
        part_added(2),
        text_done(2, ""),
        part_done(2, ""),
        item_done(&["a", "bc", ""]),
        completed(&["a", "bc", ""]),
    ]
}
/// Insert `event` before the first event of the given type and content index.
fn insert_before(mut events: Vec<Value>, kind: &str, ci: Option<u64>, event: Value) -> Vec<Value> {
    let at = position(&events, kind, ci);
    events.insert(at, event);
    events
}
fn remove(mut events: Vec<Value>, kind: &str, ci: Option<u64>) -> Vec<Value> {
    let at = position(&events, kind, ci);
    events.remove(at);
    events
}
fn position(events: &[Value], kind: &str, ci: Option<u64>) -> usize {
    events
        .iter()
        .position(|e| {
            e["type"] == kind && ci.is_none_or(|ci| e["content_index"].as_u64() == Some(ci))
        })
        .unwrap()
}

#[test]
fn interleaved_and_empty_parts_assemble_the_completed_snapshot() {
    let streamed = check(&interleaved()).unwrap();
    let mut n = Normalizer::with_profile(
        Profile::OpenAiResponses,
        Identity {
            verified_installation: Some("11111111111111111111111111111111"),
            native_coordinate: Some("attempt-1"),
            stable_sequence: None,
            request_id: None,
        },
        CapturePolicy::LocalSensitive,
        Limits::default(),
    )
    .unwrap();
    n.accept_request(
        br#"{"model":"requested","stream":false,"input":"hi"}"#,
        at(),
    )
    .unwrap();
    n.begin_response(ResponseFormat::Json).unwrap();
    n.push_response(
        completed(&["a", "bc", ""])["response"]
            .to_string()
            .as_bytes(),
        1,
    )
    .unwrap();
    let json = n.finish(EndReason::Complete, at(), 2).unwrap();
    let messages = |batch: &[CanonicalObservationV2]| -> Vec<ObservationBody> {
        batch
            .iter()
            .filter(|o| o.kind() != ObservationFamily::Inference)
            .map(|o| o.body().clone())
            .collect()
    };
    assert_eq!(messages(&streamed).len(), 3);
    assert!(messages(&streamed) == messages(&json));
}

#[test]
fn completed_snapshot_must_match_assembled_text() {
    let mut events = interleaved();
    let last = events.len() - 1;
    events[last] = completed(&["a", "bd", ""]);
    assert_eq!(check(&events).unwrap_err(), Failure::Conflict);
}

#[test]
fn part_ordering_violations_are_conflicts() {
    let base = interleaved();
    let cases: Vec<(&str, Vec<Value>)> = vec![
        (
            "skipped index on add",
            insert_before(
                base.clone(),
                "response.content_part.added",
                Some(0),
                part_added(1),
            ),
        ),
        (
            "duplicate add",
            insert_before(
                base.clone(),
                "response.content_part.added",
                Some(1),
                part_added(0),
            ),
        ),
        (
            "delta for never-added part",
            insert_before(
                base.clone(),
                "response.content_part.added",
                Some(1),
                delta(1, "x"),
            ),
        ),
        (
            "delta for index past every part",
            insert_before(
                base.clone(),
                "response.output_item.done",
                None,
                delta(7, "x"),
            ),
        ),
        (
            "delta after text done",
            insert_before(
                base.clone(),
                "response.content_part.done",
                Some(0),
                delta(0, "x"),
            ),
        ),
        (
            "delta after part done",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(1),
                delta(0, "x"),
            ),
        ),
        (
            "duplicate text done",
            insert_before(
                base.clone(),
                "response.content_part.done",
                Some(0),
                text_done(0, "a"),
            ),
        ),
        (
            "text done after part done",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(1),
                text_done(0, "a"),
            ),
        ),
        (
            "duplicate part done",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(1),
                part_done(0, "a"),
            ),
        ),
        (
            "part done before text done",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(0),
                part_done(0, "a"),
            ),
        ),
        ("text done mismatches accumulated text", {
            let mut e = base.clone();
            let at = position(&e, "response.output_text.done", Some(1));
            e[at] = text_done(1, "bd");
            e
        }),
        ("final part payload mismatches accumulated text", {
            let mut e = base.clone();
            let at = position(&e, "response.content_part.done", Some(1));
            e[at] = part_done(1, "bd");
            e
        }),
        (
            "late delta after item closed",
            insert_before(base.clone(), "response.completed", None, delta(0, "x")),
        ),
        (
            "late part done after item closed",
            insert_before(base.clone(), "response.completed", None, part_done(2, "")),
        ),
        (
            "part added after item closed",
            insert_before(base.clone(), "response.completed", None, part_added(3)),
        ),
        (
            "delta for another item id",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(0),
                json!({"type":"response.output_text.delta","output_index":0,"item_id":"other","content_index":0,"delta":"x"}),
            ),
        ),
    ];
    for (name, events) in cases {
        assert_eq!(check(&events).unwrap_err(), Failure::Conflict, "{name}");
    }
}

#[test]
fn unclosed_parts_at_item_close_are_incomplete() {
    let base = interleaved();
    let cases: Vec<(&str, Vec<Value>)> = vec![
        (
            "text done without part done",
            remove(base.clone(), "response.content_part.done", Some(2)),
        ),
        (
            "neither text nor part done",
            remove(
                remove(base.clone(), "response.content_part.done", Some(2)),
                "response.output_text.done",
                Some(2),
            ),
        ),
        (
            "earlier part left open while a later part closed",
            remove(base.clone(), "response.content_part.done", Some(0)),
        ),
        (
            // Incomplete wins over the mismatched item payload.
            "premature item close with mismatched payload",
            insert_before(
                base.clone(),
                "response.output_text.done",
                Some(1),
                item_done(&["wrong"]),
            ),
        ),
        (
            "response completed before item closed",
            remove(base.clone(), "response.output_item.done", None),
        ),
    ];
    for (name, events) in cases {
        assert_eq!(check(&events).unwrap_err(), Failure::Incomplete, "{name}");
    }
}

#[test]
fn part_done_without_text_done_is_a_conflict_even_at_item_close() {
    // The reverse order cannot reach item close: the part close is rejected.
    let events = remove(interleaved(), "response.output_text.done", Some(2));
    assert_eq!(check(&events).unwrap_err(), Failure::Conflict);
}

#[test]
fn state_conflicts_precede_payload_validation() {
    let base = interleaved();
    let missing_delta = json!({"type":"response.output_text.delta","output_index":0,"item_id":MSG,"content_index":0});
    let open = insert_before(
        base.clone(),
        "response.output_text.done",
        Some(0),
        missing_delta.clone(),
    );
    assert_eq!(check(&open).unwrap_err(), Failure::Malformed);
    let text_closed = insert_before(
        base.clone(),
        "response.content_part.done",
        Some(0),
        missing_delta.clone(),
    );
    assert_eq!(check(&text_closed).unwrap_err(), Failure::Conflict);
    let part_closed = insert_before(
        base.clone(),
        "response.output_text.done",
        Some(1),
        missing_delta,
    );
    assert_eq!(check(&part_closed).unwrap_err(), Failure::Conflict);
    let missing_index = json!({"type":"response.content_part.added","output_index":0,"item_id":MSG,"part":part("")});
    assert_eq!(
        check(&insert_before(
            base.clone(),
            "response.content_part.added",
            Some(0),
            missing_index
        ))
        .unwrap_err(),
        Failure::Malformed
    );
    assert_eq!(
        check(&insert_before(
            base.clone(),
            "response.output_item.done",
            None,
            delta(256, "x")
        ))
        .unwrap_err(),
        Failure::Capacity
    );
    assert_eq!(
        check(&insert_before(
            base,
            "response.output_item.done",
            None,
            delta(255, "x")
        ))
        .unwrap_err(),
        Failure::Conflict
    );
}

#[test]
fn content_events_on_function_call_items_and_argument_protocol() {
    let call = |status: &str, arguments: &str| json!({"id":"item-1","type":"function_call","call_id":"call-1","name":"shell","arguments":arguments,"status":status});
    let args = r#"{"command":"ls"}"#;
    let events = vec![
        created(),
        json!({"type":"response.output_item.added","output_index":0,"item":call("in_progress", "")}),
        json!({"type":"response.function_call_arguments.delta","output_index":0,"item_id":"item-1","delta":args}),
        json!({"type":"response.function_call_arguments.done","output_index":0,"item_id":"item-1","arguments":args}),
        json!({"type":"response.output_item.done","output_index":0,"item":call("completed", args)}),
        json!({"type":"response.completed","response":{"id":"resp-1","object":"response","model":"resolved","status":"completed","output":[call("completed", args)]}}),
    ];
    assert!(check(&events).is_ok());
    let mut part_on_call = events.clone();
    part_on_call.insert(
        2,
        json!({"type":"response.content_part.added","output_index":0,"item_id":"item-1","content_index":0,"part":part("")}),
    );
    assert_eq!(check(&part_on_call).unwrap_err(), Failure::Conflict);
    let mut duplicate_done = events.clone();
    duplicate_done.insert(4, events[3].clone());
    assert_eq!(check(&duplicate_done).unwrap_err(), Failure::Conflict);
    let mut no_done = events.clone();
    no_done.remove(3);
    assert_eq!(check(&no_done).unwrap_err(), Failure::Incomplete);
    let mut args_on_message = interleaved();
    args_on_message.insert(
        3,
        json!({"type":"response.function_call_arguments.delta","output_index":0,"item_id":MSG,"delta":"x"}),
    );
    assert_eq!(check(&args_on_message).unwrap_err(), Failure::Conflict);
}

#[test]
fn item_and_string_limits_are_exact() {
    // One output item plus three content parts consume four item slots.
    for (items, expected) in [(4, Ok(())), (3, Err(Failure::Capacity))] {
        let limits = Limits {
            items,
            ..Limits::default()
        };
        assert_eq!(
            run(limits, &interleaved()).map(|_| ()),
            expected,
            "items={items}"
        );
    }
    let half = "x".repeat(20);
    let full = half.repeat(2);
    let events = vec![
        created(),
        item_added(),
        part_added(0),
        delta(0, &half),
        delta(0, &half),
        text_done(0, &full),
        part_done(0, &full),
        item_done(&[&full]),
        completed(&[&full]),
    ];
    for (string_bytes, expected) in [(40, Ok(())), (39, Err(Failure::Capacity))] {
        let limits = Limits {
            string_bytes,
            ..Limits::default()
        };
        assert_eq!(
            run(limits, &events).map(|_| ()),
            expected,
            "string_bytes={string_bytes}"
        );
    }
}
