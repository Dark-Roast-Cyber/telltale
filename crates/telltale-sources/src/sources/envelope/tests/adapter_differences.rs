//! One test per difference an adapter declares.

use super::*;

fn call_id(observation: &CanonicalObservationV2) -> Option<&str> {
    observation
        .correlation()
        .call_id()
        .map(|call_id| call_id.value())
}

#[test]
fn a_tool_request_own_id_is_its_call_id_only_for_openclaw() {
    let record = r#"{"type":"tool_call","sessionId":"s","id":"record-id","name":"read_file","input":{"path":"synthetic.txt"}}"#;
    let qwen = QWEN.project_lines(&[record]).unwrap();
    let openclaw = OPENCLAW.project_lines(&[record]).unwrap();
    assert_eq!(call_id(&qwen[0]), None);
    assert_eq!(call_id(&openclaw[0]), Some("record-id"));
    assert_eq!(qwen[0].source().native_id(), None);
    assert_eq!(openclaw[0].source().native_id(), None);
}

#[test]
fn call_id_key_precedence_is_the_adapters() {
    let records = [
        r#"{"type":"tool_call","sessionId":"s","call_id":"by-call-id","tool_use_id":"by-tool-use-id","name":"read_file","input":{"path":"synthetic.txt"}}"#,
        r#"{"type":"tool_result","sessionId":"s","call_id":"by-call-id","tool_use_id":"by-tool-use-id","content":"Synthetic result."}"#,
        r#"{"type":"assistant","sessionId":"s","tool_calls":[{"id":"by-id","call_id":"by-call-id","name":"read_file","arguments":{"path":"synthetic.txt"}}]}"#,
        r#"{"type":"user","sessionId":"s","content":[{"type":"tool_result","id":"by-id","call_id":"by-call-id","tool_use_id":"by-tool-use-id","content":"Synthetic result."}]}"#,
    ];
    let ids = |harness: Harness| {
        harness
            .project_lines(&records)
            .unwrap()
            .iter()
            .filter(|observation| matches!(observation.body(), ObservationBody::Tool(_)))
            .map(|observation| call_id(observation).unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(QWEN),
        ["by-call-id", "by-call-id", "by-call-id", "by-call-id"]
    );
    assert_eq!(
        ids(OPENCLAW),
        [
            "by-tool-use-id",
            "by-tool-use-id",
            "by-id",
            "by-tool-use-id"
        ]
    );
}

#[test]
fn a_non_string_result_call_id_hides_later_keys_only_for_openclaw() {
    let record = r#"{"type":"tool_result","sessionId":"s","tool_call_id":7,"call_id":"later-key","content":"Synthetic result."}"#;
    let qwen = QWEN.project_lines(&[record]).unwrap();
    let openclaw = OPENCLAW.project_lines(&[record]).unwrap();
    assert_eq!(call_id(&qwen[0]), Some("later-key"));
    assert_eq!(call_id(&openclaw[0]), None);
}

#[test]
fn a_tool_result_part_names_its_call_with_the_adapters_key() {
    let record = r#"{"type":"assistant","sessionId":"s","content":[{"type":"text","text":"Synthetic text."},{"type":"tool_result","tool_call_id":"call-part","content":"Synthetic result."}]}"#;
    for (harness, key) in [(QWEN, "tool_call_id"), (OPENCLAW, "tool_use_id")] {
        let observations = harness.project_lines(&[record]).unwrap();
        let ObservationBody::Message(message) = observations[0].body() else {
            panic!("expected a message")
        };
        let part = message
            .content_parts()
            .iter()
            .find(|part| part.kind() == ContentPartKind::ToolResult)
            .expect("tool result part");
        let JsonValue::Object(fields) = part.value() else {
            panic!("tool result part is not an object")
        };
        assert_eq!(fields.get(key), Some(&JsonValue::string("call-part")));
        assert_eq!(fields.len(), 2);
    }
}

#[test]
fn system_records_and_gemini_parts_are_read_only_for_qwen() {
    let system = r#"{"type":"system","sessionId":"s","subtype":"synthetic_event"}"#;
    assert!(QWEN.project_lines(&[system]).unwrap().is_empty());
    let unread = OPENCLAW.try_project_lines(&[system]).unwrap();
    assert_eq!(unread.contained.unwrap().code(), "unknown_discriminator");

    let parts = r#"{"type":"assistant","sessionId":"s","message":{"role":"model","parts":[{"text":"Synthetic part."}]}}"#;
    let message_parts = |harness: Harness| {
        let observations = harness.project_lines(&[parts]).unwrap();
        assert_eq!(observations.len(), 1);
        let ObservationBody::Message(message) = observations[0].body() else {
            panic!("expected a message")
        };
        message.content_parts().len()
    };
    assert_eq!(message_parts(QWEN), 1);
    assert_eq!(message_parts(OPENCLAW), 0);
}

#[test]
fn a_message_bound_failure_names_its_field_only_for_qwen() {
    let record = format!(
        r#"{{"type":"user","sessionId":"s","content":"{}"}}"#,
        "x".repeat(262_145)
    );
    let next = r#"{"type":"user","sessionId":"s","content":"Synthetic next turn."}"#;
    let bound = |harness: Harness| {
        // The oversized record alone is left out.
        let projection = harness.try_project_lines(&[&record, next]).unwrap();
        assert_eq!(projection.observations.len(), 1);
        let [unit] = &projection.quarantined[..] else {
            panic!("one quarantined record")
        };
        assert_eq!((unit.code, unit.source_sequence), ("unusable_content", 0));
        unit.bound.map(|context| context.category)
    };
    assert_eq!(bound(QWEN), Some(CanonicalFieldCategory::MessageContent));
    assert_eq!(bound(OPENCLAW), None);
}
