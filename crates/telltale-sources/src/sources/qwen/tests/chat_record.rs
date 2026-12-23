//! Qwen Code v0.25.1 ChatRecord lines (`chatRecordingService.ts` at
//! c1a8218f): `message` is a Gemini `Content` with `role` and `parts`.

use super::*;

fn write_chat_records(name: &str, records: &[&str]) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempdir().unwrap();
    let path = directory.path().join(name);
    fs::write(&path, records.join("\n")).unwrap();
    (directory, path)
}

fn text_parts(observation: &telltale_schema::observation::CanonicalObservationV2) -> Vec<String> {
    let ObservationBody::Message(message) = observation.body() else {
        panic!("expected a message observation")
    };
    message
        .content_parts()
        .iter()
        .filter(|part| part.kind() == ContentPartKind::Text)
        .map(|part| match part.value() {
            JsonValue::String(text) => text.clone(),
            other => panic!("text part is not a string: {other:?}"),
        })
        .collect()
}

#[test]
fn qwen_gemini_text_parts_reach_message_content() {
    let (_directory, path) = write_chat_records(
        "text-parts.jsonl",
        &[
            r#"{"uuid":"u1","parentUuid":null,"sessionId":"s-parts","timestamp":"2026-10-13T00:00:01.000Z","type":"user","cwd":"/synthetic/work","version":"0.25.1","message":{"role":"user","parts":[{"text":"List the synthetic workspace."}]}}"#,
            r#"{"uuid":"a2","parentUuid":"u1","sessionId":"s-parts","timestamp":"2026-10-13T00:00:02.000Z","type":"assistant","cwd":"/synthetic/work","version":"0.25.1","model":"synthetic-model","message":{"role":"model","parts":[{"text":"Thinking about it.","thought":true},{"text":"The workspace has a README."},{"inlineData":{"mimeType":"image/png","data":"AA=="}}]}}"#,
        ],
    );
    let observations = project(path);
    assert_eq!(observations.len(), 2);
    let ObservationBody::Message(user) = observations[0].body() else {
        panic!("expected user message")
    };
    assert_eq!(user.role(), Some(MessageRole::User));
    assert_eq!(
        text_parts(&observations[0]),
        ["List the synthetic workspace."]
    );
    let ObservationBody::Message(assistant) = observations[1].body() else {
        panic!("expected assistant message")
    };
    assert_eq!(assistant.role(), Some(MessageRole::Assistant));
    // The thought part and the media part carry no text fact and are dropped.
    assert_eq!(assistant.content_parts().len(), 1);
    assert_eq!(
        text_parts(&observations[1]),
        ["The workspace has a README."]
    );
    assert_eq!(observations[1].session_id().unwrap().value(), "s-parts");
}

#[test]
fn qwen_function_call_and_response_parts_correlate_on_call_id() {
    let (_directory, path) = write_chat_records(
        "function-parts.jsonl",
        &[
            r#"{"uuid":"a2","parentUuid":null,"sessionId":"s-tools","timestamp":"2026-10-13T00:00:02.000Z","type":"assistant","cwd":"/synthetic/work","version":"0.25.1","model":"synthetic-model","message":{"role":"model","parts":[{"functionCall":{"id":"call-1","name":"run_shell_command","args":{"command":"ls /synthetic/work"}}}]}}"#,
            r#"{"uuid":"t3","parentUuid":"a2","sessionId":"s-tools","timestamp":"2026-10-13T00:00:03.000Z","type":"tool_result","cwd":"/synthetic/work","version":"0.25.1","message":{"role":"user","parts":[{"functionResponse":{"id":"call-1","name":"run_shell_command","response":{"output":"README.md"}}}]}}"#,
        ],
    );
    let source = QWEN.source(path.clone());
    let native = QWEN.extract(&source).unwrap();
    assert_eq!(
        native
            .iter()
            .map(|record| record.accounting_kind())
            .collect::<Vec<_>>(),
        [
            telltale_schema::record::RecordKind::ToolCall,
            telltale_schema::record::RecordKind::ToolResult
        ]
    );

    let observations = project(path);
    let tools = observations
        .iter()
        .filter(|observation| observation.kind() == ObservationFamily::Tool)
        .collect::<Vec<_>>();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].stage(), ObservationStage::ToolRequested);
    assert_eq!(tools[1].stage(), ObservationStage::ToolResultReturned);
    for tool in &tools {
        assert_eq!(tool.correlation().call_id().unwrap().value(), "call-1");
        let ObservationBody::Tool(body) = tool.body() else {
            panic!("expected tool body")
        };
        assert_eq!(body.name(), Some("run_shell_command"));
    }
    assert_eq!(
        tools[0].facets()["command.text"].value(),
        &JsonValue::string("ls /synthetic/work")
    );
    let ObservationBody::Tool(result) = tools[1].body() else {
        panic!("expected tool result")
    };
    assert_eq!(result.result(), Some(&JsonValue::string("README.md")));
    // The tool_result record is a tool fact only, not a user message.
    assert!(
        observations
            .iter()
            .filter(|observation| observation.kind() == ObservationFamily::Message)
            .all(|observation| observation.source().source_sequence() == Some(0))
    );
}

#[test]
fn qwen_system_records_are_accounted_without_rejecting_the_file() {
    let (_directory, path) = write_chat_records(
        "system-records.jsonl",
        &[
            r#"{"uuid":"u1","parentUuid":null,"sessionId":"s-system","timestamp":"2026-10-13T00:00:01.000Z","type":"user","cwd":"/synthetic/work","version":"0.25.1","message":{"role":"user","parts":[{"text":"Hello."}]}}"#,
            r#"{"uuid":"s2","parentUuid":"u1","sessionId":"s-system","timestamp":"2026-10-13T00:00:02.000Z","type":"system","subtype":"ui_telemetry","cwd":"/synthetic/work","version":"0.25.1","systemPayload":{"uiEvent":{"event.name":"synthetic"}}}"#,
            r#"{"uuid":"s3","parentUuid":"u1","sessionId":"s-system","timestamp":"2026-10-13T00:00:03.000Z","type":"system","subtype":"chat_compression","cwd":"/synthetic/work","version":"0.25.1","message":{"role":"user","parts":[{"futurePart":{}}]}}"#,
        ],
    );
    let source = QWEN.source(path.clone());
    let native = QWEN.extract(&source).unwrap();
    assert_eq!(
        native[1].accounting_kind(),
        telltale_schema::record::RecordKind::Other
    );
    assert_eq!(
        native[2].accounting_kind(),
        telltale_schema::record::RecordKind::Other
    );
    let observations = project(path);
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].source().source_sequence(), Some(0));
}

#[test]
fn qwen_unknown_gemini_part_fails_without_guessing() {
    let (_directory, path) = write_chat_records(
        "unknown-part.jsonl",
        &[
            r#"{"uuid":"a1","parentUuid":null,"sessionId":"s-unknown","timestamp":"2026-10-13T00:00:01.000Z","type":"assistant","cwd":"/synthetic/work","version":"0.25.1","message":{"role":"model","parts":[{"executableCode":{"code":"synthetic payload"}}]}}"#,
        ],
    );
    let error = QWEN
        .try_project(&QWEN.source(path))
        .expect_err("an unknown Gemini part must fail canonical mapping");
    assert_eq!(error.code(), "unknown_content_block");
    assert!(!error.to_string().contains("synthetic payload"));
}

/// A `functionResponse` holds its text as the one member `output` or `error`,
/// which is the result's direct text under the direct text budget. Any other
/// response is kept as reported.
#[test]
fn qwen_function_response_text_is_the_direct_result() {
    let long = "x".repeat(20_000);
    let response = |response: serde_json::Value| {
        let record = serde_json::json!({"uuid":"t1","parentUuid":null,"sessionId":"s-response",
            "timestamp":"2026-10-13T00:00:03.000Z","type":"tool_result","version":"0.25.1",
            "message":{"role":"user","parts":[{"functionResponse":{"id":"call-1",
                "name":"read_file","response":response}}]}})
        .to_string();
        let (_directory, path) = write_chat_records("response.jsonl", &[&record]);
        let observations = project(path);
        assert_eq!(observations.len(), 1);
        let ObservationBody::Tool(tool) = observations[0].body() else {
            panic!("expected tool result")
        };
        assert!(tool.bounded_values().is_empty());
        // The error text is no reported error state.
        assert_eq!((tool.is_error(), tool.reported_status()), (None, None));
        tool.result().unwrap().clone()
    };
    for key in ["output", "error"] {
        for text in ["", "synthetic text", &long] {
            let member = serde_json::json!({ key: text });
            assert_eq!(response(member), JsonValue::string(text), "{key}");
        }
    }
    for kept in [
        serde_json::json!({"output": {"rows": 1}}),
        serde_json::json!({"output": "synthetic", "extra": "kept"}),
        serde_json::json!({"content": "synthetic"}),
        serde_json::json!({}),
    ] {
        let expected = JsonValue::try_from_source_value(&kept).unwrap();
        assert_eq!(response(kept), expected);
    }
}

/// Qwen Code writes no bare string response. One is a structured result, so it
/// keeps the structured bound and is replaced and reported past it.
#[test]
fn qwen_bare_string_response_keeps_the_structured_bound() {
    for (bytes, whole) in [(4_096, true), (4_097, false)] {
        let text = "x".repeat(bytes);
        let record = serde_json::json!({"uuid":"t1","parentUuid":null,"sessionId":"s-response",
            "timestamp":"2026-10-13T00:00:03.000Z","type":"tool_result","version":"0.25.1",
            "message":{"role":"user","parts":[{"functionResponse":{"id":"call-1",
                "name":"read_file","response":text}}]}})
        .to_string();
        let (_directory, path) = write_chat_records("response.jsonl", &[&record]);
        let observations = project(path);
        let ObservationBody::Tool(tool) = observations[0].body() else {
            panic!("expected tool result")
        };
        let expected = if whole {
            JsonValue::string(&text)
        } else {
            JsonValue::Null
        };
        assert_eq!(tool.result(), Some(&expected));
        assert_eq!(tool.bounded_values().len(), usize::from(!whole));
    }
}
