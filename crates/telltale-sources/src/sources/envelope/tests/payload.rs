//! A `payload` object that carries a `type` is the selected envelope: it,
//! not the outer record, owns identity, content and tool evidence.

use super::*;

#[test]
fn payload_envelopes_preserve_messages_tools_and_structured_arguments() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("payloads.jsonl");
        fs::write(
            &path,
            r#"{"payload":{"type":"user","sessionId":"payload-session","content":"Synthetic payload user."}}
{"content":"Synthetic outer nested assistant.","sessionId":"outer-nested-session","id":"outer-nested-id","timestamp":"2026-09-04T10:00:00Z","payload":{"payload":{"type":"assistant","sessionId":"nested-payload-session","id":"nested-payload-id","timestamp":"2026-09-04T10:00:01Z","content":"Synthetic nested assistant."}}}
{"payload":{"type":"tool_call","sessionId":"payload-tool-session","tool_name":"read_file","arguments":{"path":"synthetic.txt","options":{"depth":1}}}}
{"payload":{"type":"user_message","sessionId":"payload-message-session","message":"Synthetic payload message."}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 4);

        let ObservationBody::Message(user) = observations[0].body() else {
            panic!("expected payload user message")
        };
        assert_eq!(
            user.content(),
            Some(&JsonValue::string("Synthetic payload user."))
        );
        assert_eq!(
            observations[0].session_id().unwrap().value(),
            "payload-session"
        );

        let ObservationBody::Message(assistant) = observations[1].body() else {
            panic!("expected nested payload assistant message")
        };
        assert_eq!(
            assistant.content(),
            Some(&JsonValue::string("Synthetic nested assistant."))
        );
        assert_eq!(
            observations[1].session_id().unwrap().value(),
            "nested-payload-session"
        );
        assert_eq!(
            observations[1].source().native_id(),
            Some("nested-payload-id")
        );
        assert_eq!(
            observations[1].occurred_at().unwrap().as_str(),
            "2026-09-04T10:00:01Z"
        );

        let ObservationBody::Tool(tool) = observations[2].body() else {
            panic!("expected payload tool request")
        };
        assert_eq!(
            tool.arguments(),
            Some(
                &JsonValue::object([
                    ("path".to_owned(), JsonValue::string("synthetic.txt")),
                    (
                        "options".to_owned(),
                        JsonValue::object([("depth".to_owned(), JsonValue::Integer(1))]).unwrap(),
                    ),
                ])
                .unwrap(),
            )
        );
        assert_eq!(observations[2].stage(), ObservationStage::ToolRequested);

        let ObservationBody::Message(message) = observations[3].body() else {
            panic!("expected payload message-field message")
        };
        assert_eq!(
            message.content(),
            Some(&JsonValue::string("Synthetic payload message."))
        );
    }
}

#[test]
fn payload_message_identity_is_stable_when_content_changes() {
    for harness in HARNESSES {
        let first_directory = tempdir().unwrap();
        let second_directory = tempdir().unwrap();
        let first_path = first_directory.path().join("first.jsonl");
        let second_path = second_directory.path().join("moved.jsonl");
        fs::write(
            &first_path,
            r#"{"payload":{"type":"user","sessionId":"stable-payload-session","content":"Synthetic first payload."}}"#,
        )
        .unwrap();
        fs::write(
            &second_path,
            r#"{"payload":{"type":"user","sessionId":"stable-payload-session","content":"Synthetic changed payload."}}"#,
        )
        .unwrap();

        let first = harness.project(first_path);
        let changed = harness.project(second_path);
        assert_eq!(first[0].observation_id(), changed[0].observation_id());
        let ObservationBody::Message(message) = changed[0].body() else {
            panic!("expected payload message")
        };
        assert_eq!(
            message.content(),
            Some(&JsonValue::string("Synthetic changed payload."))
        );
    }
}

#[test]
fn selected_payload_owns_message_and_tool_evidence_over_outer_fields() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("conflicting-payload.jsonl");
        fs::write(
            &path,
            r#"{"type":"assistant","role":"assistant","sessionId":"outer-session","id":"outer-message-id","timestamp":"2026-09-04T11:00:00Z","content":"Synthetic outer content.","tool_calls":[{"id":"outer-call","name":"outer_tool","arguments":{"command":"outer"}}],"payload":{"type":"user","sessionId":"inner-session","id":"inner-message-id","timestamp":"2026-09-04T11:00:01Z","content":"Synthetic inner content.","tool_calls":[{"id":"inner-call","name":"inner_tool","arguments":{"command":"inner"}}]}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 2);
        let ObservationBody::Message(message) = observations[0].body() else {
            panic!("expected selected payload message")
        };
        assert_eq!(message.role(), Some(MessageRole::User));
        assert_eq!(
            message.content(),
            Some(&JsonValue::string("Synthetic inner content."))
        );
        assert_eq!(
            observations[0].session_id().unwrap().value(),
            "inner-session"
        );
        assert_eq!(
            observations[0].source().native_id(),
            Some("inner-message-id")
        );
        assert_eq!(
            observations[0].occurred_at().unwrap().as_str(),
            "2026-09-04T11:00:01Z"
        );

        let ObservationBody::Tool(tool) = observations[1].body() else {
            panic!("expected selected payload tool call")
        };
        assert_eq!(tool.name(), Some("inner_tool"));
        assert_eq!(
            tool.arguments(),
            Some(
                &JsonValue::object([("command".to_owned(), JsonValue::string("inner"),)]).unwrap()
            )
        );
        assert_eq!(
            observations[1].correlation().call_id().unwrap().value(),
            "inner-call"
        );
    }
}

#[test]
fn selected_payload_call_ids_ignore_outer_tool_results_but_keep_selected_nested_results() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("conflicting-payload-call-ids.jsonl");
        fs::write(
            &path,
            r#"{"call_id":"outer-direct-call","tool_result":{"call_id":"outer-payload-call"},"payload":{"type":"tool_call","sessionId":"payload-call-session","tool_name":"payload_tool","arguments":{"command":"inner"}}}
{"call_id":"outer-direct-result","tool_result":{"tool_use_id":"outer-payload-result"},"payload":{"type":"tool_result","sessionId":"payload-result-session","content":"Synthetic payload result."}}
{"tool_result":{"call_id":"outer-nested-call"},"payload":{"payload":{"type":"tool_call","sessionId":"nested-call-session","tool_name":"nested_tool","arguments":{"command":"nested"},"tool_result":{"call_id":"inner-nested-call"}}}}
{"tool_result":{"tool_use_id":"outer-nested-result"},"payload":{"payload":{"type":"tool_result","sessionId":"nested-result-session","content":"Synthetic nested result.","tool_result":{"tool_use_id":"inner-nested-result"}}}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 4);
        assert_eq!(observations[0].correlation().call_id(), None);
        assert_eq!(observations[1].correlation().call_id(), None);
        assert_eq!(
            observations[2].correlation().call_id().unwrap().value(),
            "inner-nested-call"
        );
        assert_eq!(
            observations[3].correlation().call_id().unwrap().value(),
            "inner-nested-result"
        );
    }
}

#[test]
fn payload_tool_calls_array_is_preserved() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("payload-tool-calls.jsonl");
        fs::write(
            &path,
            r#"{"payload":{"type":"assistant","sessionId":"payload-tool-calls-session","content":"Synthetic response.","tool_calls":[{"id":"payload-call","name":"read_file","arguments":{"path":"synthetic.txt"}}]}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 2);
        let ObservationBody::Tool(tool) = observations[1].body() else {
            panic!("expected payload tool call")
        };
        assert_eq!(tool.name(), Some("read_file"));
        assert_eq!(
            tool.arguments(),
            Some(
                &JsonValue::object([("path".to_owned(), JsonValue::string("synthetic.txt"),)])
                    .unwrap()
            )
        );
        assert_eq!(
            observations[1].correlation().call_id().unwrap().value(),
            "payload-call"
        );
    }
}

#[test]
fn payload_assistant_tool_calls_without_content_skip_empty_message() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("payload-tool-calls-only.jsonl");
        fs::write(
            &path,
            r#"{"payload":{"type":"assistant","sessionId":"payload-tool-calls-only-session","tool_calls":[{"id":"payload-call-only","name":"shell","arguments":{"command":"printf synthetic"}}]}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].kind(), ObservationFamily::Tool);
        assert_eq!(observations[0].stage(), ObservationStage::ToolRequested);
        let ObservationBody::Tool(tool) = observations[0].body() else {
            panic!("expected payload tool call")
        };
        assert_eq!(tool.name(), Some("shell"));
        assert_eq!(
            tool.arguments(),
            Some(
                &JsonValue::object(
                    [("command".to_owned(), JsonValue::string("printf synthetic")),]
                )
                .unwrap()
            )
        );
    }
}

#[test]
fn payload_message_without_evidence_fails_but_top_level_empty_message_remains_valid() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let payload_path = directory.path().join("payload-empty.jsonl");
        fs::write(
            &payload_path,
            r#"{"content":"Synthetic outer content.","sessionId":"outer-session","payload":{"type":"user","sessionId":"payload-empty-session","name":"x"}}"#,
        )
        .unwrap();
        let error = harness
            .try_project(&harness.source(payload_path.clone()))
            .expect_err("payload message without evidence must fail closed");
        assert_eq!(error.code(), "missing_payload_evidence");

        let top_level_path = directory.path().join("top-level-empty.jsonl");
        fs::write(
            &top_level_path,
            r#"{"type":"user","sessionId":"top-level-empty-session"}"#,
        )
        .unwrap();
        let observations = harness.project(top_level_path);
        assert_eq!(observations.len(), 1);
        let ObservationBody::Message(message) = observations[0].body() else {
            panic!("expected top-level empty message")
        };
        assert_eq!(message.content(), None);
    }
}

#[test]
fn payload_generic_tool_snapshot_maps_state_facts_without_execution_lifecycle() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("payload-generic-tool.jsonl");
        fs::write(
            &path,
            r#"{"payload":{"type":"tool","sessionId":"s","tool":"shell","state":{"status":"completed","input":{"command":"printf synthetic"},"output":"ok"}}}"#,
        )
        .unwrap();
        let _source_path = path.clone();
        let observations = harness.project(path);

        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].kind(), ObservationFamily::Tool);
        assert_eq!(observations[0].stage(), ObservationStage::ToolRequested);
        let ObservationBody::Tool(request) = observations[0].body() else {
            panic!("expected payload tool request")
        };
        assert_eq!(request.name(), Some("shell"));
        assert_eq!(
            request.arguments(),
            Some(
                &JsonValue::object(
                    [("command".to_owned(), JsonValue::string("printf synthetic")),]
                )
                .unwrap()
            )
        );

        assert_eq!(
            observations[1].stage(),
            ObservationStage::ToolResultReturned
        );
        let ObservationBody::Tool(result) = observations[1].body() else {
            panic!("expected payload tool result")
        };
        assert_eq!(result.result(), Some(&JsonValue::string("ok")));
        assert!(observations.iter().all(|observation| {
            observation
                .capability_context()
                .expect("capabilities")
                .resolve(CapabilityId::ToolExecution)
                == CapabilityAvailability::Unknown
                && !matches!(
                    observation.stage(),
                    ObservationStage::ToolExecutionStarted
                        | ObservationStage::ToolExecutionCompleted
                )
        }));
    }
}

#[test]
fn selected_payload_owns_generic_tool_state_over_outer_state() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("conflicting-tool-state.jsonl");
        fs::write(
            &path,
            r#"{"state":{"status":"completed","input":{"command":"outer"},"output":"Synthetic outer result."},"payload":{"type":"tool","sessionId":"inner-tool-session","call_id":"inner-tool-call","tool":"inner_shell","state":{"status":"completed","input":{"command":"inner"},"output":"Synthetic inner result."}}}"#,
        )
        .unwrap();

        let observations = harness.project(path);
        assert_eq!(observations.len(), 2);
        for observation in &observations {
            assert_eq!(
                observation.session_id().unwrap().value(),
                "inner-tool-session"
            );
            assert_eq!(
                observation.correlation().call_id().unwrap().value(),
                "inner-tool-call"
            );
        }
        let ObservationBody::Tool(request) = observations[0].body() else {
            panic!("expected selected payload tool request")
        };
        assert_eq!(request.name(), Some("inner_shell"));
        assert_eq!(
            request.arguments(),
            Some(
                &JsonValue::object([("command".to_owned(), JsonValue::string("inner"),)]).unwrap()
            )
        );
        let ObservationBody::Tool(result) = observations[1].body() else {
            panic!("expected selected payload tool result")
        };
        assert_eq!(
            result.result(),
            Some(&JsonValue::string("Synthetic inner result."))
        );
    }
}

#[test]
fn payload_message_native_id_is_stable_when_content_changes() {
    for harness in HARNESSES {
        let first_directory = tempdir().unwrap();
        let second_directory = tempdir().unwrap();
        let first_path = first_directory.path().join("first.jsonl");
        let second_path = second_directory.path().join("moved.jsonl");
        fs::write(
                &first_path,
                r#"{"payload":{"type":"user","id":"payload-message-identity","sessionId":"stable-payload-session","content":"Synthetic first payload."}}"#,
            )
            .unwrap();
        fs::write(
                &second_path,
                r#"{"payload":{"type":"user","id":"payload-message-identity","sessionId":"stable-payload-session","content":"Synthetic changed payload."}}"#,
            )
            .unwrap();

        let first = harness.project(first_path);
        let changed = harness.project(second_path);
        assert_eq!(
            first[0].source().native_id(),
            Some("payload-message-identity")
        );
        assert_eq!(
            changed[0].source().native_id(),
            Some("payload-message-identity")
        );
        assert!(matches!(
            first[0].identity_basis().coordinate(),
            Some((
                IdentityCoordinateKind::NativeId,
                IdentityCoordinateValue::NativeId(value)
            )) if value == "payload-message-identity"
        ));
        assert_eq!(first[0].observation_id(), changed[0].observation_id());
        let ObservationBody::Message(message) = changed[0].body() else {
            panic!("expected payload message")
        };
        assert_eq!(
            message.content(),
            Some(&JsonValue::string("Synthetic changed payload."))
        );
    }
}
