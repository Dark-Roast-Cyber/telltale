use std::fs;

use tempfile::tempdir;

use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{
    CapabilityAvailability, CapabilityId, ContentPartKind, Fidelity, IngestionMode, JsonValue,
    MessageRole, ObservationBody, ObservationFamily, ObservationStage, ObservedAt,
    SemanticReplayVerdict,
};
use telltale_schema::source::Source;

const OBSERVED_AT: &str = "2026-09-04T12:00:00Z";

fn qwen_source(path: std::path::PathBuf) -> Source {
    Source {
        client: ClientId::Qwen,
        kind: SourceKind::Jsonl,
        source_id: "qwen.projects".to_string(),
        path,
    }
}

fn project(path: std::path::PathBuf) -> Vec<telltale_schema::observation::CanonicalObservationV2> {
    super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(path)).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect("Qwen canonical observations")
}

#[test]
fn qwen_native_records_keep_source_sequence_and_tool_identity() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("native-parity.jsonl");
    fs::write(
        &path,
        b"{\"type\":\"session_meta\",\"agent\":\"fixture-agent\",\"provider\":\"fixture-provider\",\"model\":\"fixture-model\"}\n{\"type\":\"assistant\",\"content\":\"Synthetic response.\",\"tool_calls\":[{\"id\":\"fixture-call\",\"name\":\"read_file\",\"arguments\":{\"path\":\"synthetic.txt\"}}]}\n",
    )
    .unwrap();
    let source = qwen_source(path);

    let native = super::native::extract_qwen_native_records(&source).expect("native records");
    assert_eq!(native.len(), 2);
    assert_eq!(native[0].source_sequence, 0);
    assert_eq!(native[1].source_sequence, 1);
    assert_eq!(native[1].attestation.as_ref().unwrap().agent.known(), None);
    assert_eq!(native[1].tool_calls.len(), 1);
    assert_eq!(
        native[1].tool_calls[0].call_id.as_deref(),
        Some("fixture-call")
    );
}

#[test]
fn qwen_canonical_baseline_preserves_structure_and_contract() {
    let path = crate::test_fixture_path(
        "benign_baselines/qwen/projects/baseline-project/chats/benign-baseline.jsonl",
    );
    let observations = project(path);
    assert_eq!(observations.len(), 5);
    assert_eq!(observations[0].kind(), ObservationFamily::Message);
    assert_eq!(observations[0].stage(), ObservationStage::MessageObserved);
    assert_eq!(observations[0].observed_at().as_str(), OBSERVED_AT);
    assert_eq!(
        observations[0].occurred_at().unwrap().as_str(),
        "2026-05-10T14:00:00Z"
    );
    let ObservationBody::Message(user) = observations[0].body() else {
        panic!("expected user message")
    };
    assert_eq!(user.role(), Some(MessageRole::User));

    let ObservationBody::Tool(request) = observations[2].body() else {
        panic!("expected tool request")
    };
    assert_eq!(request.name(), Some("read_file"));
    assert_eq!(
        request.arguments(),
        Some(&JsonValue::object([("path".to_owned(), JsonValue::string("src/lib.rs"))]).unwrap())
    );
    assert_eq!(observations[2].stage(), ObservationStage::ToolRequested);
    assert_eq!(
        observations[2].correlation().call_id().unwrap().value(),
        "tc-qwen-baseline-001"
    );
    assert_eq!(
        observations[2].facets()["resource.path"].value(),
        &JsonValue::string("src/lib.rs")
    );
    assert_eq!(
        observations[2].fact_metadata()["resource.path"].provenance(),
        telltale_schema::observation::FactProvenance::Parsed
    );

    let ObservationBody::Tool(result) = observations[3].body() else {
        panic!("expected tool result")
    };
    assert!(matches!(result.result(), Some(JsonValue::String(_))));
    assert_eq!(
        observations[3].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(
        observations[3].correlation().call_id().unwrap().value(),
        "tc-qwen-baseline-001"
    );
    assert!(observations.iter().all(|observation| {
        observation.source().ingestion_mode() == IngestionMode::SessionStore
            && observation.source().adapter_type() == "qwen"
            && observation.source().adapter_id() == "qwen.projects"
            && observation.source().fidelity() == Fidelity::PartialStructured
            && observation
                .capability_context()
                .unwrap()
                .resolve(CapabilityId::ToolCall)
                == CapabilityAvailability::Supported
            && observation
                .capability_context()
                .unwrap()
                .resolve(CapabilityId::ToolExecution)
                == CapabilityAvailability::Unknown
            && observation
                .capability_context()
                .unwrap()
                .resolve(CapabilityId::UserContext)
                == CapabilityAvailability::Supported
            && !matches!(
                observation.stage(),
                ObservationStage::ToolProposed
                    | ObservationStage::ToolExecutionStarted
                    | ObservationStage::ToolExecutionCompleted
            )
    }));
}

#[test]
fn qwen_structured_flow_and_missing_call_ids_are_supported() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("structured.jsonl");
    fs::write(
        &path,
        r#"{"type":"assistant","sessionId":"structured-session","content":[{"type":"text","text":"Synthetic request."},{"type":"tool_use","tool_call_id":"call-structured","name":"read_file","input":{"file_path":"synthetic.txt"}}]}
{"type":"user","sessionId":"structured-session","content":[{"type":"tool_result","tool_call_id":"call-structured","content":{"status":"ok"}}]}
{"type":"tool_call","sessionId":"structured-session","tool_name":"repo_status","arguments":{"format":"json"}}
{"type":"tool_result","sessionId":"structured-session","tool_name":"repo_status","content":"Synthetic result."}"#,
    )
    .unwrap();
    let observations = project(path);
    assert_eq!(observations.len(), 5);
    let ObservationBody::Message(message) = observations[0].body() else {
        panic!("expected assistant message")
    };
    assert_eq!(message.content_parts().len(), 2);
    assert_eq!(message.content_parts()[0].kind(), ContentPartKind::Text);
    assert_eq!(message.content_parts()[1].kind(), ContentPartKind::ToolUse);
    assert_ne!(
        observations[0].observation_id(),
        observations[1].observation_id()
    );
    assert_eq!(observations[1].stage(), ObservationStage::ToolRequested);
    assert_eq!(
        observations[1].correlation().call_id().unwrap().value(),
        "call-structured"
    );
    assert_eq!(
        observations[2].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(
        observations[2].correlation().call_id().unwrap().value(),
        "call-structured"
    );
    assert_eq!(observations[3].stage(), ObservationStage::ToolRequested);
    assert_eq!(observations[3].correlation().call_id(), None);
    assert_eq!(
        observations[4].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(observations[4].correlation().call_id(), None);
}

#[test]
fn qwen_payload_envelopes_preserve_messages_tools_and_structured_arguments() {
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

    let observations = project(path);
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

#[test]
fn qwen_payload_message_identity_is_stable_when_content_changes() {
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

    let first = project(first_path);
    let changed = project(second_path);
    assert_eq!(first[0].observation_id(), changed[0].observation_id());
    let ObservationBody::Message(message) = changed[0].body() else {
        panic!("expected payload message")
    };
    assert_eq!(
        message.content(),
        Some(&JsonValue::string("Synthetic changed payload."))
    );
}

#[test]
fn qwen_selected_payload_owns_message_and_tool_evidence_over_outer_fields() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("conflicting-payload.jsonl");
    fs::write(
        &path,
        r#"{"type":"assistant","role":"assistant","sessionId":"outer-session","id":"outer-message-id","timestamp":"2026-09-04T11:00:00Z","content":"Synthetic outer content.","tool_calls":[{"id":"outer-call","name":"outer_tool","arguments":{"command":"outer"}}],"payload":{"type":"user","sessionId":"inner-session","id":"inner-message-id","timestamp":"2026-09-04T11:00:01Z","content":"Synthetic inner content.","tool_calls":[{"id":"inner-call","name":"inner_tool","arguments":{"command":"inner"}}]}}"#,
    )
    .unwrap();

    let observations = project(path);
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
        Some(&JsonValue::object([("command".to_owned(), JsonValue::string("inner"),)]).unwrap())
    );
    assert_eq!(
        observations[1].correlation().call_id().unwrap().value(),
        "inner-call"
    );
}

#[test]
fn qwen_selected_payload_call_ids_ignore_outer_tool_results_but_keep_selected_nested_results() {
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

    let observations = project(path);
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

#[test]
fn qwen_payload_tool_calls_array_is_preserved() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("payload-tool-calls.jsonl");
    fs::write(
        &path,
        r#"{"payload":{"type":"assistant","sessionId":"payload-tool-calls-session","content":"Synthetic response.","tool_calls":[{"id":"payload-call","name":"read_file","arguments":{"path":"synthetic.txt"}}]}}"#,
    )
    .unwrap();

    let observations = project(path);
    assert_eq!(observations.len(), 2);
    let ObservationBody::Tool(tool) = observations[1].body() else {
        panic!("expected payload tool call")
    };
    assert_eq!(tool.name(), Some("read_file"));
    assert_eq!(
        tool.arguments(),
        Some(
            &JsonValue::object([("path".to_owned(), JsonValue::string("synthetic.txt"),)]).unwrap()
        )
    );
    assert_eq!(
        observations[1].correlation().call_id().unwrap().value(),
        "payload-call"
    );
}

#[test]
fn qwen_payload_assistant_tool_calls_without_content_skip_empty_message() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("payload-tool-calls-only.jsonl");
    fs::write(
        &path,
        r#"{"payload":{"type":"assistant","sessionId":"payload-tool-calls-only-session","tool_calls":[{"id":"payload-call-only","name":"shell","arguments":{"command":"printf synthetic"}}]}}"#,
    )
    .unwrap();

    let observations = project(path);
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
            &JsonValue::object([("command".to_owned(), JsonValue::string("printf synthetic")),])
                .unwrap()
        )
    );
}

#[test]
fn qwen_payload_message_without_evidence_fails_but_top_level_empty_message_remains_valid() {
    let directory = tempdir().unwrap();
    let payload_path = directory.path().join("payload-empty.jsonl");
    fs::write(
        &payload_path,
        r#"{"content":"Synthetic outer content.","sessionId":"outer-session","payload":{"type":"user","sessionId":"payload-empty-session","name":"x"}}"#,
    )
    .unwrap();
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(payload_path.clone())).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("payload message without evidence must fail closed");
    assert_eq!(error.code(), "missing_payload_evidence");

    let top_level_path = directory.path().join("top-level-empty.jsonl");
    fs::write(
        &top_level_path,
        r#"{"type":"user","sessionId":"top-level-empty-session"}"#,
    )
    .unwrap();
    let observations = project(top_level_path);
    assert_eq!(observations.len(), 1);
    let ObservationBody::Message(message) = observations[0].body() else {
        panic!("expected top-level empty message")
    };
    assert_eq!(message.content(), None);
}

#[test]
fn qwen_payload_generic_tool_snapshot_maps_state_facts_without_execution_lifecycle() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("payload-generic-tool.jsonl");
    fs::write(
        &path,
        r#"{"payload":{"type":"tool","sessionId":"s","tool":"shell","state":{"status":"completed","input":{"command":"printf synthetic"},"output":"ok"}}}"#,
    )
    .unwrap();
    let _source_path = path.clone();
    let observations = project(path);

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
            &JsonValue::object([("command".to_owned(), JsonValue::string("printf synthetic")),])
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
                ObservationStage::ToolExecutionStarted | ObservationStage::ToolExecutionCompleted
            )
    }));
}

#[test]
fn qwen_selected_payload_owns_generic_tool_state_over_outer_state() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("conflicting-tool-state.jsonl");
    fs::write(
        &path,
        r#"{"state":{"status":"completed","input":{"command":"outer"},"output":"Synthetic outer result."},"payload":{"type":"tool","sessionId":"inner-tool-session","call_id":"inner-tool-call","tool":"inner_shell","state":{"status":"completed","input":{"command":"inner"},"output":"Synthetic inner result."}}}"#,
    )
    .unwrap();

    let observations = project(path);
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
        Some(&JsonValue::object([("command".to_owned(), JsonValue::string("inner"),)]).unwrap())
    );
    let ObservationBody::Tool(result) = observations[1].body() else {
        panic!("expected selected payload tool result")
    };
    assert_eq!(
        result.result(),
        Some(&JsonValue::string("Synthetic inner result."))
    );
}

#[test]
fn qwen_explicit_call_id_forms_are_correlation_not_native_identity() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("call-id-forms.jsonl");
    let keys = [
        "tool_call_id",
        "call_id",
        "callID",
        "callId",
        "toolCallId",
        "tool_use_id",
    ];
    let contents = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            format!(
                "{{\"type\":\"tool_result\",\"sessionId\":\"call-id-session\",\"{key}\":\"call-{index}\",\"content\":{{\"ok\":true}}}}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&path, contents).unwrap();
    let observations = project(path);
    assert_eq!(observations.len(), keys.len());
    for (index, observation) in observations.iter().enumerate() {
        assert_eq!(observation.source().native_id(), None);
        assert_eq!(
            observation.correlation().call_id().unwrap().value(),
            format!("call-{index}")
        );
    }
}

#[test]
fn qwen_generic_tool_snapshots_only_emit_direct_facts() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("generic-tools.jsonl");
    fs::write(
        &path,
        r#"{"type":"tool","sessionId":"generic-session","tool":"shell","tool_call_id":"call-running","state":{"status":"running","input":{"command":"printf synthetic"}}}
{"type":"tool","sessionId":"generic-session","tool":"shell","tool_call_id":"call-completed","state":{"status":"completed","output":{"status":"ok"}}}"#,
    )
    .unwrap();
    let observations = project(path);
    assert_eq!(observations.len(), 3);
    assert_eq!(observations[0].stage(), ObservationStage::ToolRequested);
    assert_eq!(observations[1].stage(), ObservationStage::ToolRequested);
    assert_eq!(
        observations[2].stage(),
        ObservationStage::ToolResultReturned
    );
    let ObservationBody::Tool(result) = observations[2].body() else {
        panic!("expected returned result")
    };
    assert_eq!(
        observations[0].facets()["command.text"].value(),
        &JsonValue::string("printf synthetic")
    );
    assert_eq!(
        observations[0].fact_metadata()["command.text"].provenance(),
        telltale_schema::observation::FactProvenance::Parsed
    );
    assert_eq!(
        result.result(),
        Some(&JsonValue::object([("status".to_owned(), JsonValue::string("ok"))]).unwrap())
    );
    assert!(observations.iter().all(|observation| !matches!(
        observation.stage(),
        ObservationStage::ToolExecutionStarted | ObservationStage::ToolExecutionCompleted
    )));
}

#[test]
fn qwen_session_metadata_does_not_copy_onto_later_records() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("metadata.jsonl");
    fs::write(
        &path,
        b"{\"type\":\"session_meta\",\"sessionId\":\"metadata-session\",\"agent\":\"fixture-agent\",\"provider\":\"fixture-provider\",\"model\":\"fixture-model\"}\n{\"type\":\"assistant\",\"sessionId\":\"metadata-session\",\"content\":\"Synthetic response.\"}\n",
    )
    .unwrap();
    let source = qwen_source(path.clone());
    let native = super::native::extract_qwen_native_records(&source).expect("native records");
    assert_eq!(
        native[0].attestation.as_ref().unwrap().provider.known(),
        Some("fixture-provider")
    );
    assert_eq!(
        native[1].attestation.as_ref().unwrap().provider.known(),
        None
    );
    assert_eq!(native[1].attestation.as_ref().unwrap().agent.known(), None);

    let observations = project(path);
    assert_eq!(observations.len(), 1);
    assert_eq!(
        observations[0].session_id().unwrap().value(),
        "metadata-session"
    );
}

#[test]
fn qwen_session_meta_does_not_supply_canonical_session_identity() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("session-meta-only.jsonl");
    fs::write(
        &path,
        b"{\"type\":\"session_meta\",\"sessionId\":\"meta-session\"}\n{\"type\":\"assistant\",\"content\":\"Synthetic response.\"}\n",
    )
    .unwrap();
    let source = qwen_source(path.clone());
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&source).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("session meta must not scope the following record");
    assert_eq!(error.code(), "replay_unverifiable");
    assert_eq!(
        super::native::extract_qwen_native_records(&source).unwrap()[1].session_id,
        None
    );
}

#[test]
fn qwen_identity_uses_coordinates_not_content_or_artifact_paths() {
    let first_directory = tempdir().unwrap();
    let second_directory = tempdir().unwrap();
    let first_path = first_directory.path().join("first.jsonl");
    let second_path = second_directory.path().join("moved.jsonl");
    fs::write(
        &first_path,
        r#"{"type":"user","sessionId":"stable-session","content":"Synthetic first message."}"#,
    )
    .unwrap();
    fs::write(
        &second_path,
        r#"{"type":"user","sessionId":"stable-session","content":"Synthetic changed message."}"#,
    )
    .unwrap();
    let first = project(first_path);
    let changed = project(second_path);
    assert_eq!(first[0].observation_id(), changed[0].observation_id());
    assert_eq!(
        first[0]
            .semantic_comparison()
            .compare(changed[0].semantic_comparison()),
        SemanticReplayVerdict::Mutated
    );
    assert!(matches!(
        first[0].identity_basis().coordinate().unwrap().1,
        telltale_schema::observation::IdentityCoordinateValue::SourceSequence {
            namespace,
            ordinal: 0
        } if namespace == "stable-session"
    ));
}

#[test]
fn qwen_message_native_id_precedes_session_coordinate_but_tool_ids_do_not() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("native-id.jsonl");
    fs::write(
        &path,
        b"{\"type\":\"user\",\"id\":\"message-native-id\",\"content\":\"Synthetic message.\"}\n{\"type\":\"tool_call\",\"sessionId\":\"tool-session\",\"tool_call_id\":\"call-native-id\",\"name\":\"read_file\",\"input\":{\"path\":\"synthetic.txt\"}}\n",
    )
    .unwrap();
    let observations = project(path);
    assert_eq!(observations.len(), 2);
    assert_eq!(
        observations[0].source().native_id(),
        Some("message-native-id")
    );
    assert_eq!(observations[0].session_id(), None);
    assert_eq!(observations[1].source().native_id(), None);
    assert_eq!(
        observations[1].correlation().call_id().unwrap().value(),
        "call-native-id"
    );
}

#[test]
fn qwen_unknown_canonical_inputs_fail_privately() {
    let unknown = crate::test_fixture_path("parser_maturity/non_discovered/unknown-variant.jsonl");
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(unknown.clone())).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("unknown discriminator must fail canonical mapping");
    assert_eq!(error.code(), "unknown_discriminator");
    assert!(!error.to_string().contains("Synthetic unknown"));
    assert!(!format!("{error:?}").contains("Synthetic unknown"));

    let directory = tempdir().unwrap();
    let path = directory.path().join("payload-unknown.jsonl");
    fs::write(
        &path,
        r#"{"payload":{"type":"future_payload_kind","content":"Synthetic payload secret."}}"#,
    )
    .unwrap();
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(path.clone())).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("unknown payload discriminator must fail canonical mapping");
    assert_eq!(error.code(), "unknown_discriminator");
    assert!(!error.to_string().contains("Synthetic payload secret"));
    assert!(!format!("{error:?}").contains("payload-unknown.jsonl"));

    let directory = tempdir().unwrap();
    let path = directory.path().join("unknown-block.jsonl");
    fs::write(
        &path,
        br#"{"type":"assistant","sessionId":"unknown-block","content":[{"type":"future_block","value":"synthetic payload"}]}"#,
    )
    .unwrap();
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(path.clone())).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("unknown content block must fail canonical mapping");
    assert_eq!(error.code(), "unknown_content_block");
    assert!(!error.to_string().contains("synthetic payload"));
}

/// Qwen Code v0.25.1 ChatRecord lines (`chatRecordingService.ts` at
/// c1a8218f): `message` is a Gemini `Content` with `role` and `parts`.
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
    let source = qwen_source(path.clone());
    let native = super::native::extract_qwen_native_records(&source).unwrap();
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
    assert!(result.result().is_some());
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
    let source = qwen_source(path.clone());
    let native = super::native::extract_qwen_native_records(&source).unwrap();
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
    let error = super::canonical::project_qwen_native_records(
        &super::native::extract_qwen_native_records(&qwen_source(path)).unwrap(),
        &super::canonical::QwenCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .expect_err("an unknown Gemini part must fail canonical mapping");
    assert_eq!(error.code(), "unknown_content_block");
    assert!(!error.to_string().contains("synthetic payload"));
}
