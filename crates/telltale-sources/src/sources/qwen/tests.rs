use std::fs;

use tempfile::tempdir;

use telltale_schema::observation::{
    CapabilityAvailability, CapabilityId, ContentPartKind, Fidelity, IngestionMode, JsonValue,
    MessageRole, ObservationBody, ObservationFamily, ObservationStage,
};

use crate::sources::envelope::tests::{OBSERVED_AT, QWEN};

mod chat_record;

fn project(path: std::path::PathBuf) -> Vec<telltale_schema::observation::CanonicalObservationV2> {
    QWEN.project(path)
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
    // The message states no session, and the other record does.
    let session = observations[0].session_id().unwrap().value();
    assert!(session.starts_with("unusable-session-"));
    assert_eq!(observations[1].source().native_id(), None);
    assert_eq!(
        observations[1].correlation().call_id().unwrap().value(),
        "call-native-id"
    );
}
