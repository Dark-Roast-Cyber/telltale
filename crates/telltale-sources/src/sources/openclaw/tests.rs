use std::fs;

use telltale_schema::observation::{
    CapabilityAvailability, CapabilityId, ContentPartKind, Fidelity, IngestionMode, JsonValue,
    MessageRole, ObservationBody, ObservationFamily, ObservationStage,
};
use tempfile::tempdir;

use crate::sources::envelope::tests::{OBSERVED_AT, OPENCLAW};

fn project(path: std::path::PathBuf) -> Vec<telltale_schema::observation::CanonicalObservationV2> {
    OPENCLAW.project(path)
}

#[test]
fn benign_baseline_preserves_direct_tool_calls() {
    let path = crate::test_fixture_path(
        "benign_baselines/openclaw/agents/baseline-project/benign-baseline.jsonl",
    );
    let observations = project(path.clone());
    assert_eq!(observations.len(), 5);

    assert_eq!(observations[0].kind(), ObservationFamily::Message);
    assert_eq!(observations[0].stage(), ObservationStage::MessageObserved);
    assert_eq!(observations[0].observed_at().as_str(), OBSERVED_AT);
    assert_eq!(
        observations[0].occurred_at().unwrap().as_str(),
        "2026-05-10T17:00:00Z"
    );
    let ObservationBody::Message(user) = observations[0].body() else {
        panic!("expected user message")
    };
    assert_eq!(user.role(), Some(MessageRole::User));
    assert_eq!(
        user.content(),
        Some(&JsonValue::string("Show me the contents of the Makefile."))
    );

    let ObservationBody::Message(assistant) = observations[1].body() else {
        panic!("expected assistant message")
    };
    assert_eq!(assistant.role(), Some(MessageRole::Assistant));
    assert_eq!(observations[1].source().source_sequence(), Some(1));
    assert_eq!(observations[1].identity_basis().child_ordinal(), 0);

    let ObservationBody::Tool(request) = observations[2].body() else {
        panic!("expected direct tool request")
    };
    assert_eq!(request.name(), Some("read_file"));
    assert_eq!(
        request.arguments(),
        Some(&JsonValue::object([("path".to_owned(), JsonValue::string("Makefile"))]).unwrap())
    );
    assert_eq!(observations[2].stage(), ObservationStage::ToolRequested);
    assert_eq!(observations[2].identity_basis().child_ordinal(), 1);
    assert_eq!(
        observations[2].correlation().call_id().unwrap().value(),
        "tc-openclaw-baseline-001"
    );
    assert_eq!(
        observations[2].facets()["resource.path"].value(),
        &JsonValue::string("Makefile")
    );
    assert_eq!(
        observations[2].fact_metadata()["resource.path"].provenance(),
        telltale_schema::observation::FactProvenance::Parsed
    );

    let ObservationBody::Tool(result) = observations[3].body() else {
        panic!("expected tool result")
    };
    assert_eq!(
        observations[3].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(
        result.result().map(|value| value
            == &JsonValue::string(
                "build:\n\tcargo build --release\n\ntest:\n\tcargo test\n\nclean:\tcargo clean"
            )),
        Some(true)
    );
    assert_eq!(
        observations[3].correlation().call_id().unwrap().value(),
        "tc-openclaw-baseline-001"
    );

    assert!(observations.iter().all(|observation| {
        observation.source().ingestion_mode() == IngestionMode::SessionStore
            && observation.source().adapter_type() == "openclaw"
            && observation.source().adapter_id() == "openclaw.agents"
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
    }));
}

#[test]
fn structured_tool_fixture_keeps_values_and_allows_missing_call_ids() {
    let path = crate::test_fixture_path(
        "session_stores/openclaw/agents/project-b/uc001-openclaw-tool-result.jsonl",
    );
    let observations = project(path);
    // The status call and its result, then the transfer call.
    assert_eq!(observations.len(), 4);
    assert_eq!(observations[0].kind(), ObservationFamily::Message);
    assert_eq!(observations[1].stage(), ObservationStage::ToolRequested);
    assert_eq!(
        observations[2].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(observations[3].stage(), ObservationStage::ToolRequested);
    assert_eq!(observations[1].correlation().call_id(), None);
    assert_eq!(observations[2].correlation().call_id(), None);

    let ObservationBody::Tool(request) = observations[1].body() else {
        panic!("expected tool request")
    };
    assert_eq!(
        request.arguments(),
        Some(&JsonValue::object([("format".to_owned(), JsonValue::string("json"))]).unwrap())
    );
    let ObservationBody::Tool(result) = observations[2].body() else {
        panic!("expected tool result")
    };
    assert!(matches!(result.result(), Some(JsonValue::String(_))));
    assert!(observations.iter().all(|observation| {
        !matches!(
            observation.stage(),
            ObservationStage::ToolProposed
                | ObservationStage::ToolExecutionStarted
                | ObservationStage::ToolExecutionCompleted
        )
    }));
}

#[test]
fn mixed_content_keeps_ordered_parts_without_empty_result_message() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("mixed.jsonl");
    fs::write(
            &path,
            r#"{"type":"assistant","sessionId":"mixed-session","content":[{"type":"text","text":"Synthetic request."},{"type":"tool_use","id":"call-mixed","name":"read_file","input":{"file_path":"synthetic.txt"}}]}
{"type":"user","sessionId":"mixed-session","content":[{"type":"tool_result","tool_use_id":"call-mixed","content":{"status":"ok"}}]}"#,
        )
        .unwrap();

    let observations = project(path);
    assert_eq!(observations.len(), 3);
    let ObservationBody::Message(message) = observations[0].body() else {
        panic!("expected assistant message")
    };
    assert_eq!(message.content_parts().len(), 2);
    assert_eq!(message.content_parts()[0].kind(), ContentPartKind::Text);
    assert_eq!(message.content_parts()[1].kind(), ContentPartKind::ToolUse);
    assert_eq!(observations[0].identity_basis().child_ordinal(), 0);
    assert_eq!(observations[1].stage(), ObservationStage::ToolRequested);
    assert_eq!(observations[1].identity_basis().child_ordinal(), 1);
    assert_ne!(
        observations[0].observation_id(),
        observations[1].observation_id()
    );
    assert_eq!(
        observations[2].stage(),
        ObservationStage::ToolResultReturned
    );
    assert_eq!(observations[2].identity_basis().child_ordinal(), 0);
    assert!(observations.iter().all(|observation| {
        !(observation.kind() == ObservationFamily::Message
            && observation.source().source_sequence() == Some(1))
    }));
}

#[test]
fn native_record_id_is_used_only_for_message_envelopes() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("native-id.jsonl");
    fs::write(
            &path,
            b"{\"type\":\"user\",\"id\":\"message-native-id\",\"content\":\"Synthetic message.\"}\n{\"type\":\"tool_call\",\"sessionId\":\"tool-session\",\"id\":\"call-native-id\",\"name\":\"read_file\",\"input\":{\"path\":\"synthetic.txt\"}}\n",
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

#[test]
fn plain_named_archive_with_compressed_bytes_is_malformed() {
    let temp = tempdir().expect("tempdir");
    let path = temp
        .path()
        .join("session-a.jsonl.deleted.2026-10-13T00-00-00.000Z");
    // A zstd frame header and one raw block: not JSONL.
    fs::write(&path, b"\x28\xb5\x2f\xfd\x20\x02\x11\x00\x00\x7b\x7d").expect("archive");
    let code = crate::acquisition::acquire_source(
        &OPENCLAW.source(path),
        crate::acquisition::AcquisitionOptions::new(
            telltale_schema::observation::ObservedAt::new("2026-10-13T00:00:00Z")
                .expect("observed time"),
        ),
    )
    .map(|batch| batch.observations.len())
    .map_err(|error| error.code());
    assert_eq!(code, Err("malformed_source"));
}
