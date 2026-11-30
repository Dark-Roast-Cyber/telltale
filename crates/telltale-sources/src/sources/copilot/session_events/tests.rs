use serde_json::json;
use telltale_schema::{
    clients::{ClientId, SourceKind},
    source::Source,
};

use super::*;
use crate::acquisition::{AccountingCoverage, AcquisitionOptions, acquire_source};

fn read(events: &[Value]) -> Result<crate::acquisition::AcquisitionBatch, AcquisitionError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arbitrary-filename.jsonl");
    let text = events
        .iter()
        .map(|event| format!("{event}\n"))
        .collect::<String>();
    std::fs::write(&path, text).unwrap();
    acquire_source(
        &Source {
            client: ClientId::Copilot,
            source_id: SESSION_EVENTS_ID.into(),
            kind: SourceKind::Jsonl,
            path,
        },
        AcquisitionOptions::new(ObservedAt::new("2026-11-30T14:00:00Z").unwrap()),
    )
}

fn event(id: &str, kind: &str, data: Value) -> Value {
    json!({"id": id, "type": kind, "data": data, "timestamp":"2026-11-30T12:00:00Z"})
}

fn header() -> Value {
    event(
        "start",
        "session.start",
        json!({"sessionId":"native-session","version":1}),
    )
}

#[test]
fn discovery_and_bounded_read_require_the_session_file_layout() {
    use crate::acquisition::{DirectReadLimits, acquire_source_bounded};
    use crate::discovery::{discover_sources, discover_sources_bounded};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(".copilot/session-state");
    let path = root.join("directory-is-not-the-session-id/events.jsonl");
    let deeper = path.parent().unwrap().join("files/events.jsonl");
    std::fs::create_dir_all(deeper.parent().unwrap()).unwrap();
    let content = format!(
        "{}\n{}\n",
        header(),
        event("message", "user.message", json!({"content":"Hello."}))
    );
    for candidate in [&path, &deeper, &root.join("events.jsonl")] {
        std::fs::write(candidate, &content).unwrap();
    }
    let discovered = discover_sources(dir.path()).unwrap();
    let bounded = discover_sources_bounded(dir.path(), ClientId::Copilot, 64).unwrap();
    assert_eq!(discovered, bounded);
    assert_eq!(bounded.len(), 1);
    assert_eq!(bounded[0].path, path);
    assert_eq!(bounded[0].source_id, SESSION_EVENTS_ID);
    let batch = acquire_source_bounded(
        dir.path(),
        &bounded[0],
        AcquisitionOptions::new(ObservedAt::new("2026-11-30T14:00:00Z").unwrap()),
        DirectReadLimits::default(),
    )
    .unwrap();
    assert_eq!(batch.observations.len(), 1);
    assert_eq!(
        batch.observations[0].session_id().unwrap().value(),
        "native-session"
    );
}

#[test]
fn main_agent_context_requests_and_results_are_distinct() {
    let batch = read(&[
        header(),
        event("user", "user.message", json!({"content":"original","transformedContent":"ignored"})),
        event("assistant", "assistant.message", json!({
            "content":"I can check that.",
            "toolRequests":[
                {"toolCallId":"call-view","name":"view","type":"function","arguments":{"path":"README.md"}},
                {"toolCallId":"call-mcp","name":"docs-echo","type":"function","arguments":{"text":"hello"},"mcpServerName":"docs","mcpToolName":"echo"}
            ]
        })),
        event("start-mcp", "tool.execution_start", json!({"toolCallId":"call-mcp","toolName":"docs-echo"})),
        event("start-view", "tool.execution_start", json!({"toolCallId":"call-view","toolName":"view"})),
        event("done-mcp", "tool.execution_complete", json!({"toolCallId":"call-mcp","success":false,"error":{"code":"denied"}})),
        event("done-view", "tool.execution_complete", json!({"toolCallId":"call-view","success":true,"result":{"content":"read me","detailedContent":"ignored"}})),
    ]).unwrap();
    let observations = &batch.observations;
    assert_eq!(
        observations
            .iter()
            .map(|item| item.stage())
            .collect::<Vec<_>>(),
        [
            ObservationStage::MessageObserved,
            ObservationStage::MessageObserved,
            ObservationStage::ToolRequested,
            ObservationStage::ToolRequested,
            ObservationStage::ToolResultReturned,
            ObservationStage::ToolResultReturned
        ]
    );
    assert!(observations.iter().all(|observation| {
        observation.session_id().unwrap().value() == "native-session"
            && observation.source().adapter_id() == SESSION_EVENTS_ID
            && observation
                .capability_context()
                .unwrap()
                .resolve(CapabilityId::UserContext)
                == CapabilityAvailability::Supported
            && observation
                .capability_context()
                .unwrap()
                .resolve(CapabilityId::ToolExecution)
                == CapabilityAvailability::Unknown
    }));
    assert_eq!(observations[2].source().native_id(), Some("assistant"));
    assert_ne!(
        observations[2].observation_id(),
        observations[3].observation_id()
    );
    let ObservationBody::Message(user) = observations[0].body() else {
        panic!("user message")
    };
    assert_eq!(user.content(), Some(&JsonValue::string("original")));
    let ObservationBody::Tool(view) = observations[2].body() else {
        panic!("view request")
    };
    assert_eq!(view.operation().unwrap().read_paths(), ["README.md"]);
    let ObservationBody::Tool(denied) = observations[4].body() else {
        panic!("denied MCP result")
    };
    assert_eq!(denied.name(), Some("mcp__docs__echo"));
    assert_eq!(denied.reported_status(), Some(ToolStatus::Denied));
    assert!(denied.result().is_none());
    let ObservationBody::Tool(result) = observations[5].body() else {
        panic!("view result")
    };
    assert_eq!(result.result(), Some(&JsonValue::string("read me")));
    assert_eq!(
        observations[2].correlation().call_id(),
        observations[5].correlation().call_id()
    );
    assert_eq!(
        observations[3].correlation().call_id(),
        observations[4].correlation().call_id()
    );
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.native_units, 7);
    assert_eq!(counts.record_counts.tool_call, 2);
    assert_eq!(counts.record_counts.tool_result, 2);
    assert_eq!(counts.tool_usage["view"].count, 1);
    assert_eq!(batch.accounting.tool_table.unclassified_tool_calls, 0);
    assert!(batch.quarantined.is_empty());
}

#[test]
fn child_unknown_and_orphan_evidence_is_accounted_without_user_attribution() {
    let mut child = event(
        "child",
        "user.message",
        json!({"content":"delegated model prompt"}),
    );
    child["agentId"] = json!("child-agent");
    let batch = read(&[
        header(),
        child,
        event("future", "future.event", json!({"content":"unrecognized text"})),
        event("orphan", "tool.execution_complete", json!({"toolCallId":"unseen","success":true})),
        event("user", "user.message", json!({"content":"genuine prompt"})),
        event("assistant", "assistant.message", json!({
            "content":"",
            "toolRequests":[{"toolCallId":"dup","name":"view","type":"function","arguments":{"path":"README.md"}},
                            {"toolCallId":"dup","name":"view","type":"function","arguments":{"path":"other-file"}}]
        })),
        event("ambiguous-result", "tool.execution_complete", json!({"toolCallId":"dup","success":true})),
        event("agent-prompt", "user.message", json!({"agentAuthored":true,"content":"automated kickoff"})),
        event("injected-skill", "user.message", json!({"source":"skill-pdf","content":"injected skill text"})),
        event("user", "user.message", json!({"content":"same event id, different body"})),
    ]).unwrap();
    assert_eq!(batch.observations.len(), 2);
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    assert_eq!(
        batch.accounting.sessions[0]
            .counts
            .record_counts
            .user_message,
        2
    );
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        [
            (1, "unsupported_copilot_subagent_event"),
            (2, "unknown_discriminator"),
            (3, "unlinked_copilot_tool_result"),
            (5, "duplicate_copilot_tool_call"),
            (6, "unlinked_copilot_tool_result"),
            (7, "unsupported_copilot_user_origin"),
            (8, "unsupported_copilot_user_origin"),
            (9, "invalid_copilot_event")
        ]
    );
}

#[test]
fn absent_wrong_version_and_conflicting_session_headers_fail_closed() {
    assert_eq!(
        read(&[]).err(),
        Some(AcquisitionError::UnsupportedSourceSchema)
    );
    assert_eq!(
        read(&[event(
            "header",
            "session.start",
            json!({"sessionId":"different","version":2})
        )])
        .err(),
        Some(AcquisitionError::UnsupportedSourceSchema)
    );
    assert_eq!(
        read(&[event("header", "session.start", json!({"version":1}))]).err(),
        Some(AcquisitionError::InvalidAttestation)
    );
    assert_eq!(
        read(&[
            header(),
            event("resume", "session.resume", json!({"sessionId":"foreign"}))
        ])
        .err(),
        Some(AcquisitionError::ConflictingSessionOwnership)
    );
}
