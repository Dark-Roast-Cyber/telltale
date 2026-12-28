use serde_json::json;
use telltale_schema::{
    clients::{ClientId, SourceKind},
    source::Source,
};

use super::*;
use crate::acquisition::{AccountingCoverage, AcquisitionOptions, acquire_source};
use crate::sources::copilot::SESSION_EVENTS_ID;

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
    // One event holds both requests: it counts once as a tool-call record,
    // and each request counts as a call under its own name.
    assert_eq!(counts.record_counts.tool_call, 1);
    assert_eq!(counts.tool_calls, 2);
    assert_eq!(counts.record_counts.tool_result, 2);
    assert_eq!(counts.tool_usage["view"].count, 1);
    assert_eq!(counts.tool_usage["mcp__docs__echo"].count, 1);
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
    // Both requests are evaluated, neither joined to the result, and so is an
    // event with the ID of another.
    assert_eq!(batch.observations.len(), 4);
    let calls = batch.observations.iter();
    let ids = calls
        .map(|item| item.observation_id())
        .collect::<HashSet<_>>();
    assert_eq!(ids.len(), 4);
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
    // Each request counts, under its own name.
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.tool_calls, 2);
    assert_eq!(counts.tool_usage["view"].count, 2);
}

/// Copilot's schema has more events than the result of a tool that name a call and
/// say how it ended. None of them is damage.
#[test]
fn an_event_with_the_fields_of_a_result_is_damage_only_without_a_type() {
    let approved = json!({"requestId":"r","toolCallId":"c","result":{"kind":"approved"}});
    let program = json!({"toolCallId":"c","success":true,"result":{"content":"ok"}});
    let codes = |kind: Value, data: &Value| {
        let mut asked = event("asked", "", data.clone());
        asked["type"] = kind;
        let batch = read(&[header(), asked]).unwrap();
        assert!(batch.observations.is_empty());
        let units = batch.quarantined.iter();
        units
            .map(|unit| (unit.code, unit.is_damage()))
            .collect::<Vec<_>>()
    };
    for (kind, data) in [
        ("permission.completed", &approved),
        ("program.tool_execution_complete", &program),
    ] {
        assert_eq!(
            codes(json!(kind), data),
            [("unknown_discriminator", false)],
            "{kind}"
        );
        for damaged in [json!(5), json!("x"), json!(" "), Value::Null] {
            assert_eq!(
                codes(damaged.clone(), data),
                [("unusable_content", true)],
                "{damaged}"
            );
        }
    }
}

#[test]
fn a_call_name_accounting_cannot_hold_leaves_every_call_of_its_event() {
    let batch = read(&[
        header(),
        event("assistant", "assistant.message", json!({
            "content":"",
            "toolRequests":[
                {"toolCallId":"call-a","name":"docs-a","type":"function","arguments":{},"mcpServerName":"docs","mcpToolName":"a"},
                {"toolCallId":"call-bad","name":"view\u{7}","type":"function","arguments":{"path":"README.md"}},
                {"toolCallId":"call-b","name":"docs-b","type":"function","arguments":{},"mcpServerName":"docs","mcpToolName":"b"}
            ]
        })),
    ])
    .unwrap();
    assert_eq!(
        batch
            .observations
            .iter()
            .map(|observation| observation.correlation().call_id().unwrap().value())
            .collect::<Vec<_>>(),
        ["call-a", "call-bad", "call-b"]
    );
    assert!(batch.quarantined.is_empty());
    assert_eq!(batch.skipped_contributions, 2);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.tool_call, 1);
    // Every requested call stays in the per-call total, so attributed MCP
    // calls never exceed it and the skipped name remains unattributed.
    assert_eq!(counts.tool_calls, 3);
    assert_eq!(
        counts
            .tool_usage
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["mcp__docs__a", "mcp__docs__b"]
    );
}

#[test]
fn a_start_naming_another_tool_leaves_the_later_completion_unlinked() {
    let batch = read(&[
        header(),
        event("assistant", "assistant.message", json!({
            "content":"",
            "toolRequests":[{"toolCallId":"call-view","name":"view","type":"function","arguments":{"path":"README.md"}}]
        })),
        event("start", "tool.execution_start", json!({"toolCallId":"call-view","toolName":"bash"})),
        event("done", "tool.execution_complete", json!({"toolCallId":"call-view","success":true,"result":{"content":"read me"}})),
    ])
    .unwrap();
    assert_eq!(
        batch
            .observations
            .iter()
            .map(|observation| observation.stage())
            .collect::<Vec<_>>(),
        [ObservationStage::ToolRequested]
    );
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        [
            (2, "unlinked_copilot_tool_start"),
            (3, "unlinked_copilot_tool_result")
        ]
    );
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.tool_calls, 1);
    assert_eq!(counts.tool_usage["view"].count, 1);
}

#[test]
fn an_mcp_request_with_replaced_arguments_is_a_call_without_usage_and_still_correlates() {
    let batch = read(&[
        header(),
        event("assistant", "assistant.message", json!({
            "content":"",
            "toolRequests":[{"toolCallId":"call-mcp","name":"docs-echo","type":"function",
                "arguments":{"text":["n".repeat(5_000)]},"mcpServerName":"docs","mcpToolName":"echo"}]
        })),
        event("done", "tool.execution_complete", json!({"toolCallId":"call-mcp","success":true,"result":{"content":"echoed"}})),
    ])
    .unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        batch
            .bounded
            .iter()
            .map(|unit| (unit.source_sequence, unit.native_id.as_str()))
            .collect::<Vec<_>>(),
        [(1, "assistant")]
    );
    let [request, result] = batch.observations.as_slice() else {
        panic!("a request and its result")
    };
    assert_eq!(request.stage(), ObservationStage::ToolRequested);
    assert_eq!(result.stage(), ObservationStage::ToolResultReturned);
    assert_eq!(
        request.correlation().call_id(),
        result.correlation().call_id()
    );
    let ObservationBody::Tool(tool) = result.body() else {
        panic!("tool result")
    };
    assert_eq!(tool.name(), Some("mcp__docs__echo"));
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.tool_call, 1);
    // The call stays in the per-call total, so MCP usage reports it as
    // unattributed rather than as a configured tool's call.
    assert_eq!(counts.tool_calls, 1);
    assert!(counts.tool_usage.is_empty());
}

#[test]
fn requests_without_a_usable_id_are_evaluated_and_joined_to_no_result() {
    let request =
        |id: Value| json!({"toolCallId":id,"name":"bash","arguments":{"command":"echo synthetic"}});
    let batch = read(&[
        header(),
        event(
            "assistant",
            "assistant.message",
            json!({"content":"", "toolRequests":[request(json!("a/b")), request(json!(5)), request(json!("ok"))]}),
        ),
        event("bad", "tool.execution_complete", json!({"toolCallId":"a/b","success":true,"result":{"content":"x"}})),
        event("good", "tool.execution_complete", json!({"toolCallId":"ok","success":true,"result":{"content":"x"}})),
    ])
    .unwrap();
    let calls: Vec<_> = batch
        .observations
        .iter()
        .map(|unit| {
            (
                unit.stage(),
                unit.correlation().call_id().map(CorrelationId::value),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [
            (ObservationStage::ToolRequested, None),
            (ObservationStage::ToolRequested, None),
            (ObservationStage::ToolRequested, Some("ok")),
            (ObservationStage::ToolResultReturned, Some("ok")),
        ]
    );
    let codes: Vec<_> = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect();
    assert_eq!(
        codes,
        [
            (1, "invalid_copilot_tool_request"),
            (2, "unlinked_copilot_tool_result")
        ]
    );
}

#[test]
fn malformed_requests_cost_one_diagnostic_per_event_and_no_evidence() {
    // Requests are counted, never retained: each malformed one only adds to
    // the call total, and the event reports one quarantined unit.
    let requests = vec![json!({"type":"function"}); 200];
    let batch = read(&[
        header(),
        event(
            "assistant",
            "assistant.message",
            json!({"content":"", "toolRequests": requests}),
        ),
    ])
    .unwrap();
    assert!(batch.observations.is_empty());
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        [(1, "invalid_copilot_tool_request")]
    );
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.tool_call, 1);
    assert_eq!(counts.tool_calls, 200);
    assert!(counts.tool_usage.is_empty());
}

fn quarantine_codes(batch: &crate::acquisition::AcquisitionBatch) -> Vec<(u64, &'static str)> {
    batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect()
}

fn stages(batch: &crate::acquisition::AcquisitionBatch) -> Vec<ObservationStage> {
    batch
        .observations
        .iter()
        .map(|observation| observation.stage())
        .collect()
}

fn view_request(id: &str) -> Value {
    json!({"toolCallId": id, "name":"view", "type":"function", "arguments":{"path":"README.md"}})
}

#[test]
fn non_string_assistant_content_is_quarantined_without_dropping_its_requests() {
    let batch = read(&[
        header(),
        event("plain", "assistant.message", json!({"content": 42})),
        event(
            "with-request",
            "assistant.message",
            json!({"content": ["not text"], "toolRequests": [view_request("call-view")]}),
        ),
    ])
    .unwrap();
    assert_eq!(
        quarantine_codes(&batch),
        [
            (1, "invalid_copilot_message"),
            (2, "invalid_copilot_message")
        ]
    );
    // No message is projected; the request in the same event still is.
    assert_eq!(stages(&batch), [ObservationStage::ToolRequested]);
}

#[test]
fn non_string_result_content_keeps_the_typed_status_without_text() {
    let batch = read(&[
        header(),
        event(
            "assistant",
            "assistant.message",
            json!({"content":"", "toolRequests": [view_request("call-view")]}),
        ),
        event(
            "done",
            "tool.execution_complete",
            json!({"toolCallId":"call-view","success":true,"result":{"content":{"structured":"withheld"}}}),
        ),
    ])
    .unwrap();
    assert_eq!(
        quarantine_codes(&batch),
        [(2, "unsupported_copilot_result_content")]
    );
    let [request, result] = batch.observations.as_slice() else {
        panic!("a request and its result")
    };
    assert_eq!(
        request.correlation().call_id(),
        result.correlation().call_id()
    );
    let ObservationBody::Tool(tool) = result.body() else {
        panic!("tool result")
    };
    assert_eq!(tool.reported_status(), Some(ToolStatus::Succeeded));
    assert!(tool.result().is_none());
    assert!(!result.fact_metadata().contains_key("tool.result"));
}

#[test]
fn a_completion_without_a_boolean_success_projects_no_result() {
    let batch = read(&[
        header(),
        event(
            "assistant",
            "assistant.message",
            json!({"content":"", "toolRequests": [view_request("call-view")]}),
        ),
        event(
            "done",
            "tool.execution_complete",
            json!({"toolCallId":"call-view","success":"true","result":{"content":"read me"}}),
        ),
    ])
    .unwrap();
    assert_eq!(
        quarantine_codes(&batch),
        [(2, "invalid_copilot_tool_result")]
    );
    assert_eq!(stages(&batch), [ObservationStage::ToolRequested]);
}

#[test]
fn a_null_agent_id_is_main_agent_evidence() {
    let mut user = event("user", "user.message", json!({"content":"genuine prompt"}));
    user["agentId"] = Value::Null;
    let mut assistant = event(
        "assistant",
        "assistant.message",
        json!({"content":"", "toolRequests": [view_request("call-view")]}),
    );
    assistant["agentId"] = Value::Null;
    let batch = read(&[header(), user, assistant]).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        stages(&batch),
        [
            ObservationStage::MessageObserved,
            ObservationStage::ToolRequested
        ]
    );
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.user_message, 1);
    assert_eq!(counts.tool_calls, 1);
    assert_eq!(counts.tool_usage["view"].count, 1);
}

#[test]
fn absent_wrong_version_and_conflicting_session_headers_fail_closed() {
    // Nothing is written yet.
    assert!(read(&[]).unwrap().observations.is_empty());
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

/// A failed call reports its text as its error's message. It is the call's
/// result, under the same budget, and changes no status.
#[test]
fn a_failed_calls_error_message_is_its_result_text() {
    let result = |outcome: Value| {
        let mut completed = json!({"toolCallId":"call-1"});
        completed
            .as_object_mut()
            .unwrap()
            .extend(outcome.as_object().unwrap().clone());
        read(&[
            header(),
            event(
                "assistant",
                "assistant.message",
                json!({"content":"","toolRequests":[
                    {"toolCallId":"call-1","name":"view","type":"function","arguments":{}}]}),
            ),
            event("done", "tool.execution_complete", completed),
        ])
        .unwrap()
    };
    let long = "x".repeat(20_000);
    for (outcome, text, status) in [
        (
            json!({"success":false,"error":{"message":"no such file","code":"failure"}}),
            Some("no such file"),
            ToolStatus::Failed,
        ),
        (
            json!({"success":false,"error":{"message":long}}),
            Some(long.as_str()),
            ToolStatus::Failed,
        ),
        (
            json!({"success":false,"error":{"message":"rejected","code":"denied"}}),
            Some("rejected"),
            ToolStatus::Denied,
        ),
        (
            json!({"success":false,"error":{"code":"failure"}}),
            None,
            ToolStatus::Failed,
        ),
        // Result content is what the model was sent.
        (
            json!({"success":false,"result":{"content":"partial"},"error":{"message":"failed"}}),
            Some("partial"),
            ToolStatus::Failed,
        ),
        (
            json!({"success":true,"result":null,"error":{"message":"unused"}}),
            None,
            ToolStatus::Succeeded,
        ),
    ] {
        let batch = result(outcome);
        assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
        let observation = batch.observations.last().unwrap();
        assert_eq!(observation.stage(), ObservationStage::ToolResultReturned);
        let ObservationBody::Tool(tool) = observation.body() else {
            panic!("tool result")
        };
        assert_eq!(tool.result(), text.map(JsonValue::string).as_ref());
        assert_eq!(tool.reported_status(), Some(status));
        assert_eq!(
            observation.fact_metadata().contains_key("tool.result"),
            text.is_some()
        );
    }
    // Over the budget the message is replaced and reported, never shortened.
    let over = json!({"success":false,"error":{"message":"x".repeat(70_000)}});
    let batch = result(over);
    assert_eq!(batch.bounded.len(), 1);
}

/// Every observation of an event holds its id. One longer than any is left out, and the
/// event and its calls are read as with another. Up to that length it is the event's own.
#[test]
fn a_very_long_event_id_is_not_copied_into_every_observation() {
    let read_with = |id: &str| {
        let calls = (0..50).map(|at| {
            json!({"toolCallId":format!("c{at}"),"name":"bash",
                "arguments":{"command":format!("ls {at}")}})
        });
        let calls = calls.collect::<Vec<_>>();
        let message = json!({"content":"a","toolRequests":calls});
        read(&[header(), event(id, "assistant.message", message)]).unwrap()
    };
    let with = |batch: &crate::acquisition::AcquisitionBatch, id: &str| {
        let ids = batch.observations.iter();
        ids.filter(|o| o.source().native_id() == Some(id)).count()
    };
    let bodies = |batch: &crate::acquisition::AcquisitionBatch| {
        let rows = batch.observations.iter();
        let rows = rows.map(|o| format!("{:?} {:?}", o.session_id(), o.body()));
        rows.collect::<Vec<_>>()
    };
    let longest = "x".repeat(4_096);
    let ordinary = read_with(&longest);
    assert!(ordinary.quarantined.is_empty());
    assert_eq!(with(&ordinary, &longest), 51);

    let long = "x".repeat(4_097);
    let batch = read_with(&long);
    assert_eq!(with(&batch, &long), 0);
    assert_eq!(bodies(&batch), bodies(&ordinary));
    let ids = batch.observations.iter().map(|o| o.observation_id());
    assert_eq!(ids.collect::<BTreeSet<_>>().len(), 51);
    let codes = batch.quarantined.iter().map(|unit| unit.code);
    assert_eq!(codes.collect::<Vec<_>>(), ["invalid_copilot_event"]);
    // Another read gives the same identities.
    let ids = |batch: &crate::acquisition::AcquisitionBatch| {
        let ids = batch.observations.iter();
        ids.map(|o| o.observation_id().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&read_with(&long)), ids(&batch));
}

/// Copilot notes the hooks it runs with what it gave them and got back. A shape
/// its schema does not have is listed.
#[test]
fn hook_records_are_bookkeeping_and_never_calls() {
    let input = json!({"toolName": "bash", "toolArgs": {"command": "printf PRIVATE"}});
    let start = json!({"hookInvocationId": "h1", "hookType": "preToolUse", "input": input});
    let end = json!({"hookInvocationId": "h1", "hookType": "preToolUse", "success": false,
        "output": input, "error": {"message": "PRIVATE", "stack": "s", "source": "p"}});
    let with = |data: &Value, key: &str, value: Value| {
        let mut data = data.clone();
        data[key] = value;
        data
    };
    let mut of_agent = event("h4", "hook.start", start.clone());
    of_agent["agentId"] = json!("child");
    let known = [
        header(),
        event("h1", "hook.start", start.clone()),
        event("h2", "hook.end", end.clone()),
        event(
            "h3",
            "hook.end",
            with(&end, "parentToolCallId", json!("call-1")),
        ),
        of_agent,
        event("m", "user.message", json!({"content": "Hello."})),
    ];
    let batch = read(&known).unwrap();
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(stages(&batch), [ObservationStage::MessageObserved]);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!((counts.native_units, counts.tool_calls), (6, 0));
    assert_eq!(counts.contributions, Default::default());

    let calls = json!([{"toolCallId": "call-1", "name": "view", "arguments": {"path": "a"}}]);
    let other = [
        with(&start, "extra", json!(1)),
        with(&start, "hookType", json!(1)),
        with(&start, "hookInvocationId", Value::Null),
        with(&start, "success", json!(true)),
    ];
    let other = other.map(|data| event("h", "hook.start", data));
    let ends = [
        with(&end, "success", json!("yes")),
        with(&end, "error", json!("text")),
        with(&end, "error", json!({"message": "m", "input": "x"})),
        with(&end, "content", json!("text")),
    ];
    let ends = ends.map(|data| event("h", "hook.end", data));
    let progress = event("h", "hook.progress", json!({"message": "m"}));
    for changed in other.into_iter().chain(ends).chain([progress]) {
        let batch = read(&[header(), changed.clone()]).unwrap();
        assert_eq!(
            quarantine_codes(&batch),
            [(1, "unknown_discriminator")],
            "{changed}"
        );
    }
    // A call that an event of this type holds is one.
    let holds = event("h", "hook.start", with(&start, "toolRequests", calls));
    let batch = read(&[header(), holds]).unwrap();
    assert_eq!(stages(&batch), [ObservationStage::ToolRequested]);
}

/// A command is taken by its key from a call whose arguments no table describes,
/// and says nothing about what kind of tool that is.
#[test]
fn commands_of_unlisted_tools_are_facets_without_a_kind() {
    let long = "x".repeat(LOCAL_MAX_STRING_BYTES * 64);
    let mcp = json!({"mcpServerName": "docs", "mcpToolName": "run"});
    let cases = [
        (
            "powershell",
            json!({"command": "a"}),
            Some(telltale_schema::observation::ToolKind::Shell),
            Some("a"),
        ),
        (
            "later",
            json!({"command": "a", "cmd": "b"}),
            None,
            Some("a"),
        ),
        ("later", json!({"cmd": "b"}), None, Some("b")),
        (
            "later",
            json!({"command": ["a"], "cmd": "b"}),
            None,
            Some("b"),
        ),
        ("later", json!({"command": 1}), None, None),
        ("later", json!({"input": {"command": "a"}}), None, None),
        // One that is replaced for its size is not copied; the other key is its own.
        ("later", json!({"command": long}), None, None),
        (
            "later",
            json!({"command": long, "cmd": "b"}),
            None,
            Some("b"),
        ),
        (
            "view",
            json!({"path": "p", "command": "a"}),
            Some(telltale_schema::observation::ToolKind::FileRead),
            None,
        ),
        (
            "task",
            json!({"prompt": "p", "cmd": "a"}),
            Some(telltale_schema::observation::ToolKind::Delegate),
            None,
        ),
    ];
    let with_mcp = |mut request: Value| {
        for (key, value) in mcp.as_object().unwrap() {
            request[key] = value.clone();
        }
        request
    };
    for (name, arguments, kind, command) in cases {
        let request = json!({"toolCallId": "c", "name": name, "arguments": arguments});
        let mut requests = vec![(request.clone(), name)];
        if kind.is_none() {
            let mut nameless = request.clone();
            nameless.as_object_mut().unwrap().remove("name");
            requests.push((nameless, ""));
            requests.push((with_mcp(request), "mcp__docs__run"));
        }
        for (request, name) in requests {
            let shown = request.to_string();
            let shown = &shown[..shown.len().min(200)];
            let data = json!({"content": "", "toolRequests": [request]});
            let batch = read(&[header(), event("a", "assistant.message", data)]).unwrap();
            let [call] = batch.observations.as_slice() else {
                panic!("one call: {shown}")
            };
            let ObservationBody::Tool(tool) = call.body() else {
                panic!("a tool: {shown}")
            };
            assert_eq!(tool.name().unwrap_or_default(), name, "{shown}");
            assert_eq!(tool.operation().map(|of| of.kind()), kind, "{shown}");
            let facet = call.facets().get("command.text");
            let facet = facet.map(|facet| facet.value().clone());
            assert_eq!(facet, command.map(JsonValue::string), "{shown}");
        }
    }
}
