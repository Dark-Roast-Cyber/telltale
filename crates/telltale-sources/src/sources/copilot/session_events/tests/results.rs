//! What completed calls report.

use super::*;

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
