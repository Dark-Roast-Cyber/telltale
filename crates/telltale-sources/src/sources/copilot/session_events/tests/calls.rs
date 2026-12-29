//! The calls of a message and what they ask for.

use super::*;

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
