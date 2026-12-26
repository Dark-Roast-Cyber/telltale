//! The results of a completed MCP call.

use super::*;

/// A completed MCP call as Codex 0.167 persists it in a paginated rollout.
pub(super) fn mcp_call(server: &str, tool: &str) -> Value {
    let mut v = completed("McpToolCall", "call-mcp");
    v["payload"]["item"] = json!({
        "type": "McpToolCall",
        "id": "call-mcp",
        "server": server,
        "tool": tool,
        "arguments": {"query": "synthetic"},
        "readOnlyHint": true,
        "status": "completed",
        "result": {
            "content": [{"type": "text", "text": "{\"items\":[]}"}],
            "structuredContent": {"items": []},
            "isError": false
        },
        "duration": {"secs": 0, "nanos": 1}
    });
    v
}

/// The first result of a batch, past the request an item alone also is (see
/// `mcp_requests`).
fn returned(batch: &AcquisitionBatch) -> &telltale_schema::observation::CanonicalObservationV2 {
    batch
        .observations
        .iter()
        .find(|o| o.stage() == ObservationStage::ToolResultReturned)
        .expect("a returned result")
}

#[test]
fn completed_mcp_call_is_a_reported_result_under_its_qualified_name() {
    use telltale_schema::observation::FactProvenance;

    each(|source| {
        let batch = acquire(source, &[meta(), mcp_call("synthetic-srv", "list_items")]).unwrap();
        assert!(batch.quarantined.is_empty());
        assert!(batch.bounded.is_empty());
        let counts = &batch.accounting.sessions[0].counts.record_counts;
        assert_eq!((counts.tool_call, counts.tool_result), (1, 1));
        assert_eq!(batch.observations.len(), 2);
        let o = returned(&batch);
        assert_eq!(o.correlation().call_id().unwrap().value(), "call-mcp");
        let ObservationBody::Tool(t) = o.body() else {
            panic!("tool")
        };
        assert_eq!(t.name(), Some("mcp__synthetic-srv__list_items"));
        assert_eq!(
            o.fact_metadata()["tool.name"].provenance(),
            FactProvenance::Derived
        );
        // The request holds the arguments.
        assert!(t.arguments().is_none());
        // The text content is the direct result; structured content repeats it.
        assert_eq!(t.result(), Some(&JsonValue::string("{\"items\":[]}")));
        assert_eq!(t.is_error(), Some(false));
        assert_eq!(t.reported_status(), Some(ToolStatus::Succeeded));
        assert!(t.operation().is_none());

        // A server's tool named like a built-in is never declared as one.
        let batch = acquire(source, &[meta(), mcp_call("srv", "exec_command")]).unwrap();
        let ObservationBody::Tool(t) = returned(&batch).body() else {
            panic!("tool")
        };
        assert_eq!(t.name(), Some("mcp__srv__exec_command"));
        assert!(t.operation().is_none());
        assert!(
            batch
                .observations
                .iter()
                .all(|o| !o.facets().contains_key("command.text"))
        );
    });
}

#[test]
fn completed_mcp_call_failures_errors_and_structured_only_results() {
    each(|source| {
        let mut failed = mcp_call("srv", "tool");
        let item = &mut failed["payload"]["item"];
        item["status"] = json!("failed");
        item.as_object_mut().unwrap().remove("result");
        item["error"] = json!({"message": "synthetic failure"});
        item["arguments"] = Value::Null;
        let batch = acquire(source, &[meta(), failed]).unwrap();
        let ObservationBody::Tool(t) = returned(&batch).body() else {
            panic!("tool")
        };
        assert_eq!(t.reported_status(), Some(ToolStatus::Failed));
        assert_eq!(t.arguments(), None);
        // The error is text, as the content of a call that ran is.
        assert_eq!(t.result(), Some(&JsonValue::string("synthetic failure")));

        // Beside a result it is one more block of the content.
        for (content, structured, text) in [
            (
                json!([{"type":"text","text":"partial"}]),
                Value::Null,
                "partial\nsynthetic failure",
            ),
            (json!([]), json!({"items": []}), "synthetic failure"),
        ] {
            let mut both = mcp_call("srv", "tool");
            let item = &mut both["payload"]["item"];
            item["status"] = json!("failed");
            item["result"]["content"] = content;
            item["result"]["structuredContent"] = structured.clone();
            item["error"] = json!({"message": "synthetic failure"});
            let batch = acquire(source, &[meta(), both]).unwrap();
            let results = batch
                .observations
                .iter()
                .filter(|o| o.stage() == ObservationStage::ToolResultReturned)
                .map(|o| match o.body() {
                    ObservationBody::Tool(t) => t.result().unwrap().clone(),
                    _ => panic!("tool"),
                })
                .collect::<Vec<_>>();
            assert_eq!(results[0], JsonValue::string(text));
            // The structured content is still a result of its own.
            assert_eq!(results.len(), if structured.is_null() { 1 } else { 2 });
        }

        let mut structured = mcp_call("srv", "tool");
        let result = &mut structured["payload"]["item"]["result"];
        result["content"] = json!([]);
        result["isError"] = json!(true);
        let batch = acquire(source, &[meta(), structured]).unwrap();
        let ObservationBody::Tool(t) = returned(&batch).body() else {
            panic!("tool")
        };
        assert_eq!(
            t.result(),
            Some(&JsonValue::object([("items".to_owned(), JsonValue::array(vec![]))]).unwrap())
        );
        assert_eq!(t.is_error(), Some(true));
    });
}

/// A direct call's output carries an MCP result's structured content in place
/// of its content. A script's call has no record but its item, so the item
/// keeps the structured content, serialized, as a second result with its own
/// budget. The output of a preceding call of the model carries it, so that
/// call's item does not.
#[test]
fn completed_mcp_call_structured_content_is_a_second_result_without_a_preceding_call() {
    let with = |content: Value, structured: Value| {
        let mut v = mcp_call("srv", "tool");
        v["payload"]["item"]["result"] =
            json!({"content": content, "structuredContent": structured});
        v
    };
    let text = |text: &str| json!([{"type": "text", "text": text}]);
    let call = |id: &str| json!({"type":"response_item","payload":{"type":"function_call","call_id":id,"name":"tool","arguments":"{\"query\":\"synthetic\"}"}});
    let results = |batch: &crate::acquisition::AcquisitionBatch| {
        let mcp = batch.observations.iter().filter_map(|o| match o.body() {
            ObservationBody::Tool(t)
                if t.name() == Some("mcp__srv__tool")
                    && o.stage() == ObservationStage::ToolResultReturned =>
            {
                Some(t)
            }
            _ => None,
        });
        mcp.map(|t| (t.result().cloned(), t.arguments().is_some()))
            .collect::<Vec<_>>()
    };
    let item = with(text("1 item"), json!({"items": ["synthetic"]}));
    // A result holds the arguments where the item is not the request.
    let content = (Some(JsonValue::string("1 item")), false);
    let beside_its_call = (content.0.clone(), true);
    let structured = (
        Some(JsonValue::string("{\"items\":[\"synthetic\"]}")),
        false,
    );
    // Content that repeats it as JSON text, in any layout, is no second result;
    // text with `\u` or `\/` escapes is no repeat.
    let pretty = "{\n  \"items\": [\"synthetic\"]\n}";
    let escaped = "{\"items\":[\"\\u0073ynthetic\"]}";
    let escaped_slash = r#"{"path":"a\/b"}"#;
    // An escaped backslash is no escape of its own; one before `\u` is.
    let windows = r#"{"path":"C:\\users"}"#;
    let after_backslash = r#"{"path":"C:\\\u0073ynthetic"}"#;
    let path = |text: &str| (Some(JsonValue::string(text)), false);
    // Text that is the serialized value, escapes and all, reads exactly as it.
    let control = json!({"out": "\u{1b}[31msynthetic"});
    let serialized = control.to_string();
    assert!(serialized.contains("\\u001b"));
    each(|source| {
        for (values, expected) in [
            (
                vec![meta(), item.clone()],
                vec![content.clone(), structured.clone()],
            ),
            (
                vec![meta(), call("call-other"), item.clone()],
                vec![content.clone(), structured.clone()],
            ),
            (
                vec![meta(), item.clone(), call("call-mcp")],
                vec![beside_its_call.clone(), structured.clone()],
            ),
            (
                vec![meta(), call("call-mcp"), item.clone()],
                vec![beside_its_call.clone()],
            ),
            (
                vec![meta(), with(text(pretty), json!({"items": ["synthetic"]}))],
                vec![(Some(JsonValue::string(pretty)), false)],
            ),
            (
                vec![meta(), with(text(escaped), json!({"items": ["synthetic"]}))],
                vec![
                    (Some(JsonValue::string(escaped)), false),
                    structured.clone(),
                ],
            ),
            (
                vec![meta(), with(text(escaped_slash), json!({"path": "a/b"}))],
                vec![
                    (Some(JsonValue::string(escaped_slash)), false),
                    path(r#"{"path":"a/b"}"#),
                ],
            ),
            (
                vec![meta(), with(text(windows), json!({"path": "C:\\users"}))],
                vec![(Some(JsonValue::string(windows)), false)],
            ),
            (
                vec![
                    meta(),
                    with(text(after_backslash), json!({"path": "C:\\synthetic"})),
                ],
                vec![
                    (Some(JsonValue::string(after_backslash)), false),
                    path(r#"{"path":"C:\\synthetic"}"#),
                ],
            ),
            (
                vec![meta(), with(text(&serialized), control.clone())],
                vec![(Some(JsonValue::string(&serialized)), false)],
            ),
        ] {
            let batch = acquire(source, &values).unwrap();
            assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
            assert_eq!(results(&batch), expected);
        }

        // Content at its own edge is kept beside structured content past its
        // budget, which alone is replaced and reported; so is mixed content.
        let edge = text(&"x".repeat(57_939));
        let mixed = json!([{"type": "image", "data": "AAAA", "mimeType": "image/png"}, {"type": "text", "text": "1 item"}]);
        for content in [edge, mixed] {
            let large = with(content.clone(), json!({"items": ["x".repeat(65_536)]}));
            let batch = acquire(source, &[meta(), large]).unwrap();
            assert_eq!(
                bounded_units(&batch),
                [(
                    "call-mcp",
                    1,
                    BoundedTarget::Result,
                    BoundDimension::StringBytes
                )]
            );
            let kept = acquire(source, &[meta(), with(content, Value::Null)]).unwrap();
            let replaced = (Some(JsonValue::Null), false);
            assert_eq!(results(&batch), [results(&kept)[0].clone(), replaced]);
        }
    });
}

#[test]
fn completed_mcp_call_text_keeps_the_result_budget_and_is_replaced_past_it() {
    each(|source| {
        let with_text = |bytes: usize| {
            let mut v = mcp_call("srv", "tool");
            v["payload"]["item"]["result"]["content"] =
                json!([{"type": "text", "text": "x".repeat(bytes)}]);
            v["payload"]["item"]["result"]
                .as_object_mut()
                .unwrap()
                .remove("structuredContent");
            v
        };
        let kept = acquire(source, &[meta(), with_text(57_939)]).unwrap();
        assert!(kept.quarantined.is_empty() && kept.bounded.is_empty());
        let ObservationBody::Tool(t) = returned(&kept).body() else {
            panic!("tool")
        };
        assert_eq!(t.result(), Some(&JsonValue::string("x".repeat(57_939))));

        let replaced = acquire(source, &[meta(), with_text(65_537)]).unwrap();
        assert!(replaced.quarantined.is_empty());
        assert_eq!(
            bounded_units(&replaced),
            [(
                "call-mcp",
                1,
                BoundedTarget::Result,
                BoundDimension::StringBytes
            )]
        );
        assert!(!format!("{:?}", replaced.bounded).contains(&"x".repeat(16)));
    });
}

#[test]
fn completed_mcp_call_of_another_shape_keeps_what_is_readable() {
    each(|source| {
        let mut invalid = Vec::new();
        for (key, bad) in [
            ("server", Value::Null),
            ("server", json!("")),
            ("tool", json!(42)),
            ("status", json!("inProgress")),
            ("status", json!("PRIVATE")),
            ("status", Value::Null),
        ] {
            let mut v = mcp_call("srv", "tool");
            v["payload"]["item"][key] = bad;
            invalid.push(v);
        }
        for key in ["server", "tool", "status", "arguments"] {
            let mut v = mcp_call("srv", "tool");
            v["payload"]["item"].as_object_mut().unwrap().remove(key);
            invalid.push(v);
        }
        for (key, bad) in [
            ("content", json!({"text": "PRIVATE"})),
            ("isError", json!("PRIVATE")),
        ] {
            let mut v = mcp_call("srv", "tool");
            v["payload"]["item"]["result"][key] = bad;
            invalid.push(v);
        }
        for error in [json!({"message": 42}), json!("PRIVATE")] {
            let mut v = mcp_call("srv", "tool");
            v["payload"]["item"]["error"] = error;
            invalid.push(v);
        }
        for bad in invalid {
            let item = &bad["payload"]["item"];
            let named = item["server"] == "srv" && item["tool"] == "tool";
            let batch = acquire(source, &[meta(), bad.clone()]).unwrap();
            let code = if named {
                UNUSABLE_CONTENT
            } else {
                UNUSABLE_TOOL_NAME
            };
            assert_eq!(damage(&batch), [(1, code)], "{bad}");
            // It is the one record of its call, which is evaluated as well.
            let stages = batch.observations.iter().map(|o| o.stage());
            assert_eq!(
                stages.clone().next(),
                Some(ObservationStage::ToolRequested),
                "{bad}"
            );
            assert!(
                stages
                    .clone()
                    .any(|stage| stage == ObservationStage::ToolResultReturned)
            );
            for observation in &batch.observations {
                let ObservationBody::Tool(tool) = observation.body() else {
                    panic!("tool")
                };
                assert_eq!(tool.name(), named.then_some("mcp__srv__tool"));
                if observation.stage() == ObservationStage::ToolRequested {
                    assert_eq!(tool.arguments().is_some(), item.get("arguments").is_some());
                } else {
                    assert!(tool.result().is_some());
                }
            }
        }
    });
}

/// Structured content is a second result unless a block the first result still
/// holds repeats it: any block with text, an embedded resource's included, and
/// as built, not as reported.
#[test]
fn completed_mcp_call_structured_content_repeated_in_any_read_block_is_one_result() {
    let structured = json!({"items": ["synthetic"]});
    let repeat = structured.to_string();
    let image = json!({"type": "image", "data": "AAAA", "mimeType": "image/png"});
    let text = |text: &str| json!({"type": "text", "text": text});
    let resource =
        |text: &str| json!({"type": "resource", "resource": {"uri": "synthetic:a", "text": text}});
    // A repeat over the bound: JSON that parses to the same value.
    let padded = format!("{repeat}{}", " ".repeat(65_536));
    each(|source| {
        for (case, content, results) in [
            ("resource", json!([image, resource(&repeat)]), 1),
            ("resource alone", json!([resource(&repeat)]), 1),
            ("other text", json!([image, resource("1 item")]), 2),
            (
                "text after a replaced repeat",
                json!([text(&padded), image, text(&repeat)]),
                1,
            ),
            (
                "resource after a replaced repeat",
                json!([resource(&padded), text(&repeat)]),
                1,
            ),
            ("replaced text", json!([text(&padded), image]), 2),
            (
                "replaced resource",
                json!([resource(&padded), text("1 item")]),
                2,
            ),
            (
                "replaced by the shared bound",
                json!([
                    text(&format!("{repeat}{}", " ".repeat(40_000))),
                    image,
                    text(&"x".repeat(30_000))
                ]),
                2,
            ),
            (
                "in a block that is no text",
                json!([{"type": "future", "text": repeat}, text("1 item")]),
                2,
            ),
        ] {
            let mut item = mcp_call("srv", "tool");
            item["payload"]["item"]["result"] =
                json!({"content": content, "structuredContent": structured});
            let batch = acquire(source, &[meta(), item]).unwrap();
            let returned = batch
                .observations
                .iter()
                .filter(|o| o.stage() == ObservationStage::ToolResultReturned);
            assert_eq!(returned.count(), results, "{case}");
        }
    });
}
