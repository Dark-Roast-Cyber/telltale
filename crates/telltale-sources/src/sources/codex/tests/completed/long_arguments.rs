//! Long arguments of MCP calls, in items and in calls: what else a call holds
//! hides none of them, and no number of them costs a call.

use super::mcp_requests::{named_call, requested};
use super::mcp_results::mcp_call;
use super::*;

fn command(batch: &AcquisitionBatch) -> Option<&JsonValue> {
    Some(batch.observations[0].facets().get("command.text")?.value())
}

/// Text that is not normalized is decoded before it is, so that no mark joins
/// the escape before it.
#[test]
fn a_mark_after_an_escape_hides_no_argument() {
    let long = "true; ".repeat(1_000) + "synthetic-needle";
    each(|source| {
        for mark in [
            "\n\u{301}",
            "\r\u{327}\u{301}",
            "\u{8}\u{307}",
            "\u{1f}\u{301}",
            "e\u{301}",
        ] {
            let script = format!("{long}{mark}echo");
            let call = named_call(
                Some("mcp__srv"),
                "run",
                &json!({"command": script}).to_string(),
            );
            let batch = acquire(source, &[meta(), call]).unwrap();
            assert!(batch.bounded.is_empty(), "{mark:?}");
            assert_eq!(
                command(&batch),
                Some(&JsonValue::string(&script)),
                "{mark:?}"
            );

            let mut item = mcp_call("srv", "run");
            item["payload"]["item"]["arguments"] = json!({"script": long, "note": mark});
            let batch = acquire(source, &[meta(), item]).unwrap();
            assert!(batch.bounded.is_empty(), "{mark:?}");
            assert!(
                requested(&batch)[0].1.contains("synthetic-needle"),
                "{mark:?}"
            );
        }
    });
}

/// A name no value may have costs its own argument alone.
#[test]
fn a_long_argument_name_hides_no_other_argument() {
    let long = "true; ".repeat(1_000) + "synthetic-needle";
    let mut item = mcp_call("srv", "run");
    item["payload"]["item"]["arguments"] = json!({"script": long, "k".repeat(65): 1});
    each(|source| {
        let batch = acquire(source, &[meta(), item.clone()]).unwrap();
        assert_eq!(batch.bounded.len(), 1);
        assert!(requested(&batch)[0].1.contains("synthetic-needle"));
    });
}

/// A server's tool may have the name of one a table lists.
#[test]
fn a_namespaced_tool_with_a_listed_name_is_read_whole() {
    let long = "true; ".repeat(1_000) + "synthetic-needle";
    each(|source| {
        for name in ["run", "lsp", "exec_command", "view_image"] {
            let call = named_call(Some("srv"), name, &json!({"command": long}).to_string());
            let batch = acquire(source, &[meta(), call]).unwrap();
            assert!(batch.bounded.is_empty(), "{name}");
            assert_eq!(command(&batch), Some(&JsonValue::string(&long)), "{name}");
        }
    });
}

/// Long arguments that grow once normalized are more than a rollout of their
/// size may retain: they are then read as main reads them, and nothing else is
/// lost.
#[test]
fn growing_arguments_cost_no_call_and_no_later_command() {
    let mut values = vec![meta()];
    for index in 0..60 {
        let mut item = mcp_call("s", "t");
        let fields = &mut item["payload"]["item"];
        fields["id"] = json!(format!("call-{index}"));
        fields["arguments"] = json!({"command": "\u{1D160}".repeat(5_000), "path": "/synthetic"});
        fields["result"] = json!({"content": []});
        values.push(item);
    }
    let script = "true; ".repeat(1_000) + "synthetic-needle";
    values.push(named_call(
        None,
        "exec_command",
        &json!({"cmd": script}).to_string(),
    ));
    each(|source| {
        let batch = acquire(source, &values).unwrap();
        assert!(batch.quarantined.is_empty() && !batch.bounded.is_empty());
        assert_eq!(batch.observations.len(), 121);
        for observation in batch.observations.iter().step_by(2).take(60) {
            let ObservationBody::Tool(tool) = observation.body() else {
                panic!("tool")
            };
            let Some(JsonValue::Object(held)) = tool.arguments_or_operands() else {
                panic!("arguments")
            };
            assert_eq!(held["path"], JsonValue::string("/synthetic"));
        }
        let last = batch.observations.last().unwrap().facets();
        assert_eq!(last["command.text"].value(), &JsonValue::string(&script));
    });
}
