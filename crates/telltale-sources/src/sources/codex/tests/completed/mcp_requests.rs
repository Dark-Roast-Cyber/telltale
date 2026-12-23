//! A completed MCP call that is the only record of its request.

use super::tool_calls::mcp_call;
use super::*;
use telltale_schema::observation::{CanonicalObservationV2, FactProvenance};

fn call(kind: &str, id: &str) -> Value {
    json!({"type":"response_item","payload":{"type":kind,"call_id":id,"name":"list_items",
        "arguments":"{}","input":"{}"}})
}

fn output(id: &str) -> Value {
    json!({"type":"response_item","payload":{"type":"function_call_output","call_id":id,
        "output":"synthetic"}})
}

/// Each tool observation as (stage, name, call id).
fn stages(batch: &AcquisitionBatch) -> Vec<(ObservationStage, Option<&str>, &str)> {
    let shown = |o: &'_ CanonicalObservationV2| matches!(o.body(), ObservationBody::Tool(_));
    batch
        .observations
        .iter()
        .filter(|o| shown(o))
        .map(|o| {
            let ObservationBody::Tool(t) = o.body() else {
                unreachable!("filtered")
            };
            let id = o.correlation().call_id().unwrap().value();
            (o.stage(), t.name(), id)
        })
        .collect()
}

const REQUESTED: ObservationStage = ObservationStage::ToolRequested;
const RETURNED: ObservationStage = ObservationStage::ToolResultReturned;
const NAME: Option<&str> = Some("mcp__srv__list_items");

#[test]
fn an_item_without_a_call_record_is_a_request_with_the_calls_name_and_arguments() {
    each(|source| {
        for (status, error) in [
            ("completed", Value::Null),
            ("failed", json!({"message": "user rejected MCP tool call"})),
        ] {
            let mut item = mcp_call("srv", "list_items");
            item["payload"]["item"]["status"] = json!(status);
            item["payload"]["item"]["error"] = error;
            let batch = acquire(source, &[meta(), item]).unwrap();
            assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
            assert_eq!(
                stages(&batch),
                [(REQUESTED, NAME, "call-mcp"), (RETURNED, NAME, "call-mcp")]
            );
            let request = &batch.observations[0];
            let ObservationBody::Tool(t) = request.body() else {
                panic!("tool")
            };
            // The value the item reports, and the text a direct call holds.
            assert_eq!(
                t.arguments(),
                Some(
                    &JsonValue::object([("query".to_owned(), JsonValue::string("synthetic"))])
                        .unwrap()
                )
            );
            assert_eq!(t.searchable_arguments(), Some(r#"{"query":"synthetic"}"#));
            // The outcome is the result's alone.
            assert_eq!(
                (t.result(), t.reported_status(), t.is_error()),
                (None, None, None)
            );
            assert!(t.operation().is_none());
            for (path, provenance) in [
                ("tool.name", FactProvenance::Derived),
                ("tool.arguments", FactProvenance::Reported),
                ("tool.searchable_arguments", FactProvenance::Derived),
            ] {
                assert_eq!(request.fact_metadata()[path].provenance(), provenance);
            }
            let counts = &batch.accounting.sessions[0].counts;
            assert_eq!((counts.native_units, counts.tool_calls), (2, 1));
            assert_eq!(
                (
                    counts.record_counts.tool_call,
                    counts.record_counts.tool_result
                ),
                (1, 1)
            );
            assert_eq!(counts.tool_usage["mcp__srv__list_items"].count, 1);
            assert_eq!(counts.contributions.tool_calls["mcp__srv__list_items"], 1);
            assert_eq!(batch.accounting.tool_table.unclassified_tool_calls, 0);
        }
    });
}

/// A result's identity is what it is without the request.
#[test]
fn the_request_does_not_change_the_identity_of_the_items_results() {
    each(|source| {
        let mut item = mcp_call("srv", "list_items");
        item["payload"]["item"]["result"]["content"] = json!([{"type":"text","text":"1 item"}]);
        let ids = |values: &[Value]| {
            let batch = acquire(source, values).unwrap();
            let results = batch
                .observations
                .iter()
                .filter(|o| o.stage() == RETURNED && tool_name(o) == NAME)
                .map(|o| o.observation_id().to_owned())
                .collect::<Vec<_>>();
            (batch.observations.len(), results)
        };
        // The call holds the item to its first result.
        let (direct, with_call) = ids(&[meta(), call("function_call", "call-mcp"), item.clone()]);
        let (alone, without) = ids(&[meta(), item]);
        assert_eq!((direct, with_call.len()), (2, 1));
        assert_eq!((alone, without.len()), (3, 2));
        assert_eq!(with_call[0], without[0]);
    });
}

fn tool_name(o: &CanonicalObservationV2) -> Option<&str> {
    match o.body() {
        ObservationBody::Tool(t) => t.name(),
        _ => None,
    }
}

#[test]
fn a_call_is_requested_once_whatever_side_of_its_item_its_record_is_on() {
    each(|source| {
        let item = mcp_call("srv", "list_items");
        let id = "call-mcp";
        for kind in ["function_call", "custom_tool_call"] {
            for values in [
                vec![meta(), call(kind, id), item.clone()],
                vec![meta(), call(kind, id), item.clone(), output(id)],
                vec![meta(), call(kind, id), output(id), item.clone()],
                vec![meta(), item.clone(), call(kind, id), output(id)],
            ] {
                let batch = acquire(source, &values).unwrap();
                let requests = stages(&batch)
                    .into_iter()
                    .filter(|(stage, ..)| *stage == REQUESTED)
                    .collect::<Vec<_>>();
                assert_eq!(requests, [(REQUESTED, Some("list_items"), id)]);
                let counts = &batch.accounting.sessions[0].counts;
                assert_eq!((counts.tool_calls, counts.record_counts.tool_call), (1, 1));
                assert_eq!(counts.tool_usage.len(), 1);
                assert_eq!(counts.contributions.tool_calls.len(), 1);
            }
        }
        // Another call's record is not this one's, and a repeated item is one
        // request.
        let batch = acquire(
            source,
            &[
                meta(),
                call("function_call", "call-other"),
                item.clone(),
                item,
                output("call-other"),
            ],
        )
        .unwrap();
        assert_eq!(
            stages(&batch),
            [
                (REQUESTED, Some("list_items"), "call-other"),
                (REQUESTED, NAME, id),
                (RETURNED, NAME, id),
                (RETURNED, NAME, id),
                (RETURNED, None, "call-other"),
            ]
        );
    });
}

/// A rollout is read whole on every scan, so an item's request stays as the
/// file grows with the script's own output and later turns.
#[test]
fn a_script_calls_request_stays_as_the_rollout_grows() {
    each(|source| {
        let script = json!({"type":"response_item","payload":{"type":"custom_tool_call",
            "call_id":"call-exec","name":"exec","input":"await tools.mcp__srv__list_items({});"}});
        let mut item = mcp_call("srv", "list_items");
        let id = "exec-00000000-0000-4000-8000-000000000001";
        item["payload"]["item"]["id"] = json!(id);
        let values = [
            meta(),
            script,
            item,
            output("call-exec"),
            call("function_call", "call-next"),
        ];
        let expected = [
            (REQUESTED, Some("exec"), "call-exec"),
            (REQUESTED, NAME, id),
            (RETURNED, NAME, id),
            (RETURNED, None, "call-exec"),
            (REQUESTED, Some("list_items"), "call-next"),
        ];
        // The script alone, then with each later record.
        for (read, shown) in [(2, 1), (3, 3), (4, 4), (5, 5)] {
            let batch = acquire(source, &values[..read]).unwrap();
            assert_eq!(stages(&batch), expected[..shown]);
        }
    });
}

#[test]
fn request_arguments_past_their_bounds_or_unusable_for_activity_keep_the_item() {
    each(|source| {
        let with = |arguments: Value| {
            let mut item = mcp_call("srv", "list_items");
            item["payload"]["item"]["arguments"] = arguments;
            acquire(source, &[meta(), item]).unwrap()
        };
        // No arguments: the name alone is requested.
        let batch = with(Value::Null);
        assert!(batch.bounded.is_empty());
        let ObservationBody::Tool(t) = batch.observations[0].body() else {
            panic!("tool")
        };
        assert_eq!((t.arguments(), t.searchable_arguments()), (None, None));

        // The values fit; their text together does not and is reported.
        let batch = with(json!({"a": "x".repeat(3_000), "b": "y".repeat(3_000)}));
        assert_eq!(
            bounded_units(&batch),
            [(
                "call-mcp",
                1,
                BoundedTarget::SearchableArguments,
                BoundDimension::StringBytes
            )]
        );
        let ObservationBody::Tool(t) = batch.observations[0].body() else {
            panic!("tool")
        };
        assert!(t.arguments().is_some());

        // A replaced value is in neither view, and reported once for the item.
        let batch = with(json!({"a": "x".repeat(4_097), "b": "kept"}));
        assert_eq!(
            bounded_units(&batch),
            [(
                "call-mcp",
                1,
                BoundedTarget::Arguments,
                BoundDimension::StringBytes
            )]
        );
        let ObservationBody::Tool(t) = batch.observations[0].body() else {
            panic!("tool")
        };
        assert_eq!(t.searchable_arguments(), None);
        assert_eq!(stages(&batch).len(), 2);

        // Activity cannot count a host with a control character; the item is
        // still evaluated.
        let batch = with(json!({"url": "https://a\u{1}b.invalid/x", "path": "/tmp/a"}));
        assert!(batch.quarantined.is_empty());
        assert_eq!(stages(&batch).len(), 2);
        let contributions = &batch.accounting.sessions[0].counts.contributions;
        assert!(contributions.network_hosts.is_empty());
        assert_eq!(contributions.path_classes.len(), 1);
    });
}
