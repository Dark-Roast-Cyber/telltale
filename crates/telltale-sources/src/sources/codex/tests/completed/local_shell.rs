//! The Responses API's own shell tool: a `local_shell_call` item holds the
//! argv, and a `function_call_output` under its call id holds the output.

use super::*;
use telltale_schema::observation::{FactProvenance, ToolKind, ToolObservation};

fn shell_call(argv: Value) -> Value {
    json!({"type":"response_item","payload":{"type":"local_shell_call","id":"lsh_1",
        "call_id":"call-a","status":"completed",
        "action":{"type":"exec","command":argv,"timeout_ms":1000,
            "working_directory":"/synthetic","env":null,"user":null}}})
}

fn output() -> Value {
    json!({"type":"response_item","payload":{"type":"function_call_output","call_id":"call-a",
        "output":"synthetic output"}})
}

fn command_item() -> Value {
    json!({"type":"event_msg","payload":{"type":"item_completed","thread_id":"child",
        "turn_id":"turn-a","item":{"type":"CommandExecution","id":"call-a",
        "command":["bash","-lc","printf 'a b'"],"status":"completed",
        "aggregated_output":"synthetic output","exit_code":0}}})
}

fn tools(batch: &AcquisitionBatch) -> Vec<(ObservationStage, &ToolObservation, &str)> {
    let mut found = Vec::new();
    for observation in &batch.observations {
        if let ObservationBody::Tool(tool) = observation.body() {
            let call = observation.correlation().call_id().unwrap().value();
            found.push((observation.stage(), tool, call));
        }
    }
    found
}

#[test]
fn a_local_shell_call_is_a_shell_request_and_its_output_the_result() {
    each(|source| {
        let argv = json!(["bash", "-lc", "printf 'a b'"]);
        let batch = acquire(source, &[meta(), shell_call(argv), output()]).unwrap();
        assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
        let found = tools(&batch);
        let [
            (request_stage, request, call),
            (result_stage, result, result_call),
        ] = found[..]
        else {
            panic!("{found:?}")
        };
        assert_eq!(request_stage, ObservationStage::ToolRequested);
        assert_eq!(result_stage, ObservationStage::ToolResultReturned);
        assert_eq!((call, result_call), ("call-a", "call-a"));
        assert_eq!(request.name(), Some("local_shell"));
        assert_eq!(request.operation().unwrap().kind(), ToolKind::Shell);
        // A request claims no outcome, whatever status the item reports.
        assert_eq!((request.result(), request.reported_status()), (None, None));
        assert_eq!(
            result.result(),
            Some(&JsonValue::string("synthetic output"))
        );
        let observation = &batch.observations[0];
        assert_eq!(
            observation.facets()["command.text"].value(),
            &JsonValue::string(r"bash -lc 'printf '\''a b'\'''")
        );
        for (path, provenance) in [
            ("tool.name", FactProvenance::Parsed),
            ("tool.arguments", FactProvenance::Reported),
            ("tool.searchable_arguments", FactProvenance::Derived),
            ("command.text", FactProvenance::Derived),
        ] {
            assert_eq!(
                observation.fact_metadata()[path].provenance(),
                provenance,
                "{path}"
            );
        }
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(counts.tool_calls, 1);
        assert_eq!(
            counts.contributions.tool_calls,
            std::collections::BTreeMap::from([("local_shell".to_owned(), 1)])
        );
    });
}

/// The command's completed item is another record of the result, so the call
/// is still requested and counted once, in either order.
#[test]
fn a_local_shell_call_is_requested_once_beside_its_command_item() {
    each(|source| {
        let call = shell_call(json!(["bash", "-lc", "printf 'a b'"]));
        for values in [
            vec![meta(), call.clone(), command_item()],
            vec![meta(), call.clone(), command_item(), output()],
            vec![meta(), call.clone(), output(), command_item()],
        ] {
            let batch = acquire(source, &values).unwrap();
            assert!(batch.quarantined.is_empty());
            let found = tools(&batch);
            assert_eq!(found.len(), values.len() - 1);
            assert!(found.iter().all(|(_, _, call)| *call == "call-a"));
            let requests = found
                .iter()
                .filter(|(stage, _, _)| *stage == ObservationStage::ToolRequested);
            assert_eq!(requests.count(), 1);
            assert_eq!(batch.accounting.sessions[0].counts.tool_calls, 1);
        }
    });
}

/// Without a call id there is no pairing to report, and none is made up.
#[test]
fn a_local_shell_call_without_a_call_id_is_still_a_request() {
    each(|source| {
        let mut call = shell_call(json!(["ls"]));
        call["payload"]["call_id"] = Value::Null;
        let batch = acquire(source, &[meta(), call]).unwrap();
        assert!(batch.quarantined.is_empty());
        let [observation] = &batch.observations[..] else {
            panic!("one request")
        };
        assert_eq!(observation.stage(), ObservationStage::ToolRequested);
        assert!(observation.correlation().call_id().is_none());
    });
}

/// An action that is no command is quarantined by itself: the rest of the
/// rollout is read.
#[test]
fn a_local_shell_call_of_another_shape_is_quarantined_alone() {
    each(|source| {
        for action in [
            Value::Null,
            json!("ls"),
            json!({"type":"future","command":["ls"]}),
            json!({"command":["ls"]}),
            json!({"type":"exec"}),
            json!({"type":"exec","command":"ls"}),
            json!({"type":"exec","command":["ls",1]}),
            json!({"type":"exec","command":[]}),
        ] {
            let mut call = shell_call(json!([]));
            call["payload"]["action"] = action.clone();
            let batch = acquire(source, &[meta(), call, output()]).unwrap();
            let [unit] = &batch.quarantined[..] else {
                panic!("{action}")
            };
            assert_eq!(unit.code, "unknown_discriminator", "{action}");
            assert_eq!(unit.native_id, "call-a", "{action}");
            let found = tools(&batch);
            assert_eq!(found.len(), 1, "{action}");
            assert_eq!(found[0].0, ObservationStage::ToolResultReturned);
        }
    });
}

/// A long command, one with too many words and one with control characters
/// never lose the call or its result.
#[test]
fn a_local_shell_call_over_a_bound_keeps_the_call_and_its_result() {
    each(|source| {
        let long = "x".repeat(5_000);
        for (argv, bounded) in [
            (json!(["bash", "-lc", long]), true),
            (json!(vec!["x"; 65]), true),
            (json!(["printf", "\u{1b}[0m\u{0}"]), false),
        ] {
            let batch = acquire(source, &[meta(), shell_call(argv), output()]).unwrap();
            assert!(batch.quarantined.is_empty());
            assert_eq!(!batch.bounded.is_empty(), bounded);
            let found = tools(&batch);
            assert_eq!(found.len(), 2);
            assert_eq!(found[0].1.name(), Some("local_shell"));
            assert_eq!(batch.accounting.sessions[0].counts.tool_calls, 1);
        }
    });
}
