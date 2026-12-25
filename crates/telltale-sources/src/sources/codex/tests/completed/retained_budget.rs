//! What a rollout retains is bounded by its size. Text can grow when it is
//! normalized, and a call holds some of it more than once: over the bound, calls
//! lose their largest values, and no record or rollout is lost.

use super::mcp_results::mcp_call;
use super::*;

/// One character that is four bytes in the rollout and twelve once normalized.
fn growing(count: usize) -> String {
    "\u{1D160}".repeat(count)
}

/// `count` records that `record` makes, each a call of its own, and then the
/// same record with `last`.
fn rollout(count: usize, record: impl Fn(&str, bool) -> Value) -> Vec<Value> {
    let mut values = vec![meta()];
    values.extend((0..count).map(|index| record(&format!("call-{index}"), false)));
    values.push(record("call-last", true));
    values
}

/// An item's request holds its arguments, and its result does not repeat them:
/// so many such calls are no more than a rollout of their size may retain.
#[test]
fn an_items_arguments_are_held_once() {
    let four = [("command", 341), ("file_path", 341), ("a", 341), ("b", 334)];
    let values = rollout(340, |id, _| {
        let mut record = mcp_call("s", "t");
        let item = &mut record["payload"]["item"];
        item["id"] = json!(id);
        item["arguments"] = four
            .map(|(key, count)| (key, growing(count)))
            .into_iter()
            .collect();
        item["result"] = json!({"content": []});
        record
    });
    each(|source| {
        let batch = acquire(source, &values).unwrap();
        assert!(batch.quarantined.is_empty());
        assert_eq!(batch.observations.len(), 2 * 341);
        for observation in &batch.observations {
            let ObservationBody::Tool(tool) = observation.body() else {
                panic!("tool")
            };
            let requested = observation.stage() == ObservationStage::ToolRequested;
            let held = matches!(tool.arguments(), Some(JsonValue::Object(all)) if all.len() == 4);
            assert_eq!(held, requested);
        }
    });
}

/// However much the calls before it hold, a call's smaller command is read, and
/// so is every other call.
#[test]
fn a_rollout_over_its_budget_loses_the_largest_values_alone() {
    let long = json!([growing(325)]);
    let script = "true; ".repeat(1_000) + "synthetic-command";
    let short = json!(["bash", "-lc", script]);
    let values = rollout(1_000, |id, last| {
        json!({"type":"response_item","payload":{"type":"local_shell_call","call_id":id,
            "status":"completed","action":{"type":"exec",
                "command":if last { &short } else { &long }}}})
    });
    each(|source| {
        let batch = acquire(source, &values).unwrap();
        assert!(batch.quarantined.is_empty());
        assert_eq!(batch.observations.len(), 1_001);
        assert!(!batch.bounded.is_empty());
        let last = batch.observations.last().unwrap();
        let ObservationBody::Tool(tool) = last.body() else {
            panic!("tool")
        };
        assert!(tool.bounded_values().is_empty());
        assert_eq!(
            tool.operation().unwrap().commands(),
            [format!("bash -lc {script}")]
        );
    });
}

/// Neither a name that stands before many strings of a search nor quotes in a
/// word list make a rollout hold more than its size allows for.
#[test]
fn repeated_names_and_quotes_cost_no_later_call() {
    let key = "k".repeat(64);
    let searches = rollout(2_400, |id, last| {
        if last {
            return json!({"type":"response_item","payload":{"type":"local_shell_call",
                "call_id":id,"status":"completed",
                "action":{"type":"exec","command":["echo","synthetic"]}}});
        }
        let mut record = completed("Extension", id);
        record["payload"]["item"] = json!({"type":"Extension","kind":"web.search","id":id,
            "query":"synthetic","action":{"type":"other"},
            "results":[{ &key: vec![""; 60] }]});
        record
    });
    let four = growing(300);
    let quotes = |quote: &str| {
        let quoted = json!([four, four, four, four, quote.repeat(1_600)]);
        let values = rollout(199, |id, _| {
            json!({"type":"response_item","payload":{"type":"local_shell_call","call_id":id,
                "status":"completed","action":{"type":"exec","command":quoted}}})
        });
        (values, 200)
    };
    let quotes = ["'", "\"", "\\"].map(quotes);
    for (values, calls) in [(searches, 2_401)].into_iter().chain(quotes) {
        each(|source| {
            let batch = acquire(source, &values).unwrap();
            assert!(batch.quarantined.is_empty(), "{calls}");
            assert_eq!(batch.observations.len(), calls);
            let last = batch.observations.last().unwrap();
            let ObservationBody::Tool(tool) = last.body() else {
                panic!("tool")
            };
            assert_eq!(tool.name(), Some("local_shell"));
        });
    }
}

/// The root session that every completed item names is held with each, and is
/// left out before any item is.
#[test]
fn a_long_session_id_costs_no_item() {
    let script = "true; ".repeat(300) + "synthetic-command";
    let mut head = meta();
    head["payload"]["session_id"] = json!("s".repeat(4_000));
    let mut values = vec![head];
    values.extend((0..2_200).map(|index| {
        let mut record = completed("AgentMessage", &format!("item-{index}"));
        record["payload"]["item"]["content"] = json!([{"type": "Text", "text": "ok"}]);
        record
    }));
    values.push(
        json!({"type":"response_item","payload":{"type":"local_shell_call",
        "call_id":"call-last","status":"completed",
        "action":{"type":"exec","command":["bash","-lc",script]}}}),
    );
    each(|source| {
        let batch = acquire(source, &values).unwrap();
        assert!(batch.quarantined.is_empty(), "{}", batch.quarantined.len());
        assert_eq!(batch.observations.len(), 2_201);
        let last = batch.observations.last().unwrap();
        let ObservationBody::Tool(tool) = last.body() else {
            panic!("tool")
        };
        assert_eq!(
            tool.operation().unwrap().commands(),
            [format!("bash -lc {script}")]
        );
    });
}
