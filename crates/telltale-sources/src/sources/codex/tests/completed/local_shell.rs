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

/// A direct call of another tool, with its arguments as text.
fn call(name: &str, arguments: &Value) -> Value {
    json!({"type":"response_item","payload":{"type":"function_call","call_id":"call-a",
        "name":name,"arguments":arguments.to_string()}})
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

/// An action of another type or without a command is quarantined by itself: the
/// rest of the rollout is read. What is readable of a command is still one.
#[test]
fn a_local_shell_call_of_another_shape_is_quarantined_or_read_alone() {
    each(|source| {
        for (action, code) in [
            (Value::Null, "unknown_discriminator"),
            (json!("ls"), "unknown_discriminator"),
            (
                json!({"type":"future","command":["ls"]}),
                "unknown_discriminator",
            ),
            (json!({"type":"exec"}), UNUSABLE_CONTENT),
            (json!({"type":"exec","command":[1]}), UNUSABLE_CONTENT),
            (json!({"type":"exec","command":[]}), UNUSABLE_CONTENT),
        ] {
            let mut call = shell_call(json!([]));
            call["payload"]["action"] = action.clone();
            let batch = acquire(source, &[meta(), call, output()]).unwrap();
            let [unit] = &batch.quarantined[..] else {
                panic!("{action}")
            };
            assert_eq!(unit.code, code, "{action}");
            assert_eq!(unit.native_id, "call-a", "{action}");
            let found = tools(&batch);
            assert_eq!(found.len(), 1, "{action}");
            assert_eq!(found[0].0, ObservationStage::ToolResultReturned);
        }
        for action in [
            json!({"command":["ls"]}),
            json!({"type":null,"command":["ls"]}),
            json!({"type":"exec","command":"ls"}),
            json!({"type":"exec","command":["ls",1]}),
        ] {
            let mut call = shell_call(json!([]));
            call["payload"]["action"] = action.clone();
            let batch = acquire(source, &[meta(), call, output()]).unwrap();
            assert_eq!(damage(&batch), [(1, UNUSABLE_CONTENT)], "{action}");
            assert_eq!(requested(&batch), [Some(&JsonValue::string("ls"))]);
            assert_eq!(batch.observations.len(), 2, "{action}");
        }
        // Nor does the type of the record or of its wrapper hide the command.
        for at in ["/type", "/payload/type"] {
            let mut call = shell_call(json!(["ls"]));
            *call.pointer_mut(at).unwrap() = Value::Null;
            let batch = acquire(source, &[meta(), call, output()]).unwrap();
            assert_eq!(damage(&batch), [(1, UNUSABLE_CONTENT)], "{at}");
            assert_eq!(requested(&batch), [Some(&JsonValue::string("ls"))]);
        }
    });
}

/// A long command, one with too many words and one with control characters
/// never lose the call or its result.
#[test]
fn a_local_shell_call_over_a_bound_keeps_the_call_and_its_result() {
    each(|source| {
        for (argv, bounded) in [
            (json!(["bash", "-lc", "x".repeat(70_000)]), true),
            (json!(["bash", "-lc", "x".repeat(5_000)]), false),
            (json!(vec!["x"; 65]), false),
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

fn requested(batch: &AcquisitionBatch) -> Vec<Option<&JsonValue>> {
    let requests = batch
        .observations
        .iter()
        .filter(|o| o.stage() == ObservationStage::ToolRequested);
    requests
        .map(|o| o.facets().get("command.text").map(|facet| facet.value()))
        .collect()
}

/// A shell call is always read as its own request, whatever else has its id.
#[test]
fn a_reused_id_never_hides_a_local_shell_call() {
    each(|source| {
        let function = json!({"type":"response_item","payload":{"type":"function_call",
            "call_id":"call-a","name":"shell","arguments":"{\"command\":\"first\"}"}});
        let mut mcp = completed("McpToolCall", "call-a");
        mcp["payload"]["item"] = json!({"type":"McpToolCall","id":"call-a","server":"srv",
            "tool":"read","arguments":{"path":"/synthetic"},"status":"completed",
            "result":{"content":[{"type":"text","text":"ok"}]}});
        let shell = |word: &str| shell_call(json!([word]));
        let (first, second) = (JsonValue::string("first"), JsonValue::string("second"));
        for (values, expected) in [
            (
                vec![function.clone(), shell("second")],
                vec![Some(&first), Some(&second)],
            ),
            (
                vec![shell("second"), function.clone()],
                vec![Some(&second), Some(&first)],
            ),
            (
                vec![shell("first"), shell("second")],
                vec![Some(&first), Some(&second)],
            ),
            (vec![shell("first"), mcp.clone()], vec![Some(&first), None]),
            (vec![mcp, shell("first")], vec![None, Some(&first)]),
        ] {
            let values = [vec![meta()], values, vec![output()]].concat();
            let batch = acquire(source, &values).unwrap();
            assert!(batch.quarantined.is_empty());
            assert_eq!(requested(&batch), expected);
            assert_eq!(batch.accounting.sessions[0].counts.tool_calls, 2);
        }
    });
}

/// The record is Codex's only as a direct response item of the file's own
/// thread. Any other is quarantined by itself, is no activity of the session
/// and leaves the rest of the rollout read.
#[test]
fn a_local_shell_call_misplaced_or_of_another_thread_is_quarantined_alone() {
    each(|source| {
        let call = shell_call(json!(["ls"]));
        let payload = call["payload"].clone();
        let with = |at: &str, thread: Value| {
            let mut call = call.clone();
            call.pointer_mut(at).unwrap()["thread_id"] = thread;
            call
        };
        for (case, value, code) in [
            (
                "event",
                json!({"type":"event_msg","payload":payload}),
                "unknown_discriminator",
            ),
            ("bare", payload.clone(), "unknown_discriminator"),
            (
                "nested",
                json!({"type":"response_item","payload":{"type":"response_item","payload":payload}}),
                "unknown_discriminator",
            ),
            (
                "nested event",
                json!({"type":"event_msg","payload":{"payload":payload}}),
                "unknown_discriminator",
            ),
            (
                "thread",
                with("/payload", json!("another")),
                "foreign_thread_item",
            ),
            (
                "outer thread",
                with("", json!("another")),
                "foreign_thread_item",
            ),
        ] {
            let batch = acquire(source, &[meta(), value, output()]).unwrap();
            let [unit] = &batch.quarantined[..] else {
                panic!("{case}: {:?}", batch.quarantined)
            };
            assert_eq!(unit.code, code, "{case}");
            assert_eq!(unit.source_sequence, 1, "{case}");
            assert_eq!(batch.observations.len(), 1, "{case}: the output alone");
            let counts = &batch.accounting.sessions[0].counts;
            assert!(counts.contributions.tool_calls.is_empty(), "{case}");
        }
        let own = acquire(source, &[meta(), with("/payload", json!("child"))]).unwrap();
        assert!(own.quarantined.is_empty());
        assert_eq!(own.observations.len(), 1);
        // What names no thread names no other.
        for thread in [json!(" "), json!(7)] {
            let batch = acquire(source, &[meta(), with("/payload", thread)]).unwrap();
            assert_eq!(damage(&batch), [(1, UNUSABLE_SESSION_ID)]);
            assert_eq!(batch.observations.len(), 1);
        }
    });
}

/// A value over its bound beside the command hides neither the command nor the
/// other values; one in the command hides the command alone.
#[test]
fn a_replaced_value_beside_the_command_leaves_the_command_read() {
    each(|source| {
        let with = |key: &str, value: Value| {
            let mut call = shell_call(json!(["cat", "synthetic file"]));
            call["payload"]["action"][key] = value;
            acquire(source, &[meta(), call]).unwrap()
        };
        let mut members = serde_json::Map::new();
        for index in 0..33 {
            members.insert(format!("SYNTHETIC_{index}"), json!("1"));
        }
        for (key, value) in [
            ("env", Value::Object(members)),
            ("env", json!({"SYNTHETIC": "x".repeat(4_097)})),
            ("user", json!("x".repeat(4_097))),
        ] {
            let batch = with(key, value);
            assert_eq!(batch.bounded.len(), 1, "{key}: still reported");
            let command = JsonValue::string("cat 'synthetic file'");
            assert_eq!(requested(&batch), [Some(&command)], "{key}");
            let (_, tool, _) = tools(&batch)[0];
            let text = tool.searchable_arguments().unwrap();
            assert!(
                text.contains(r#""command":["cat","synthetic file"]"#),
                "{key}"
            );
            assert!(
                text.contains("/synthetic") && !text.contains("SYNTHETIC"),
                "{key}"
            );
        }
        let batch = with("command", json!(["cat", "x".repeat(70_000)]));
        assert_eq!(requested(&batch), [None]);
        assert_eq!(batch.bounded.len(), 1);
    });
}

/// Two `env` names that are one once normalized are both kept, and a call id
/// that cannot be one links nothing: neither costs the command or the rollout.
#[test]
fn a_colliding_name_or_an_unusable_id_costs_no_command() {
    each(|source| {
        let argv = json!(["bash", "-lc", "synthetic-command"]);
        let command = JsonValue::string("bash -lc synthetic-command");
        let env: Value =
            serde_json::from_str("{\"caf\u{e9}\":\"first\",\"cafe\u{301}\":\"second\"}").unwrap();
        let mut colliding = shell_call(argv.clone());
        colliding["payload"]["action"]["env"] = env;
        let batch = acquire(source, &[meta(), colliding]).unwrap();
        assert_eq!(damage(&batch), [(1, COLLIDING_NAMES)]);
        assert!(batch.bounded.is_empty());
        assert_eq!(
            batch.observations[0].facets()["command.text"].value(),
            &command
        );
        let ObservationBody::Tool(tool) = batch.observations[0].body() else {
            panic!("tool")
        };
        let text = tool.searchable_arguments().unwrap();
        assert!(text.contains("first") && text.contains("second"), "{text}");
        for id in ["", "a/b", "a\\b", "a..b", "a\nb"] {
            let mut call = shell_call(argv.clone());
            call["payload"]["call_id"] = json!(id);
            let batch = acquire(source, &[meta(), call]).unwrap();
            assert_eq!(damage(&batch), [(1, UNUSABLE_CALL_ID)], "{id:?}");
            assert_eq!(
                batch.observations[0].facets()["command.text"].value(),
                &command
            );
            assert!(batch.observations[0].correlation().call_id().is_none());
        }
    });
}

/// Quoting makes an argv of many quotes several times as long. The command is
/// kept past the bound of a structured string, and where the record has no
/// room for it, its omission is recorded.
#[test]
fn a_long_quoted_argv_is_still_a_command_or_recorded() {
    let quotes = "'".repeat(3_000);
    let argv = json!(["bash", "-lc", format!("echo {quotes}"), "synthetic-end"]);
    each(|source| {
        let mut item = command_item();
        item["payload"]["item"]["command"] = argv.clone();
        for record in [shell_call(argv.clone()), item.clone()] {
            let batch = acquire(source, &[meta(), record]).unwrap();
            assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
            let JsonValue::String(command) = batch.observations[0].facets()["command.text"].value()
            else {
                panic!("text")
            };
            assert!(command.len() > 12_000 && command.ends_with(" synthetic-end"));
        }
        // The output takes the room.
        item["payload"]["item"]["aggregated_output"] = json!("x".repeat(60_000));
        let batch = acquire(source, &[meta(), item]).unwrap();
        assert!(batch.quarantined.is_empty());
        assert!(!batch.observations[0].facets().contains_key("command.text"));
        assert_eq!(
            bounded_units(&batch),
            [(
                "call-a",
                1,
                BoundedTarget::SearchableArguments,
                BoundDimension::EncodedBytes
            )]
        );
        let ObservationBody::Tool(tool) = batch.observations[0].body() else {
            panic!("tool")
        };
        assert_eq!(tool.result(), Some(&JsonValue::string("x".repeat(60_000))));
    });
}

/// However much else the action holds, its command is read: the source's own
/// key is kept first, when values have to fit and when all are replaced.
#[test]
fn no_other_value_of_an_action_hides_its_command() {
    let argv = json!(["bash", "-lc", "synthetic-command 'a b'"]);
    let long = "x".repeat(5_000);
    let many = |count: usize, value: &str| {
        let members = (0..count).map(|index| (format!("K{index}"), json!(value)));
        Value::Object(members.collect())
    };
    let fits = "y".repeat(4_000);
    let mut wide = shell_call(argv.clone());
    for index in 0..40 {
        wide["payload"]["action"][format!("a{index:02}")] = json!("decoy");
    }
    let mut decoys = shell_call(argv.clone());
    decoys["payload"]["action"]["cmd"] = json!(vec![fits.clone(); 7]);
    decoys["payload"]["action"]["path"] = json!(fits);
    let mut records = vec![wide, decoys];
    for env in [many(20, &long), many(30, &fits), json!([many(20, &long)])] {
        let mut record = shell_call(argv.clone());
        record["payload"]["action"]["env"] = env;
        records.push(record);
    }
    each(|source| {
        let whole = acquire(source, &[meta(), shell_call(argv.clone())]).unwrap();
        let command = whole.observations[0].facets()["command.text"].value();
        for (case, record) in records.iter().enumerate() {
            let batch = acquire(source, &[meta(), record.clone()]).unwrap();
            assert!(batch.quarantined.is_empty(), "{case}");
            assert!(!batch.bounded.is_empty(), "{case}");
            let facets = batch.observations[0].facets();
            let read = facets.get("command.text").map(|facet| facet.value());
            assert_eq!(read, Some(command), "{case}");
            let ObservationBody::Tool(tool) = batch.observations[0].body() else {
                panic!("tool")
            };
            // The text of all it keeps has the bound of such a text.
            let omitted = |entry: &telltale_schema::observation::BoundedValue| {
                entry.target() == BoundedTarget::SearchableArguments
            };
            match tool.searchable_arguments() {
                Some(text) => assert!(text.contains("synthetic-command"), "{case}"),
                None => assert!(tool.bounded_values().iter().any(omitted), "{case}"),
            }
        }
    });
}

/// The output of a call whose id is none that can be used is read like the call,
/// linked to nothing.
#[test]
fn the_output_under_an_unusable_id_costs_no_other_record() {
    each(|source| {
        for id in ["a/b", "a..b"] {
            let mut call = shell_call(json!(["bash", "-lc", "synthetic-command"]));
            let mut returned = output();
            for record in [&mut call, &mut returned] {
                record["payload"]["call_id"] = json!(id);
            }
            let batch = acquire(source, &[meta(), call, returned]).unwrap();
            let unusable = [1, 2].map(|place| (place, UNUSABLE_CALL_ID));
            assert_eq!(damage(&batch), unusable, "{id}");
            assert_eq!(batch.observations.len(), 2, "{id}");
            for observation in &batch.observations {
                assert!(observation.correlation().call_id().is_none(), "{id}");
            }
        }
    });
}

/// Its argv has the budget the `shell` tool's has.
#[test]
fn a_long_argv_is_read_as_the_shell_tools_is() {
    let script = format!("{}synthetic-end", "true; ".repeat(5_000));
    let words = vec!["word"; 200];
    each(|source| {
        for argv in [json!(["bash", "-lc", script]), json!(words)] {
            let mut shell = call("shell", &json!({"command": argv}));
            shell["payload"]["call_id"] = json!("call-a");
            let commands = [shell, shell_call(argv)].map(|record| {
                let batch = acquire(source, &[meta(), record]).unwrap();
                assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
                let ObservationBody::Tool(tool) = batch.observations[0].body() else {
                    panic!("tool")
                };
                tool.operation().unwrap().commands().to_vec()
            });
            assert_eq!(commands[0].len(), 1);
            assert_eq!(commands[0], commands[1]);
        }
    });
}

/// A control character hides nothing beside it from the counts.
#[test]
fn a_control_character_hides_no_host() {
    let script = "printf '\u{1b}[0m'; curl https://host.example.invalid/x";
    let mut item = super::mcp_results::mcp_call("srv", "run");
    item["payload"]["item"]["arguments"] = json!({"script": script});
    each(|source| {
        for record in [shell_call(json!(["bash", "-lc", script])), item.clone()] {
            let batch = acquire(source, &[meta(), record]).unwrap();
            let counts = &batch.accounting.sessions[0].counts;
            assert_eq!(
                counts.contributions.network_hosts["host.example.invalid"],
                1
            );
        }
    });
}

/// Older versions wrote the argv of a `shell` call as JSON text. It is a command as
/// that of a `local_shell` call is, as long as the record has room for both.
#[test]
fn an_argv_in_json_text_is_a_command_beside_the_text() {
    let read = |source: &Source, arguments: Value| {
        let mut record = call("shell", &arguments);
        record["payload"]["call_id"] = json!("call-a");
        let batch = acquire(source, &[meta(), record]).unwrap();
        assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
        let observation = &batch.observations[0];
        let ObservationBody::Tool(tool) = observation.body() else {
            panic!("tool")
        };
        assert_eq!(
            tool.arguments(),
            Some(&JsonValue::string(arguments.to_string()))
        );
        let provenance = observation.fact_metadata().get("command.text");
        let provenance = provenance.map(|fact| fact.provenance());
        let command = observation.facets().get("command.text");
        (command.map(|command| command.value().clone()), provenance)
    };
    each(|source| {
        // A word with a quote is in double quotes, so that sanitizing sees where a
        // secret in it ends. A script given to a shell is a command by itself.
        let lines = "true\n".repeat(20);
        for (argv, command) in [
            (json!(["bash", "-lc", "a='b' c"]), "a='b' c"),
            (json!(["/bin/sh", "-c", lines]), lines.as_str()),
            (json!(["printf", "%s", "a b"]), "printf %s 'a b'"),
            (
                json!(["sudo", "sh", "-c", "a='b \"$c\"' `d`"]),
                r#"sudo sh -c "a='b \"\$c\"' \`d\`""#,
            ),
        ] {
            let read = read(source, json!({"command": argv}));
            let command = JsonValue::string(command);
            assert_eq!(read, (Some(command), Some(FactProvenance::Derived)));
        }
        // Without room for both, rules read the text, and nothing counts as left out.
        let long = "true; ".repeat(8_000);
        for argv in [
            json!(["bash", "-lc", long]),
            json!([1, "ls"]),
            json!([]),
            // Nor where sanitizing could lose the end of a value.
            json!(["sudo", "sh", "-c", lines]),
        ] {
            assert_eq!(read(source, json!({"command": argv})), (None, None));
        }
    });
}
