//! A completed MCP call that is the only record of its request.

use super::tool_calls::mcp_call;
use super::*;
use telltale_schema::observation::{CanonicalObservationV2, FactProvenance};

fn call(kind: &str, id: &str) -> Value {
    json!({"type":"response_item","payload":{"type":kind,"call_id":id,"name":"list_items",
        "arguments":"{\"query\":\"synthetic\"}","input":"{\"query\":\"synthetic\"}"}})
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

        // A replaced value is in neither view and hides no other; it is
        // reported once for the item.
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
        assert_eq!(t.searchable_arguments(), Some(r#"{"b":"kept"}"#));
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

/// The arguments, as JSON text, of each request a batch holds.
fn requested(batch: &AcquisitionBatch) -> Vec<(&str, String)> {
    let mut found = Vec::new();
    for observation in &batch.observations {
        if let ObservationBody::Tool(tool) = observation.body()
            && observation.stage() == REQUESTED
        {
            let arguments = match (tool.searchable_arguments(), tool.arguments()) {
                (Some(text), _) => text.to_owned(),
                (None, Some(JsonValue::String(text))) => text.clone(),
                (None, _) => String::new(),
            };
            found.push((tool.name().unwrap(), arguments));
        }
    }
    found
}

fn item(server: &str, tool: &str, query: &str) -> Value {
    let mut item = mcp_call(server, tool);
    item["payload"]["item"]["arguments"] = json!({"query": query});
    item
}

fn named_call(namespace: Option<&str>, name: &str, arguments: &str) -> Value {
    let mut call = json!({"type":"response_item","payload":{"type":"function_call",
        "call_id":"call-mcp","name":name,"arguments":arguments}});
    if let Some(namespace) = namespace {
        call["payload"]["namespace"] = json!(namespace);
    }
    call
}

/// An id says which call a record is of only together with the call: another
/// tool, server or argument under the id is another call, and is read too.
#[test]
fn a_reused_id_never_hides_another_calls_request() {
    each(|source| {
        let first = item("srv", "read", "first");
        let text = |query: &str| json!({"query": query}).to_string();
        for (case, second, name, query) in [
            (
                "tool",
                item("srv", "write", "first"),
                "mcp__srv__write",
                "first",
            ),
            (
                "server",
                item("other", "read", "first"),
                "mcp__other__read",
                "first",
            ),
            (
                "arguments",
                item("srv", "read", "second"),
                "mcp__srv__read",
                "second",
            ),
        ] {
            // Two items.
            let batch = acquire(source, &[meta(), first.clone(), second.clone()]).unwrap();
            assert!(batch.quarantined.is_empty());
            assert_eq!(
                requested(&batch),
                [("mcp__srv__read", text("first")), (name, text(query))],
                "{case}"
            );
            assert_eq!(batch.observations.len(), 4, "{case}: both results are kept");
            let counts = &batch.accounting.sessions[0].counts;
            assert_eq!(counts.tool_calls, 2, "{case}");

            // The model's own call, its item, and another call's item, with
            // the call on either side.
            let call = named_call(Some("mcp__srv"), "read", &text("first"));
            for (values, expected) in [
                (
                    vec![meta(), call.clone(), first.clone(), second.clone()],
                    vec![("read", text("first")), (name, text(query))],
                ),
                (
                    vec![meta(), call.clone(), second.clone(), first.clone()],
                    vec![("read", text("first")), (name, text(query))],
                ),
                (
                    vec![meta(), second.clone(), first.clone(), call.clone()],
                    vec![(name, text(query)), ("read", text("first"))],
                ),
                (
                    vec![meta(), call.clone(), second.clone()],
                    vec![("read", text("first")), (name, text(query))],
                ),
            ] {
                // An item that agrees with the only call in part is counted
                // with it, and still read.
                let calls = values.len().min(4) as u64 - 2;
                let batch = acquire(source, &values).unwrap();
                assert_eq!(requested(&batch), expected, "{case}");
                let counts = &batch.accounting.sessions[0].counts;
                assert_eq!(counts.tool_calls, calls, "{case}");
            }

            // The structured content of an item that is not the call's own is
            // in no other record.
            let batch = acquire(source, &[meta(), call, second]).unwrap();
            let results = batch.observations.iter().filter(|o| o.stage() == RETURNED);
            assert_eq!(results.count(), 1, "{case}: content repeats it");
        }
    });
}

/// A call and its item name the tool in Codex's two ways, and are one call.
#[test]
fn a_call_is_its_items_however_codex_names_the_tool() {
    each(|source| {
        let text = json!({"query": "first"}).to_string();
        for (namespace, name, server, tool) in [
            (Some("mcp__srv"), "read", "srv", "read"),
            (Some("mcp__srv__"), "read", "srv", "read"),
            (Some("srv"), "read", "srv", "read"),
            (None, "mcp__srv__read", "srv", "read"),
            (None, "read", "srv", "read"),
            (Some("mcp__my_srv"), "read_it", "my-srv", "read.it"),
            (
                Some("mcp__codex_apps__mail"),
                "_search",
                "codex_apps",
                "mail_search",
            ),
            (
                Some("mcp__codex_apps__mail"),
                "search",
                "codex_apps",
                "search",
            ),
        ] {
            let call = named_call(namespace, name, &text);
            let item = item(server, tool, "first");
            for values in [
                vec![meta(), call.clone(), item.clone()],
                vec![meta(), item.clone(), call.clone()],
                vec![meta(), call.clone(), item.clone(), item.clone()],
            ] {
                let batch = acquire(source, &values).unwrap();
                assert_eq!(
                    requested(&batch),
                    [(name, text.clone())],
                    "{namespace:?} {name}"
                );
            }
        }
    });
}

/// Codex parses the JSON text of the model's call once and writes that value
/// into the item (`core/src/mcp_tool_call.rs` at the pinned commit), so the two
/// hold the same arguments in different forms. Each is one call. Every other
/// step works on a copy: the item has no added defaults or resolved paths.
#[test]
fn a_call_is_its_items_in_every_form_codex_gives_the_arguments() {
    // What Codex writes for a call: the text parsed and written out.
    let written = |text: &str| match text.trim() {
        "" => Value::Null,
        text => serde_json::from_str::<Value>(text).unwrap(),
    };
    let mut twice = Vec::new();
    each(|source| {
        for (form, text) in [
            ("text against a value", r#"{"query":"first"}"#),
            ("white space", "\n{ \"query\" :\t\"first\" }\n"),
            (
                "member order at any depth",
                r#"{"d":"e","a":[{"c":2,"b":1}]}"#,
            ),
            ("escapes", r#"{"query":"\u00e9\/\ud83d\ude00\u000a"}"#),
            ("a repeated member", r#"{"query":"x","query":"first"}"#),
            ("no text", ""),
            ("white space alone", " \n"),
            ("null", "null"),
            ("an empty object", "{}"),
            ("number forms", r#"{"a":1e2,"b":1.0,"c":-0,"d":1E-7}"#),
            ("a large integer", r#"{"a":123456789012345678901234567890}"#),
            ("JSON text in a string", r#""{\"query\":\"first\"}""#),
            ("a string", r#""first""#),
            ("a list", r#"["first",{"b":1,"a":2}]"#),
        ] {
            let call = named_call(Some("mcp__srv"), "read", text);
            let mut item = item("srv", "read", "");
            item["payload"]["item"]["arguments"] = written(text);
            for values in [
                vec![meta(), call.clone(), item.clone()],
                vec![meta(), item.clone(), call.clone()],
            ] {
                let batch = acquire(source, &values).unwrap();
                assert!(batch.quarantined.is_empty(), "{form}");
                let counts = &batch.accounting.sessions[0].counts;
                if (requested(&batch).len(), counts.tool_calls) != (1, 1) {
                    twice.push(form);
                }
            }
        }
        // The same members in the other order, as a build that sorts or one
        // that keeps their order writes them.
        let call = named_call(Some("mcp__srv"), "read", r#"{"b":1,"a":{"d":1,"c":2}}"#);
        let mut item = item("srv", "read", "");
        item["payload"]["item"]["arguments"] = json!({"a": {"c": 2, "d": 1}, "b": 1});
        let batch = acquire(source, &[meta(), call, item]).unwrap();
        assert_eq!(requested(&batch).len(), 1);
        // Long decimals whose last digit differs between ways to read them.
        for (text, reported) in [
            ("115.11878519507135685", "115.11878519507137"),
            ("93.64186456452835979", "93.64186456452835"),
            ("-99.13070335763664328", "-99.13070335763665"),
        ] {
            let mut item = self::item("srv", "read", "");
            item["payload"]["item"]["arguments"] =
                serde_json::from_str(&format!("{{\"a\":[{reported}]}}")).unwrap();
            let call = named_call(Some("mcp__srv"), "read", &format!("{{\"a\":[{text}]}}"));
            let batch = acquire(source, &[meta(), call, item]).unwrap();
            assert_eq!(requested(&batch).len(), 1, "{text}");
        }
        // No arguments, reported in the other form.
        for (arguments, reported) in [("{}", Value::Null), ("", json!({}))] {
            let mut item = self::item("srv", "read", "");
            item["payload"]["item"]["arguments"] = reported;
            let call = named_call(Some("mcp__srv"), "read", arguments);
            let batch = acquire(source, &[meta(), call, item]).unwrap();
            assert_eq!(requested(&batch).len(), 1, "{arguments:?}");
        }
    });
    assert!(twice.is_empty(), "read as two calls: {twice:?}");
}

/// A hook may replace an MCP call's arguments before it runs (`updated_input`
/// in `core/src/tools/registry.rs` at the pinned commit). Nothing in the
/// rollout tells that from another call under the id, and what ran is only in
/// the item, so both are read, as one call.
#[test]
fn arguments_a_hook_replaced_are_read_beside_the_models_own() {
    each(|source| {
        let asked = json!({"query": "asked"}).to_string();
        let call = named_call(Some("mcp__srv"), "read", &asked);
        let ran = item("srv", "read", "ran");
        for values in [
            vec![meta(), call.clone(), ran.clone()],
            vec![meta(), ran.clone(), call.clone()],
            vec![meta(), call.clone(), ran.clone(), ran.clone()],
        ] {
            let batch = acquire(source, &values).unwrap();
            let mut read = requested(&batch);
            read.sort();
            assert_eq!(
                read,
                [
                    ("mcp__srv__read", json!({"query": "ran"}).to_string()),
                    ("read", asked.clone()),
                ]
            );
            let counts = &batch.accounting.sessions[0].counts;
            assert_eq!((counts.tool_calls, counts.record_counts.tool_call), (1, 1));
            assert_eq!(counts.contributions.tool_calls.len(), 1);
        }
    });
}

/// Two member names that are one once normalized are both kept, in arguments
/// and results, and an id that is a path costs its item alone.
#[test]
fn an_item_with_colliding_names_or_a_path_for_an_id_costs_no_other_record() {
    each(|source| {
        let colliding: Value =
            serde_json::from_str("{\"caf\u{e9}\":\"first\",\"cafe\u{301}\":\"second\"}").unwrap();
        for nested in [colliding.clone(), json!({"a": [colliding.clone()]})] {
            let mut item = mcp_call("srv", "read");
            let fields = &mut item["payload"]["item"];
            fields["arguments"] = nested.clone();
            fields["result"]["content"] = json!([]);
            fields["result"]["structuredContent"] = nested.clone();
            let batch = acquire(source, &[meta(), item.clone()]).unwrap();
            assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
            let [(_, text)] = &requested(&batch)[..] else {
                panic!("one request")
            };
            assert!(text.contains("first") && text.contains("second"), "{text}");
            // It is still its own call's item.
            let call = named_call(Some("mcp__srv"), "read", &nested.to_string());
            let batch = acquire(source, &[meta(), call, item]).unwrap();
            assert_eq!(requested(&batch).len(), 1);
        }
        // Nor do such names cost what the same arguments name beside them.
        for key in ["command", "path", "url"] {
            for size in [1, 1_500] {
                let mut arguments = json!({key: "/synthetic"});
                arguments["caf\u{e9}"] = json!("x".repeat(size));
                arguments["cafe\u{301}"] = json!("y".repeat(size));
                let mut item = mcp_call("srv", "read");
                item["payload"]["item"]["arguments"] = arguments;
                let batch = acquire(source, &[meta(), item]).unwrap();
                assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
                let ObservationBody::Tool(tool) = batch.observations[0].body() else {
                    panic!("tool")
                };
                let Some(JsonValue::Object(held)) = tool.arguments() else {
                    panic!("arguments stay an object")
                };
                assert_eq!(held[key], JsonValue::string("/synthetic"));
                let text = tool.searchable_arguments().unwrap();
                assert!(text.contains("/synthetic") && text.contains(&"y".repeat(size)));
                let facets = batch.observations[0].facets();
                assert_eq!(facets.contains_key("command.text"), key == "command");
            }
        }
        // A credential's name hides each of the values given under it: `K` here
        // is one letter with the Kelvin sign once normalized.
        let secrets = ["Synth.val-9x", "Synth.val-8y"];
        let named = json!({"to\u{212a}en": secrets[0], "toKen": secrets[1]});
        let mut item = mcp_call("srv", "read");
        let fields = &mut item["payload"]["item"];
        fields["arguments"] = named.clone();
        fields["result"]["content"] = json!([]);
        fields["result"]["structuredContent"] = named;
        let batch = acquire(source, &[meta(), item]).unwrap();
        assert_eq!(batch.observations.len(), 2);
        for observation in &batch.observations {
            let ObservationBody::Tool(tool) = observation.body() else {
                panic!("tool")
            };
            let held = tool.result().or(tool.arguments()).unwrap();
            let held = telltale_schema::observation::canonical_identity_json(held).unwrap();
            let held = String::from_utf8(held).unwrap();
            for text in [Some(&*held), tool.searchable_arguments()]
                .into_iter()
                .flatten()
            {
                assert!(secrets.iter().all(|secret| text.contains(secret)), "{text}");
                let (redacted, _) = telltale_schema::event::redact_multiline_full(text);
                assert!(!redacted.contains("Synth.val"), "{redacted}");
            }
        }
        let mut item = mcp_call("srv", "read");
        item["payload"]["item"]["id"] = json!("a/b");
        let call = named_call(Some("mcp__srv"), "read", "{}");
        let batch = acquire(source, &[meta(), call, item]).unwrap();
        assert_eq!(batch.observations.len(), 1);
        assert_eq!(batch.quarantined[0].code, "path_derived_id");
    });
}

/// Codex ends a name with a hash to make it unique or to cut it to 128 bytes.
#[test]
fn a_hashed_or_cut_name_is_its_tools() {
    each(|source| {
        let text = json!({"query": "first"}).to_string();
        let long = "read_".repeat(40);
        let server = "s".repeat(140);
        let hash = "_0123456789ab";
        let cut = |namespace: &str| {
            let room = 128 - 2 - hash.len() - namespace.len();
            format!("{}{hash}", &long[..room])
        };
        let hashed = format!("read{hash}");
        for (namespace, name, server, tool) in [
            ("mcp__srv".to_owned(), hashed.clone(), "srv", "read"),
            (format!("mcp__srv{hash}"), "read".to_owned(), "srv", "read"),
            (format!("mcp__srv{hash}__"), hashed.clone(), "srv", "read"),
            ("mcp__srv".to_owned(), cut("mcp__srv"), "srv", &long),
            ("srv".to_owned(), cut("srv"), "srv", &long),
            (
                format!("mcp__{}", &server[..108]),
                hash.to_owned(),
                &server,
                "read",
            ),
            (
                "mcp__codex_apps__mail".to_owned(),
                format!("_search{hash}"),
                "codex_apps",
                "mail_search",
            ),
        ] {
            let call = named_call(Some(&namespace), &name, &text);
            let batch = acquire(source, &[meta(), call, item(server, tool, "first")]).unwrap();
            assert_eq!(requested(&batch), [(&*name, text.clone())], "{namespace}");
        }
        // The start of another tool's name is cut only at the limit, and other
        // endings are no hash. Such a name is read too, as one call.
        for name in [
            format!("rea{hash}"),
            "read_0123456789xy".to_owned(),
            "n".repeat(2_000),
        ] {
            let call = named_call(Some("mcp__srv"), &name, &text);
            let batch = acquire(source, &[meta(), call, item("srv", "read", "first")]).unwrap();
            assert_eq!(
                requested(&batch),
                [(&*name, text.clone()), ("mcp__srv__read", text.clone())]
            );
            assert_eq!(batch.accounting.sessions[0].counts.tool_calls, 1);
        }
    });
}

/// Reuse of one id costs no more than as many ids.
#[test]
fn many_calls_under_one_id_are_all_read() {
    each(|source| {
        let mut values = vec![meta()];
        for index in 0..400 {
            let query = format!("query {index}");
            values.push(named_call(
                Some("mcp__srv"),
                "read",
                &json!({"query": query}).to_string(),
            ));
            values.push(item("srv", "write", &query));
        }
        let batch = acquire(source, &values).unwrap();
        assert_eq!(requested(&batch).len(), 800);
    });
}

/// What the activity counts cannot hold costs no call: neither a session with
/// more hosts than they hold nor a word longer than they take.
#[test]
fn more_hosts_or_longer_words_than_the_counts_hold_cost_no_request() {
    each(|source| {
        let shell = |id: String, word: String| {
            json!({"type":"response_item","payload":{"type":"local_shell_call","call_id":id,
                "status":"completed","action":{"type":"exec","command":["curl", word]}}})
        };
        let mut records = vec![meta()];
        for index in 0..2_100 {
            let mut item = mcp_call("srv", "read");
            let fields = &mut item["payload"]["item"];
            fields["id"] = json!(format!("call-{index}"));
            fields["arguments"] = json!({"url": format!("https://m{index}.synthetic.invalid/a")});
            records.push(item);
            let url = format!("https://s{index}.synthetic.invalid/a");
            records.push(shell(format!("shell-{index}"), url));
        }
        let long = format!("/{}", "x".repeat(5_000));
        let mut item = mcp_call("srv", "read");
        item["payload"]["item"]["id"] = json!("long");
        item["payload"]["item"]["arguments"] = json!({"path": long, "query": "kept"});
        records.push(item);
        let batch = acquire(source, &records).unwrap();
        assert!(batch.quarantined.is_empty());
        let requests = batch
            .observations
            .iter()
            .filter(|o| o.stage() == ObservationStage::ToolRequested);
        assert_eq!(requests.count(), 4_201);
        let (_, text) = requested(&batch).pop().unwrap();
        assert!(text.contains("kept"));
        assert_eq!(batch.bounded.len(), 1);
    });
}

/// However much else an item's arguments hold, what they name is read, as of a
/// call with the same arguments.
#[test]
fn no_other_argument_of_an_item_hides_what_it_does() {
    let long = "x".repeat(5_000);
    let fits = "y".repeat(4_000);
    each(|source| {
        for key in ["command", "path", "url", "query"] {
            for (case, decoy) in [
                json!(vec![long.clone(); 20]),
                json!(vec![fits.clone(); 9]),
                json!(vec![vec![0; 65]; 20]),
                json!({"a": vec![long.clone(); 20]}),
            ]
            .into_iter()
            .enumerate()
            {
                let mut item = mcp_call("srv", "run");
                item["payload"]["item"]["arguments"] = json!({"decoy": decoy, key: "/synthetic"});
                let batch = acquire(source, &[meta(), item]).unwrap();
                assert!(batch.quarantined.is_empty() && !batch.bounded.is_empty());
                let [(_, text)] = &requested(&batch)[..] else {
                    panic!("one request")
                };
                assert!(text.contains("/synthetic"), "{key} {case}: {}", text.len());
            }
        }
    });
}
