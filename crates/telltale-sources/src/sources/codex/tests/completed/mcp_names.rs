//! The names and ids of a completed MCP call: its tool's, its arguments' and its
//! own.

use super::mcp_requests::{item, named_call, requested};
use super::mcp_results::mcp_call;
use super::*;

/// Two member names that are one once normalized are both kept, in arguments
/// and results, and an id that is a path costs neither its item nor another record.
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
            assert_eq!(damage(&batch), [(1, COLLIDING_NAMES)]);
            assert!(batch.bounded.is_empty());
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
            for size in [1, 1_500, 3_000] {
                let mut arguments = json!({key: "/synthetic"});
                arguments["caf\u{e9}"] = json!("x".repeat(size));
                arguments["cafe\u{301}"] = json!("y".repeat(size));
                let mut item = mcp_call("srv", "read");
                item["payload"]["item"]["arguments"] = arguments;
                let batch = acquire(source, &[meta(), item]).unwrap();
                assert_eq!(damage(&batch), [(1, COLLIDING_NAMES)]);
                assert!(batch.bounded.is_empty());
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
        // It is of no call then, and is read as one of its own.
        let batch = acquire(source, &[meta(), call, item]).unwrap();
        assert_eq!(damage(&batch), [(2, UNUSABLE_RECORD_ID)]);
        assert_eq!(requested(&batch).len(), 2);
        assert_eq!(batch.observations.len(), 3);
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
        // A name of which only separators are left names no tool.
        for name in [
            format!("{}{hash}", "_".repeat(120)),
            format!("mcp__{}{hash}____0123456789ab", &server[..108]),
        ] {
            let call = named_call(None, &name, &text);
            let other = item(&server[..108], "read", "first");
            let batch = acquire(source, &[meta(), call, other]).unwrap();
            assert_eq!(requested(&batch).len(), 2, "{name}");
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
