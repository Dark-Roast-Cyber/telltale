use super::*;
use crate::acquisition::containment::{UNREADABLE_RECORD, UNUSABLE_CONTENT, damage};

#[test]
fn a_content_block_that_is_none_costs_nothing_beside_it() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("PRIVATE-malformed-block.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    let bad_blocks = [
        json!(null),
        json!(false),
        json!(9),
        json!("PRIVATE-block"),
        json!([]),
        json!({"text":"PRIVATE-block"}),
        json!({"type":null,"text":"PRIVATE-block"}),
        json!({"type":9,"text":"PRIVATE-block"}),
        json!({"type":false,"text":"PRIVATE-block"}),
        json!({"type":{"PRIVATE-key":true},"text":"PRIVATE-block"}),
        json!({"type":["PRIVATE-type"],"text":"PRIVATE-block"}),
    ];
    for (case, bad) in bad_blocks.iter().enumerate() {
        let call = json!({"type":"tool_use","id":"c","name":"Bash","input":{"command":"ls"}});
        let content =
            json!([{"type":"text","text":"before"},bad,call,{"type":"text","text":"after"}]);
        for (form, record) in conversation_forms(&content).iter().enumerate() {
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            for batch in [
                acquire_source(&source, options()),
                acquire_source_bounded(
                    source.path.parent().unwrap(),
                    &source,
                    options(),
                    DirectReadLimits::default(),
                ),
            ] {
                let batch = batch.unwrap();
                assert_eq!(
                    damage(&batch),
                    [(1, UNUSABLE_CONTENT)],
                    "case {case}, form {form}"
                );
                let [_, message, call] = &batch.observations[..] else {
                    panic!("case {case}, form {form}")
                };
                let ObservationBody::Message(message) = message.body() else {
                    panic!("message")
                };
                let [text] = message.content_parts() else {
                    panic!("one part")
                };
                assert_eq!(text.value(), &JsonValue::string("before\nafter"));
                assert!(call.facets().contains_key("command.text"));
                assert!(!format!("{:?}", batch.observations).contains("PRIVATE"));
            }
        }
    }
}

#[test]
fn well_formed_unknown_content_types_are_reported_beside_the_readable_ones() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-unknown-block.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    let content =
        json!([{"type":"text","text":"valid part"},{"type":"Future","data":"PRIVATE-unknown"}]);
    for record in conversation_forms(&content) {
        std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
        assert_eq!(batch.accounting.sessions.len(), 1);
        assert_eq!(batch.accounting.sessions[0].counts.native_units, 2);
        assert_eq!(batch.progress, AcquisitionProgress::None);
        assert_eq!(batch.quarantined.len(), 1);
        assert_eq!(batch.quarantined[0].code, "unknown_content_block");
        assert_eq!(batch.quarantined[0].source_sequence, 1);
        assert_eq!(batch.observations.len(), 2);
        let ObservationBody::Message(message) = batch.observations[0].body() else {
            panic!("valid prefix must remain a message")
        };
        assert!(message.content() == Some(&JsonValue::string("valid prefix")));
        assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));
    }
}

#[test]
fn a_part_with_nothing_readable_is_left_out_with_its_record() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("PRIVATE-known-part.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    for block in [
        json!({"type":"text","text":null}),
        json!({"type":"text","text":{"PRIVATE-key":true}}),
        json!({"type":"tool_result","tool_use_id":"call","is_error":null}),
    ] {
        for record in conversation_forms(&json!([block])) {
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            let batch = acquire_source(&source, options()).unwrap();
            assert_eq!(damage(&batch), [(1, UNREADABLE_RECORD)]);
            assert_eq!(batch.observations.len(), 1);
        }
    }
}

#[test]
fn a_call_without_a_usable_id_or_name_keeps_its_other_facts() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("PRIVATE-known-part.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    for (block, code) in [
        (
            json!({"type":"tool_use","id":null,"name":"Read","input":{"file_path":"a"}}),
            "unusable_call_id",
        ),
        (
            json!({"type":"tool_use","id":"call","name":false,"input":{"file_path":"a"}}),
            "unusable_tool_name",
        ),
        (
            json!({"type":"tool_result","tool_use_id":null,"content":"synthetic result"}),
            "unusable_call_id",
        ),
        (
            json!({"type":"tool_use","id":"call","name":false}),
            "invalid_tool_request",
        ),
    ] {
        for record in conversation_forms(&json!([block])) {
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            let batch = acquire_source(&source, options()).unwrap();
            let codes: Vec<_> = batch.quarantined.iter().map(|unit| unit.code).collect();
            assert_eq!(codes, [code], "{record}");
            let tools: Vec<_> = batch
                .observations
                .iter()
                .filter_map(|observation| match observation.body() {
                    ObservationBody::Tool(tool) => Some((observation, tool)),
                    _ => None,
                })
                .collect();
            if code == "invalid_tool_request" {
                assert!(tools.is_empty(), "{record}");
                continue;
            }
            let [(observation, tool)] = tools.as_slice() else {
                panic!("{record}")
            };
            assert!(tool.arguments().is_some() || tool.result().is_some());
            assert_eq!(
                observation.correlation().call_id().is_none(),
                code == "unusable_call_id"
            );
            assert_eq!(
                tool.name(),
                (block["name"] == json!("Read")).then_some("Read")
            );
        }
    }
}

#[test]
fn direct_message_structures_are_not_content_block_envelopes() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-direct-content.jsonl"),
    };
    let content = json!({"type":false,"content":[null]});
    let expected = JsonValue::object([
        ("type".into(), JsonValue::Bool(false)),
        ("content".into(), JsonValue::array(vec![JsonValue::Null])),
    ])
    .unwrap();
    for record in conversation_forms(&content) {
        std::fs::write(&source.path, format!("{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert!(batch.quarantined.is_empty());
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );
        assert_eq!(batch.observations.len(), 1);
        let ObservationBody::Message(message) = batch.observations[0].body() else {
            panic!("expected direct message")
        };
        assert!(message.content() == Some(&expected));
        assert_eq!(
            batch.observations[0].fact_metadata()["message.content"].provenance(),
            FactProvenance::Reported
        );
    }
}

#[test]
fn raw_message_content_is_retained_only_for_records_without_content_blocks() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-raw-content.jsonl"),
    };
    let string = json!({"type":"user","sessionId":"synthetic",
        "message":{"role":"user","content":"string turn"}});
    let empty = json!({"type":"user","sessionId":"synthetic",
        "message":{"role":"user","content":[]}});
    let blocks = json!({"type":"assistant","sessionId":"synthetic",
        "message":{"role":"assistant","content":[{"type":"text","text":"block turn"},
            {"type":"tool_use","id":"synthetic-call","name":"Read",
                "input":{"file_path":"src/lib.rs"}}]}});
    let ignored = json!({"type":"assistant","sessionId":"synthetic",
        "message":{"role":"assistant","content":[{"type":"thinking","thinking":"synthetic"}]}});
    std::fs::write(
        &source.path,
        format!("{string}\n{empty}\n{blocks}\n{ignored}\n"),
    )
    .unwrap();

    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    let messages = batch
        .observations
        .iter()
        .filter_map(|observation| match observation.body() {
            ObservationBody::Message(message) => Some(message),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(batch.observations.len(), 4);
    assert_eq!(messages.len(), 3);
    assert!(messages[0].content() == Some(&JsonValue::string("string turn")));
    assert!(messages[1].content() == Some(&JsonValue::array(Vec::new())));
    assert!(messages[2].content().is_none());
    assert_eq!(messages[2].content_parts().len(), 2);

    // Projection reads raw content only when a record has no content blocks,
    // so a record with blocks keeps no second copy of them.
    let retained = super::super::native::extract_claude_native_records(&source)
        .unwrap()
        .into_iter()
        .map(|record| record.message_content)
        .collect::<Vec<_>>();
    assert_eq!(
        retained,
        [Some(json!("string turn")), Some(json!([])), None, None]
    );
}

#[test]
fn tool_values_and_ignored_payloads_are_not_content_block_envelopes() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-opaque-content.jsonl"),
    };
    let opaque = json!([null,{"type":false,"content":[null]}]);
    let expected = JsonValue::array(vec![
        JsonValue::Null,
        JsonValue::object([
            ("type".into(), JsonValue::Bool(false)),
            ("content".into(), JsonValue::array(vec![JsonValue::Null])),
        ])
        .unwrap(),
    ]);
    let request = json!({"type":"assistant","sessionId":"synthetic","content":[{"type":"tool_use","id":"call","name":"Read","input":opaque}]});
    let result = json!({"type":"user","sessionId":"synthetic","content":[{"type":"tool_result","tool_use_id":"call","content":opaque}]});
    let ignored = json!({"type":"assistant","sessionId":"synthetic","content":[
        {"type":"thinking","thinking":{"content":[null,{"type":false}],"text":"PRIVATE-reasoning"}},
        {"type":"image","source":{"content":[false],"type":null}},
        {"type":"text","text":"kept"}
    ]});
    std::fs::write(&source.path, format!("{request}\n{result}\n{ignored}\n")).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(batch.observations.len(), 4);
    let tools = batch
        .observations
        .iter()
        .filter_map(|observation| match observation.body() {
            ObservationBody::Tool(tool) => Some((observation, tool)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(tools.len(), 2);
    assert!(tools[0].1.arguments() == Some(&expected));
    assert!(tools[1].1.result() == Some(&expected));
    assert_eq!(
        tools[1].0.fact_metadata()["tool.result"].provenance(),
        FactProvenance::Reported
    );
    assert!(!format!("{:?}", batch.observations).contains("PRIVATE"));
}
