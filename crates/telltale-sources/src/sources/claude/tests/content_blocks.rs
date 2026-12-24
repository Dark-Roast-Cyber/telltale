use super::*;

#[test]
fn malformed_content_block_envelopes_fail_acquisition_atomically() {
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
        let content = json!([{"type":"text","text":"valid part before malformed tail"},bad]);
        for (form, record) in conversation_forms(&content).iter().enumerate() {
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            let error = match acquire_source(&source, options()) {
                Err(error) => error,
                Ok(_) => panic!(
                    "case {case}, form {form}: malformed envelope preserved a successful prefix"
                ),
            };
            assert_eq!(error, AcquisitionError::SourceRead);
            assert!(!format!("{error} {error:?}").contains("PRIVATE"));
            let bounded = match acquire_source_bounded(
                source.path.parent().unwrap(),
                &source,
                options(),
                DirectReadLimits::default(),
            ) {
                Err(error) => error,
                Ok(_) => panic!(
                    "case {case}, form {form}: bounded acquisition accepted malformed envelope"
                ),
            };
            assert_eq!(
                bounded,
                AcquisitionError::BoundedSourceRead(
                    crate::source_read::BoundedReadError::MalformedSource
                )
            );
            let native = match super::super::native::extract_claude_native_records(&source) {
                Err(error) => error,
                Ok(_) => {
                    panic!("case {case}, form {form}: extraction must reject malformed envelopes")
                }
            };
            assert!(matches!(native, SourceReadError::SchemaDrift { .. }));
            assert!(!format!("{native} {native:?}").contains("PRIVATE"));
        }
    }
}

#[test]
fn well_formed_unknown_content_types_quarantine_only_their_record() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-unknown-block.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    let content = json!([{"type":"text","text":"excluded valid part"},{"type":"Future","data":"PRIVATE-unknown"}]);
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
        assert_eq!(batch.observations.len(), 1);
        let ObservationBody::Message(message) = batch.observations[0].body() else {
            panic!("valid prefix must remain a message")
        };
        assert!(message.content() == Some(&JsonValue::string("valid prefix")));
        assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));
    }
}

#[test]
fn malformed_known_part_fields_remain_atomic_mapping_failures() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("PRIVATE-known-part.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    for (block, code) in [
        (json!({"type":"text","text":null}), "invalid_content_block"),
        (
            json!({"type":"text","text":{"PRIVATE-key":true}}),
            "invalid_content_block",
        ),
        (
            json!({"type":"tool_result","tool_use_id":"call","is_error":null}),
            "invalid_content_block",
        ),
    ] {
        for record in conversation_forms(&json!([block])) {
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            let error = match acquire_source(&source, options()) {
                Err(error) => error,
                Ok(_) => panic!("malformed known part preserved a successful prefix"),
            };
            assert_eq!(error, AcquisitionError::CanonicalMapping { code });
            assert!(!format!("{error} {error:?}").contains("PRIVATE"));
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
