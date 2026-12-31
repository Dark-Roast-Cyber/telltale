use super::*;

#[test]
fn claude_tool_result_value_and_provenance_follow_native_representation() {
    use telltale_schema::observation::{FactProvenance, Sensitivity};
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic-results.jsonl"),
    };
    let text_part = JsonValue::object([
        ("type".to_owned(), JsonValue::string("text")),
        ("text".to_owned(), JsonValue::string("first")),
    ])
    .unwrap();
    for (case, content, expected, provenance) in [
        (
            "direct",
            json!("first\nsecond"),
            JsonValue::string("first\nsecond"),
            FactProvenance::Reported,
        ),
        (
            "direct-empty",
            json!(""),
            JsonValue::string(""),
            FactProvenance::Reported,
        ),
        (
            "one-part",
            json!([{"type":"text","text":"first"}]),
            JsonValue::string("first"),
            FactProvenance::Derived,
        ),
        (
            "multipart",
            json!([{"type":"text","text":"first"},{"type":"text","text":"second"}]),
            JsonValue::string("first\nsecond"),
            FactProvenance::Derived,
        ),
        (
            "one-empty-part",
            json!([{"type":"text","text":""}]),
            JsonValue::string(""),
            FactProvenance::Derived,
        ),
        (
            "empty-entries",
            json!([{"type":"text","text":""},{"type":"text","text":"middle"},{"type":"text","text":""}]),
            JsonValue::string("\nmiddle\n"),
            FactProvenance::Derived,
        ),
        (
            "all-empty-entries",
            json!([{"type":"text","text":""},{"type":"text","text":""}]),
            JsonValue::string("\n"),
            FactProvenance::Derived,
        ),
        (
            "empty-array",
            json!([]),
            JsonValue::array(vec![]),
            FactProvenance::Reported,
        ),
        (
            "mixed-array",
            json!([{"type":"text","text":"first"},null]),
            JsonValue::array(vec![text_part, JsonValue::Null]),
            FactProvenance::Reported,
        ),
        (
            "nontext-value",
            json!([{"type":"text","text":null}]),
            JsonValue::array(vec![
                JsonValue::object([
                    ("type".to_owned(), JsonValue::string("text")),
                    ("text".to_owned(), JsonValue::Null),
                ])
                .unwrap(),
            ]),
            FactProvenance::Reported,
        ),
        (
            "object",
            json!({"text":"structured"}),
            JsonValue::object([("text".to_owned(), JsonValue::string("structured"))]).unwrap(),
            FactProvenance::Reported,
        ),
        (
            "empty-object",
            json!({}),
            JsonValue::object([]).unwrap(),
            FactProvenance::Reported,
        ),
    ] {
        let record = json!({"type":"user","sessionId":"synthetic","message":{"role":"user","content":[{
            "type":"tool_result","tool_use_id":"synthetic-call","content":content,"is_error":false
        }]}});
        std::fs::write(&source.path, format!("{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert!(
            batch.quarantined.is_empty(),
            "{case}: unexpected quarantine"
        );
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );
        assert_eq!(batch.progress, AcquisitionProgress::None);
        assert_eq!(batch.observations.len(), 1);
        let observation = &batch.observations[0];
        let ObservationBody::Tool(tool) = observation.body() else {
            panic!("{case}: expected tool result")
        };
        assert!(
            tool.result() == Some(&expected),
            "{case}: representation changed"
        );
        assert_eq!(
            observation.fact_metadata()["tool.result"].provenance(),
            provenance,
            "{case}"
        );
        assert_eq!(
            observation.fact_metadata()["tool.result"].sensitivity(),
            Sensitivity::Normal
        );
        assert_eq!(tool.is_error(), Some(false));
        assert_eq!(
            observation.fact_metadata()["tool.is_error"].provenance(),
            FactProvenance::Reported
        );
        assert_eq!(observation.fact_metadata().len(), 2);
    }
}

#[test]
fn claude_tool_result_bounds_replace_values_and_keep_valid_prefix() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic-result-bounds.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","message":{"role":"user","content":"valid prefix"}});
    for (case, content, expected, failure) in [
        (
            "direct-inclusive",
            json!("x".repeat(65_534)),
            Some(JsonValue::string("x".repeat(65_534))),
            None,
        ),
        (
            "joined-inclusive",
            json!([{"type":"text","text":"x".repeat(65_534)}]),
            Some(JsonValue::string("x".repeat(65_534))),
            None,
        ),
        (
            "joined-aggregate-overflow",
            json!([{"type":"text","text":"x".repeat(65_535)}]),
            None,
            Some(BoundDimension::EncodedBytes),
        ),
        (
            "direct-string-overflow",
            json!("x".repeat(65_537)),
            None,
            Some(BoundDimension::StringBytes),
        ),
        (
            "joined-string-overflow",
            json!([{"type":"text","text":"x".repeat(65_537)}]),
            None,
            Some(BoundDimension::StringBytes),
        ),
        (
            "structured-inclusive",
            json!({"text":"x".repeat(4_096)}),
            Some(
                JsonValue::object([("text".to_owned(), JsonValue::string("x".repeat(4_096)))])
                    .unwrap(),
            ),
            None,
        ),
        (
            "structured-string-overflow",
            json!({"text":"x".repeat(4_097)}),
            None,
            Some(BoundDimension::StringBytes),
        ),
        (
            "mixed-text-has-direct-bound",
            json!([{"type":"text","text":"x".repeat(4_097)},null]),
            Some(JsonValue::array(vec![
                JsonValue::object([
                    ("type".to_owned(), JsonValue::string("text")),
                    ("text".to_owned(), JsonValue::string("x".repeat(4_097))),
                ])
                .unwrap(),
                JsonValue::Null,
            ])),
            None,
        ),
        (
            "mixed-text-overflow",
            json!([{"type":"text","text":"x".repeat(65_537)},null]),
            None,
            Some(BoundDimension::StringBytes),
        ),
        (
            "mixed-total-overflow",
            json!([{"type":"text","text":"x".repeat(65_536)},{"type":"text","text":"x"},null]),
            None,
            Some(BoundDimension::EncodedBytes),
        ),
        (
            "mixed-other-text-keeps-structured-bound",
            json!([{"type":"image","data":"x".repeat(4_097)},null]),
            None,
            Some(BoundDimension::StringBytes),
        ),
    ] {
        let record = json!({"type":"user","sessionId":"synthetic","message":{"role":"user","content":[{
            "type":"tool_result","tool_use_id":"synthetic-call","content":content
        }]}});
        std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.progress, AcquisitionProgress::None);
        assert_eq!(batch.accounting.sessions[0].counts.native_units, 2);
        if let Some(dimension) = failure {
            // The result is replaced and recorded, and the source reads as
            // partly evaluated; the valid prefix survives either way.
            assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
            assert_eq!(batch.observations.len(), 2, "{case}");
            assert!(matches!(
                batch.observations[0].body(),
                ObservationBody::Message(_)
            ));
            assert!(batch.quarantined.is_empty(), "{case}");
            let [unit] = batch.bounded.as_slice() else {
                panic!("{case}: expected one bounded unit")
            };
            assert_eq!(unit.source_sequence, 1);
            assert_eq!(unit.session_id.as_deref(), Some("synthetic"));
            assert_eq!(unit.target, BoundedTarget::Result);
            assert_eq!(unit.dimension, dimension, "{case}");
            let ObservationBody::Tool(tool) = batch.observations[1].body() else {
                panic!("{case}: expected result")
            };
            assert!(!format!("{:?}", tool.result()).contains("xxxx"), "{case}");
        } else {
            assert_eq!(
                batch.accounting.coverage,
                AccountingCoverage::CompleteSource
            );
            assert!(batch.quarantined.is_empty());
            assert!(batch.bounded.is_empty());
            assert_eq!(batch.observations.len(), 2);
            let ObservationBody::Tool(tool) = batch.observations[1].body() else {
                panic!("{case}: expected result")
            };
            assert!(
                tool.result() == expected.as_ref(),
                "{case}: bounded result changed"
            );
        }
    }
}

/// A message's text, a call and a result in one record are each read: a long
/// argument or result, which its own observation keeps whole or reports, never
/// takes the message or the source with it.
#[test]
fn a_record_mixing_prose_calls_and_long_results_keeps_all_of_them() {
    const PROSE: &str = "Synthetic prose.";
    let page = "x".repeat(20_000);
    // Each client's own shell tool, whose table says that `note` is no text.
    let blocks = |tool: &str, result: Value| {
        json!([
            {"type":"text","text":PROSE},
            {"type":"tool_use","id":"call-1","name":tool,"input":{"command":"synthetic", "note":page}},
            {"type":"tool_result","tool_use_id":"call-1","content":result},
        ])
    };
    let content = json!([
        {"type":"text","text":page},
        {"type":"image","data":"AAAA","mimeType":"image/png"}
    ]);
    // Qwen's own parts hold the result as text; the others as blocks.
    let parts = json!([
        {"text":PROSE},
        {"functionCall":{"id":"call-1","name":"run_shell_command","args":{"command":"synthetic", "note":page}}},
        {"functionResponse":{"id":"call-1","name":"run_shell_command","response":{"output":page}}},
    ]);
    for (client, source_id, message) in [
        (
            ClientId::Claude,
            "claude.projects",
            json!({"content":blocks("Bash", content.clone())}),
        ),
        (
            ClientId::Codex,
            "codex.sessions",
            json!({"content":blocks("exec_command", content.clone())}),
        ),
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            json!({"content":blocks("exec", content)}),
        ),
        (
            ClientId::Qwen,
            "qwen.projects",
            json!({"message":{"role":"model","parts":parts}}),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        let mut record = message;
        record["type"] = json!("assistant");
        record["sessionId"] = json!("synthetic");
        record["session_id"] = json!("synthetic");
        let next = json!({"type":"user","sessionId":"synthetic","session_id":"synthetic",
            "message":{"role":"user","content":"next"}});
        std::fs::write(&source.path, format!("{record}\n{next}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        // These readers report an argument replaced in a message as lost.
        let reports = matches!(client, ClientId::OpenClaw | ClientId::Qwen);
        let lost = reports.then_some((0, UNUSABLE_CONTENT));
        assert_eq!(damage(&batch), Vec::from_iter(lost), "{client:?}");
        assert_eq!(batch.observations.len(), 4, "{client:?}");
        let mut seen = Vec::new();
        for observation in &batch.observations[..3] {
            match observation.body() {
                ObservationBody::Message(message) => {
                    let parts = message.content_parts();
                    assert!(
                        parts
                            .iter()
                            .any(|part| part.value() == &JsonValue::string(PROSE))
                    );
                    // The tool parts refer to the call and hold no value of it.
                    assert!(!format!("{parts:?}").contains("xxxx"), "{client:?}");
                    seen.push("message");
                }
                ObservationBody::Tool(tool) if tool.result().is_some() => {
                    assert!(format!("{:?}", tool.result()).contains(&page), "{client:?}");
                    assert!(tool.bounded_values().is_empty(), "{client:?}");
                    seen.push("result");
                }
                ObservationBody::Tool(tool) => {
                    let Some(JsonValue::Object(arguments)) = tool.arguments() else {
                        panic!("{client:?}: arguments")
                    };
                    assert_eq!(arguments["command"], JsonValue::string("synthetic"));
                    assert_eq!(tool.bounded_values()[0].pointer(), "/note");
                    seen.push("call");
                }
                _ => panic!("{client:?}"),
            }
        }
        seen.sort_unstable();
        assert_eq!(seen, ["call", "message", "result"], "{client:?}");
    }
}
