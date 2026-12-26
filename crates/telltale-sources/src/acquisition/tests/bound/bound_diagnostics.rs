use super::*;

#[test]
fn adapter_error_mapping_preserves_existing_bound_context_and_codes() {
    use telltale_schema::observation::{ObservationError, ValidationCode};

    let bound =
        JsonValue::try_from_source_value(&json!({"private_key":"x".repeat(4097)})).unwrap_err();
    for error in [
        bound.with_bound_category(CanonicalFieldCategory::ToolArguments),
        bound,
        ObservationError::from_validation_code(ValidationCode::InvalidTime),
        ObservationError::from_validation_code(ValidationCode::UnboundedValue),
    ] {
        // Exercise error transport only, without adding legacy format coverage.
        let mapped = map_canonical_error(error.into());
        assert_eq!(mapped.code(), error.code());
        assert_eq!(mapped.to_string(), error.code());
        assert_eq!(mapped.bound_context(), error.bound_context());
        assert_eq!(
            matches!(mapped, AcquisitionError::CanonicalBoundValidation { .. }),
            error.bound_context().is_some()
        );
        assert!(!format!("{mapped:?}").contains("private_key"));
    }
    let mapped = map_canonical_error(mapping("unknown_discriminator", "private-detail"));
    assert_eq!(
        mapped,
        AcquisitionError::CanonicalMapping {
            code: "unknown_discriminator"
        }
    );
    assert_eq!(mapped.bound_context(), None);
    assert!(!format!("{mapped:?} {mapped}").contains("private-detail"));
}

#[test]
fn qwen_acquisition_preserves_assembled_message_bound_context() {
    let directory = tempfile::tempdir().unwrap();
    for (client, source_id, kind, category) in [(
        ClientId::Qwen,
        "qwen.projects",
        SourceKind::Jsonl,
        CanonicalFieldCategory::MessageContent,
    )] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind,
            path: directory.path().join("synthetic-bound.log"),
        };
        for bytes in [262_144, 262_145] {
            let text = format!("{}private-suffix", "x".repeat(bytes - 14));
            let input = format!(
                "{}\n{}\n",
                json!({"type":"user", "sessionId":"synthetic", "content":text}),
                json!({"type":"user", "sessionId":"synthetic", "content":"ok"})
            );
            std::fs::write(&source.path, input).unwrap();
            // The oversized message is left out by itself.
            let batch = acquire_source(&source, options()).unwrap();
            assert_eq!(batch.observations.len(), 1);
            assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
            let [unit] = &batch.quarantined[..] else {
                panic!("one quarantined unit")
            };
            assert_eq!((unit.code, unit.source_sequence), ("unusable_content", 0));
            // 262_144 passes direct-text conversion and fails assembled encoded size.
            // 262_145 fails at pre-assembly conversion; category must not change dimension.
            let dimension = match bytes {
                262_144 => BoundDimension::EncodedBytes,
                262_145 => BoundDimension::StringBytes,
                _ => unreachable!("only the two boundary sizes are exercised"),
            };
            assert_eq!(
                unit.bound,
                Some(CanonicalBoundContext {
                    category,
                    dimension,
                }),
                "{client:?}, {bytes} bytes"
            );
            // The unit names its session by design, and never its content.
            let diagnostic = format!("{unit:?}");
            for forbidden in ["private-suffix", "xxxx", "output_text"] {
                assert!(!diagnostic.contains(forbidden));
            }
        }
    }
}

#[test]
fn qwen_conversion_sites_report_field_category_and_dimension() {
    let directory = tempfile::tempdir().unwrap();
    // Direct message text uses the 262_144 budget. Nested conversion uses the
    // ordinary 4_096 string bound and must keep that dimension. `read_file`
    // declares no authored text, so its arguments keep that bound.
    let over_text = format!("{}private-suffix", "x".repeat(262_145 - 14));
    let over_structured = format!("{}private-suffix", "x".repeat(4_097 - 14));
    let object_members = Value::Object(
        (0..33)
            .map(|index| (format!("k{index}"), Value::Null))
            .collect(),
    );
    let qwen = |record: Value| format!("{record}\n");
    let cases = [
        (
            "qwen-content-part-text",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"assistant","sessionId":"synthetic","content":[{"type":"text","text":over_text}]}),
            ),
            CanonicalFieldCategory::MessageContentParts,
            BoundDimension::StringBytes,
        ),
        (
            "qwen-content-part-tool-input",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"assistant","sessionId":"synthetic","content":[{"type":"tool_use","name":"read_file","input":over_structured.clone()}]}),
            ),
            CanonicalFieldCategory::ToolArguments,
            BoundDimension::StringBytes,
        ),
        (
            "qwen-content-part-tool-result",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"assistant","sessionId":"synthetic","content":[{"type":"text","text":"ok"},{"type":"tool_result","content":over_structured.clone()}]}),
            ),
            CanonicalFieldCategory::ToolResult,
            BoundDimension::StringBytes,
        ),
        (
            "qwen-tool-arguments",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"tool_call","sessionId":"synthetic","tool_name":"read_file","arguments":over_structured.clone()}),
            ),
            CanonicalFieldCategory::ToolArguments,
            BoundDimension::StringBytes,
        ),
        (
            "qwen-tool-result",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"tool_result","sessionId":"synthetic","content":over_structured.clone()}),
            ),
            CanonicalFieldCategory::ToolResult,
            BoundDimension::StringBytes,
        ),
        (
            "qwen-tool-arguments-object-members",
            ClientId::Qwen,
            "qwen.projects",
            SourceKind::Jsonl,
            qwen(
                json!({"type":"tool_call","sessionId":"synthetic","tool_name":"exec","arguments":object_members}),
            ),
            CanonicalFieldCategory::ToolArguments,
            BoundDimension::ObjectMembers,
        ),
    ];
    for (label, client, source_id, kind, input, category, dimension) in cases {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind,
            path: directory.path().join("synthetic-conversion.log"),
        };
        std::fs::write(&source.path, &input).unwrap();
        // A tool call's over-bound value is replaced and recorded wherever the
        // record carries the call; the call and its message are admitted.
        // A message over its bound is quarantined by itself.
        if matches!(
            category,
            CanonicalFieldCategory::ToolArguments | CanonicalFieldCategory::ToolResult
        ) {
            let batch = acquire_source(&source, options())
                .unwrap_or_else(|error| panic!("{label}: {error} {:?}", error.bound_context()));
            let replaced = batch
                .observations
                .iter()
                .filter_map(|observation| match observation.body() {
                    ObservationBody::Tool(tool) => Some(tool.bounded_values()),
                    _ => None,
                })
                .flatten()
                .map(|value| value.dimension())
                .collect::<Vec<_>>();
            assert_eq!(replaced, [dimension], "{label}");
            let target = if category == CanonicalFieldCategory::ToolArguments {
                BoundedTarget::Arguments
            } else {
                BoundedTarget::Result
            };
            // A line-based record without a native id reports its line.
            assert_eq!(
                bounded_units(&batch),
                [("", 0, target, dimension)],
                "{label}"
            );
            assert!(
                !format!("{:?}", batch.bounded).contains("private-suffix"),
                "{label}"
            );
            continue;
        }
        let batch = acquire_source(&source, options()).unwrap();
        assert!(batch.observations.is_empty(), "{label}");
        let [unit] = &batch.quarantined[..] else {
            panic!("{label}: one quarantined unit")
        };
        assert_eq!(unit.code, "unusable_content", "{label}");
        assert_eq!(
            unit.bound,
            Some(CanonicalBoundContext {
                category,
                dimension,
            }),
            "{label}"
        );
        let diagnostic = format!("{unit:?}");
        for forbidden in [
            "private-suffix",
            "xxxx",
            "output_text",
            "tool_use",
            "tool_result",
            "function_call",
            "exec",
        ] {
            assert!(
                !diagnostic.contains(forbidden),
                "{label} leaked {forbidden}"
            );
        }
    }
}

#[test]
fn codex_bound_diagnostics_cover_conversion_and_assembled_values() {
    let nested = |count| (0..count).fold(Value::Null, |value, _| json!([value]));
    let object = |count| {
        Value::Object(
            (0..count)
                .map(|i| (format!("synthetic_key_{i}"), Value::Null))
                .collect(),
        )
    };
    // A direct result string, or an `exec` script, gets the text budget; a
    // string nested in a structured value keeps the ordinary bound.
    let dimensions = [
        (
            json!(["é".repeat(2048)]),
            json!([format!("{}x", "é".repeat(2048))]),
            BoundDimension::StringBytes,
        ),
        (nested(5), nested(6), BoundDimension::Depth),
        (
            json!(vec![Value::Null; 64]),
            json!(vec![Value::Null; 65]),
            BoundDimension::ArrayItems,
        ),
        (object(32), object(33), BoundDimension::ObjectMembers),
        (
            json!({"k".repeat(64): null}),
            json!({"k".repeat(65): null}),
            BoundDimension::KeyBytes,
        ),
        (
            json!(["\u{1}".repeat(2730)]),
            json!(["\u{1}".repeat(2731)]),
            BoundDimension::EncodedBytes,
        ),
    ];
    let directory = tempfile::tempdir().unwrap();
    for (source_id, kind) in [
        ("codex.sessions", SourceKind::Jsonl),
        ("codex.archived_sessions", SourceKind::ArchivedJsonl),
        ("codex.headless_sessions", SourceKind::HeadlessJsonl),
    ] {
        let source = Source {
            client: ClientId::Codex,
            source_id: source_id.into(),
            kind,
            path: directory.path().join("synthetic-bound.jsonl"),
        };
        let acquire = |record: Value| {
            let prefix = json!({"type":"user", "session_id":"synthetic", "content":"ok"});
            std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
            acquire_source(&source, options())
        };
        // A late bound failure is that record's alone; the valid message before
        // it is still acquired and the source is partial. Of the record itself
        // `kept` observations are.
        let quarantined = |record: Value, kept: usize| {
            let batch = acquire(record).expect("record quarantine");
            assert_eq!(batch.observations.len(), 1 + kept);
            assert_eq!(batch.quarantined.len(), 1);
            assert_eq!(batch.quarantined[0].code, "unbounded_value");
            assert_eq!(batch.quarantined[0].source_sequence, 1);
            assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
            let diagnostic = format!("{:?}", batch.quarantined);
            for forbidden in ["synthetic_key", "synthetic-bound", "private_key", "exec"] {
                assert!(!diagnostic.contains(forbidden), "source content retained");
            }
            batch.quarantined[0].bound
        };
        for (exact, excess, dimension) in &dimensions {
            for (key, kind, category) in [
                (
                    "arguments",
                    "tool_call",
                    CanonicalFieldCategory::ToolArguments,
                ),
                ("output", "tool_result", CanonicalFieldCategory::ToolResult),
            ] {
                let record = |value: &Value| json!({"type":kind, "session_id":"synthetic", "name":"exec", key:value});
                let batch = acquire(record(exact)).expect("exact bound");
                assert_eq!(batch.observations.len(), 2);
                let ObservationBody::Tool(tool) = batch.observations[1].body() else {
                    panic!("expected tool")
                };
                let retained = if key == "arguments" {
                    tool.arguments()
                } else {
                    tool.result()
                };
                assert!(
                    retained == Some(&JsonValue::try_from_source_value(exact).unwrap()),
                    "payload changed"
                );
                // One past the bound, the call is still projected: the
                // over-bound value is replaced and recorded, not quarantined.
                let batch = acquire(record(excess)).expect("replaced, not refused");
                assert!(batch.quarantined.is_empty(), "{category:?}");
                assert_eq!(batch.observations.len(), 2);
                let ObservationBody::Tool(tool) = batch.observations[1].body() else {
                    panic!("expected tool")
                };
                assert_eq!(tool.name(), Some("exec"));
                let (target, retained) = if key == "arguments" {
                    (BoundedTarget::Arguments, tool.arguments())
                } else {
                    (BoundedTarget::Result, tool.result())
                };
                assert!(
                    tool.bounded_values()
                        .iter()
                        .all(|value| value.target() == target && value.dimension() == *dimension),
                    "{category:?}"
                );
                assert_eq!(tool.bounded_values().len(), 1, "{category:?}");
                assert!(
                    retained.unwrap().encoded_byte_len().unwrap()
                        < serde_json::to_string(excess).unwrap().len(),
                    "over-bound value retained"
                );
                let diagnostic = format!("{:?}", tool.bounded_values());
                assert!(!diagnostic.contains("synthetic_key") && !diagnostic.contains('é'));
                // A legacy record without a native id reports its line.
                assert_eq!(
                    bounded_units(&batch),
                    [("", 1, target, *dimension)],
                    "{category:?}"
                );
                let reported = format!("{:?}", batch.bounded);
                for forbidden in ["synthetic_key", "synthetic-bound", "exec", "é", "\u{1}"] {
                    assert!(!reported.contains(forbidden), "source content retained");
                }
            }
        }
        for (record, dimension, kept) in [
            (
                json!({"type":"assistant", "session_id":"synthetic", "content":vec![json!({"type":"text", "text":"x".repeat(4096)});64]}),
                BoundDimension::EncodedBytes,
                0,
            ),
            // Text-only parts past the part limit become one text part; a
            // message with any other part keeps the limit, and past it its
            // text and its calls are evaluated apart.
            (
                json!({"type":"assistant", "session_id":"synthetic", "content":([vec![json!({"type":"text", "text":"ok"});64], vec![json!({"type":"tool_use", "name":"exec", "input":{}})]].concat())}),
                BoundDimension::ArrayItems,
                2,
            ),
        ] {
            assert_eq!(
                quarantined(record, kept),
                Some(CanonicalBoundContext {
                    category: CanonicalFieldCategory::MessageContentParts,
                    dimension
                })
            );
        }
        // A command the record holds itself has the room of an argument,
        // whatever arguments stand beside it.
        let command = "x".repeat(4097);
        for arguments in [
            Value::Null,
            json!({}),
            json!({"cwd":"/synthetic"}),
            json!({"command":"y"}),
            json!("y"),
        ] {
            let record = json!({"type":"tool_call", "session_id":"synthetic", "name":"exec", "arguments":arguments, "command":command});
            let batch = acquire(record).unwrap();
            assert!(batch.quarantined.is_empty(), "{arguments}");
            let text = batch.observations[1].facets()["command.text"].value();
            assert_eq!(text, &JsonValue::string(&command), "{arguments}");
        }
        // A value of a tool part never costs a message its text: the part
        // refers to the call, which replaces and reports the value if it is
        // over the bound there too.
        let text = json!({"type":"text", "text":"synthetic words"});
        for (block, replaced) in [
            (
                json!({"type":"tool_use", "name":"exec", "input":nested(3)}),
                None,
            ),
            (
                json!({"type":"tool_use", "name":"exec", "input":{"private_key":"x".repeat(4097)}}),
                Some((BoundedTarget::Arguments, BoundDimension::StringBytes)),
            ),
            (
                json!({"type":"tool_result", "content":{"private_key":"x".repeat(4097)}}),
                Some((BoundedTarget::Result, BoundDimension::StringBytes)),
            ),
        ] {
            let batch = acquire(
                json!({"type":"assistant", "session_id":"synthetic", "content":[text, block]}),
            )
            .unwrap();
            assert!(batch.quarantined.is_empty(), "{replaced:?}");
            assert_eq!(batch.observations.len(), 3, "{replaced:?}");
            let ObservationBody::Message(message) = batch.observations[1].body() else {
                panic!("expected message")
            };
            assert_eq!(message.content_parts().len(), 2);
            assert_eq!(
                message.content_parts()[0].value(),
                &JsonValue::string("synthetic words")
            );
            assert_eq!(
                bounded_units(&batch),
                replaced
                    .map(|(target, dimension)| ("", 1, target, dimension))
                    .into_iter()
                    .collect::<Vec<_>>()
            );
        }
        let decomposed = "e\u{301}".repeat(1366);
        let batch = acquire(json!({"type":"assistant", "session_id":"synthetic", "content":[{"type":"text", "text":decomposed}]})).expect("existing normalized part behavior");
        let ObservationBody::Message(message) = batch.observations[1].body() else {
            panic!("expected message")
        };
        assert!(
            message.content_parts()[0].value() == &JsonValue::string(&decomposed),
            "NFC projection changed"
        );
        assert_eq!(
            quarantined(
                json!({"type":"user", "session_id":"synthetic", "content":"e\u{301}".repeat(87_382)}),
                0
            ),
            Some(CanonicalBoundContext {
                category: CanonicalFieldCategory::MessageContent,
                dimension: BoundDimension::StringBytes
            })
        );
        // A session id that cannot be one is damage, which a strict scan has to
        // tell. The bound that the record passes as well would not fail it.
        let batch = acquire(json!({"type":"user", "session_id":42, "content":"x".repeat(300_000)}))
            .unwrap();
        let codes: Vec<_> = batch.quarantined.iter().map(|unit| unit.code).collect();
        assert_eq!(codes, ["unusable_session_id"]);
    }
}
