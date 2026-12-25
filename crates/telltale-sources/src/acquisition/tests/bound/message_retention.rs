use super::*;

#[test]
fn long_message_text_is_narrowly_acquired_by_each_json_adapter() {
    use telltale_schema::{
        clients::{ClientId, SourceKind},
        source::Source,
    };
    let directory = tempfile::tempdir().unwrap();
    for (client, source_id, kind) in [
        (ClientId::Claude, "claude.projects", SourceKind::Jsonl),
        (ClientId::Codex, "codex.sessions", SourceKind::Jsonl),
        (ClientId::OpenClaw, "openclaw.agents", SourceKind::Jsonl),
        (ClientId::Qwen, "qwen.projects", SourceKind::Jsonl),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind,
            path: directory.path().join("synthetic-long.log"),
        };
        for (bytes, accepted) in [(9_000, true), (200_000, true), (262_145, false)] {
            let text = format!("{}suffix", "x".repeat(bytes - 6));
            let input = format!(
                "{}\n",
                json!({"type":"user", "sessionId":"synthetic", "session_id":"synthetic", "content":text})
            );
            std::fs::write(&source.path, input).unwrap();
            let result = acquire_source(&source, options());
            if accepted {
                let batch = result.unwrap();
                let message = batch
                    .observations
                    .iter()
                    .find_map(|observation| match observation.body() {
                        ObservationBody::Message(message) => Some(message),
                        _ => None,
                    })
                    .unwrap();
                assert!(
                    message.content() == Some(&JsonValue::string(&text))
                        || message
                            .content_parts()
                            .iter()
                            .any(|part| part.value() == &JsonValue::string(&text))
                );
            } else {
                // Every client quarantines the oversized record by itself.
                let batch = result.unwrap();
                assert!(batch.observations.is_empty());
                assert_eq!(batch.quarantined.len(), 1);
                // It failed a Qwen and an OpenClaw file, so there it is damage.
                let code = match source.client {
                    ClientId::Qwen | ClientId::OpenClaw => "unusable_content",
                    _ => "unbounded_value",
                };
                assert_eq!(batch.quarantined[0].code, code);
            }
        }
    }
}

#[test]
fn canonical_collector_checks_source_wide_retention_before_each_push() {
    use telltale_schema::observation::*;
    let observation = CanonicalObservationV2::builder(
        ObservationBody::Message(
            MessageObservation::new(MessageRole::User)
                .with_content(JsonValue::string("x".repeat(65_528))),
        ),
        ObservationStage::MessageObserved,
        options().observed_at,
        SourceProvenance::new(
            IngestionMode::Import,
            "synthetic",
            "retention",
            Fidelity::FullNative,
        )
        .unwrap()
        .with_native_id("one")
        .unwrap(),
    )
    .fact_metadata("message.role", FactMetadata::reported().unwrap())
    .fact_metadata("message.content", FactMetadata::reported().unwrap())
    .build()
    .unwrap();
    assert_eq!(observation.retained_byte_len(), 65_536);
    let mut collector = CanonicalCollector::default();
    for _ in 0..128 {
        collector.push(observation.clone()).unwrap();
    }
    assert_eq!(collector.retained_bytes, MAX_CANONICAL_RETAINED_BYTES);
    assert_eq!(
        collector.push(observation.clone()).unwrap_err().code(),
        "unbounded_value"
    );
    assert_eq!(collector.observations.len(), 128);

    let mut collector = CanonicalCollector::scaled(SourceScale::for_source_bytes(2 << 20));
    for _ in 0..256 {
        collector.push(observation.clone()).unwrap();
    }
    assert_eq!(collector.retained_bytes, 2 * MAX_CANONICAL_RETAINED_BYTES);
    assert_eq!(
        collector.push(observation).unwrap_err().code(),
        "unbounded_value"
    );
}

#[test]
fn messages_over_the_retained_budget_are_left_out_alone() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("synthetic-retention.jsonl");
    let record =
        json!({"type":"user", "session_id":"synthetic", "content":"x".repeat(65_528)}).to_string();
    std::fs::write(&path, format!("{}\n", vec![record; 129].join("\n"))).unwrap();
    for (client, source_id) in [
        (ClientId::Codex, "codex.sessions"),
        (ClientId::Claude, "claude.projects"),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: path.clone(),
        };
        // About 8.45 MiB read scales the retention budget past this source.
        let batch = acquire_source(&source, options()).expect("scaled retention");
        assert_eq!(batch.observations.len(), 129);
        assert!(batch.quarantined.is_empty());
        // At the floor, what does not fit is left out by itself.
        let projection = match client {
            ClientId::Claude => {
                let records =
                    crate::sources::claude::native::extract_claude_native_records(&source).unwrap();
                project_claude_native_records(
                    &records,
                    &ClaudeCanonicalOptions::new(options().observed_at),
                )
            }
            _ => {
                let records =
                    crate::sources::codex::native::extract_codex_native_records(&source).unwrap();
                project_codex_native_records(
                    &records,
                    &CodexCanonicalOptions::new(options().observed_at),
                )
            }
        }
        .unwrap();
        let retained = crate::acquisition::retained_bytes(&projection.observations);
        assert!(retained <= telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES);
        let left_out = projection.quarantined;
        assert!(left_out.iter().all(|unit| unit.code == "unbounded_value"));
        assert!((1..5).contains(&left_out.len()), "{}", left_out.len());
        assert_eq!(projection.observations.len() + left_out.len(), 129);
        assert!(!format!("{left_out:?}").contains("synthetic"));
    }
}

/// Copilot session events keep a long message whole and quarantine one over
/// the direct-text budget by itself, without its text.
#[test]
fn copilot_session_events_keep_long_messages_and_quarantine_oversized_ones() {
    use telltale_schema::{
        clients::{ClientId, SourceKind},
        source::Source,
    };
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Copilot,
        source_id: "copilot.session_events".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("events.jsonl"),
    };
    for (bytes, accepted) in [
        (9_000, true),
        (200_000, true),
        (262_144, false),
        (262_145, false),
    ] {
        let text = format!("{}private-suffix", "x".repeat(bytes - 14));
        let rows = [
            json!({"type":"session.start","id":"start","data":{"sessionId":"synthetic","version":1}}),
            json!({"type":"user.message","id":"user","timestamp":"2026-09-02T12:00:01Z",
                "data":{"content":text}}),
        ];
        std::fs::write(
            &source.path,
            rows.iter()
                .map(|row| format!("{row}\n"))
                .collect::<String>(),
        )
        .unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        if accepted {
            assert!(batch.quarantined.is_empty());
            assert!(batch.observations.iter().any(|observation| matches!(
                observation.body(),
                ObservationBody::Message(message) if message.content() == Some(&JsonValue::string(&text))
            )));
        } else {
            assert!(batch.observations.is_empty(), "{bytes}");
            assert_eq!(batch.quarantined.len(), 1);
            assert_eq!(batch.quarantined[0].code, "unbounded_value");
            assert!(!format!("{:?}", batch.quarantined).contains("private-suffix"));
        }
    }
}
