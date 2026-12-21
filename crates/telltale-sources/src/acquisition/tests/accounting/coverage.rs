use super::*;

#[test]
fn jsonl_attestation_is_native_bounded_and_order_independent() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("synthetic.jsonl");
    for (client, source_id, kind) in [
        (ClientId::Claude, "claude.projects", SourceKind::Jsonl),
        (ClientId::Codex, "codex.sessions", SourceKind::Jsonl),
        (
            ClientId::Codex,
            "codex.archived_sessions",
            SourceKind::ArchivedJsonl,
        ),
        (
            ClientId::Codex,
            "codex.headless_sessions",
            SourceKind::HeadlessJsonl,
        ),
        (ClientId::OpenClaw, "openclaw.agents", SourceKind::Jsonl),
        (ClientId::Qwen, "qwen.projects", SourceKind::Jsonl),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind,
            path: path.clone(),
        };
        let first = r#"{"type":"user","session_id":"session-a","agent":"native-agent","model":"model-a","provider":"native-provider","content":"synthetic"}"#;
        let second =
            r#"{"type":"user","session_id":"session-a","model":"model-b","content":"synthetic"}"#;
        std::fs::write(&path, first).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );
        let session = &batch.accounting.sessions[0];
        assert_eq!(session.metadata.agent.known(), Some("native-agent"));
        assert_eq!(session.metadata.model.known(), Some("model-a"));
        assert_eq!(session.metadata.provider.known(), Some("native-provider"));
        assert_eq!(session.counts.native_units, 1);
        assert_eq!(session.counts.record_counts.user_message, 1);
        std::fs::write(&path, format!("{first}\n{second}\n")).unwrap();
        let forward = acquire_source(&source, options()).unwrap().accounting;
        std::fs::write(&path, format!("{second}\n{first}\n")).unwrap();
        let reverse = acquire_source(&source, options()).unwrap().accounting;
        assert_eq!(forward, reverse, "{source_id}");
        assert_eq!(forward.sessions[0].metadata.model, AttestedValue::Ambiguous);
        assert_eq!(
            forward.sessions[0].metadata.agent.known(),
            Some("native-agent")
        );
        std::fs::write(
            &path,
            r#"{"type":"user","session_id":"session-missing","content":"synthetic"}"#,
        )
        .unwrap();
        let missing = acquire_source(&source, options()).unwrap();
        assert_eq!(
            missing.accounting.sessions[0].metadata,
            SessionMetadata::default()
        );
        assert_eq!(missing.accounting.unscoped.native_units, 0);
    }
}

#[test]
fn native_count_is_not_observation_count() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("synthetic.jsonl");
    std::fs::write(&path, r#"{"type":"assistant","session_id":"session-a","content":[{"type":"text","text":"synthetic"},{"type":"tool_use","id":"call-a","name":"shell","input":{"command":"printf synthetic"}}]}"#).unwrap();
    let batch = acquire_source(
        &Source {
            client: ClientId::Claude,
            source_id: "claude.projects".into(),
            kind: SourceKind::Jsonl,
            path,
        },
        options(),
    )
    .unwrap();
    assert_eq!(batch.observations.len(), 2);
    assert_eq!(batch.accounting.sessions[0].counts.native_units, 1);
    assert_eq!(
        batch.accounting.sessions[0].counts.record_counts.tool_call,
        1
    );
    assert_eq!(
        batch.accounting.sessions[0].metadata,
        SessionMetadata::default()
    );
}

#[test]
fn copilot_counts_items_not_lines_or_observations_and_never_defaults_metadata() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("synthetic.log");
    let source = Source {
        client: ClientId::Copilot,
        source_id: "copilot.process_log".into(),
        kind: SourceKind::CopilotProcessLog,
        path,
    };
    std::fs::write(&source.path, concat!(
        "2026-04-27T16:16:57.841Z [INFO] Workspace initialized: synthetic-session (checkpoints: 0)\n",
        "2026-04-27T16:17:17.990Z [INFO] Accumulated output items (3): ",
        r#"[{"type":"reasoning"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"synthetic"}]},{"type":"function_call","name":"view","call_id":"call-a","arguments":"{}","message":"","agent":"native-agent","model":"native-model","provider":"native-provider"}]"#,
        "\n2026-04-27T16:17:45.200Z [INFO] Session completed.\n"
    )).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    let session = &batch.accounting.sessions[0];
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(session.counts.native_units, 4); // workspace + three items, not completion control
    assert_eq!(
        session.counts.record_counts,
        RecordCounts {
            session_meta: 1,
            tool_call: 1,
            tool_result: 1,
            ..Default::default()
        }
    );
    assert_eq!(session.metadata.agent.known(), Some("native-agent"));
    assert_eq!(session.metadata.model.known(), Some("native-model"));
    assert_eq!(session.metadata.provider.known(), Some("native-provider"));
    std::fs::write(&source.path, "2026-04-27T16:16:57.841Z [INFO] Workspace initialized: synthetic-session (checkpoints: 0)\n").unwrap();
    let missing = acquire_source(&source, options()).unwrap();
    assert!(missing.observations.is_empty());
    assert_eq!(
        missing.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(missing.accounting.sessions[0].counts.native_units, 1);
    assert_eq!(
        missing.accounting.sessions[0].metadata,
        SessionMetadata::default()
    );
}

#[test]
fn exhaustive_file_coverage_is_not_returned_after_a_malformed_tail() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let valid = r#"{"type":"user","session_id":"s","content":"synthetic"}"#;
    std::fs::write(&source.path, format!("{valid}\n\n{valid}\n")).unwrap();
    let complete = acquire_source(&source, options()).unwrap();
    assert_eq!(
        complete.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(complete.accounting.sessions[0].counts.native_units, 2);
    std::fs::write(&source.path, format!("{valid}\n{{malformed-tail")).unwrap();
    assert!(matches!(
        acquire_source(&source, options()),
        Err(AcquisitionError::SourceRead)
    ));
}

#[test]
fn coverage_defaults_to_partial_source() {
    assert_eq!(
        SourceAccounting::default().coverage,
        AccountingCoverage::PartialSource
    );
}

#[test]
fn gemini_native_units_count_as_assistant_messages() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("synthetic.jsonl");
    for (client, source_id) in [
        (ClientId::Claude, "claude.projects"),
        (ClientId::Codex, "codex.sessions"),
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: path.clone(),
        };
        std::fs::write(
            &path,
            r#"{"type":"gemini","session_id":"s","content":"synthetic assistant message"}"#,
        )
        .unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(
            batch.accounting.sessions[0].counts.record_counts,
            RecordCounts {
                assistant_message: 1,
                ..Default::default()
            },
            "{source_id}"
        );
    }
}
