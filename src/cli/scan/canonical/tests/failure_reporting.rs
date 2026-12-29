use super::*;

#[test]
fn runtime_failures_become_private_scanner_errors_without_staging_eligibility() {
    use telltale_core::canonical_runtime::SourceFailure;
    let source = source("PRIVATE-path".into());
    let progress = AcquisitionProgress::OpenCodeSqlite {
        part_max_time_updated: Some(42),
    };
    for (stage, code) in [
        (FailureStage::SourceScope, "canonical_source_scope_failed"),
        (FailureStage::Acquisition, "canonical_acquisition_failed"),
        (FailureStage::Evaluation, "canonical_evaluation_failed"),
        (FailureStage::Projection, "canonical_projection_failed"),
        (FailureStage::Activity, "canonical_activity_failed"),
    ] {
        let result = adapt_result(
            &source,
            Err(SourceFailure {
                stage,
                progress,
                acquisition: None,
                processing: None,
                unreadable: None,
            }),
        );
        assert_eq!(result.status, SourceProcessingStatus::Failed);
        assert_eq!(result.progress, progress);
        assert_eq!(result.sqlite_progress_candidate(false, false), None);
        assert_eq!(result.completion, None);
        assert!(result.accounting.is_empty());
        assert_eq!(
            result.baseline_replacement,
            BaselineReplacement::NoReplacement
        );
        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].event_type, "scanner_error");
        assert_eq!(result.events[0].agent, None);
        let serialized = serde_json::to_string(&result.events).unwrap();
        assert!(serialized.contains(code));
        assert!(!serialized.contains("PRIVATE"));
        let summary = super::super::super::source_processing_accounting(&[result])
            .unwrap()
            .json();
        assert_eq!(summary["selected_source_coverage"], "partial");
        assert_eq!(summary["failures"][0]["stage"], format!("{stage:?}"));
        assert_eq!(summary["failures"][0]["source_count"], 1);
        assert_eq!(
            summary["failures"][0]["acquisition_code"],
            serde_json::Value::Null
        );
        assert_eq!(
            summary["failures"][0]["bound_category"],
            serde_json::Value::Null
        );
        assert_eq!(
            summary["failures"][0]["bound_dimension"],
            serde_json::Value::Null
        );
    }
}

#[test]
fn processing_failures_retain_distinct_content_free_diagnostic_codes() {
    use telltale_core::canonical_runtime::SourceFailure;
    use telltale_detect::v2::ProcessingError;
    let source = source("PRIVATE-path".into());
    for reason in [
        ProcessingError::InvalidSource,
        ProcessingError::DuplicateObservation,
        ProcessingError::Bounds,
        ProcessingError::Evaluation,
        ProcessingError::Projection,
    ] {
        let stage = if reason == ProcessingError::Projection {
            FailureStage::Projection
        } else {
            FailureStage::Evaluation
        };
        let result = adapt_result(
            &source,
            Err(SourceFailure {
                stage,
                progress: AcquisitionProgress::None,
                acquisition: None,
                processing: Some(reason),
                unreadable: None,
            }),
        );
        let error = result.events[0]
            .evidence
            .iter()
            .find(|item| item.field == "error")
            .unwrap();
        assert_eq!(error.redacted_value, stage.code());
        let summary = super::super::super::source_processing_accounting(&[result])
            .unwrap()
            .json();
        assert_eq!(
            summary["failures"][0]["processing_code"],
            reason.to_string()
        );
        assert_eq!(
            summary["failures"][0]["acquisition_code"],
            serde_json::Value::Null
        );
        assert!(!summary.to_string().contains("PRIVATE"));
    }
}

#[test]
fn a_source_with_many_long_tool_names_is_reported_whole() {
    // More tool-name bytes than a small source may retain: 1,500 calls, each
    // to a tool with its own 4,000-byte name.
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("PRIVATE-activity.jsonl"));
    let lines = (0..1_500)
        .map(|index| {
            let name = format!("{index:05}{}", "T".repeat(4_000));
            let content = serde_json::json!([{"type": "tool_use", "id": format!("toolu-{index}"),
                "name": name, "input": {"command": "ls"}}]);
            serde_json::json!({"type": "assistant", "uuid": format!("call-{index}"),
                "sessionId": "synthetic-session", "timestamp": "2026-09-17T00:00:00Z",
                "message": {"role": "assistant", "content": content}})
            .to_string()
                + "\n"
        })
        .chain([
            serde_json::json!({"type": "user", "uuid": "message", "sessionId": "synthetic-session",
            "timestamp": "2026-09-17T00:00:01Z", "message": {"role": "user", "content": "needle"}})
            .to_string(),
        ])
        .collect::<String>();
    std::fs::write(&source.path, lines).unwrap();
    let result = process_canonical_source(
        &source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &plan("user_context"),
        None,
    );
    assert_eq!(result.status, SourceProcessingStatus::Succeeded);
    let kinds = result.events.iter().map(|event| event.event_type.as_str());
    let kinds = kinds.collect::<Vec<_>>();
    assert!(
        kinds.contains(&"detection") && kinds.contains(&"activity"),
        "{kinds:?}"
    );
    // Its bounds grow with the bytes read, so they hold every name.
    assert_ne!(
        result.baseline_replacement,
        telltale_detect::v2::activity::BaselineReplacement::NoReplacement
    );
    let summary = super::super::super::source_processing_accounting(&[result])
        .unwrap()
        .json();
    assert_eq!(summary["failures"], serde_json::json!([]));
    assert!(!summary.to_string().contains("PRIVATE"));
    assert!(!summary.to_string().contains("TTTT"));
}

#[test]
fn a_failed_store_returns_neither_accounting_nor_eligible_progress() {
    let directory = tempdir().unwrap();
    let source = database(&directory.path().join("synthetic.db"));
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    connection
        // None of its rows can be read, so they are of another format.
        .execute(
            r#"UPDATE session_message SET data = '["PRIVATE-other","needle"]'"#,
            [],
        )
        .unwrap();
    let result = process_canonical_source(
        &source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &plan("user_context"),
        None,
    );
    assert_eq!(result.status, SourceProcessingStatus::Failed);
    assert!(result.accounting.is_empty());
    assert_eq!(result.progress, AcquisitionProgress::None);
    assert_eq!(result.sqlite_progress_candidate(false, false), None);
    assert!(
        !serde_json::to_string(&result.events)
            .unwrap()
            .contains("PRIVATE")
    );
}

/// More hosts than one source counts are left out of the counts, reported, and
/// replace no baseline; the source is still read.
#[test]
fn a_used_up_contribution_budget_is_partial_accounting_not_a_failure() {
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("synthetic.jsonl"));
    let mut lines = Vec::new();
    for session in 0..2 {
        let hosts = (0..2100)
            .map(|i| format!("https://s{session}-h{i}.example/x"))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(
            serde_json::json!({"type":"assistant","session_id":format!("s{session}"),
            "content":[{"type":"tool_use","id":"call-a","name":"shell","input":{}}],
            "sibling_context":hosts})
            .to_string(),
        );
    }
    std::fs::write(&source.path, lines.join("\n")).unwrap();
    let result = process_canonical_source(
        &source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &plan("user_context"),
        None,
    );
    assert!(result.failure.is_none());
    assert_eq!(result.accounting.len(), 1);
    assert_eq!(
        result.accounting[0].coverage,
        telltale_sources::acquisition::AccountingCoverage::PartialSource
    );
    assert_eq!(result.accounting[0].sessions.len(), 2);
    // 4,200 hosts and two tool names; 4,096 have room.
    assert_eq!(result.skipped_contributions, 106);
    assert!(matches!(
        result.baseline_replacement,
        BaselineReplacement::NoReplacement
    ));
}

/// A source over a reader limit fails whole at acquisition with the limit
/// class in the summary: no finding from the records before the limit, nothing
/// to install, and the same Event 3 error as any other read failure.
#[test]
fn a_reader_limit_fails_the_source_with_its_class_and_nothing_to_install() {
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("synthetic.jsonl"));
    let needle = "{\"type\":\"user\",\"session_id\":\"s\",\"content\":\"needle\"}\n";
    let process = || {
        process_canonical_source(
            &source,
            &ScanState::default(),
            CanonicalProcessingOptions::default(),
            clock(),
            &plan("user_context"),
            None,
        )
    };
    std::fs::write(&source.path, needle).unwrap();
    assert!(
        process()
            .events
            .iter()
            .any(|event| event.event_type == "detection")
    );
    // 100,001 native units in under 1 MiB, then no record but one of two sessions.
    let two = r#"{"type":"user","sessionId":"s","message":{"sessionId":"t","content":"needle"}}"#;
    for (text, code) in [
        (
            needle.to_owned() + &"{}\n".repeat(100_000),
            "source_limit_exceeded",
        ),
        (format!("{two}\n"), "conflicting_session_ownership"),
    ] {
        std::fs::write(&source.path, text).unwrap();
        let result = process();
        assert_eq!(result.status, SourceProcessingStatus::Failed);
        assert!(result.accounting.is_empty());
        assert_eq!(result.progress, AcquisitionProgress::None);
        assert_eq!(result.sqlite_progress_candidate(false, false), None);
        assert_eq!(
            result.baseline_replacement,
            BaselineReplacement::NoReplacement
        );
        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].event_type, "scanner_error");
        let error = result.events[0]
            .evidence
            .iter()
            .find(|item| item.field == "error")
            .unwrap();
        assert_eq!(error.redacted_value, "canonical_acquisition_failed");
        let summary = super::super::super::source_processing_accounting(&[result])
            .unwrap()
            .json();
        assert_eq!(summary["failures"][0]["stage"], "Acquisition");
        assert_eq!(summary["failures"][0]["acquisition_code"], code);
    }
}

/// A SQLite store over an admission limit fails whole at acquisition with the
/// limit class in the summary and nothing to install: an OpenCode cell one
/// byte over 8 MiB, and an OpenClaw store one row over its 100,000 units.
#[test]
fn a_store_admission_limit_fails_the_store_with_its_class_and_nothing_to_install() {
    let directory = tempdir().unwrap();
    let opencode = database(&directory.path().join("opencode.db"));
    rusqlite::Connection::open(&opencode.path)
        .unwrap()
        .execute_batch(
            // Together these rows are over the bytes that one read admits.
            "WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 26)
             INSERT INTO session_message SELECT 'm' || i, 's', 'user', i, i, i, \
             '{\"text\":\"' || replace(hex(zeroblob(4000000)), '0', 'x') || '\"}' FROM n;",
        )
        .unwrap();
    let openclaw = Source {
        client: ClientId::OpenClaw,
        kind: SourceKind::Sqlite,
        source_id: "openclaw.sqlite".into(),
        path: directory.path().join("openclaw-agent.sqlite"),
    };
    rusqlite::Connection::open(&openclaw.path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             PRIMARY KEY (session_id, seq));
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
             INSERT INTO transcript_events SELECT 's', i, '{}', 0, NULL FROM n;",
        )
        .unwrap();
    for source in [opencode, openclaw] {
        let result = process_canonical_source(
            &source,
            &ScanState::default(),
            CanonicalProcessingOptions::default(),
            clock(),
            &plan("user_context"),
            None,
        );
        assert_eq!(result.status, SourceProcessingStatus::Failed);
        assert!(result.accounting.is_empty());
        assert_eq!(result.progress, AcquisitionProgress::None);
        assert_eq!(result.sqlite_progress_candidate(false, false), None);
        assert_eq!(
            result.baseline_replacement,
            BaselineReplacement::NoReplacement
        );
        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].event_type, "scanner_error");
        let summary = super::super::super::source_processing_accounting(&[result])
            .unwrap()
            .json();
        assert_eq!(summary["failures"][0]["stage"], "Acquisition");
        assert_eq!(
            summary["failures"][0]["acquisition_code"], "source_limit_exceeded",
            "{}",
            source.source_id
        );
    }
}

#[test]
fn acquisition_error_text_is_not_exposed() {
    let dir = tempdir().unwrap();
    let source = source(dir.path().join("PRIVATE-file"));
    std::fs::write(&source.path, "{PRIVATE-transcript-command-token").unwrap();
    let result = process_canonical_source(
        &source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &plan("user_context"),
        None,
    );
    assert_eq!(result.status, SourceProcessingStatus::Failed);
    assert_eq!(result.progress, AcquisitionProgress::None);
    let json = serde_json::to_string(&result.events).unwrap();
    assert!(json.contains("canonical_acquisition_failed"));
    assert!(!json.contains("PRIVATE"));
}

/// A source without its activity events keeps its detections, and a strict scan
/// fails on it as on any other part of a source that could not be reported.
#[test]
fn missing_activity_is_an_observed_failure_beside_the_detections() {
    use super::super::super::tests::{test_discovery_accounting, warning_codes};
    use super::super::super::{
        DetectionFlowAccounting, PolicyMatchAccountingState, diagnostic_warnings,
        source_processing_accounting,
    };
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("synthetic.jsonl"));
    let row = serde_json::json!({"type": "user", "uuid": "message", "sessionId": "synthetic",
        "timestamp": "2026-09-17T00:00:01Z", "message": {"role": "user", "content": "needle"}});
    std::fs::write(&source.path, row.to_string()).unwrap();
    for omitted in [false, true] {
        let context = SourceContext {
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &plan("user_context"),
            pre_policy_rules: None,
            process: None,
            prior: &Default::default(),
            baseline_deviation: Default::default(),
            tokenization: None,
            risk_thresholds: Default::default(),
        };
        let mut result =
            telltale_core::canonical_runtime::process_source(&source, clock(), None, context)
                .unwrap();
        result.omissions.activity = omitted;
        let result = adapt_result(&source, Ok(result));
        assert_eq!(result.status, SourceProcessingStatus::Succeeded);
        let detected = |event: &Event| event.event_type == "detection";
        assert!(result.events.iter().any(detected));
        let counts = source_processing_accounting(&[result]).unwrap();
        let flow = DetectionFlowAccounting {
            effective_detection_candidate_count: 1,
            matched_rule_id_count: 1,
            allowlist_marked_detection_count: 0,
            state_deduplicated_detection_count: 0,
            emitted_detection_count: 1,
            policy_match_accounting: PolicyMatchAccountingState::NotApplicable,
        };
        let warnings = diagnostic_warnings(&test_discovery_accounting(), &counts, &flow, 1);
        let failed = warnings
            .iter()
            .filter(|warning| warning["classification"] == "observed_failure")
            .cloned()
            .collect::<Vec<_>>();
        let expected: &[&str] = if omitted {
            &["source_activity_omitted"]
        } else {
            &[]
        };
        assert_eq!(warning_codes(&failed), expected);
    }
}

/// Values left out are reported whatever else a window reports.
#[test]
fn another_error_does_not_hide_replaced_values() {
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("synthetic.jsonl"));
    let call = serde_json::json!({"type": "assistant", "uuid": "message", "sessionId": "synthetic",
        "timestamp": "2026-09-17T00:00:01Z", "message": {"role": "assistant", "content": [{
            "type": "tool_use", "id": "c", "name": "Bash",
            "input": {"command": "x".repeat(100_000)}}]}});
    let broken = serde_json::json!({"type": "Future", "uuid": "broken", "sessionId": "synthetic"});
    let errors = |rows: &[&serde_json::Value], omit: fn(&mut SourceResult)| {
        let text = rows.iter().map(|row| format!("{row}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        let context = SourceContext {
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &plan("user_context"),
            pre_policy_rules: None,
            process: None,
            prior: &Default::default(),
            baseline_deviation: Default::default(),
            tokenization: None,
            risk_thresholds: Default::default(),
        };
        let mut result =
            telltale_core::canonical_runtime::process_source(&source, clock(), None, context)
                .unwrap();
        omit(&mut result);
        let events = adapt_result(&source, Ok(result)).events.into_iter();
        let evidence = events.flat_map(|event| event.evidence);
        let codes = evidence.filter(|item| item.field == "error");
        codes.map(|item| item.redacted_value).collect::<Vec<_>>()
    };
    let bounded = "canonical_values_bounded";
    assert_eq!(errors(&[&call], |_| {}), [bounded]);
    assert_eq!(
        errors(&[&call, &broken], |_| {}),
        ["canonical_units_quarantined", bounded]
    );
    assert_eq!(
        errors(&[&call], |result| result.omissions.process_events = 1),
        ["canonical_process_events_omitted", bounded]
    );
    assert_eq!(
        errors(&[&call], |result| result.omissions.activity = true),
        ["canonical_activity_failed", bounded]
    );
}
