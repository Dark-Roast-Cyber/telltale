//! Typed per-source outcome: hosts read coverage and failure without matching
//! Event 3 `event_type` strings or inferring failure from `completion: None`.

use telltale_core::*;

const RULE: &str = r#"
title: Synthetic test
id: 67c36ba2-d168-44a2-8728-d37afc7d975c
name: synthetic.outcome.command
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.command|re: 'needle'
    condition: selection
level: high
telltale:
    category: synthetic
    score: 70
    explanation: 'Synthetic test.'
    tags: [synthetic]
"#;

fn pipeline() -> Pipeline {
    Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE)
        .build()
        .unwrap()
}

fn claude_source(path: std::path::PathBuf) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

fn opencode_source(root: &std::path::Path) -> Source {
    let path = root.join("synthetic.db");
    let bytes = include_bytes!("../../fixtures/session_stores/opencode/opencode.db");
    std::fs::write(&path, bytes).unwrap();
    Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".into(),
        path,
    }
}

#[test]
fn successful_jsonl_scan_reports_whole_source_coverage_and_no_failure() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    let row = serde_json::json!({"type":"assistant","uuid":"call","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":"echo needle"}}]}});
    std::fs::write(&path, format!("{row}\n")).unwrap();
    let scan = pipeline()
        .scan_sources_detailed(
            &[claude_source(path)],
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    assert!(scan.failure().is_none());
    assert_eq!(scan.coverage(), Some(SourceCoverage::WholeSource));
    assert!(scan.completion.is_some());
    assert!(!scan.action_findings.is_empty());
}

/// What a host may conclude from a scan that found nothing. Only a whole,
/// unlimited, successful read is clean; the other outcomes stay distinct.
fn no_findings_verdict(scan: &SourceScan) -> &'static str {
    if scan.failure().is_some() {
        "failed"
    } else if !scan.quarantined().is_empty() {
        "quarantined"
    } else if scan.coverage() != Some(SourceCoverage::WholeSource) {
        "partial"
    } else if !scan.visibility_limits().is_empty() {
        "limited"
    } else {
        "clean"
    }
}

#[test]
fn partial_coverage_without_findings_is_not_clean() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    let row = |content: &str| serde_json::json!({"type":"assistant","uuid":"call","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":content}}]}});
    let scan = |text: String| {
        std::fs::write(&path, text).unwrap();
        pipeline()
            .scan_sources_detailed(
                &[claude_source(path.clone())],
                &DetailedEvaluationOptions::default(),
            )
            .unwrap()
            .remove(0)
    };

    let clean = scan(format!("{}\n", row("echo ordinary")));
    assert!(clean.action_findings.is_empty());
    assert_eq!(no_findings_verdict(&clean), "clean");

    // A record Telltale cannot interpret is quarantined, not failed: the rest
    // of the source is evaluated, but no finding says nothing about it.
    let future =
        serde_json::json!({"type":"future_record","sessionId":"session","content":"synthetic"});
    let quarantined = scan(format!("{}\n{future}\n", row("echo ordinary")));
    assert!(quarantined.action_findings.is_empty());
    assert!(quarantined.failure().is_none());
    assert_eq!(quarantined.coverage(), Some(SourceCoverage::Partial));
    assert_eq!(quarantined.quarantined().len(), 1);
    assert_eq!(no_findings_verdict(&quarantined), "quarantined");

    let failed = pipeline()
        .scan_sources_detailed(
            &[claude_source(root.path().join("missing.jsonl"))],
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    assert!(failed.action_findings.is_empty());
    assert_eq!(no_findings_verdict(&failed), "failed");
}

#[cfg(feature = "opencode-sqlite")]
#[test]
fn a_bounded_window_without_findings_is_partial_not_clean() {
    let root = tempfile::tempdir().unwrap();
    let scan = pipeline()
        .scan_sources_detailed(
            &[opencode_source(root.path())],
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    assert!(scan.failure().is_none() && scan.quarantined().is_empty());
    assert_eq!(scan.coverage(), Some(SourceCoverage::Partial));
    assert_eq!(no_findings_verdict(&scan), "partial");
}

#[test]
fn source_failure_is_typed_and_content_free() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("private-missing-marker.jsonl");
    let scan = pipeline()
        .scan_sources_detailed(
            &[claude_source(missing.clone())],
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    let failure = scan.failure().expect("typed failure");
    assert_eq!(failure.stage(), SourceFailureStage::SourceScope);
    assert_eq!(failure.acquisition_error(), None);
    assert_eq!(failure.code(), "canonical_source_scope_failed");
    assert_eq!(failure.processing_code(), Some("canonical_invalid_source"));
    assert!(!format!("{failure:?}").contains("private-missing-marker"));
    // The typed failure agrees with the unchanged Event 3 projection.
    assert_eq!(scan.coverage(), None);
    assert_eq!(scan.completion, None);
    assert!(scan.action_findings.is_empty());
    assert_eq!(scan.events.len(), 1);
    assert_eq!(scan.events[0].event_type, "scanner_error");
    assert!(!missing.exists());
}

#[cfg(not(feature = "opencode-sqlite"))]
#[test]
fn feature_off_opencode_reports_capability_not_compiled_without_reading() {
    let root = tempfile::tempdir().unwrap();
    let source = opencode_source(root.path());
    let before = std::fs::read(&source.path).unwrap();
    let scan = pipeline()
        .scan_sources_detailed(
            std::slice::from_ref(&source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    let failure = scan.failure().expect("typed failure");
    assert_eq!(failure.stage(), SourceFailureStage::Acquisition);
    assert_eq!(
        failure.acquisition_error(),
        Some(AcquisitionError::CapabilityNotCompiled)
    );
    assert_eq!(
        failure.acquisition_error().map(AcquisitionError::code),
        Some("capability_not_compiled")
    );
    // Event 3 keeps its generic, content-free acquisition code.
    assert_eq!(failure.code(), "canonical_acquisition_failed");
    assert_eq!(failure.processing_code(), None);
    assert_eq!(scan.coverage(), None);
    assert_eq!(std::fs::read(&source.path).unwrap(), before);
}

#[test]
fn bundled_default_scans_are_complete_and_limits_name_closed_reasons() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    let row = serde_json::json!({"type":"assistant","uuid":"call","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":"echo needle"}}]}});
    std::fs::write(&path, format!("{row}\n")).unwrap();
    let source = claude_source(path);
    let options = DetailedEvaluationOptions::default();
    // Bundled URL-target rules read tool-argument URLs, so an ordinary
    // bundled scan with session identity and source time is complete.
    let bundled = Pipeline::builder()
        .build()
        .unwrap()
        .scan_sources_detailed(std::slice::from_ref(&source), &options)
        .unwrap()
        .remove(0);
    assert_eq!(bundled.completion, Some(EvaluationCompletion::Complete));
    assert!(bundled.visibility_limits().is_empty());
    // A custom command-only rule set is complete too; when a result is
    // limited, `visibility_limits()` names closed reasons with stable codes.
    let complete = pipeline()
        .scan_sources_detailed(&[source], &options)
        .unwrap()
        .remove(0);
    assert_eq!(complete.completion, Some(EvaluationCompletion::Complete));
    assert!(complete.visibility_limits().is_empty());
    assert!(complete.omissions().is_empty());
    for (limit, code) in [
        (
            VisibilityLimit::UnverifiedSourceInstance,
            "unverified_source_instance",
        ),
        (
            VisibilityLimit::MissingSessionIdentity,
            "missing_session_identity",
        ),
        (
            VisibilityLimit::DetectorNotEvaluated,
            "detector_not_evaluated",
        ),
        (
            VisibilityLimit::ProcessCapabilityUnavailable,
            "process_capability_unavailable",
        ),
        (
            VisibilityLimit::ActionRecordsOmitted,
            "action_records_omitted",
        ),
        (
            VisibilityLimit::ProcessEventsOmitted,
            "process_events_omitted",
        ),
    ] {
        assert_eq!(limit.as_str(), code);
    }
    assert_eq!(AcquisitionError::ResumeRegressed.code(), "resume_regressed");
}

#[test]
fn actions_link_to_their_projected_session_event() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    let rows = [
        serde_json::json!({"type":"assistant","uuid":"a","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Bash","input":{"command":"echo needle"}}]}}),
        serde_json::json!({"type":"assistant","uuid":"b","sessionId":"session","timestamp":"2026-09-17T00:00:01Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"b","name":"Bash","input":{"command":"cmd.exe /c hostname && cmd.exe /c whoami"}}]}}),
    ];
    let text = rows.iter().map(|r| format!("{r}\n")).collect::<String>();
    std::fs::write(&path, text).unwrap();
    let mut options = DetailedEvaluationOptions::default();
    options.process_chain = true;
    let scan = Pipeline::builder()
        .rules_document(RULE)
        .build()
        .unwrap()
        .scan_sources_detailed(&[claude_source(path)], &options)
        .unwrap()
        .remove(0);
    assert!(scan.failure().is_none());
    let mut kinds = std::collections::BTreeSet::new();
    for action in &scan.action_findings {
        let index = action
            .session_event_index()
            .expect("every action here has a projected event");
        let event = &scan.events[index];
        let expected_type = if action.detector_kind() == "process_chain" {
            "process_chain"
        } else {
            "detection"
        };
        assert_eq!(event.event_type, expected_type);
        assert!(
            action
                .rule_ids()
                .iter()
                .any(|id| event.rule_ids.contains(id)),
            "{:?} -> {:?}",
            action.rule_ids(),
            event.rule_ids
        );
        kinds.insert(action.detector_kind().to_owned());
    }
    // Both Rule v1 and process-chain actions are linked exactly, not by
    // guessing from session identifiers.
    assert!(kinds.contains("rule_v1_action"), "{kinds:?}");
    assert!(kinds.contains("process_chain"), "{kinds:?}");
}

#[test]
fn resume_tokens_are_parsed_bound_and_rejected_before_io() {
    let root = tempfile::tempdir().unwrap();
    let jsonl = root.path().join("session.jsonl");
    let row = serde_json::json!({"type":"assistant","uuid":"call","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":"echo needle"}}]}});
    std::fs::write(&jsonl, format!("{row}\n")).unwrap();
    let jsonl = claude_source(jsonl);
    let options = DetailedEvaluationOptions::default();
    let plain = pipeline()
        .scan_source_detailed_resuming(&jsonl, None, &options)
        .unwrap();
    assert!(plain.resume_token().is_none(), "JSONL is not resumable");
    let foreign =
        ResumeToken::parse(&format!("resume:v1:opencode.sqlite:1:{}", "0".repeat(64))).unwrap();
    assert!(matches!(
        pipeline().scan_source_detailed_resuming(&jsonl, Some(&foreign), &options),
        Err(PipelineError::InvalidResumeToken)
    ));
    let missing = opencode_source(root.path());
    std::fs::remove_file(&missing.path).unwrap();
    assert!(matches!(
        pipeline().scan_source_detailed_resuming(&missing, Some(&foreign), &options),
        Err(PipelineError::InvalidResumeToken)
    ));
    assert!(!missing.path.exists(), "rejected before source I/O");
    let error: ResumeTokenError = ResumeToken::parse("resume:v2:opencode.sqlite:1:x").unwrap_err();
    assert_eq!(error.to_string(), "invalid_resume_token");
}

#[cfg(feature = "opencode-sqlite")]
#[test]
fn opencode_v2_stores_resume_and_stores_without_v2_tables_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let source = opencode_source(root.path());
    let options = DetailedEvaluationOptions::default();
    let scan = pipeline()
        .scan_source_detailed_resuming(&source, None, &options)
        .unwrap();
    assert!(scan.failure().is_none());
    assert_eq!(scan.coverage(), Some(SourceCoverage::Partial));
    let token = scan.resume_token().cloned().expect("v2 store resume token");
    let resumed = pipeline()
        .scan_source_detailed_resuming(&source, Some(&token), &options)
        .unwrap();
    assert!(resumed.failure().is_none());

    // A database without the v2 session tables, such as an older OpenCode
    // store, is an unsupported schema: never a clean empty scan.
    std::fs::write(&source.path, b"").unwrap();
    let older = pipeline()
        .scan_source_detailed_resuming(&source, None, &options)
        .unwrap();
    assert_eq!(
        older
            .failure()
            .and_then(|failure| failure.acquisition_error()),
        Some(AcquisitionError::UnsupportedSourceSchema)
    );
    assert!(older.resume_token().is_none());
}

fn needle_source(root: &std::path::Path, name: &str) -> Source {
    let path = root.join(name);
    let row = serde_json::json!({"type":"assistant","uuid":"call","sessionId":"session","timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":"echo needle"}}]}});
    std::fs::write(&path, format!("{row}\n")).unwrap();
    claude_source(path)
}

/// What a host does with a stop: a closed reason, never Debug text.
fn stop_reason(stop: ScanStop) -> &'static str {
    match stop {
        ScanStop::Cancelled => "cancelled",
        ScanStop::DeadlineExceeded => "deadline",
        _ => "other",
    }
}

#[test]
fn a_scan_control_stop_is_a_result_with_closed_codes() {
    use std::sync::{Arc, atomic::AtomicBool};
    let root = tempfile::tempdir().unwrap();
    let options = DetailedEvaluationOptions::default();
    // A missing source would fail if it were read.
    let sources = [
        needle_source(root.path(), "first.jsonl"),
        claude_source(root.path().join("missing.jsonl")),
    ];
    for (control, stop, code, limit) in [
        (
            ScanControl::new().with_cancellation(Arc::new(AtomicBool::new(true))),
            ScanStop::Cancelled,
            "scan_cancelled",
            VisibilityLimit::Cancelled,
        ),
        (
            ScanControl::new().with_deadline(std::time::Instant::now()),
            ScanStop::DeadlineExceeded,
            "scan_deadline_exceeded",
            VisibilityLimit::DeadlineExceeded,
        ),
    ] {
        assert_eq!(stop.code(), code);
        assert_eq!(stop.to_string(), code);
        assert_eq!(stop.visibility_limit(), limit);
        assert_eq!(limit.as_str(), code);
        assert_ne!(stop_reason(stop), "other");

        let batch = pipeline()
            .scan_sources_controlled(&sources, &options, &control)
            .unwrap();
        assert_eq!(batch.stopped, Some(stop));
        assert!(batch.scans.is_empty());
        assert_eq!(batch.not_started, sources, "nothing was read");

        let single = pipeline()
            .scan_source_resuming_controlled(&sources[0], None, &options, &control)
            .unwrap();
        assert_eq!(single.interruption(), Some(stop));
        assert!(single.failure().is_none(), "a stop is not a failure");
        assert_eq!(single.coverage(), Some(SourceCoverage::Partial));
        assert_eq!(
            single.completion,
            Some(EvaluationCompletion::VisibilityLimited)
        );
        assert_eq!(single.visibility_limits(), [limit]);
        assert!(single.action_findings.is_empty() && single.events.is_empty());
        assert!(single.resume_token().is_none());
        assert_eq!(no_findings_verdict(&single), "partial");
    }
}

#[test]
fn an_unset_scan_control_matches_the_detailed_scan() {
    use std::sync::{Arc, atomic::AtomicBool};
    let root = tempfile::tempdir().unwrap();
    let options = DetailedEvaluationOptions::default();
    let sources = [
        needle_source(root.path(), "first.jsonl"),
        claude_source(root.path().join("missing.jsonl")),
    ];
    let detailed = pipeline()
        .scan_sources_detailed(&sources, &options)
        .unwrap();
    for control in [
        ScanControl::new(),
        ScanControl::new()
            .with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(3600)),
        ScanControl::new().with_cancellation(Arc::new(AtomicBool::new(false))),
    ] {
        let batch = pipeline()
            .scan_sources_controlled(&sources, &options, &control)
            .unwrap();
        assert_eq!(batch.stopped, None);
        assert!(batch.not_started.is_empty());
        assert_eq!(batch.scans.len(), detailed.len());
        for (controlled, detailed) in batch.scans.iter().zip(&detailed) {
            assert_eq!(controlled.interruption(), None);
            assert_eq!(controlled.source, detailed.source);
            assert_eq!(controlled.failure(), detailed.failure());
            assert_eq!(controlled.coverage(), detailed.coverage());
            assert_eq!(controlled.completion, detailed.completion);
            assert_eq!(controlled.visibility_limits(), detailed.visibility_limits());
            let coordinates = |scan: &SourceScan| {
                scan.action_findings
                    .iter()
                    .map(|finding| {
                        (
                            finding.coordinate().clone(),
                            finding.replay_identity().cloned(),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(coordinates(controlled), coordinates(detailed));
        }
        assert!(!batch.scans[0].action_findings.is_empty());
        assert!(batch.scans[1].failure().is_some(), "failures are kept");
    }
}
