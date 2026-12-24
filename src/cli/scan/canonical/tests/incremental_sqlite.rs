use super::*;

#[test]
fn regressed_store_fails_closed_keeps_cursor_and_recovers_on_new_activity() {
    let dir = tempdir().unwrap();
    let source = database(&dir.path().join("synthetic.db"));
    let conn = rusqlite::Connection::open(&source.path).unwrap();
    conn.execute(
        "INSERT INTO session_message VALUES ('newest','s','user',2,2000,2000,'{\"text\":\"synthetic\"}')",
        [],
    )
    .unwrap();
    let plan = plan("url");
    let mut state = ScanState::default();
    state.observe_sqlite_ingestion_cursor(&source, "session_message", 2000, 1);
    let read = |state: &ScanState| {
        process_canonical_source(
            &source,
            state,
            CanonicalProcessingOptions::default(),
            clock(),
            &plan,
            None,
        )
    };

    // An idle store still holding the cursor's message resumes normally.
    let idle = read(&state);
    assert_eq!(idle.status, SourceProcessingStatus::Succeeded);
    assert_eq!(idle.sqlite_progress_candidate(false, false), Some(2000));

    // Deleting the newest message (as session deletion can) regresses the store.
    conn.execute("DELETE FROM session_message WHERE id = 'newest'", [])
        .unwrap();
    let before = state.canonical_bytes().unwrap();
    for _ in 0..2 {
        let failed = read(&state);
        assert_eq!(failed.status, SourceProcessingStatus::Failed);
        assert_eq!(failed.events.len(), 1);
        assert_eq!(failed.events[0].event_type, "scanner_error");
        assert_eq!(failed.sqlite_progress_candidate(false, false), None);
        assert_eq!(
            failed.baseline_replacement,
            BaselineReplacement::NoReplacement
        );
        let summary =
            super::super::super::source_processing_accounting(std::slice::from_ref(&failed))
                .unwrap()
                .json();
        assert_eq!(
            summary["failures"][0]["acquisition_code"],
            "resume_regressed"
        );
        assert_eq!(state.canonical_bytes().unwrap(), before);
    }

    // New activity at or after the cursor resumes without resetting it.
    conn.execute(
        "INSERT INTO session_message VALUES ('later','s','user',3,2500,2500,'{\"text\":\"synthetic\"}')",
        [],
    )
    .unwrap();
    let resumed = read(&state);
    assert_eq!(resumed.status, SourceProcessingStatus::Succeeded);
    assert_eq!(resumed.sqlite_progress_candidate(false, false), Some(2500));

    // A store without its message table is no longer a supported schema.
    conn.execute("DROP TABLE session_message", []).unwrap();
    let missing = read(&state);
    assert_eq!(missing.status, SourceProcessingStatus::Failed);
    let summary = super::super::super::source_processing_accounting(std::slice::from_ref(&missing))
        .unwrap()
        .json();
    assert_eq!(
        summary["failures"][0]["acquisition_code"],
        "unsupported_source_schema"
    );
}

#[test]
fn malformed_message_after_valid_message_never_stages_scan_progress_or_baseline() {
    let dir = tempdir().unwrap();
    let source = database(&dir.path().join("synthetic.db"));
    let conn = rusqlite::Connection::open(&source.path).unwrap();
    conn.execute(
        "INSERT INTO session_message VALUES ('bad', 's', 'synthetic-unknown', 2, 1001, 1001, '{}')",
        [],
    )
    .unwrap();
    let mut state = ScanState::default();
    state.observe_sqlite_ingestion_cursor(&source, "session_message", 1000, 1);
    let before = state.canonical_bytes().unwrap();
    let failed = process_canonical_source(
        &source,
        &state,
        CanonicalProcessingOptions::default(),
        clock(),
        &plan("url"),
        None,
    );
    assert_eq!(failed.status, SourceProcessingStatus::Failed);
    assert_eq!(failed.events.len(), 1);
    assert_eq!(failed.events[0].event_type, "scanner_error");
    assert_eq!(failed.progress, AcquisitionProgress::None);
    assert!(failed.accounting.is_empty());
    assert_eq!(failed.sqlite_progress_candidate(false, false), None);
    assert_eq!(
        failed.baseline_replacement,
        BaselineReplacement::NoReplacement
    );
    assert_eq!(state.canonical_bytes().unwrap(), before);
}

#[test]
fn benign_opencode_sqlite_partial_source_has_no_canonical_detection() {
    use telltale_sources::acquisition::AccountingCoverage;

    let dir = tempdir().unwrap();
    let source = database(&dir.path().join("benign.db"));
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    connection
        .execute(
            "UPDATE session_message SET data = ?1",
            [r#"{"text":"This is a minimal Rust project."}"#],
        )
        .unwrap();
    let batch = acquire_source(&source, AcquisitionOptions::new(clock())).unwrap();
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    assert!(!batch.observations.is_empty());

    let rules = load_default_rule_set().unwrap();
    let plan = compile_rule_v1(&rules.compatibility_export()).unwrap();
    let result = process_canonical_source(
        &source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &plan,
        None,
    );
    assert_eq!(result.status, SourceProcessingStatus::Succeeded);
    assert_eq!(
        result.accounting.first().unwrap().coverage,
        AccountingCoverage::PartialSource
    );
    assert_eq!(
        result.baseline_replacement,
        BaselineReplacement::NoReplacement
    );
    assert!(
        result
            .events
            .iter()
            .any(|event| event.event_type == "activity")
    );
    assert!(
        !result
            .events
            .iter()
            .any(|event| event.event_type == "detection")
    );
}

#[test]
fn sqlite_partial_success_retains_progress_without_installing_and_reuses_read_policy() {
    let dir = tempdir().unwrap();
    let source = database(&dir.path().join("synthetic.db"));
    let mut state = ScanState::default();
    // Partial (selected-window) accounting, not completion, prevents installing
    // a whole-source baseline; successful completion keeps progress eligible.
    let plan = plan("url");
    let result = process_canonical_source(
        &source,
        &state,
        CanonicalProcessingOptions::default(),
        clock(),
        &plan,
        None,
    );
    assert_eq!(result.status, SourceProcessingStatus::Succeeded);
    assert_eq!(result.completion, Some(EvaluationCompletion::Complete));
    assert_eq!(
        result.progress,
        AcquisitionProgress::OpenCodeSessionMessages {
            message_max_time_updated: Some(1000),
            window_complete: true,
        }
    );
    assert_eq!(result.sqlite_progress_candidate(false, false), Some(1000));
    let accounting = result.accounting.first().unwrap();
    assert_eq!(
        accounting.coverage,
        telltale_sources::acquisition::AccountingCoverage::PartialSource
    );
    assert_eq!(accounting.sessions[0].counts.native_units, 1);
    assert_eq!(
        accounting.sessions[0].metadata,
        telltale_sources::acquisition::SessionMetadata::default()
    );
    assert_eq!(
        state.sqlite_ingestion_cursor_time_updated(&source, "session_message"),
        None
    );
    for (dry_run, backfill) in [(true, false), (false, true), (true, true)] {
        assert_eq!(result.sqlite_progress_candidate(dry_run, backfill), None);
    }
    // A cursor ahead of every message is a regressed store: the live read
    // fails closed and keeps the cursor, while dry-run and backfill still read.
    state.observe_sqlite_ingestion_cursor(&source, "session_message", 700_001, 1);
    let before = state.canonical_bytes().unwrap();
    let live = process_canonical_source(
        &source,
        &state,
        CanonicalProcessingOptions::default(),
        clock(),
        &plan,
        None,
    );
    assert_eq!(live.status, SourceProcessingStatus::Failed);
    assert!(live.accounting.is_empty());
    assert_eq!(live.sqlite_progress_candidate(false, false), None);
    assert_eq!(live.events.len(), 1);
    assert_eq!(live.events[0].event_type, "scanner_error");
    let summary = super::super::super::source_processing_accounting(std::slice::from_ref(&live))
        .unwrap()
        .json();
    assert_eq!(
        summary["failures"][0]["acquisition_code"],
        "resume_regressed"
    );
    assert_eq!(state.canonical_bytes().unwrap(), before);
    for (dry_run, backfill) in [(true, false), (false, true)] {
        let full = process_canonical_source(
            &source,
            &state,
            CanonicalProcessingOptions {
                backfill,
                dry_run,
                ..Default::default()
            },
            clock(),
            &plan,
            None,
        );
        assert_eq!(full.progress, result.progress);
        assert_eq!(
            full.accounting.first().unwrap().coverage,
            telltale_sources::acquisition::AccountingCoverage::PartialSource
        );
        assert_eq!(full.sqlite_progress_candidate(dry_run, backfill), None);
    }
    assert_eq!(
        state.sqlite_ingestion_cursor_time_updated(&source, "session_message"),
        Some(700_001)
    );
}
