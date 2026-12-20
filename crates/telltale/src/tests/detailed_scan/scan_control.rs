//! Controlled scans: a stop is a well-formed partial result that reports only
//! finished work, never an error, a failure, or an advanced resume token.

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn cancelled() -> ScanControl {
    ScanControl::new().with_cancellation(Arc::new(AtomicBool::new(true)))
}

fn expired() -> ScanControl {
    ScanControl::new().with_deadline(Instant::now())
}

fn missing(root: &std::path::Path) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: root.join("missing.jsonl"),
    }
}

/// One Claude store holding `sessions` sessions, each with one detected call
/// before `filler` harmless ones.
fn many_sessions(root: &std::path::Path, sessions: usize, filler: usize) -> Source {
    let path = root.join("many.jsonl");
    let mut text = String::new();
    let commands = std::iter::once("cat .env")
        .chain(std::iter::repeat_n("cargo test --workspace", filler))
        .collect::<Vec<_>>();
    for session in 0..sessions {
        for (index, command) in commands.iter().enumerate() {
            let mut row = call(
                &format!("call-{session}-{index}"),
                "2026-09-17T00:00:00Z",
                command,
            );
            row["sessionId"] = format!("session-{session:05}").into();
            text.push_str(&serde_json::to_string(&row).unwrap());
            text.push('\n');
        }
    }
    std::fs::write(&path, text).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

/// Coordinates of action findings by session.
fn findings_by_session(
    scan: &SourceScan,
) -> std::collections::BTreeMap<String, Vec<ActionCoordinate>> {
    let mut sessions = std::collections::BTreeMap::<String, Vec<ActionCoordinate>>::new();
    for finding in &scan.action_findings {
        sessions
            .entry(finding.session_id().unwrap_or_default().to_owned())
            .or_default()
            .push(finding.coordinate().clone());
    }
    sessions
}

fn assert_interrupted(scan: &SourceScan, stop: ScanStop) {
    assert_eq!(scan.interruption(), Some(stop));
    assert!(scan.failure().is_none(), "a stop is not a source failure");
    assert_eq!(scan.coverage(), Some(SourceCoverage::Partial));
    assert_eq!(
        scan.completion,
        Some(EvaluationCompletion::VisibilityLimited)
    );
    assert!(scan.visibility_limits().contains(&stop.visibility_limit()));
    assert!(
        scan.action_findings
            .iter()
            .all(|finding| finding.replay_identity().is_none())
    );
    assert!(
        scan.events
            .iter()
            .all(|event| event.event_type != "scanner_error"),
        "no scanner_error for a stop"
    );
}

#[test]
fn a_stop_before_the_first_source_reads_nothing() {
    let root = tempfile::tempdir().unwrap();
    let pipeline = Pipeline::builder().build().unwrap();
    let options = DetailedEvaluationOptions::default();
    // A missing source would fail if it were read.
    let sources = [missing(root.path()), many_sessions(root.path(), 1, 0)];
    for (control, stop) in [
        (cancelled(), ScanStop::Cancelled),
        (expired(), ScanStop::DeadlineExceeded),
    ] {
        let batch = pipeline
            .scan_sources_controlled(&sources, &options, &control)
            .unwrap();
        assert!(batch.scans.is_empty());
        assert_eq!(batch.stopped, Some(stop));
        assert_eq!(batch.not_started, sources);

        let single = pipeline
            .scan_source_resuming_controlled(&sources[0], None, &options, &control)
            .unwrap();
        assert_interrupted(&single, stop);
        assert!(single.events.is_empty() && single.action_findings.is_empty());
        assert!(single.resume_token().is_none());
        assert_eq!(
            single.semantic_provenance,
            Some(pipeline.semantic_provenance(&options).unwrap())
        );
    }
    let empty = pipeline
        .scan_sources_controlled(&[], &options, &cancelled())
        .unwrap();
    assert!(empty.scans.is_empty() && empty.not_started.is_empty());
    assert_eq!(empty.stopped, None, "nothing was left to stop");
}

#[test]
fn an_unset_control_matches_the_detailed_scan() {
    let root = tempfile::tempdir().unwrap();
    let pipeline = Pipeline::builder().build().unwrap();
    let options = DetailedEvaluationOptions::default();
    let sources = [many_sessions(root.path(), 3, 0), missing(root.path())];
    let detailed = pipeline.scan_sources_detailed(&sources, &options).unwrap();
    for control in [
        ScanControl::new(),
        ScanControl::new().with_deadline(Instant::now() + Duration::from_secs(3600)),
        ScanControl::new().with_cancellation(Arc::new(AtomicBool::new(false))),
    ] {
        let controlled = pipeline
            .scan_sources_controlled(&sources, &options, &control)
            .unwrap();
        assert_eq!(controlled.stopped, None);
        assert!(controlled.not_started.is_empty());
        assert_eq!(controlled.scans.len(), detailed.len());
        for (controlled, detailed) in controlled.scans.iter().zip(&detailed) {
            assert_eq!(controlled.interruption(), None);
            assert_eq!(controlled.source, detailed.source);
            assert_eq!(controlled.coverage(), detailed.coverage());
            assert_eq!(controlled.completion, detailed.completion);
            assert_eq!(controlled.visibility_limits(), detailed.visibility_limits());
            assert_eq!(controlled.failure(), detailed.failure());
            assert_eq!(
                findings_by_session(controlled),
                findings_by_session(detailed)
            );
            let replay = |scan: &SourceScan| {
                scan.action_findings
                    .iter()
                    .map(|finding| finding.replay_identity().cloned())
                    .collect::<Vec<_>>()
            };
            assert_eq!(replay(controlled), replay(detailed));
            assert_eq!(controlled.events.len(), detailed.events.len());
        }
    }
    // Genuine failures are preserved, not reported as stops.
    let controlled = pipeline
        .scan_sources_controlled(&sources, &options, &ScanControl::new())
        .unwrap();
    assert_eq!(
        controlled.scans[1].failure().map(SourceScanFailure::stage),
        Some(SourceFailureStage::SourceScope)
    );
}

#[test]
fn invalid_options_are_rejected_before_control_is_checked() {
    let pipeline = Pipeline::builder().build().unwrap();
    let mut options = DetailedEvaluationOptions::default();
    options.context.before = usize::MAX;
    assert!(matches!(
        pipeline.scan_sources_controlled(&[], &options, &cancelled()),
        Err(PipelineError::InvalidOptions)
    ));
}

/// The acceptance case: a large store cancelled from another thread while it
/// is being scanned. Whenever the flag lands, the result is well formed; a
/// partial result keeps whole sessions, the first ones in evaluation order,
/// each with exactly its uncontrolled findings.
#[test]
fn cancelling_a_large_store_returns_only_finished_sessions() {
    const SESSIONS: usize = 60;
    let root = tempfile::tempdir().unwrap();
    let pipeline = Pipeline::builder().build().unwrap();
    let options = DetailedEvaluationOptions::default();
    let source = many_sessions(root.path(), SESSIONS, 60);

    let started = Instant::now();
    let full = pipeline
        .scan_sources_detailed(std::slice::from_ref(&source), &options)
        .unwrap()
        .remove(0);
    let elapsed = started.elapsed();
    assert!(full.failure().is_none(), "{:?}", full.failure());
    let full = findings_by_session(&full);
    assert_eq!(full.len(), SESSIONS);

    let mut partial_sessions = Vec::new();
    for fraction in [0.6, 0.75, 0.45, 0.85, 0.3, 0.9, 0.2, 0.95] {
        let flag = Arc::new(AtomicBool::new(false));
        let control = ScanControl::new().with_cancellation(Arc::clone(&flag));
        let delay = elapsed.mul_f64(fraction);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(delay);
            flag.store(true, Ordering::Release);
        });
        let batch = pipeline
            .scan_sources_controlled(std::slice::from_ref(&source), &options, &control)
            .unwrap();
        canceller.join().unwrap();
        assert!(batch.not_started.is_empty());
        assert_eq!(batch.scans.len(), 1);
        let scan = &batch.scans[0];
        let Some(stop) = scan.interruption() else {
            assert_eq!(batch.stopped, None);
            assert!(scan.failure().is_none());
            assert_eq!(
                findings_by_session(scan),
                full,
                "uninterrupted at {fraction}"
            );
            continue;
        };
        assert_eq!(batch.stopped, Some(stop));
        assert_interrupted(scan, ScanStop::Cancelled);
        let kept = findings_by_session(scan);
        assert!(kept.len() < SESSIONS);
        // Sessions are evaluated in session-identity order, so the finished
        // ones are a prefix of it, each complete.
        let prefix = full
            .iter()
            .take(kept.len())
            .map(|(session, findings)| (session.clone(), findings.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(kept, prefix, "finished sessions are whole at {fraction}");
        assert!(
            scan.events
                .iter()
                .all(|event| kept.contains_key(&event.session_id)),
            "unfinished sessions report no events at {fraction}"
        );
        partial_sessions.push(kept.len());
        if !kept.is_empty() {
            break;
        }
    }
    assert!(
        partial_sessions.iter().any(|kept| *kept > 0),
        "no attempt stopped inside evaluation: {partial_sessions:?} in {elapsed:?}"
    );
}

/// An interrupted resumable scan returns the token it resumed from, even
/// though its read progressed past it, so the next scan replays the work.
#[cfg(feature = "opencode-sqlite")]
#[test]
fn an_interrupted_resumable_scan_keeps_its_token() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("resume.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let tool = |id: &str, call: &str, updated: i64| {
        format!(
            r#"INSERT INTO part VALUES ('{id}','a','s',{updated},'{{"type":"tool","tool":"shell","callID":"{call}","state":{{"status":"running","input":{{"command":"cat .env"}},"time":{{"start":{start}}}}}}}');"#,
            start = 1_789_603_200_000_i64 + updated
        )
    };
    conn.execute_batch(&format!(
        r#"CREATE TABLE message (id TEXT, session_id TEXT, data TEXT);
        CREATE TABLE part (id TEXT, message_id TEXT, session_id TEXT, time_updated INTEGER, data TEXT);
        INSERT INTO message VALUES ('a','s','{{"role":"assistant","time":{{"created":1789603200000}}}}');
        {old}"#,
        old = tool("old", "call-old", 1_000),
    ))
    .unwrap();
    let source = Source {
        client: ClientId::OpenCode,
        source_id: "opencode.sqlite".into(),
        kind: SourceKind::Sqlite,
        path,
    };
    let pipeline = Pipeline::builder().build().unwrap();
    let options = DetailedEvaluationOptions::default();
    let token = pipeline
        .scan_source_detailed_resuming(&source, None, &options)
        .unwrap()
        .resume_token()
        .cloned()
        .expect("bootstrap token");
    conn.execute_batch(&tool("new", "call-new", 9_000_000))
        .unwrap();

    // Stopped before the read: the same token, nothing read.
    let before = pipeline
        .scan_source_resuming_controlled(&source, Some(&token), &options, &cancelled())
        .unwrap();
    assert_interrupted(&before, ScanStop::Cancelled);
    assert_eq!(before.resume_token(), Some(&token));

    // Stopped after the read advanced past the token: still the same token.
    let descriptor = resume_descriptor(&source).unwrap();
    let (rules, process) = pipeline.compile_semantics(Some(&options)).unwrap();
    let observed_at =
        telltale_schema::observation::ObservedAt::new(current_rfc3339().unwrap()).unwrap();
    let read = |control| {
        Pipeline::process_one(
            &source,
            observed_at.clone(),
            Some(&options),
            Some(descriptor.resume(&[token.position])),
            rules,
            process,
            control,
        )
    };
    let advanced = read(None).unwrap();
    assert_ne!(
        resume_token(&source, advanced.progress, Some(token.position)).as_ref(),
        Some(&token),
        "the read must progress for this case to mean anything"
    );
    let interrupted = read(Some(&expired())).unwrap();
    assert_eq!(interrupted.progress, advanced.progress);
    let scan = SourceScan::from_result(source.clone(), Ok(interrupted), Some(token.position));
    assert_interrupted(&scan, ScanStop::DeadlineExceeded);
    assert!(scan.action_findings.is_empty());
    assert!(
        scan.events.is_empty(),
        "no session finished, so none reports"
    );
    assert_eq!(scan.resume_token(), Some(&token));

    // A bootstrap that was interrupted issues no token at all.
    let bootstrap = SourceScan::from_result(
        source.clone(),
        Pipeline::process_one(
            &source,
            observed_at.clone(),
            Some(&options),
            None,
            rules,
            process,
            Some(&cancelled()),
        ),
        None,
    );
    assert_interrupted(&bootstrap, ScanStop::Cancelled);
    assert!(bootstrap.resume_token().is_none());
}
