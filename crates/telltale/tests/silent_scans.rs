//! Every public scan path writes nothing to stderr, on success, on source and
//! batch failure, and when scan control stops it. The paths run in a child
//! process of this test binary so that output written straight to the stderr
//! descriptor, which the test harness cannot capture, is observed too.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;
use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, PipelineError, ResumeToken, ScanControl,
    ScanStop, Source, SourceKind,
};

/// Set only in the child this test spawns.
const CHILD: &str = "TELLTALE_SILENT_SCANS_CHILD";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/session_stores")
}

fn claude(path: PathBuf) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

/// Exercise each public scan entry point on success and failure. Run in the
/// child only; the parent asserts on what it wrote.
#[test]
fn child_runs_every_public_scan_path() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let pipeline = Pipeline::builder().build().expect("pipeline");
    let options = DetailedEvaluationOptions::default();
    let root = fixtures();
    let scratch = tempfile::tempdir().expect("scratch");
    let missing_root = scratch.path().join("no-such-root");
    let malformed = scratch.path().join("malformed.jsonl");
    std::fs::write(&malformed, "{not json\n\u{0}\n").expect("malformed source");
    let sources = vec![
        claude(scratch.path().join("missing.jsonl")),
        claude(malformed),
        Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "opencode.sqlite".into(),
            path: scratch.path().join("missing.db"),
        },
    ];
    let stop = ScanControl::new().with_cancellation(Arc::new(AtomicBool::new(true)));
    let expired = ScanControl::new().with_deadline(Instant::now());
    let unset = ScanControl::new();
    let mut invalid = options.clone();
    invalid.context.before = usize::MAX;

    // Successful batches over every fixture store, then source failures.
    let discovered = telltale_core::discover_sources(&root).expect("fixture discovery");
    assert!(!discovered.is_empty());
    for batch in [&discovered, &sources] {
        pipeline.scan_sources(batch).expect("scan_sources");
        pipeline
            .scan_sources_with_occurrences(batch)
            .expect("scan_sources_with_occurrences");
        pipeline
            .scan_sources_detailed(batch, &options)
            .expect("scan_sources_detailed");
        for control in [&unset, &stop, &expired] {
            pipeline
                .scan_sources_controlled(batch, &options, control)
                .expect("scan_sources_controlled");
        }
        for source in batch {
            for control in [&unset, &stop, &expired] {
                pipeline
                    .scan_source_resuming_controlled(source, None, &options, control)
                    .expect("scan_source_resuming_controlled");
            }
            pipeline
                .scan_source_detailed_resuming(source, None, &options)
                .expect("scan_source_detailed_resuming");
        }
    }
    pipeline.scan_root(&root).expect("scan_root");
    pipeline
        .scan_root_with_occurrences(&root)
        .expect("scan_root_with_occurrences");
    pipeline
        .scan_root_detailed(&root, &options)
        .expect("scan_root_detailed");
    let stopped = pipeline
        .scan_root_controlled(&root, &options, &stop)
        .expect("scan_root_controlled");
    assert_eq!(stopped.stopped, Some(ScanStop::Cancelled));

    // Batch failures: discovery, options and resume tokens.
    assert!(matches!(
        pipeline.scan_root(&missing_root),
        Err(PipelineError::Discovery(_))
    ));
    assert!(pipeline.scan_root_with_occurrences(&missing_root).is_err());
    assert!(
        pipeline
            .scan_root_detailed(&missing_root, &options)
            .is_err()
    );
    assert!(
        pipeline
            .scan_root_controlled(&missing_root, &options, &unset)
            .is_err()
    );
    assert!(matches!(
        pipeline.scan_sources_detailed(&sources, &invalid),
        Err(PipelineError::InvalidOptions)
    ));
    assert!(
        pipeline
            .scan_sources_controlled(&sources, &invalid, &stop)
            .is_err()
    );
    // Well formed, but bound to no source here.
    let token = ResumeToken::parse(&format!("resume:v1:opencode.sqlite:1:{}", "0".repeat(64)))
        .expect("token text");
    assert!(matches!(
        pipeline.scan_source_detailed_resuming(&sources[2], Some(&token), &options),
        Err(PipelineError::InvalidResumeToken)
    ));
    assert!(matches!(
        pipeline.scan_source_resuming_controlled(&sources[2], Some(&token), &options, &stop),
        Err(PipelineError::InvalidResumeToken)
    ));
}

#[test]
fn every_public_scan_path_is_silent_on_stderr() {
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "child_runs_every_public_scan_path",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .expect("spawn child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child must have run the scan paths: {stdout}"
    );
    assert!(
        output.stderr.is_empty(),
        "scan paths wrote to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
