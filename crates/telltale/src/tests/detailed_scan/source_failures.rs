//! What a host can tell about a source that failed: why, and when to try again.
use super::*;

fn failure(source: &Source, control: &ScanControl) -> SourceScanFailure {
    failure_with(&Pipeline::builder().build().unwrap(), source, control)
}

fn failure_with(pipeline: &Pipeline, source: &Source, control: &ScanControl) -> SourceScanFailure {
    let options = DetailedEvaluationOptions::default();
    let sources = std::slice::from_ref(source);
    let batch = pipeline.scan_sources_controlled(sources, &options, control);
    *batch.unwrap().scans[0].failure().unwrap()
}

fn told(source: &Source) -> (Option<UnreadableSource>, SourceRetry) {
    let failure = failure(source, &ScanControl::new());
    (failure.unreadable(), failure.retry())
}

#[test]
fn a_failure_says_why_and_when_to_try_again() {
    let root = tempfile::tempdir().unwrap();
    let mut source = write_source(root.path(), "a.jsonl", "s", &[]);
    source.path = root.path().join("missing.jsonl");
    let missing = (Some(UnreadableSource::Missing), SourceRetry::AfterChange);
    assert_eq!(told(&source), missing);
    // The stage and code are those of before.
    let failed = failure(&source, &ScanControl::new());
    assert_eq!(failed.stage(), SourceFailureStage::SourceScope);
    assert_eq!(failed.processing_code(), Some("canonical_invalid_source"));

    source.path = root.path().to_owned();
    let directory = (Some(UnreadableSource::NotRegular), SourceRetry::AfterChange);
    assert_eq!(told(&source), directory);

    source.path = root.path().join("damaged.jsonl");
    std::fs::write(&source.path, "no json\n").unwrap();
    assert_eq!(told(&source), (None, SourceRetry::AfterChange));

    source.source_id = "unknown".into();
    assert_eq!(told(&source), (None, SourceRetry::NotAsAsked));
    let regressed = SourceRetry::of(Some(AcquisitionError::ResumeRegressed), None);
    assert_eq!(regressed, SourceRetry::NotAsAsked);
}

/// An I/O error of another kind may pass, whether it came up while the path was
/// resolved or while the file was read.
#[cfg(unix)]
#[test]
fn another_io_error_gives_the_same_advice_wherever_it_comes_up() {
    let root = tempfile::tempdir().unwrap();
    let mut source = write_source(root.path(), "a.jsonl", "s", &[]);
    // A link that leads to itself cannot be resolved, but it is there.
    source.path = root.path().join("loop.jsonl");
    std::os::unix::fs::symlink(&source.path, &source.path).unwrap();
    let other = Some(UnreadableSource::Other);
    assert_eq!(told(&source), (other, SourceRetry::Soon));
    let read = Some(AcquisitionError::SourceRead);
    assert_eq!(SourceRetry::of(read, other), SourceRetry::Soon);
    assert_eq!(SourceRetry::of(read, None), SourceRetry::Soon);
}

#[cfg(unix)]
#[test]
fn a_file_that_may_not_be_read_is_told_from_a_lock() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let row = call("a", "2026-09-17T00:00:00Z", "ls");
    let store = root.path().join("sessions.db");
    std::fs::write(&store, "").unwrap();
    let sources = [
        write_source(root.path(), "a.jsonl", "s", &[row]),
        Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "opencode.sqlite".into(),
            path: store,
        },
    ];
    // Without the feature a store is not read at all.
    let readable = if cfg!(feature = "opencode-sqlite") {
        2
    } else {
        1
    };
    for source in &sources[..readable] {
        std::fs::set_permissions(&source.path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged user reads it all the same.
        if std::fs::File::open(&source.path).is_ok() {
            return;
        }
        let denied = Some(UnreadableSource::PermissionDenied);
        assert_eq!(
            told(source),
            (denied, SourceRetry::AfterChange),
            "{source:?}"
        );
        let failed = failure(source, &ScanControl::new());
        assert_eq!(
            failed.acquisition_error(),
            Some(AcquisitionError::SourceRead)
        );
    }
}

/// A lock is waited for only as long as the caller gives.
#[cfg(feature = "opencode-sqlite")]
#[test]
fn a_locked_store_is_told_and_does_not_outlast_the_deadline() {
    use std::time::{Duration, Instant};
    let pipeline = Pipeline::builder().build().unwrap();
    for (client, source_id) in [
        (ClientId::OpenCode, "opencode.sqlite"),
        (ClientId::OpenClaw, "openclaw.sqlite"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sessions.db");
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch("CREATE TABLE other (id TEXT); BEGIN EXCLUSIVE;")
            .unwrap();
        let source = Source {
            client,
            kind: SourceKind::Sqlite,
            source_id: source_id.into(),
            path,
        };
        // The wait itself is tested where it is calculated. Here it is only to be told
        // from the whole time that is left. Past the deadline there would be no failure.
        // The wait is five seconds here. SQLite counts its sleeps and not the clock, and
        // a busy machine oversleeps, so the deadline is far behind it.
        const DEADLINE: Duration = Duration::from_secs(30);
        let started = Instant::now();
        let control = ScanControl::new().with_deadline(started + DEADLINE);
        let failed = failure_with(&pipeline, &source, &control);
        let took = started.elapsed();
        assert!(took < DEADLINE, "{source_id}: {took:?}");
        assert_eq!(failed.unreadable(), Some(UnreadableSource::Locked));
        assert_eq!(failed.retry(), SourceRetry::Soon);
        assert_eq!(
            failed.acquisition_error(),
            Some(AcquisitionError::SourceRead)
        );
    }
}
