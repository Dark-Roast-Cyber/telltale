use super::super::large_sources::LargeSources;
use super::*;

fn session(path: PathBuf, bytes: u64) -> Source {
    std::fs::File::create(&path)
        .unwrap()
        .set_len(bytes)
        .unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".to_owned(),
        path,
    }
}

fn changed(paths: &[&Source]) -> PendingWatchChanges {
    let mut pending = PendingWatchChanges::default();
    for source in paths {
        pending.absorb(&change(source.path.clone()));
    }
    pending
}

/// A session that is written all the time is scanned again after as long as its
/// last scan took, without another notification, and others are not held back.
#[test]
fn a_large_source_waits_and_is_scanned_without_another_change() {
    const LARGE: u64 = 128 * 1024 * 1024 + 1;
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"), LARGE);
    let small = session(root.join("small.jsonl"), LARGE - 1);
    let start = Instant::now();
    let seconds = Duration::from_secs;
    for (took, wait) in [(20, 20), (600, 60)] {
        let mut sources = LargeSources::default();
        sources.scanned(&[&large, &small], seconds(took), start);
        let mut pending = changed(&[&large, &small]);
        sources.hold(&mut pending, start + seconds(1));
        assert_eq!(pending.paths, BTreeSet::from([small.path.clone()]));
        assert_eq!(sources.next_due(), Some(start + seconds(wait)));

        let mut pending = PendingWatchChanges::default();
        sources.take_due(
            &mut pending,
            start + seconds(wait) - Duration::from_millis(1),
        );
        assert!(pending.is_empty());
        sources.take_due(&mut pending, start + seconds(wait));
        assert_eq!(pending.paths, BTreeSet::from([large.path.clone()]));
        assert_eq!(sources.next_due(), None);
        // It is due, so nothing holds it any more.
        sources.hold(&mut pending, start + seconds(wait));
        assert!(!pending.is_empty());
    }
}

#[test]
fn a_full_scan_reads_a_waiting_source() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"), 128 * 1024 * 1024 + 1);
    let start = Instant::now();
    let mut sources = LargeSources::default();
    sources.scanned(&[&large], Duration::from_secs(9), start);
    sources.hold(&mut changed(&[&large]), start);
    assert!(sources.next_due().is_some());
    let mut pending = changed(&[&large]);
    pending.require_full_scan();
    sources.hold(&mut pending, start);
    assert!(!pending.is_empty() && sources.next_due().is_none());
}
