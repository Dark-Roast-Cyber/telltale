use super::super::super::parts::stamp;
use super::super::large_sources::{Admission, LargeSources};
use super::*;

const LARGE: u64 = 128 * 1024 * 1024 + 1;

fn session(path: PathBuf, bytes: u64) -> Source {
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(bytes).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".to_owned(),
        path,
    }
}

fn grow(source: &Source) {
    let file = std::fs::File::options()
        .append(true)
        .open(&source.path)
        .unwrap();
    file.set_len(file.metadata().unwrap().len() + 1).unwrap();
}

/// A session that is written all the time is scanned again after three times as
/// long as its last scan took, however long that was and without another
/// notification, and others are not held back.
#[test]
fn a_growing_large_source_waits_in_proportion_to_its_last_scan() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"), LARGE);
    let small = root.join("small.jsonl");
    let began = Instant::now();
    let seconds = Duration::from_secs;
    for took in [1, 500] {
        let ended = began + seconds(took);
        let ready = ended + seconds(3 * took);
        let mut sources = LargeSources::default();
        assert_eq!(sources.admit(&large, began), Admission::Read);
        sources.note_read(&large, stamp(&large), began, ended);
        grow(&large);

        let mut pending = PendingWatchChanges::default();
        pending.absorb(&change(large.path.clone()));
        pending.absorb(&change(small.clone()));
        sources.hold(&mut pending, ended);
        assert_eq!(pending.paths, BTreeSet::from([small.clone()]));
        assert_eq!(sources.next_due(), Some(ready));

        let mut pending = PendingWatchChanges::default();
        sources.take_due(&mut pending, ready - Duration::from_millis(1));
        assert!(pending.is_empty());
        sources.take_due(&mut pending, ready);
        assert_eq!(pending.paths, BTreeSet::from([large.path.clone()]));
        assert_eq!(sources.next_due(), None);
        sources.hold(&mut pending, ready);
        assert!(!pending.is_empty());
        assert_eq!(sources.admit(&large, ready), Admission::Read);
    }
}

/// A full scan, which every new session makes, reads a large source no sooner,
/// and an unchanged one not at all.
#[test]
fn a_full_scan_reads_a_large_source_only_when_it_is_due() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"), LARGE);
    let began = Instant::now();
    let ended = began + Duration::from_secs(9);
    let ready = began + Duration::from_secs(36);
    let mut sources = LargeSources::default();
    sources.note_read(&large, stamp(&large), began, ended);
    for now in [ended, ready] {
        assert_eq!(sources.admit(&large, now), Admission::Unchanged);
        assert_eq!(sources.next_due(), None);
    }
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    assert_eq!(sources.next_due(), Some(ready));
    assert_eq!(sources.admit(&large, ready), Admission::Read);
    assert_eq!(sources.next_due(), None);
}
