use super::super::large_sources::{Admission, LargeSources, Stamp};
use super::*;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::SystemTime;

const SECOND: Duration = Duration::from_secs(1);

/// A session file whose last change is long ago.
fn session(path: PathBuf) -> Source {
    std::fs::write(&path, "written\n").unwrap();
    set_modified(&path, SystemTime::now() - Duration::from_secs(3_600));
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".to_owned(),
        path,
    }
}

fn set_modified(path: &Path, time: SystemTime) {
    let file = File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

fn grow(source: &Source) {
    let mut file = File::options().append(true).open(&source.path).unwrap();
    file.write_all(b"more\n").unwrap();
}

/// Notes a read that began at `began` and took `took`.
fn read(
    sources: &mut LargeSources,
    source: &Source,
    began: Instant,
    took: Duration,
    complete: bool,
) -> Instant {
    let stamp = Stamp::before_read(source);
    sources.note_read(source, stamp, began, began + took, complete);
    began + took
}

fn changed(paths: &[&Path]) -> PendingWatchChanges {
    let mut pending = PendingWatchChanges::default();
    for path in paths {
        pending.absorb(&change(path.to_path_buf()));
    }
    pending
}

/// What is queued when the wait of a source ends at `due`, without any change
/// after it.
#[track_caller]
fn assert_queued_at(sources: &mut LargeSources, source: &Source, due: Instant) {
    assert_eq!(sources.next_due(), Some(due));
    let mut pending = PendingWatchChanges::default();
    sources.take_due(&mut pending, due - Duration::from_millis(1));
    assert!(pending.is_empty());
    sources.take_due(&mut pending, due);
    assert_eq!(pending.paths, BTreeSet::from([source.path.clone()]));
    assert_eq!(sources.next_due(), None);
    sources.hold(&mut pending, due);
    assert!(!pending.is_empty());
    assert_eq!(sources.admit(source, due), Admission::Read);
}

/// A session that changed is scanned again after three times as long as its last
/// scan took, however long that was, once and without another notification.
/// Others, and one never read, are not held back.
#[test]
fn a_changed_large_source_waits_in_proportion_to_its_last_scan() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (large, new) = (
        session(root.join("large.jsonl")),
        session(root.join("new.jsonl")),
    );
    for took in [SECOND, 500 * SECOND] {
        let mut sources = LargeSources::default();
        let ended = read(&mut sources, &large, Instant::now(), took, true);
        grow(&large);
        let mut pending = changed(&[&large.path, &new.path]);
        sources.hold(&mut pending, ended);
        assert_eq!(pending.paths, BTreeSet::from([new.path.clone()]));
        assert_eq!(sources.admit(&new, ended), Admission::Read);
        assert_queued_at(&mut sources, &large, ended + 3 * took);
        // It stopped growing.
        read(&mut sources, &large, ended + 3 * took, took, true);
        assert_eq!(sources.next_due(), None);
    }
}

/// A full scan, which every new session makes, reads a large source no sooner,
/// and an unchanged one not at all.
#[test]
fn a_full_scan_reads_a_large_source_only_when_it_is_due() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::default();
    let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
    for now in [ended, ended + 9 * SECOND] {
        assert_eq!(sources.admit(&large, now), Admission::Unchanged);
        assert_eq!(sources.next_due(), None);
    }
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    assert_queued_at(&mut sources, &large, ended + 3 * SECOND);
}

/// A source that failed or was read in part is tried again without a change, and
/// waits longer each time, but no longer than others once it changed.
#[test]
fn a_large_source_that_is_not_read_completely_is_tried_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::default();
    let mut now = Instant::now();
    for factor in [3, 6, 12, 24, 48, 96, 96] {
        let ended = read(&mut sources, &large, now, 40 * SECOND, false);
        // Until then every full scan reports it as one that waits.
        assert_eq!(sources.admit(&large, ended), Admission::Waits);
        now = ended + factor * 40 * SECOND;
        assert_queued_at(&mut sources, &large, now);
    }
    let ended = read(&mut sources, &large, now, 40 * SECOND, false);
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    assert_queued_at(&mut sources, &large, ended + 120 * SECOND);

    set_modified(&large.path, SystemTime::now() - 9 * SECOND);
    let ended = read(&mut sources, &large, now, SECOND, true);
    assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
    // One that fails at once does not fail all the time.
    let ended = read(&mut sources, &large, now, Duration::ZERO, false);
    assert_queued_at(&mut sources, &large, ended + 60 * SECOND);
}

/// What is wrong with a session that is still written, such as one damaged or
/// planted line, does not delay what comes after it, however often it failed.
#[test]
fn a_growing_large_source_that_always_fails_waits_no_longer_than_others() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::default();
    let mut now = Instant::now();
    for round in 0..10 {
        // Whether its last change is long ago when the read begins or not.
        if round % 2 == 0 {
            let age = Duration::from_secs(3_600 - round);
            set_modified(&large.path, SystemTime::now() - age);
        }
        let ended = read(&mut sources, &large, now, SECOND, false);
        grow(&large);
        let mut pending = changed(&[&large.path]);
        sources.hold(&mut pending, ended);
        assert!(pending.is_empty());
        now = ended + 3 * SECOND;
        assert_queued_at(&mut sources, &large, now);
    }
}

#[test]
fn a_replaced_large_source_has_changed_whatever_its_size_and_time() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let modified = || std::fs::metadata(&large.path).unwrap().modified().unwrap();
    let before = modified();
    let replace: [&dyn Fn(); 3] = [
        &|| {
            let copy = session(root.join("copy"));
            set_modified(&copy.path, before);
            std::fs::rename(copy.path, &large.path).unwrap();
        },
        &|| {
            let mut file = File::options().write(true).open(&large.path).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(b"another").unwrap();
        },
        &|| {
            let file = File::options().write(true).open(&large.path).unwrap();
            file.set_len(3).unwrap();
        },
    ];
    for (case, replace) in replace.iter().enumerate() {
        set_modified(&large.path, before);
        let mut sources = LargeSources::default();
        let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
        assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
        // Creation and change times have a resolution.
        std::thread::sleep(Duration::from_millis(30));
        replace();
        assert_eq!(sources.admit(&large, ended), Admission::Waits, "{case}");
        assert_queued_at(&mut sources, &large, ended + 3 * SECOND);
    }
    // A change right after this one could leave the same time.
    set_modified(&large.path, SystemTime::now());
    let mut sources = LargeSources::default();
    let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
}

/// Rules are read again for each scan. New ones evaluate a source again.
#[test]
fn other_rules_or_suppressions_read_an_unchanged_large_source_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let plan = || {
        let rules = telltale_rules::load_default_rule_set().unwrap();
        let export = rules.compatibility_export();
        Arc::new(telltale_detect::v2::compile_rule_v1(&export).unwrap())
    };
    let (rules, others) = (plan(), plan());
    let mut sources = LargeSources::default();
    sources.evaluate_with(&rules, "a".to_owned());
    for (rules, allowlist, admission) in [
        (&rules, "a", Admission::Unchanged),
        (&others, "a", Admission::Waits),
        (&others, "b", Admission::Waits),
        (&others, "b", Admission::Unchanged),
    ] {
        let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
        sources.evaluate_with(rules, allowlist.to_owned());
        assert_eq!(sources.admit(&large, ended), admission);
    }
}
