//! JSONL session files that a harness keeps open.

use super::*;
use crate::cli::scan::tests::test_discovery_accounting;
use std::fs::File;
use std::io::Write;

/// Session files with one line each, the later in `names` modified later.
fn sessions(directory: &Path, names: &[String]) -> SourceIndex {
    let mut index = SourceIndex::new();
    for (age, name) in names.iter().enumerate() {
        let path = directory.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{}\n").unwrap();
        let time = std::time::UNIX_EPOCH + Duration::from_secs(1_000 + age as u64);
        writer(&path).set_modified(time).unwrap();
        index.extend(session(&path, SourceKind::Jsonl));
    }
    index
}

fn session(path: &Path, kind: SourceKind) -> SourceIndex {
    let source = Source {
        path: path.to_path_buf(),
        client: ClientId::Codex,
        source_id: "codex.sessions".into(),
        kind,
    };
    BTreeMap::from([(path.canonicalize().unwrap(), vec![source])])
}

fn writer(path: &Path) -> File {
    fs::OpenOptions::new().append(true).open(path).unwrap()
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    (temp, root)
}

fn names(count: usize) -> Vec<String> {
    let name = |number: usize| format!("{:02}/s-{number:05}.jsonl", number % 7);
    (0..count).map(name).collect()
}

/// The passes after which every session had its turn.
fn full_turn(count: usize) -> u32 {
    count.div_ceil(SESSION_BATCH) as u32
}

#[test]
fn every_line_written_to_a_session_kept_open_is_told_once() {
    let (_temp, root) = root();
    let index = sessions(&root, &names(3));
    let path = index.keys().next().unwrap().clone();
    let mut open = writer(&path);
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    for pass in 1..4 {
        writeln!(open, "{{}}").unwrap();
        assert!(watch.poll(|| now + INTERVAL * (pass * 2 - 2)).is_empty());
        assert_eq!(
            watch.poll(|| now + INTERVAL * (pass * 2 - 1)),
            [path.as_path()]
        );
        assert!(watch.poll(|| now + INTERVAL * (pass * 2)).is_empty());
    }
    drop(open);
    // Windows can set the time of the last write only now, which is one more change.
    if cfg!(not(windows)) {
        assert!(watch.poll(|| now + INTERVAL * 7).is_empty());
    }
}

#[test]
fn a_write_during_a_scan_stays_a_change_and_one_before_it_does_not() {
    let (_temp, root) = root();
    let index = sessions(&root, &names(2));
    let sources = index.values().flatten().cloned().collect::<Vec<_>>();
    let paths = index.keys().cloned().collect::<Vec<_>>();
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    let others_unchanged = BTreeMap::from([(paths[1].clone(), None)]);
    let scans = [
        ScanTargets::Full,
        ScanTargets::Changed {
            unchanged: others_unchanged,
        },
        ScanTargets::Targeted {
            sources: vec![sources[0].clone()],
            discovery: test_discovery_accounting(),
        },
    ];
    for (scan, pass) in scans.iter().zip(0..) {
        writeln!(writer(&paths[0]), "{{}}").unwrap();
        watch.before_scan(scan);
        assert!(watch.poll(|| now + INTERVAL * (pass * 2 + 1)).is_empty());
        watch.before_scan(scan);
        writeln!(writer(&paths[0]), "{{}}").unwrap();
        assert_eq!(
            watch.poll(|| now + INTERVAL * (pass * 2 + 2)),
            [paths[0].as_path()]
        );
    }
    // A scan that leaves a session out does not hide its change.
    for (scan, pass) in scans[1..].iter().zip(0..) {
        writeln!(writer(&paths[1]), "{{}}").unwrap();
        watch.before_scan(scan);
        assert_eq!(
            watch.poll(|| now + INTERVAL * (pass + 7)),
            [paths[1].as_path()]
        );
    }
}

#[test]
fn sessions_in_use_are_seen_in_every_pass_and_old_ones_in_turn() {
    let (_temp, root) = root();
    let count = SESSION_BATCH * 2 + RECENT_SESSIONS;
    let names = names(count);
    let index = sessions(&root, &names);
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    let mut pass = 0;
    let mut poll = |watch: &mut SourceMetadataWatch| {
        pass += 1;
        watch.poll(|| now + INTERVAL * pass)
    };
    // The newest at the start, in whatever order the paths are.
    let newest = root.join(names.last().unwrap());
    for _ in 0..full_turn(count) + 1 {
        writeln!(writer(&newest), "{{}}").unwrap();
        assert_eq!(poll(&mut watch), [newest.as_path()]);
    }
    // The oldest is taken up again: found in its turn, then in every pass.
    let oldest = root.join(&names[0]);
    writeln!(writer(&oldest), "{{}}").unwrap();
    let turn = (0..full_turn(count))
        .flat_map(|_| poll(&mut watch))
        .collect::<Vec<_>>();
    assert_eq!(turn, [oldest.as_path()]);
    for _ in 0..full_turn(count) + 1 {
        writeln!(writer(&oldest), "{{}}").unwrap();
        assert_eq!(poll(&mut watch), [oldest.as_path()]);
    }
    assert!(watch.recent.contains(&newest));
}

#[test]
fn work_per_pass_is_bounded_and_only_growing_session_kinds_are_sampled() {
    let (_temp, root) = root();
    let count = RECENT_SESSIONS + SESSION_BATCH + 10;
    let mut index = sessions(&root, &names(count));
    for (name, kind) in [
        ("whole.json", SourceKind::Json),
        ("archived.jsonl", SourceKind::ArchivedJsonl),
    ] {
        fs::write(root.join(name), "{}\n").unwrap();
        index.extend(session(&root.join(name), kind));
    }
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    assert_eq!(watch.sessions.samples.len(), count);
    assert!(watch.stores.samples.is_empty());
    for path in index.keys() {
        writeln!(writer(path), "{{}}").unwrap();
    }
    let first = watch.poll(|| now + INTERVAL).len();
    assert!((SESSION_BATCH..=SESSION_BATCH + RECENT_SESSIONS).contains(&first));
    let rest = (2..4).map(|pass| watch.poll(|| now + INTERVAL * pass).len());
    assert_eq!(first + rest.sum::<usize>(), count);
    assert_eq!(watch.recent.len(), RECENT_SESSIONS);
}

/// A pass over a slow file system can take longer than the interval. The next one
/// waits for as long as after a fast one, so that watch does its other work.
#[test]
fn a_slow_pass_leaves_the_whole_interval_to_other_work() {
    let (_temp, root) = root();
    let index = sessions(&root, &names(1));
    let path = index.keys().next().unwrap().clone();
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    let looks = std::cell::Cell::new(0);
    // It begins after one interval and ends after four.
    let slow = || {
        looks.set(looks.get() + 1);
        now + INTERVAL * if looks.get() == 1 { 1 } else { 4 }
    };
    assert!(watch.poll(slow).is_empty());
    writeln!(writer(&path), "{{}}").unwrap();
    let just_before = now + INTERVAL * 5 - Duration::from_millis(1);
    assert!(watch.poll(|| just_before).is_empty());
    assert_eq!(watch.poll(|| now + INTERVAL * 5), [path.as_path()]);
}

#[test]
fn a_new_session_is_told_unless_a_scan_sampled_it_first() {
    let (_temp, root) = root();
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&SourceIndex::new(), now);
    let index = sessions(&root, &names(1));
    let path = index.keys().next().unwrap().clone();
    // Found only by the scan itself: its sample would come after that scan.
    watch.reconcile(&index);
    assert_eq!(watch.poll(|| now + INTERVAL), [path.as_path()]);
    // Found before the scan, which samples it.
    let two = sessions(&root, &names(2));
    watch.reconcile(&two);
    watch.before_scan(&ScanTargets::Changed {
        unchanged: BTreeMap::from([(path, None)]),
    });
    watch.reconcile(&two);
    assert!(watch.poll(|| now + INTERVAL * 2).is_empty());
    // One that is gone is forgotten.
    watch.reconcile(&SourceIndex::new());
    assert!(watch.recent.is_empty());
    assert!(watch.poll(|| now + INTERVAL * 3).is_empty());
}

#[test]
fn a_session_replaced_or_removed_is_told_once() {
    let (_temp, root) = root();
    let index = sessions(&root, &names(1));
    let path = index.keys().next().unwrap().clone();
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    // Another file of the same size and time.
    let copy = root.join("copy");
    fs::write(&copy, "{}\n").unwrap();
    let time = fs::metadata(&path).unwrap().modified().unwrap();
    writer(&copy).set_modified(time).unwrap();
    fs::rename(&copy, &path).unwrap();
    assert_eq!(watch.poll(|| now + INTERVAL), [path.as_path()]);
    fs::remove_file(&path).unwrap();
    assert_eq!(watch.poll(|| now + INTERVAL * 2), [path.as_path()]);
    assert!(watch.poll(|| now + INTERVAL * 3).is_empty());
}

/// Discovery finds sessions through a link. What it led to is sampled, but no
/// link that comes later is followed, in any part of the path.
#[test]
fn a_linked_home_is_sampled_where_it_led_and_later_links_are_refused() {
    let (_temp, root) = root();
    let real = root.join("real");
    sessions(&real, &["day/s.jsonl".into()]);
    let link = root.join("link");
    link_directory(&real, &link);
    let index = session(&link.join("day/s.jsonl"), SourceKind::Jsonl);
    let path = real.join("day/s.jsonl");
    let now = Instant::now();
    let mut watch = SourceMetadataWatch::new(&index, now);
    let mut open = writer(&path);
    writeln!(open, "{{}}").unwrap();
    assert_eq!(watch.poll(|| now + INTERVAL), [path.as_path()]);
    // A scan of the source as discovery named it takes the same sample.
    writeln!(open, "{{}}").unwrap();
    watch.before_scan(&ScanTargets::Targeted {
        sources: index[&path].clone(),
        discovery: test_discovery_accounting(),
    });
    assert!(watch.poll(|| now + INTERVAL * 2).is_empty());

    // Windows renames no directory in which a file is open.
    drop(open);
    let aside = root.join("aside");
    fs::rename(real.join("day"), &aside).unwrap();
    link_directory(&aside, &real.join("day"));
    assert_eq!(watch.poll(|| now + INTERVAL * 3), [path.as_path()]);
    assert_eq!(
        watch.sessions.samples[&path],
        Some((Stamp::Unsafe, None)),
        "a linked directory must not be sampled through"
    );
    writeln!(writer(&aside.join("s.jsonl")), "{{}}").unwrap();
    assert!(watch.poll(|| now + INTERVAL * 4).is_empty());
}

/// One pass checks a directory once for the files in it that follow each other.
/// A file elsewhere, or one below a link beside them, has its own check.
#[test]
fn a_checked_directory_vouches_for_no_other() {
    let (_temp, root) = root();
    let index = sessions(&root, &["real/a.jsonl".into(), "real/deep/b.jsonl".into()]);
    let paths = index.keys().collect::<Vec<_>>();
    link_directory(&root.join("real/deep"), &root.join("real/link"));
    let mut stamper = Stamper::default();
    assert!(matches!(stamper.stamp(paths[0]), Stamp::File { .. }));
    let linked = root.join("real/link/b.jsonl");
    assert_eq!(stamper.stamp(&linked), Stamp::Unsafe);
    assert_eq!(stamper.stamp(&linked), Stamp::Unsafe);
    assert_eq!(stamper.stamp(&root.join("real/link")), Stamp::Unsafe);
    assert!(matches!(stamper.stamp(paths[1]), Stamp::File { .. }));
    // What a path shares with the last one is not checked again, but all else is.
    link_directory(&root.join("real/deep"), &root.join("real/deep-link"));
    let linked = root.join("real/deep-link/b.jsonl");
    assert_eq!(stamper.stamp(&linked), Stamp::Unsafe);
}
