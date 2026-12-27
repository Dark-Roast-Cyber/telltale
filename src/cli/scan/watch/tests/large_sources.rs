use super::super::large_sources::{Admission, LargeSources, ReadResult};
use super::*;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::SystemTime;
use telltale_sources::acquisition::LargeSourceBytes;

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
    let stamp = sources.before_read(source);
    let result = ReadResult {
        again: !complete,
        ..ReadResult::default()
    };
    sources.note_read(source, stamp, began, began + took, result);
    began + took
}

fn changed(paths: &[&Path]) -> PendingWatchChanges {
    let mut pending = PendingWatchChanges::default();
    for path in paths {
        pending.absorb(&change(path.to_path_buf()));
    }
    pending
}

fn plan() -> Arc<telltale_detect::v2::RuleV1CompatibilityPlan> {
    let rules = telltale_rules::load_default_rule_set().unwrap();
    let export = rules.compatibility_export();
    Arc::new(telltale_detect::v2::compile_rule_v1(&export).unwrap())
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
    sources.hold(&mut pending.paths, due);
    assert!(!pending.is_empty());
    assert_eq!(sources.admit(source, due), Admission::Read);
}

/// A session that changed is scanned again after four times as long as its last
/// scan took, however long that was, once and without another notification. One
/// never read waits as long, and a path no scan asked about is not held back.
#[test]
fn a_changed_large_source_waits_in_proportion_to_its_last_scan() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (large, new) = (
        session(root.join("large.jsonl")),
        session(root.join("new.jsonl")),
    );
    for took in [SECOND, 500 * SECOND] {
        let mut sources = LargeSources::of_sizes(0, u64::MAX);
        let ended = read(&mut sources, &large, Instant::now(), took, true);
        grow(&large);
        let mut pending = changed(&[&large.path, &new.path]);
        sources.hold(&mut pending.paths, ended);
        assert_eq!(pending.paths, BTreeSet::from([new.path.clone()]));
        assert_queued_at(&mut sources, &large, ended + 4 * took);
        // It stopped growing.
        read(&mut sources, &large, ended + 4 * took, took, true);
        assert_eq!(sources.next_due(), None);
        let ended = ended + 5 * took;
        assert_eq!(sources.admit(&new, ended), Admission::Waits);
        let mut pending = changed(&[&new.path]);
        sources.hold(&mut pending.paths, ended);
        assert!(pending.is_empty());
        assert_queued_at(&mut sources, &new, ended + 4 * took);
    }
}

/// A large source that gets another name after each read is a new one each time.
/// It neither keeps watch busy nor another one, which changed, from being read.
#[test]
fn a_source_renamed_after_each_read_leaves_the_others_their_turn() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let known = session(root.join("known.jsonl"));
    let mut renamed = session(root.join("0.jsonl"));
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let began = Instant::now();
    let mut now = read(&mut sources, &known, began, SECOND, true);
    let (rules, mut order) = (plan(), Vec::new());
    for round in 1..=8 {
        grow(&known);
        // A scan finds both, whatever is due.
        let both = [&known, &renamed];
        assert!(both.map(|s| sources.admit(s, now)) == [Admission::Waits; 2]);
        now = sources.next_due().unwrap();
        let mut due = both.map(Source::clone).to_vec();
        due.retain(|source| sources.admit(source, now) == Admission::Read);
        assert_eq!(due.len(), 2);
        assert_eq!(sources.keep_next(&mut due).len(), 1);
        now = read(&mut sources, &due[0], now, SECOND, true);
        order.push(due[0].path == known.path);
        if due[0].path == renamed.path {
            let name = root.join(format!("{round}.jsonl"));
            std::fs::rename(&renamed.path, &name).unwrap();
            renamed.path = name;
        }
        sources.evaluate_with(&rules, String::new(), LargeSourceBytes::default());
    }
    // The first read of the known one was that of a new one.
    assert_eq!(order, [true, false, true, false, true, false, true, false]);
    assert_eq!(now - began, 41 * SECOND);
}

/// A scan that finds every session reads a large source no sooner,
/// and an unchanged one not at all.
#[test]
fn a_full_scan_reads_a_large_source_only_when_it_is_due() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
    for now in [ended, ended + 9 * SECOND] {
        assert_eq!(sources.admit(&large, now), Admission::Unchanged);
        assert_eq!(sources.next_due(), None);
    }
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    assert_queued_at(&mut sources, &large, ended + 4 * SECOND);
}

/// A source that failed or was read in part is tried again without a change, and
/// waits longer each time, but no longer than others once it changed.
#[test]
fn a_large_source_that_is_not_read_completely_is_tried_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let mut now = Instant::now();
    for factor in [4, 8, 16, 32, 64, 128, 128] {
        let ended = read(&mut sources, &large, now, 40 * SECOND, false);
        // Until then every full scan reports it as one that waits.
        assert_eq!(sources.admit(&large, ended), Admission::Waits);
        now = ended + factor * 40 * SECOND;
        assert_queued_at(&mut sources, &large, now);
    }
    let ended = read(&mut sources, &large, now, 40 * SECOND, false);
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    now = ended + 160 * SECOND;
    assert_queued_at(&mut sources, &large, now);

    set_modified(&large.path, SystemTime::now() - 9 * SECOND);
    let ended = read(&mut sources, &large, now, SECOND, true);
    assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
    // One that fails at once does not fail all the time.
    let ended = read(
        &mut sources,
        &large,
        ended + 4 * SECOND,
        Duration::ZERO,
        false,
    );
    assert_queued_at(&mut sources, &large, ended + 60 * SECOND);
}

/// What is wrong with a session that is still written, such as one damaged or
/// planted line, does not delay what comes after it, however often it failed.
#[test]
fn a_growing_large_source_that_always_fails_waits_no_longer_than_others() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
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
        sources.hold(&mut pending.paths, ended);
        assert!(pending.is_empty());
        now = ended + 4 * SECOND;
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
        let mut sources = LargeSources::of_sizes(0, u64::MAX);
        let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
        assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
        // Creation and change times have a resolution.
        std::thread::sleep(Duration::from_millis(30));
        replace();
        assert_eq!(sources.admit(&large, ended), Admission::Waits, "{case}");
        assert_queued_at(&mut sources, &large, ended + 4 * SECOND);
    }
}

/// A session is mostly read right after it was written. It is not read once more for
/// that: where a change right after could leave the same time, the read waits for as
/// long as the file system counts in one step.
#[test]
fn a_large_source_written_just_before_it_is_read_is_read_once() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let seconds = |time: SystemTime| time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let whole = |time| SystemTime::UNIX_EPOCH + SECOND * seconds(time).as_secs() as u32;
    // The second is of a file system that counts in seconds, the last by another clock.
    let now = SystemTime::now;
    for (time, step) in [
        (now(), Duration::from_millis(50)),
        (whole(now()), 2 * SECOND),
        (now() + 3_600 * SECOND, Duration::ZERO),
    ] {
        set_modified(&large.path, time);
        let mut sources = LargeSources::of_sizes(0, u64::MAX);
        let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
        assert!(step.is_zero() || now() >= time + step, "{time:?}");
        assert_eq!(
            sources.admit(&large, ended),
            Admission::Unchanged,
            "{time:?}"
        );
    }
}

/// A delivery that is given up makes what was held back news. Of the large sources
/// only those with something held back are read again for it, each after its wait.
#[test]
fn a_large_source_with_something_held_back_waits_and_is_read_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let mut ended = Instant::now();
    let [held_back, other] = ["held-back.jsonl", "other.jsonl"].map(|name| {
        let source = session(root.join(name));
        let stamp = sources.before_read(&source);
        let result = ReadResult {
            holds_back: name == "held-back.jsonl",
            ..ReadResult::default()
        };
        sources.note_read(&source, stamp, ended, ended + SECOND, result);
        ended += SECOND;
        source
    });
    assert_eq!(sources.admit(&held_back, ended), Admission::Unchanged);
    sources.read_held_back_again();
    assert_eq!(sources.admit(&other, ended), Admission::Unchanged);
    assert_eq!(sources.admit(&held_back, ended), Admission::Waits);
    assert_queued_at(&mut sources, &held_back, ended + 4 * SECOND);
}

/// A session can be found by another path than the one it has: through a link, and
/// on Windows always. A tool result saved beside it changes it once.
#[test]
fn a_large_source_found_by_another_path_is_read_once_for_a_tool_result() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    let results = root.join("large/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    #[cfg(unix)]
    let found = {
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let found = root.clone();
    let large = session(found.join("large.jsonl"));
    assert_ne!(large.path, large.path.canonicalize().unwrap());
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
    assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
    std::fs::write(results.join("toolu_1.txt"), "synthetic").unwrap();
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    let ended = read(&mut sources, &large, ended + 4 * SECOND, SECOND, true);
    assert_eq!(sources.admit(&large, ended), Admission::Unchanged);
}

/// Rules are read again for each scan. New ones evaluate a source again.
#[test]
fn other_rules_or_suppressions_read_an_unchanged_large_source_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let (rules, others) = (plan(), plan());
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    sources.evaluate_with(&rules, "a".to_owned(), Default::default());
    for (rules, allowlist, admission) in [
        (&rules, "a", Admission::Unchanged),
        (&others, "a", Admission::Waits),
        (&others, "b", Admission::Waits),
        (&others, "b", Admission::Unchanged),
    ] {
        let ended = read(&mut sources, &large, Instant::now(), SECOND, true);
        sources.evaluate_with(rules, allowlist.to_owned(), Default::default());
        assert_eq!(sources.admit(&large, ended), admission);
    }
}

/// Several that grow all the time together take a fifth of the time, each in its
/// turn, and what else changes is scanned between two of them.
#[test]
fn growing_large_sources_take_turns_and_share_one_wait() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let name = |n: usize| session(root.join(format!("{n}.jsonl")));
    let large = (0..4).map(name).collect::<Vec<_>>();
    let small = session(root.join("small.jsonl"));
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let began = Instant::now();
    let (mut now, mut busy, mut reads) = (began, Duration::ZERO, vec![0; 4]);
    for round in 0..40 {
        large.iter().for_each(grow);
        let mut pending = changed(&large.iter().map(|s| s.path.as_path()).collect::<Vec<_>>());
        pending.absorb(&change(small.path.clone()));
        sources.hold(&mut pending.paths, now);
        assert!(pending.paths.contains(&small.path), "{round}");
        let due = large.iter().filter(|s| pending.paths.contains(&s.path));
        let mut due = due.cloned().collect::<Vec<_>>();
        due.retain(|source| sources.admit(source, now) == Admission::Read);
        let others = sources.keep_next(&mut due);
        assert!(due.len() <= 1);
        let Some(source) = due.pop() else {
            assert!(others.is_empty());
            now = sources.next_due().unwrap().max(now);
            continue;
        };
        let at = large.iter().position(|s| s.path == source.path).unwrap();
        let took = (at as u32 + 1) * SECOND;
        now = read(&mut sources, &source, now, took, true);
        busy += took;
        reads[at] += 1;
    }
    assert!(reads.iter().all(|reads| *reads >= 4), "{reads:?}");
    // Between the first reads of all, those read already are read again.
    assert!(
        reads.iter().max().unwrap() - reads.iter().min().unwrap() <= 3,
        "{reads:?}"
    );
    let share = busy.as_secs_f64() / (now - began).as_secs_f64();
    assert!(share < 0.22, "{share}");
}

/// A file that is no longer large takes no time, so nothing holds it back.
#[test]
fn a_source_that_became_small_does_not_wait() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::of_sizes(4, u64::MAX);
    let ended = read(&mut sources, &large, Instant::now(), 500 * SECOND, true);
    grow(&large);
    assert_eq!(sources.admit(&large, ended), Admission::Waits);
    std::fs::write(&large.path, "new").unwrap();
    let mut pending = changed(&[&large.path]);
    sources.hold(&mut pending.paths, ended);
    assert_eq!(pending.paths, BTreeSet::from([large.path.clone()]));
    assert_eq!(sources.next_due(), None);
}

/// What is written past the most that is read of a file changes nothing that a
/// read could give. That the file passed that size is new, once, and so is a file
/// written anew.
#[test]
fn a_change_past_the_limit_is_not_read_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let mut sources = LargeSources::of_sizes(0, 10);
    let mut now = read(&mut sources, &large, Instant::now(), SECOND, true);
    grow(&large);
    assert_eq!(sources.admit(&large, now), Admission::Waits);
    now = read(&mut sources, &large, now + 4 * SECOND, SECOND, true);
    for _ in 0..3 {
        grow(&large);
        let mut pending = changed(&[&large.path]);
        sources.hold(&mut pending.paths, now + 9 * SECOND);
        assert!(pending.is_empty());
        assert_eq!(sources.next_due(), None);
    }
    std::fs::write(&large.path, "something else that is as long\n").unwrap();
    assert_eq!(sources.admit(&large, now), Admission::Waits);
    assert_queued_at(&mut sources, &large, now + 4 * SECOND);
}

/// Where metadata is polled, a session that is written all the time ends every wait
/// before what is due is looked at. A large session that is due is read all the same,
/// in the scan for that change, and no more often than its wait allows. So is a store
/// that published a commit after its scan.
#[test]
fn what_is_due_is_scanned_although_something_else_changes_all_the_time() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let large = session(root.join("large.jsonl"));
    let busy = root.join("busy.jsonl");
    let store = root.join("opencode.db");
    std::fs::write(root.join("opencode.db-shm"), [1; SQLITE_COMMIT_SAMPLE_LEN]).unwrap();
    let start = Instant::now();
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let began = read(&mut sources, &large, start, SECOND, true);
    let recheck = SqliteCommitRecheck {
        sample: [0; SQLITE_COMMIT_SAMPLE_LEN],
        scanned: began,
        next: 0,
    };
    let mut rechecks = BTreeMap::from([(store.clone(), recheck)]);
    grow(&large);
    let mut grew = true;
    let (mut large_read, mut store_read) = (Vec::new(), Vec::new());
    for second in 0..20 {
        let now = began + second * SECOND;
        let mut pending = changed(&[&busy]);
        if std::mem::take(&mut grew) {
            pending.absorb(&change(large.path.clone()));
        }
        let known = &mut KnownSources::default();
        settle_changes(&mut pending, &mut rechecks, &mut sources, known, now);
        assert!(pending.paths.contains(&busy));
        if pending.paths.contains(&store) {
            store_read.push(second);
        }
        if pending.paths.contains(&large.path) {
            assert_eq!(sources.admit(&large, now), Admission::Read);
            large_read.push(second);
            read(&mut sources, &large, now, SECOND, true);
            grow(&large);
            grew = true;
        }
    }
    // Each read takes a second, and four times that is waited after it.
    assert_eq!(large_read, [4, 9, 14, 19]);
    assert_eq!(store_read, [1]);
}

/// Two clients can find one file, and each reads it as its own: what one of them
/// read says nothing of the other, which waits for its turn.
#[test]
fn a_large_file_of_two_clients_is_read_for_each_of_them() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let one = session(root.join("large.jsonl"));
    let other = Source {
        client: ClientId::Qwen,
        source_id: "qwen.projects".to_owned(),
        ..one.clone()
    };
    let mut sources = LargeSources::of_sizes(0, u64::MAX);
    let mut now = Instant::now();
    for source in [&one, &other] {
        assert_eq!(sources.admit(source, now), Admission::Read);
    }
    let mut both = vec![one.clone(), other.clone()];
    assert_eq!(sources.keep_next(&mut both), std::slice::from_ref(&other));
    now = read(&mut sources, &one, now, SECOND, true);
    assert!(sources.last_result(&other).is_none());
    assert_eq!(sources.admit(&one, now), Admission::Unchanged);
    assert_eq!(sources.admit(&other, now), Admission::Waits);
    now += 4 * SECOND;
    assert_queued_at(&mut sources, &other, now);
    now = read(&mut sources, &other, now, SECOND, true);
    for source in [&one, &other] {
        assert_eq!(sources.admit(source, now), Admission::Unchanged);
    }
    assert_eq!(sources.next_due(), None);
    // A change is one for both, and they take turns.
    grow(&one);
    let mut pending = changed(&[&one.path]);
    now += 4 * SECOND;
    sources.hold(&mut pending.paths, now);
    assert!(!pending.is_empty());
    let mut both = vec![other.clone(), one.clone()];
    assert_eq!(sources.keep_next(&mut both), std::slice::from_ref(&other));
}
