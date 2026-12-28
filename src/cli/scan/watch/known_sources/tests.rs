use super::*;
use telltale_schema::clients::ClientId;

fn source(path: &Path, client: ClientId, kind: SourceKind) -> Source {
    let (source_id, path) = ("synthetic".to_string(), path.to_path_buf());
    Source {
        client,
        kind,
        source_id,
        path,
    }
}

fn taken(paths: &[&Path]) -> Stamps {
    let index = paths.iter().map(|path| {
        let source = source(path, ClientId::OpenCode, SourceKind::Sqlite);
        (path.to_path_buf(), vec![source])
    });
    stamps(&index.collect())
}

fn read(path: &Path, errors: u64, again: bool) -> ReadSource {
    ReadSource {
        path: path.to_path_buf(),
        errors,
        again,
        unreadable: false,
    }
}

#[test]
fn only_a_source_that_is_the_same_file_counts_as_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let path = |name: &str| temp.path().join(name);
    let (store, other, late) = (path("a.db"), path("b.jsonl"), path("late.jsonl"));
    std::fs::write(&store, "synthetic").unwrap();
    std::fs::write(&other, "synthetic").unwrap();
    let before = taken(&[&store, &other]);
    std::fs::write(&late, "synthetic").unwrap();
    let all: &[&Path] = &[&store, &other, &late];
    // What came while watch started is not known.
    let mut known = KnownSources::at_start(&before, taken(all));
    let unread = BTreeMap::from([(store.clone(), None), (other.clone(), None)]);
    assert_eq!(known.unchanged(&taken(all)), unread);

    // A commit is in the log beside the store first.
    std::fs::write(path("a.db-wal"), "commit").unwrap();
    assert!(!known.unchanged(&taken(all)).contains_key(&store));

    // The same content, size and time, but another file.
    let times = std::fs::metadata(&other).unwrap().modified().unwrap();
    std::fs::write(path("copy"), "synthetic").unwrap();
    let copy = std::fs::File::options()
        .write(true)
        .open(path("copy"))
        .unwrap();
    copy.set_modified(times).unwrap();
    drop(copy);
    std::fs::rename(path("copy"), &other).unwrap();
    assert!(!known.unchanged(&taken(all)).contains_key(&other));

    // Read twice, as two identities; and one that is to be read again.
    let reads = vec![
        read(&store, 1, false),
        read(&store, 2, false),
        read(&other, 0, false),
        read(&late, 1, true),
    ];
    known.note(reads, &taken(all), Instant::now());
    let errors = BTreeMap::from([(store.clone(), Some(3)), (other.clone(), Some(0))]);
    assert_eq!(known.unchanged(&taken(all)), errors);

    std::fs::remove_file(&store).unwrap();
    assert!(!known.unchanged(&taken(all)).contains_key(&store));
}

/// A file with another name can be changed where nothing is watched. Its change
/// time tells, except of a store through a memory mapping, so the random test
/// below cannot show this rule: such a file is in doubt whatever it looks like.
#[cfg(unix)]
#[test]
fn a_file_with_another_name_is_always_read() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().canonicalize().unwrap().join("project");
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    let transcript = project.join("s.jsonl");
    for path in [&transcript, &results.join("r.txt")] {
        std::fs::write(path, "synthetic").unwrap();
    }
    let session = source(&transcript, ClientId::Claude, SourceKind::Jsonl);
    let index = SourceIndex::from([(transcript.clone(), vec![session])]);
    let other = temp.path().join("other");
    for linked in [&transcript, &results.join("r.txt")] {
        assert!(stamps(&index)[&transcript].is_some());
        std::fs::hard_link(linked, &other).unwrap();
        assert!(stamps(&index)[&transcript].is_none(), "{linked:?}");
        std::fs::remove_file(&other).unwrap();
    }
}

/// What a scan of everything reads differently than before is never left out.
/// Every file is a session of its own content, as the client of its directory and
/// one that finds the same directory through a link read it.
#[cfg(unix)]
#[test]
fn whatever_changed_since_it_was_read_is_never_left_out() {
    let rounds = std::env::var("TELLTALE_TEST_ROUNDS").map_or(20, |rounds| rounds.parse().unwrap());
    for seed in 0..rounds {
        random_changes(seed);
    }
}

#[cfg(unix)]
fn random_changes(seed: u64) {
    use std::fs;
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut any = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below) as usize
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let (project, outside) = (root.join("project"), root.join("outside"));
    fs::create_dir_all(project.join("s0/tool-results")).unwrap();
    fs::create_dir_all(project.join("s0/subagents")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let names = [
        "s0.jsonl",
        "s1.jsonl",
        "s0/subagents/a.jsonl",
        "s0/tool-results/r0.txt",
        "s0/tool-results/r1.txt",
        "store.db",
        "store.db-wal",
    ];
    let mut second_client = false;
    let find = |second_client: bool| {
        let mut index = SourceIndex::new();
        for name in ["s0.jsonl", "s1.jsonl", "s0/subagents/a.jsonl", "store.db"] {
            let path = project.join(name);
            let kind = match name {
                "store.db" => SourceKind::Sqlite,
                _ => SourceKind::Jsonl,
            };
            if path.exists() {
                let mut sources = vec![source(&path, ClientId::Claude, kind)];
                sources.extend(second_client.then(|| source(&path, ClientId::Pi, kind)));
                index.insert(path, sources);
            }
        }
        index
    };
    // All that reading a source can depend on.
    let content = |index: &SourceIndex, path: &Path| {
        let read = |name: &str| fs::read(project.join(name)).ok();
        let along = match path.extension() {
            Some(extension) if extension == "db" => vec![read("store.db-wal")],
            _ => vec![read(names[3]), read(names[4])],
        };
        (index[path].len(), fs::read(path).unwrap(), along)
    };
    let mut known = KnownSources::default();
    let mut last_read = BTreeMap::new();
    for _ in 0..12 {
        for _ in 0..=any(3) {
            let path = project.join(names[any(names.len() as u64)]);
            let other = outside.join(any(3).to_string());
            let text = format!("{:03}", any(1_000));
            let times = fs::metadata(&path).and_then(|file| file.modified()).ok();
            // Some fail, such as a link over a file that is there.
            _ = match any(9) {
                0 | 1 => fs::write(&path, &text),
                // The same size and time as before.
                2 => fs::write(&path, &text).and_then(|()| {
                    let file = fs::File::options().write(true).open(&path)?;
                    times.map_or(Ok(()), |times| file.set_modified(times))
                }),
                3 => fs::write(&other, &text).and_then(|()| fs::rename(&other, &path)),
                4 => fs::hard_link(&path, &other),
                5 => fs::hard_link(&other, &path),
                6 if other.exists() => fs::write(&other, &text),
                7 => fs::remove_file(&path),
                8 => {
                    second_client = !second_client;
                    Ok(())
                }
                _ => Ok(()),
            };
        }
        let index = find(second_client);
        let found = stamps(&index);
        let unchanged = known.unchanged(&found);
        for path in unchanged.keys() {
            assert_eq!(
                last_read[path],
                content(&index, path),
                "seed {seed} {path:?}"
            );
        }
        let read_now = index
            .iter()
            .filter(|(path, _)| !unchanged.contains_key(*path));
        let read_now = read_now.collect::<Vec<_>>();
        let reads = read_now.iter().flat_map(|(path, sources)| {
            last_read.insert((*path).clone(), content(&index, path));
            sources.iter().map(|_| read(path, 0, false))
        });
        known.note(reads.collect(), &found, Instant::now());
        known.retain(&index);
        // Longer than the clock of the file system takes to go on.
        std::thread::sleep(Duration::from_millis(12));
    }
}

/// A source that could not be read is queued without a change: a minute later, then
/// after twice as long each time, and no more often however often it fails. What it
/// waited is forgotten once it changed or was read. One that failed by what it holds
/// is not queued.
#[test]
fn a_source_that_could_not_be_read_is_tried_again_ever_later() {
    const MINUTE: Duration = Duration::from_secs(60);
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().canonicalize().unwrap().join("store.db");
    std::fs::write(&store, "one").unwrap();
    let failed = || ReadSource {
        unreadable: true,
        ..read(&store, 1, true)
    };
    let queued = |known: &mut KnownSources, now| {
        let mut pending = PendingWatchChanges::default();
        known.take_due(&mut pending, now);
        pending.paths.into_iter().collect::<Vec<_>>()
    };
    let mut known = KnownSources::default();
    let mut now = Instant::now();
    for minutes in [1, 2, 4, 8, 16, 32, 32, 32] {
        known.note(vec![failed()], &taken(&[&store]), now);
        assert!(known.unchanged(&taken(&[&store])).is_empty());
        let due = now + minutes * MINUTE;
        assert_eq!(known.next_due(), Some(due));
        assert!(queued(&mut known, due - Duration::from_millis(1)).is_empty());
        assert_eq!(queued(&mut known, due), std::slice::from_ref(&store));
        // Once, until that read has ended.
        assert_eq!(known.next_due(), None);
        assert!(queued(&mut known, due + 60 * MINUTE).is_empty());
        now = due;
    }
    std::fs::write(&store, "changed").unwrap();
    known.note(vec![failed()], &taken(&[&store]), now);
    assert_eq!(known.next_due(), Some(now + MINUTE));
    for well in [read(&store, 1, true), read(&store, 0, false)] {
        known.note(vec![failed()], &taken(&[&store]), now);
        assert!(known.next_due().is_some());
        known.note(vec![well], &taken(&[&store]), now);
        assert_eq!(known.next_due(), None);
    }
    known.note(vec![failed()], &taken(&[&store]), now);
    std::fs::remove_file(&store).unwrap();
    assert!(queued(&mut known, now + MINUTE).is_empty());
    assert_eq!(known.next_due(), None);
}

/// While a store is locked, every scan for something else reads it too. That is no
/// try of its own: it neither moves the next one nor makes the wait after it longer.
/// One that fails for good is still tried ever less often on a busy host.
#[test]
fn other_scans_do_not_put_off_a_source_that_could_not_be_read() {
    const MINUTE: Duration = Duration::from_secs(60);
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().canonicalize().unwrap().join("store.db");
    std::fs::write(&store, "one").unwrap();
    let mut known = KnownSources::default();
    let fail = |known: &mut KnownSources, now| {
        let failed = ReadSource {
            unreadable: true,
            ..read(&store, 1, true)
        };
        known.note(vec![failed], &taken(&[&store]), now);
    };
    let mut now = Instant::now();
    for minutes in [1, 2, 4, 8, 16, 32, 32] {
        let due = now + minutes * MINUTE;
        // The first is the change, and later the try that was due.
        for scan in 0..6 {
            fail(&mut known, now + scan * Duration::from_secs(9));
            assert_eq!(known.next_due(), Some(due), "{minutes} {scan}");
        }
        let mut pending = PendingWatchChanges::default();
        known.take_due(&mut pending, due);
        assert_eq!(pending.paths, BTreeSet::from([store.clone()]));
        now = due;
    }
    // A change begins anew, but one after the other cannot put off the try.
    for scan in 0..6 {
        std::fs::write(&store, "more".repeat(scan + 1)).unwrap();
        fail(&mut known, now + scan as u32 * Duration::from_secs(9));
        assert_eq!(known.next_due(), Some(now + MINUTE), "{scan}");
    }
}

/// Where it cannot be told whether a source is there, as while its directory is not
/// accessible, its next try is put off by the usual waits and nothing is scanned.
/// Only one that is gone is given up.
#[cfg(unix)]
#[test]
fn a_source_that_cannot_be_reached_is_tried_later() {
    const MINUTE: Duration = Duration::from_secs(60);
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (project, away) = (root.join("project"), root.join("away"));
    std::fs::create_dir(&project).unwrap();
    let store = project.join("store.db");
    std::fs::write(&store, "one").unwrap();
    let failed = ReadSource {
        unreadable: true,
        ..read(&store, 1, true)
    };
    let queued = |known: &mut KnownSources, now| {
        let mut pending = PendingWatchChanges::default();
        known.take_due(&mut pending, now);
        assert!(!pending.saw_rescan && !pending.saw_remove);
        pending.paths.into_iter().collect::<Vec<_>>()
    };
    let mut known = KnownSources::default();
    let mut now = Instant::now();
    known.note(vec![failed], &taken(&[&store]), now);
    now += MINUTE;
    // A link to itself is an error for every user, also for root.
    std::fs::rename(&project, &away).unwrap();
    std::os::unix::fs::symlink(&project, &project).unwrap();
    for minutes in [2, 4, 8, 16, 32, 32] {
        assert!(queued(&mut known, now).is_empty());
        now += minutes * MINUTE;
        assert_eq!(known.next_due(), Some(now));
    }
    std::fs::remove_file(&project).unwrap();
    std::fs::rename(&away, &project).unwrap();
    assert_eq!(queued(&mut known, now), std::slice::from_ref(&store));
}
