use super::*;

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
    known.note(reads, &taken(all));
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
        known.note(reads.collect(), &found);
        known.retain(&index);
        // Longer than the clock of the file system takes to go on.
        std::thread::sleep(Duration::from_millis(12));
    }
}
