use super::*;

fn taken(paths: &[&Path]) -> Stamps {
    let stamp = |path: &&Path| (path.to_path_buf(), Stamp::of(path, SourceKind::Sqlite));
    paths.iter().map(stamp).collect()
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
