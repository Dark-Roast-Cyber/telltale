use super::*;

fn count_missed(read: impl FnOnce()) -> usize {
    let seen = Rc::new(RefCell::new(0));
    let counted = Rc::clone(&seen);
    let observer = move |read: Read<'_>| {
        *counted.borrow_mut() += usize::from(matches!(read, Read::Missed));
    };
    observe_reads(Rc::new(observer), read);
    seen.take()
}

#[test]
fn an_observer_is_told_until_the_read_ends_and_the_one_before_it_after() {
    let outer = count_missed(|| {
        note(Read::Missed);
        assert_eq!(count_missed(|| note(Read::Missed)), 1);
        let panicked = std::panic::catch_unwind(|| count_missed(|| panic!("synthetic")));
        assert!(panicked.is_err());
        note(Read::Missed);
    });
    assert_eq!(outer, 2);
    note(Read::Missed);
}

/// The files of a store are told by what is open, not by its name: with the store
/// replaced while it is read, they are still those that were read.
#[cfg(all(unix, feature = "opencode-sqlite"))]
#[test]
fn a_store_tells_the_files_it_was_read_from() {
    use std::os::unix::fs::MetadataExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.db");
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.pragma_update(None, "journal_mode", "wal").unwrap();
    writer.execute_batch("CREATE TABLE t (a)").unwrap();
    drop(writer);
    let inode = || std::fs::metadata(&path).unwrap().ino();
    let read = inode();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let told = Rc::clone(&seen);
    let observer = move |read: Read<'_>| {
        if let Read::Store(path, files) = read {
            let files = files.iter().map(MetadataExt::ino).collect::<Vec<_>>();
            told.borrow_mut().push((path.to_owned(), files));
        }
    };
    std::fs::write(directory.path().join("other"), "synthetic").unwrap();
    observe_reads(Rc::new(observer), || {
        let store = Store::open(&path).unwrap();
        store
            .query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))
            .unwrap();
        std::fs::rename(directory.path().join("other"), &path).unwrap();
    });
    let seen = seen.take();
    let [(name, files)] = &seen[..] else {
        panic!("{seen:?}");
    };
    assert_eq!(name, &path);
    assert!(files.contains(&read), "{files:?} {read}");
    assert!(!files.contains(&inode()));
}
