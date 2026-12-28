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

/// A host can read a source while its thread ends, when the observer is gone.
#[test]
fn a_read_while_the_thread_ends_has_no_observer() {
    struct AtEnd(RefCell<Option<std::sync::mpsc::Sender<bool>>>);
    impl Drop for AtEnd {
        fn drop(&mut self) {
            let read = std::panic::catch_unwind(|| note(Read::Missed));
            let sender = self.0.take().unwrap();
            sender.send(read.is_ok()).unwrap();
        }
    }
    thread_local! {
        static AT_END: AtEnd = const { AtEnd(RefCell::new(None)) };
    }
    // Either can be the first that goes.
    for observes_first in [true, false] {
        let (sender, ended) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            if observes_first {
                count_missed(|| {});
            }
            AT_END.with(|end| *end.0.borrow_mut() = Some(sender));
            count_missed(|| {});
        });
        thread.join().unwrap();
        assert!(ended.recv().unwrap(), "{observes_first}");
    }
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
    let (aside, other) = (path.with_file_name("aside"), path.with_file_name("other"));
    std::fs::write(&other, "synthetic").unwrap();
    // By name, as a scan looks at them before.
    let identity = |path: &Path| {
        let file = std::fs::metadata(path).unwrap();
        (file.dev(), file.ino())
    };
    let (read, replacement) = (identity(&path), identity(&other));
    let told = || {
        let seen = Rc::new(RefCell::new(None));
        let told = Rc::clone(&seen);
        let expected = path.clone();
        let observer = move |read: Read<'_>| {
            if let Read::Store(path, files) = read {
                assert_eq!(path, expected);
                let files = files.iter().map(|file| (file.device, file.inode));
                assert!(told.replace(Some(files.collect::<Vec<_>>())).is_none());
            }
        };
        observe_reads(Rc::new(observer), || {
            let store = Store::open(&path).unwrap();
            store
                .query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))
                .unwrap();
            std::fs::rename(&path, &aside).unwrap();
            std::fs::rename(&other, &path).unwrap();
        });
        std::fs::rename(&path, &other).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        seen.take()
    };
    // Other tests open files as well.
    let files = told().expect("the files are told");
    assert!(files.contains(&read), "{files:?} {read:?}");
    assert!(!files.contains(&replacement));
}

/// An open file is told as its name tells it, which its path below `/dev/fd` does not
/// on every system.
#[cfg(unix)]
#[test]
fn an_open_file_is_told_as_by_its_name() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), "synthetic").unwrap();
    let named = std::fs::metadata(file.path()).unwrap();
    let expected = OpenFile {
        device: named.dev(),
        inode: named.ino(),
        links: 1,
        bytes: 9,
        modified: (named.mtime(), named.mtime_nsec()),
        changed: (named.ctime(), named.ctime_nsec()),
    };
    let of = |file: &dyn AsRawFd| OpenFile::of(file.as_raw_fd()).unwrap();
    assert_eq!(of(&file), Some(expected));
    assert_eq!(of(&File::open("/dev").unwrap()), None);
    assert_eq!(OpenFile::of(-1).unwrap(), None);
}
