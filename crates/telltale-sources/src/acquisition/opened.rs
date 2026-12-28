//! Tells the scanner which files a source was read from, and whether a file it names
//! was not. A scan leaves out what it read before, so it must know that by the files
//! that were opened: their paths can lead elsewhere before and after.
//!
//! This is no part of the supported interface. Sources are read on the thread that
//! asks for them, so the observer is kept by thread. Without one nothing is done.

use std::cell::RefCell;
use std::fs::{File, Metadata};
use std::path::Path;
use std::rc::Rc;

/// What happened while a source was read.
#[doc(hidden)]
pub enum Read<'a> {
    /// A file was opened by a resolved path. It is not read yet.
    File(&'a Path, &'a File),
    /// A SQLite store was read by this name from these files, in any order: the store,
    /// its write-ahead log and its index. None where they cannot be told.
    Store(&'a Path, &'a [Metadata]),
    /// A file that the source names was not read, or not whole. The source is
    /// evaluated without it.
    Missed,
}

type Observer = Rc<dyn Fn(Read<'_>)>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

/// Runs `read`, and tells `observer` of every source read in it.
#[doc(hidden)]
pub fn observe_reads<T>(observer: Observer, read: impl FnOnce() -> T) -> T {
    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.set(self.0.take());
        }
    }
    let _restore = Restore(OBSERVER.replace(Some(observer)));
    read()
}

pub(crate) fn note(read: Read<'_>) {
    let observer = OBSERVER.with_borrow(Clone::clone);
    if let Some(observer) = observer {
        observer(read);
    }
}

#[cfg(feature = "opencode-sqlite")]
pub(crate) use store::Store;

#[cfg(feature = "opencode-sqlite")]
mod store {
    use super::*;
    use rusqlite::{Connection, OpenFlags};
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::ops::{Deref, DerefMut};
    use std::path::PathBuf;

    /// A connection to a store that is read. SQLite opens the files by name and does
    /// not tell which it got, so they are those that are open once it was read and
    /// were not before.
    pub(crate) struct Store {
        connection: Connection,
        /// While it is observed: its name, and the files that were open before.
        observed: Option<(PathBuf, BTreeMap<OsString, Metadata>)>,
    }

    impl Store {
        pub(crate) fn open(path: &Path) -> rusqlite::Result<Self> {
            let is_observed = OBSERVER.with_borrow(Option::is_some);
            let observed = is_observed.then(|| (path.to_owned(), open_files()));
            let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(Self {
                connection,
                observed,
            })
        }
    }

    impl Deref for Store {
        type Target = Connection;

        fn deref(&self) -> &Connection {
            &self.connection
        }
    }

    impl DerefMut for Store {
        fn deref_mut(&mut self) -> &mut Connection {
            &mut self.connection
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            // The connection is closed after this.
            if let Some((path, before)) = self.observed.take() {
                let mut files = open_files();
                files.retain(|descriptor, file| {
                    let earlier = before.get(descriptor);
                    earlier.is_none_or(|earlier| !is_same_file(earlier, file))
                });
                note(Read::Store(&path, &files.into_values().collect::<Vec<_>>()));
            }
        }
    }

    /// A descriptor that another thread closed is used again for the next file.
    #[cfg(unix)]
    fn is_same_file(one: &Metadata, other: &Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        (one.dev(), one.ino()) == (other.dev(), other.ino())
    }

    #[cfg(not(unix))]
    fn is_same_file(_: &Metadata, _: &Metadata) -> bool {
        true
    }

    /// The regular files this process has open, by descriptor.
    #[cfg(unix)]
    fn open_files() -> BTreeMap<OsString, Metadata> {
        let entries = std::fs::read_dir("/dev/fd").into_iter().flatten().flatten();
        let files = entries.filter_map(|entry| {
            let file = std::fs::metadata(entry.path()).ok()?;
            file.is_file().then(|| (entry.file_name(), file))
        });
        files.collect()
    }

    #[cfg(not(unix))]
    fn open_files() -> BTreeMap<OsString, Metadata> {
        BTreeMap::new()
    }
}

#[cfg(test)]
mod tests;
