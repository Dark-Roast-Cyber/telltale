//! Tells the scanner which files a source was read from, and whether a file it names
//! was not. A scan leaves out what it read before, so it must know that by the files
//! that were opened: their paths can lead elsewhere before and after.
//!
//! This is no part of the supported interface. Sources are read on the thread that
//! asks for them, so the observer is kept by thread. Without one nothing is done.

use std::cell::RefCell;
use std::fs::File;
use std::path::Path;
use std::rc::Rc;

/// What happened while a source was read.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Read<'a> {
    /// A file was opened by a resolved path. It is not read yet.
    File(&'a Path, &'a File),
    /// A SQLite store was read by this name. The files are in any order: the store, its
    /// write-ahead log and its index, and any that another thread opened meanwhile.
    Store(&'a Path, &'a [OpenFile]),
    /// The source names this file, which had this size, or was not there. What is read
    /// of all that it names depends on that.
    Sized(&'a Path, Reach, Option<u64>),
    /// The source names this file, which is looked for next. Then it is opened, not
    /// there or missed.
    Named(&'a Path, Reach),
    /// The file that was named last is not there, nor behind a link.
    Absent(&'a Path),
    /// It cannot be told which files were read, or a file that the source names could
    /// not be, for a reason that the file itself does not tell.
    Missed,
}

/// Which of the files beside a source are such as the one it names. What it names
/// follows from its content alone.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Reach {
    /// Those of the session that the source is called after.
    Own,
    /// Those of any session beside it.
    Any,
}

/// A regular file that is open, as `fstat` tells it. Times are in seconds and
/// nanoseconds.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenFile {
    pub device: u64,
    pub inode: u64,
    pub links: u64,
    pub bytes: u64,
    pub modified: (i64, i64),
    pub changed: (i64, i64),
}

#[cfg(unix)]
impl OpenFile {
    /// `None` if `descriptor` is of something else, or closed. It is only asked by its
    /// number: whoever closes a descriptor of a store drops the locks SQLite has on it.
    /// The path below `/dev/fd` would not do either, as macOS gives another device for
    /// it.
    #[doc(hidden)]
    // The types differ by platform.
    #[allow(clippy::unnecessary_cast)]
    pub fn of(descriptor: std::os::fd::RawFd) -> std::io::Result<Option<Self>> {
        let mut file = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `file` is as large as is written, and any number may be asked for.
        if unsafe { libc::fstat(descriptor, file.as_mut_ptr()) } != 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EBADF) => Ok(None),
                _ => Err(error),
            };
        }
        // SAFETY: `fstat` filled it, and zeroes are valid as well.
        let file = unsafe { file.assume_init() };
        Ok(
            (file.st_mode & libc::S_IFMT == libc::S_IFREG).then_some(Self {
                device: file.st_dev as u64,
                inode: file.st_ino as u64,
                links: file.st_nlink as u64,
                bytes: file.st_size as u64,
                modified: (file.st_mtime as i64, file.st_mtime_nsec as i64),
                changed: (file.st_ctime as i64, file.st_ctime_nsec as i64),
            }),
        )
    }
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
            replace(self.0.take());
        }
    }
    let _restore = Restore(replace(Some(observer)));
    read()
}

/// A thread that ends can read a source when it has no observer any more, and then
/// none is told.
fn replace(observer: Option<Observer>) -> Option<Observer> {
    let earlier = OBSERVER.try_with(|current| current.replace(observer));
    earlier.ok().flatten()
}

fn observer() -> Option<Observer> {
    let observer = OBSERVER.try_with(|current| current.borrow().clone());
    observer.ok().flatten()
}

pub(crate) fn note(read: Read<'_>) {
    if let Some(observer) = observer() {
        observer(read);
    }
}

#[cfg(feature = "opencode-sqlite")]
pub(crate) use store::Store;

#[cfg(feature = "opencode-sqlite")]
mod store {
    use super::*;
    use crate::acquisition::unreadable::{self, UnreadableSource};
    use rusqlite::{Connection, OpenFlags};
    use std::collections::BTreeMap;
    use std::ops::{Deref, DerefMut};
    use std::path::PathBuf;

    /// A connection to a store that is read. SQLite opens the files by name and does
    /// not tell which it got, so they are those that are open once it was read and
    /// were not before.
    pub(crate) struct Store {
        connection: Connection,
        /// While it is observed: its name, and the files that were open before.
        observed: Option<(PathBuf, Option<OpenFiles>)>,
    }

    /// The regular files this process has open, by descriptor.
    type OpenFiles = BTreeMap<i32, OpenFile>;

    impl Store {
        pub(crate) fn open(path: &Path) -> rusqlite::Result<Self> {
            let observed = observer().map(|_| (path.to_owned(), open_files()));
            let opened = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY);
            // SQLite does not tell a missing permission from a missing file.
            let connection = opened.inspect_err(|_| {
                if let Err(error) = File::open(path) {
                    unreadable::note(UnreadableSource::of(&error));
                }
            })?;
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
            let Some((path, before)) = self.observed.take() else {
                return;
            };
            // The connection is closed after this.
            let (Some(before), Some(mut files)) = (before, open_files()) else {
                return note(Read::Missed);
            };
            // The number of one that another thread closed is used again for the next.
            files.retain(|descriptor, file| {
                let identity = |file: &OpenFile| (file.device, file.inode);
                before.get(descriptor).map(identity) != Some(identity(file))
            });
            note(Read::Store(&path, &files.into_values().collect::<Vec<_>>()));
        }
    }

    /// `None` if any of them cannot be told. One that another thread closed meanwhile
    /// is none of the store, whose files are open all the time.
    #[cfg(unix)]
    fn open_files() -> Option<OpenFiles> {
        let mut files = OpenFiles::new();
        for entry in std::fs::read_dir("/dev/fd").ok()? {
            let descriptor = entry.ok()?.file_name().to_str()?.parse().ok()?;
            if let Some(file) = OpenFile::of(descriptor).ok()? {
                files.insert(descriptor, file);
            }
        }
        Some(files)
    }

    #[cfg(not(unix))]
    fn open_files() -> Option<OpenFiles> {
        None
    }
}

#[cfg(test)]
mod tests;
