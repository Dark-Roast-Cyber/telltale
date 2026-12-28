//! What tells whether a source and the files read with it are as they were when they
//! were last read. Watch keeps the stamps of a run (`watch::known_sources`), and a
//! scan keeps a hash of each in the scanner state (`unchanged`). Whatever is in
//! doubt counts as changed.

use std::cell::RefCell;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use telltale_discover::discovery::open_resolved_file;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::source::Source;
use telltale_sources::acquisition::files_read_along;
#[cfg(unix)]
use telltale_sources::acquisition::opened::OpenFile;
use telltale_sources::acquisition::opened::{Read, observe_reads};

/// The leading bytes of `-shm`: both wal-index header copies, which every
/// published commit rewrites, compared as opaque bytes. The reader marks that
/// follow change whenever a reader, including the watcher's own scan, starts.
pub(super) const SQLITE_COMMIT_SAMPLE_LEN: usize = 96;

/// The sources by canonical path. A file that more than one client or source ID
/// finds is one source for each.
pub(super) type SourceIndex = BTreeMap<PathBuf, Vec<Source>>;

pub(super) fn index_of(sources: impl IntoIterator<Item = Source>) -> SourceIndex {
    let mut index = SourceIndex::new();
    for source in sources {
        let key = super::canonical_path(&source.path);
        index.entry(key).or_default().push(source);
    }
    index
}

/// What tells whether a file and what is read with it are as they were.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    /// As which sources it is read.
    identities: Vec<(ClientId, String)>,
    file: FileStamp,
    /// The write-ahead log of a SQLite store, which holds its latest commits, and
    /// what of them is published to readers.
    wal: Option<FileStamp>,
    published: Option<[u8; SQLITE_COMMIT_SAMPLE_LEN]>,
    /// The file that `published` is from. Every reader writes to it, so it has no
    /// stamp.
    #[cfg(unix)]
    shm: Option<(u64, u64)>,
    along: Rc<Vec<FileStamp>>,
}

/// A copy put in the place of a file can have its size and time, but is another
/// file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct FileStamp {
    path: PathBuf,
    bytes: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(not(unix))]
    identity: String,
    /// When anything of it changed, which no program sets.
    #[cfg(unix)]
    changed: (i64, i64),
}

/// It cannot be told whether a file is as it was.
struct InDoubt;

/// How long until no change could leave a file with this time, zero once none can. A
/// file system counts time in steps: in seconds if that is all it tells, and else in
/// those of the clock, of up to 16 milliseconds.
pub(super) fn unsettled(time: SystemTime) -> Duration {
    let since = time.duration_since(SystemTime::UNIX_EPOCH);
    let step = if since.map_or(0, |since| since.subsec_nanos()) == 0 {
        Duration::from_secs(2)
    } else {
        Duration::from_millis(50)
    };
    // One of a later time was set by hand or another clock, and is as far away.
    let age = SystemTime::now().duration_since(time);
    step.saturating_sub(age.unwrap_or_else(|ahead| ahead.duration()))
}

/// Adds texts of any length so that no other list of them gives the same hash.
pub(super) fn hash_parts<'a>(hasher: &mut Sha256, parts: impl IntoIterator<Item = &'a [u8]>) {
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
}

#[cfg(unix)]
fn identity(file: &std::fs::Metadata) -> (u64, u64) {
    (file.dev(), file.ino())
}

impl FileStamp {
    /// `None` if there is no such file. One with a further name can be changed
    /// where nothing is watched, so it is always in doubt.
    fn of(path: &Path) -> Result<Option<Self>, InDoubt> {
        let file = match std::fs::metadata(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(InDoubt),
        };
        // Refuses a file with a further name.
        #[cfg(not(unix))]
        let identity = crate::file_lock::stable_file_identity(path).map_err(|_| InDoubt)?;
        let stamp = Self::from_metadata(
            path,
            &file,
            #[cfg(not(unix))]
            identity,
        );
        stamp.map(Some)
    }

    /// Of a file that is open, whatever `path` leads to now.
    fn of_open(path: &Path, file: &std::fs::File) -> Result<Self, InDoubt> {
        #[cfg(not(unix))]
        let identity = telltale_sources::journal::open_file_identity(file).map_err(|_| InDoubt)?;
        Self::from_metadata(
            path,
            &file.metadata().map_err(|_| InDoubt)?,
            #[cfg(not(unix))]
            identity,
        )
    }

    fn from_metadata(
        path: &Path,
        file: &std::fs::Metadata,
        #[cfg(not(unix))] identity: String,
    ) -> Result<Self, InDoubt> {
        #[cfg(unix)]
        if file.nlink() > 1 && file.is_file() {
            return Err(InDoubt);
        }
        Ok(Self {
            path: path.to_path_buf(),
            bytes: file.len(),
            modified: file.modified().map_err(|_| InDoubt)?,
            #[cfg(unix)]
            identity: identity(file),
            #[cfg(not(unix))]
            identity,
            #[cfg(unix)]
            changed: (file.ctime(), file.ctime_nsec()),
        })
    }

    /// Whether it is of `file`, which is open and whose name is not known.
    #[cfg(unix)]
    fn is_of(&self, file: &OpenFile) -> bool {
        let (seconds, nanoseconds) = file.modified;
        // One of an earlier time than any clock tells has no lasting stamp either.
        let since = u64::try_from(seconds)
            .ok()
            .zip(u32::try_from(nanoseconds).ok());
        let modified = since.map(|(seconds, nanoseconds)| {
            SystemTime::UNIX_EPOCH + Duration::new(seconds, nanoseconds)
        });
        file.links == 1
            && self.identity == (file.device, file.inode)
            && self.bytes == file.bytes
            && self.changed == file.changed
            && Some(self.modified) == modified
    }

    /// Whether the readers, which follow no link in a resolved path, would open this
    /// file now. Only a regular file is opened: a writer to a pipe would notice.
    fn is_reached_without_links(&self) -> bool {
        let file = self.path.symlink_metadata();
        if !file.is_ok_and(|file| file.is_file()) {
            return false;
        }
        let file = open_resolved_file(&self.path);
        file.is_ok_and(|file| {
            file.is_some_and(|file| {
                Self::of_open(&self.path, &file).is_ok_and(|file| file == *self)
            })
        })
    }

    /// Whether a later change would show. The time a program can set says nothing
    /// of when the file was written, so the other one counts as well.
    fn is_settled(&self) -> bool {
        #[cfg(unix)]
        {
            let (seconds, nanoseconds) = self.changed;
            let (Ok(seconds), Ok(nanoseconds)) =
                (u64::try_from(seconds), u32::try_from(nanoseconds))
            else {
                return false;
            };
            let changed = SystemTime::UNIX_EPOCH + Duration::new(seconds, nanoseconds);
            if !unsettled(changed).is_zero() {
                return false;
            }
        }
        unsettled(self.modified).is_zero()
    }

    /// `None` for a time that cannot be told apart from others.
    fn add_to(&self, hasher: &mut Sha256) -> Option<()> {
        let modified = self.modified.duration_since(SystemTime::UNIX_EPOCH).ok()?;
        let path = self.path.as_os_str().as_encoded_bytes();
        hash_parts(
            hasher,
            [
                path,
                &self.bytes.to_le_bytes(),
                &modified.as_nanos().to_le_bytes(),
                format!("{:?}", self.identity).as_bytes(),
            ],
        );
        #[cfg(unix)]
        hash_parts(hasher, [format!("{:?}", self.changed).as_bytes()]);
        Some(())
    }
}

/// The files read along with the sources of `client` in `directory`, as they are;
/// `None` if that cannot be told.
pub(super) fn stamps_along(client: ClientId, directory: &Path) -> Option<Vec<FileStamp>> {
    let files = files_read_along(client, directory).ok()?;
    let mut files = files
        .iter()
        .map(|file| FileStamp::of(file).ok()?)
        .collect::<Option<Vec<_>>>()?;
    files.sort_unstable_by(|one, other| one.path.cmp(&other.path));
    Some(files)
}

/// The files read along with the sources of a client in a directory.
type Along = BTreeMap<(ClientId, PathBuf), Option<Rc<Vec<FileStamp>>>>;

/// The hashes of the files that many sources are read along with; `None` for some
/// that are not settled.
#[derive(Default)]
pub(super) struct AlongHashes(BTreeMap<*const Vec<FileStamp>, Option<[u8; 32]>>);

impl Stamp {
    fn of(path: &Path, sources: &[Source], along: &mut Along) -> Result<Self, InDoubt> {
        let store = sources
            .iter()
            .any(|source| source.kind == SourceKind::Sqlite);
        let mut stamp = Self {
            identities: sources
                .iter()
                .map(|source| (source.client, source.source_id.clone()))
                .collect(),
            file: FileStamp::of(path)?.ok_or(InDoubt)?,
            wal: None,
            published: None,
            #[cfg(unix)]
            shm: None,
            along: Rc::default(),
        };
        if store {
            stamp.wal = FileStamp::of(&sqlite_sidecar_path(path, "-wal"))?;
            if let Some((_file, sample)) = read_commit_sample(path) {
                stamp.published = Some(sample);
                #[cfg(unix)]
                {
                    stamp.shm = Some(identity(&_file.metadata().map_err(|_| InDoubt)?));
                }
            }
            let shm = sqlite_sidecar_path(path, "-shm");
            if stamp.published.is_none() && shm.symlink_metadata().is_ok() {
                return Err(InDoubt);
            }
        }
        for source in sources {
            let directory = path.parent().unwrap_or(path);
            let files = along
                .entry((source.client, directory.to_path_buf()))
                .or_insert_with(|| stamps_along(source.client, directory).map(Rc::new));
            let files = files.as_ref().ok_or(InDoubt)?;
            if !files.is_empty() {
                stamp.along = Rc::clone(files);
            }
        }
        Ok(stamp)
    }

    /// Stands for this stamp once the process has ended. `None` if a change right
    /// after it was taken could leave the same one: nothing would tell of it. `None`
    /// also if a file read along is behind a link, where it would not be read.
    pub(super) fn lasting(&self, along: &mut AlongHashes) -> Option<[u8; 32]> {
        let hash_all = |files: &[FileStamp]| {
            let mut hasher = Sha256::new();
            for file in files {
                if !file.is_settled() {
                    return None;
                }
                file.add_to(&mut hasher)?;
            }
            Some(<[u8; 32]>::from(hasher.finalize()))
        };
        let read_along = Rc::as_ptr(&self.along);
        let read_along = along.0.entry(read_along);
        let read_along = (*read_along.or_insert_with(|| {
            let mut files = self.along.iter();
            let are_read = files.all(FileStamp::is_reached_without_links);
            are_read.then(|| hash_all(&self.along))?
        }))?;
        let mut hasher = Sha256::new();
        for (client, source_id) in &self.identities {
            hash_parts(
                &mut hasher,
                [client.as_str().as_bytes(), source_id.as_bytes()],
            );
        }
        let file = hash_all(std::slice::from_ref(&self.file))?;
        let wal = match &self.wal {
            Some(wal) => Some(hash_all(std::slice::from_ref(wal))?),
            None => None,
        };
        hash_parts(
            &mut hasher,
            [
                &file[..],
                wal.as_ref().map_or(&[], |wal| &wal[..]),
                self.published.as_ref().map_or(&[], |sample| &sample[..]),
                &read_along,
            ],
        );
        #[cfg(unix)]
        hash_parts(&mut hasher, [format!("{:?}", self.shm).as_bytes()]);
        Some(hasher.finalize().into())
    }
}

/// The files that were opened while a source was read.
#[derive(Default)]
struct Opened {
    files: Vec<FileStamp>,
    /// Those of each read of a store. Their names are not known.
    #[cfg(unix)]
    stores: Vec<Vec<OpenFile>>,
    in_doubt: bool,
}

impl Opened {
    fn add(&mut self, read: Read<'_>) {
        match read {
            Read::File(path, file) => match FileStamp::of_open(path, file) {
                Ok(file) => self.files.push(file),
                Err(InDoubt) => self.in_doubt = true,
            },
            #[cfg(unix)]
            Read::Store(_, files) => self.stores.push(files.to_vec()),
            #[cfg(not(unix))]
            Read::Store(..) => self.in_doubt = true,
            Read::Missed => self.in_doubt = true,
        }
    }
}

/// Runs `read`, which reads the source that `stamp` was taken of, and says whether it
/// read just the files that the stamp describes, as they were then. Their paths can
/// have led elsewhere for that time only.
pub(super) fn reads_as_stamped<T>(stamp: Option<&Stamp>, read: impl FnOnce() -> T) -> (T, bool) {
    let opened = Rc::new(RefCell::new(Opened::default()));
    let result = {
        let opened = Rc::clone(&opened);
        observe_reads(
            Rc::new(move |read: Read<'_>| opened.borrow_mut().add(read)),
            read,
        )
    };
    let as_stamped = stamp.is_some_and(|stamp| stamp.is_of(&opened.borrow()));
    (result, as_stamped)
}

impl Stamp {
    fn is_of(&self, opened: &Opened) -> bool {
        let along = |file: &FileStamp| {
            let at = self
                .along
                .binary_search_by(|known| known.path.cmp(&file.path));
            at.is_ok_and(|at| self.along[at] == *file)
        };
        let mut files = opened.files.iter();
        let is_read = opened.files.contains(&self.file);
        #[cfg(unix)]
        let is_read = (is_read || !opened.stores.is_empty())
            && opened.stores.iter().all(|files| self.is_store_of(files));
        !opened.in_doubt && is_read && files.all(|file| *file == self.file || along(file))
    }

    /// Whether `files` are the store, its log and its index, and no other: one more
    /// can be a log that was not there before, or belong to another thread, and then
    /// it cannot be told which of them was read.
    #[cfg(unix)]
    fn is_store_of(&self, files: &[OpenFile]) -> bool {
        let holds = |known: &FileStamp| files.iter().any(|file| known.is_of(file));
        let holds_shm = |shm| files.iter().any(|file| (file.device, file.inode) == shm);
        files.len() == 1 + usize::from(self.wal.is_some()) + usize::from(self.shm.is_some())
            && holds(&self.file)
            && self.wal.as_ref().is_none_or(holds)
            && self.shm.is_none_or(holds_shm)
    }
}

/// The sources as they were when `stamps` took them, by canonical path; `None` for
/// one in doubt.
pub(super) type Stamps = BTreeMap<PathBuf, Option<Stamp>>;

pub(super) fn stamps(index: &SourceIndex) -> Stamps {
    let mut along = Along::new();
    let mut stamp = |path: &Path, sources: &[Source]| Stamp::of(path, sources, &mut along).ok();
    index
        .iter()
        .map(|(path, sources)| (path.clone(), stamp(path, sources)))
        .collect()
}

/// A plain read of the leading `-shm` bytes; never opens the database. A
/// missing or shorter file means there is nothing to compare, and so does one that is
/// no regular file, whose open could wait.
pub(super) fn sqlite_commit_sample(database: &Path) -> Option<[u8; SQLITE_COMMIT_SAMPLE_LEN]> {
    read_commit_sample(database).map(|(_, sample)| sample)
}

/// [`sqlite_commit_sample`], with the file it is from.
fn read_commit_sample(database: &Path) -> Option<(std::fs::File, [u8; SQLITE_COMMIT_SAMPLE_LEN])> {
    use std::io::Read;
    let mut sample = [0; SQLITE_COMMIT_SAMPLE_LEN];
    let shm = sqlite_sidecar_path(database, "-shm");
    let (mut file, _) = crate::file_lock::open_regular_input(&shm).ok()?;
    file.read_exact(&mut sample).ok()?;
    Some((file, sample))
}

pub(super) fn sqlite_sidecar_path(database: &Path, suffix: &str) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

#[cfg(test)]
mod tests;
