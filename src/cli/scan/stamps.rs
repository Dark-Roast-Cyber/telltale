//! What tells whether a source and the files read with it are as they were when they
//! were last read. Watch keeps the stamps of a run (`watch::known_sources`), and a
//! scan keeps a hash of each in the scanner state (`unchanged`). Whatever is in
//! doubt counts as changed.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use telltale_discover::discovery::open_resolved_file;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::source::Source;
#[cfg(unix)]
use telltale_sources::acquisition::opened::OpenFile;
use telltale_sources::acquisition::opened::{Reach, Read, observe_reads};
use telltale_sources::acquisition::{files_read_along, read_along_directory};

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
    along: Along,
}

/// The files that a source can be read along with, by how far what it names can reach;
/// `None` where they cannot be told.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Along {
    own: Option<Rc<Listing>>,
    any: Option<Rc<Listing>>,
}

impl Along {
    fn within(&self, reach: Reach) -> Option<&Listing> {
        match reach {
            Reach::Own => self.own.as_deref(),
            Reach::Any => self.any.as_deref(),
        }
    }
}

/// Files by path, which many sources can be read along with.
#[derive(Debug, Default)]
struct Listing {
    files: Vec<FileStamp>,
    names: OnceCell<Option<BTreeSet<String>>>,
    lasting: OnceCell<Option<[u8; 32]>>,
}

impl PartialEq for Listing {
    fn eq(&self, other: &Self) -> bool {
        self.files == other.files
    }
}

impl Eq for Listing {}

impl Listing {
    fn at(&self, path: &Path) -> Option<&FileStamp> {
        let at = self.files.binary_search_by(|file| (*file.path).cmp(path));
        at.ok().map(|at| &self.files[at])
    }

    /// Whether `path` could lead to none of the files on any file system. Some ignore
    /// case, some normalise names, and Windows drops dots and spaces at the end. So a
    /// file in any of the folders that could have the same name counts, and one whose
    /// name is not ASCII could have every name.
    fn surely_lacks(&self, path: &Path) -> bool {
        let names = self.names.get_or_init(|| {
            let names = self.files.iter().map(|file| loose_name(&file.path));
            names.collect()
        });
        let name = loose_name(path);
        name.zip(names.as_ref())
            .is_some_and(|(name, names)| !names.contains(&name))
    }

    /// Stands for the files once the process has ended; `None` if a change could leave
    /// the same, or if one is where it would not be read, as behind a link.
    fn lasting(&self) -> Option<[u8; 32]> {
        *self.lasting.get_or_init(|| {
            let mut files = self.files.iter();
            let are_read = files.all(FileStamp::is_reached_without_links);
            are_read.then(|| lasting(&self.files))?
        })
    }
}

/// The name of a file without what a file system may ignore; `None` if it could be the
/// same as any other: one that is not ASCII, or a short name that Windows made, which has
/// a `~`. One without it, which only an administrator can set by hand, is not looked for.
fn loose_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let is_plain = name.is_ascii() && !name.contains('~');
    is_plain.then(|| name.trim_end_matches(['.', ' ']).to_ascii_lowercase())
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct InDoubt;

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

#[cfg(test)]
thread_local! {
    /// How often the files that a source can be read along with were looked for.
    static LISTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The files that the source of `client` at `path` can be read along with, as they
/// are; `None` if that cannot be told.
pub(super) fn stamps_along(client: ClientId, path: &Path, reach: Reach) -> Option<Vec<FileStamp>> {
    #[cfg(test)]
    LISTINGS.set(LISTINGS.get() + 1);
    let files = files_read_along(client, path, reach).ok()?;
    let mut files = files
        .iter()
        .map(|file| FileStamp::of(file).ok()?)
        .collect::<Option<Vec<_>>>()?;
    files.sort_unstable_by(|one, other| one.path.cmp(&other.path));
    Some(files)
}

fn lasting(files: &[FileStamp]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    for file in files {
        if !file.is_settled() {
            return None;
        }
        file.add_to(&mut hasher)?;
    }
    Some(hasher.finalize().into())
}

/// What the sources of a client can be read along with, by the directory it is in: many
/// sources can share one that holds many files.
type Beside = BTreeMap<(ClientId, PathBuf, Reach), Option<Rc<Listing>>>;

impl Stamp {
    fn of(path: &Path, sources: &[Source], beside: &mut Beside) -> Result<Self, InDoubt> {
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
            along: Along::default(),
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
        let mut listing = |client, reach| {
            let Some((directory, kind)) = read_along_directory(client, path, reach) else {
                return Some(Rc::default());
            };
            let known = beside.entry((client, directory, kind));
            let files = known.or_insert_with(|| {
                let files = stamps_along(client, path, reach)?;
                Some(Rc::new(Listing {
                    files,
                    ..Listing::default()
                }))
            });
            files.clone()
        };
        // One file can be of several clients. Only one of them reads others along.
        let clients = sources.iter().map(|source| source.client);
        let clients = clients.collect::<BTreeSet<_>>();
        let is_empty = |files: &Option<Rc<Listing>>| {
            files.as_ref().is_some_and(|files| files.files.is_empty())
        };
        (stamp.along.own, stamp.along.any) = (Some(Rc::default()), Some(Rc::default()));
        for client in clients {
            let own = listing(client, Reach::Own);
            let any = listing(client, Reach::Any);
            for (all, files) in [(&mut stamp.along.own, own), (&mut stamp.along.any, any)] {
                if is_empty(all) {
                    *all = files;
                } else if !is_empty(&files) {
                    *all = None;
                }
            }
        }
        Ok(stamp)
    }

    /// Stands for this stamp once the process has ended, for a source that names only
    /// files within `reach`, or none. `None` if a change right after it was taken could
    /// leave the same one: nothing would tell of it.
    pub(super) fn lasting(&self, reach: Option<Reach>) -> Option<[u8; 32]> {
        let along = match reach {
            Some(reach) => Some(self.along.within(reach)?.lasting()?),
            None => None,
        };
        let mut hasher = Sha256::new();
        for (client, source_id) in &self.identities {
            hash_parts(
                &mut hasher,
                [client.as_str().as_bytes(), source_id.as_bytes()],
            );
        }
        let file = lasting(std::slice::from_ref(&self.file))?;
        let wal = match &self.wal {
            Some(wal) => Some(lasting(std::slice::from_ref(wal))?),
            None => None,
        };
        hash_parts(
            &mut hasher,
            [
                &file[..],
                wal.as_ref().map_or(&[], |wal| &wal[..]),
                self.published.as_ref().map_or(&[], |sample| &sample[..]),
                format!("{reach:?}").as_bytes(),
                along.as_ref().map_or(&[], |along| &along[..]),
            ],
        );
        #[cfg(unix)]
        hash_parts(&mut hasher, [format!("{:?}", self.shm).as_bytes()]);
        Some(hasher.finalize().into())
    }

    /// The size of the file.
    pub(super) fn bytes(&self) -> u64 {
        self.file.bytes
    }

    /// Whether every file that the source could be read along with is known.
    fn knows_all_along(&self) -> bool {
        self.along.own.is_some() && self.along.any.is_some()
    }
}

/// The files that were opened while a source was read.
#[derive(Default)]
struct Opened {
    files: Vec<FileStamp>,
    /// The files that the source names, and those of them that were not there.
    named: Vec<(PathBuf, Reach)>,
    absent: BTreeSet<PathBuf>,
    /// What was told of the size of files that the source names.
    sizes: Vec<(PathBuf, Reach, Option<u64>)>,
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
            Read::Named(path, reach) => self.named.push((path.to_path_buf(), reach)),
            Read::Sized(path, reach, bytes) => {
                self.sizes.push((path.to_path_buf(), reach, bytes));
            }
            Read::Absent(path) => _ = self.absent.insert(path.to_path_buf()),
            Read::Missed => self.in_doubt = true,
        }
    }
}

/// Runs `read`, which reads the source that `stamp` was taken of, and says how far the
/// files that it names reach, `None` if it names none. That is only if it read just the
/// files that the stamp describes, as they were then: their paths can have led
/// elsewhere for that time only.
pub(super) fn reads_as_stamped<T>(
    stamp: Option<&Stamp>,
    read: impl FnOnce() -> T,
) -> (T, Result<Option<Reach>, InDoubt>) {
    let opened = Rc::new(RefCell::new(Opened::default()));
    let result = {
        let opened = Rc::clone(&opened);
        observe_reads(
            Rc::new(move |read: Read<'_>| opened.borrow_mut().add(read)),
            read,
        )
    };
    let reach = stamp.ok_or(InDoubt);
    let reach = reach.and_then(|stamp| stamp.reach_of(&opened.borrow()));
    (result, reach)
}

impl Stamp {
    /// How far the files reach that a source names, which was read as `opened` says.
    fn reach_of(&self, opened: &Opened) -> Result<Option<Reach>, InDoubt> {
        let named = opened.named.iter().map(|(_, reach)| *reach);
        let reach = named.chain(opened.sizes.iter().map(|size| size.1)).max();
        let along = match reach {
            Some(reach) => Some(self.along.within(reach).ok_or(InDoubt)?),
            None => None,
        };
        let as_it_was = |file: &FileStamp| {
            *file == self.file || along.is_some_and(|along| along.at(&file.path) == Some(file))
        };
        // One that was there when the stamp was taken and not when it was looked for can
        // be back by now.
        let paths = opened.files.iter().map(|file| &*file.path);
        let paths = paths.collect::<BTreeSet<_>>();
        let surely_lacks = |path: &Path| along.is_some_and(|along| along.surely_lacks(path));
        let is_told = |path: &Path| {
            let is_opened = paths.contains(path);
            let was_there = along.is_some_and(|along| along.at(path).is_some());
            is_opened != opened.absent.contains(path)
                && is_opened == was_there
                && (is_opened || surely_lacks(path))
        };
        let is_read = opened.files.contains(&self.file);
        #[cfg(unix)]
        let is_read = (is_read || !opened.stores.is_empty())
            && opened.stores.iter().all(|files| self.is_store_of(files));
        let has_size = |(path, _, bytes): &(PathBuf, Reach, Option<u64>)| {
            let was = along.and_then(|along| along.at(path));
            was.map(|file| file.bytes) == *bytes && (bytes.is_some() || surely_lacks(path))
        };
        let is_told =
            opened.named.iter().all(|(path, _)| is_told(path)) && opened.sizes.iter().all(has_size);
        let is_as_stamped =
            !opened.in_doubt && is_read && is_told && opened.files.iter().all(as_it_was);
        is_as_stamped.then_some(reach).ok_or(InDoubt)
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

/// What the files beside a source are is only in doubt for one that names such files,
/// which reading it tells.
pub(super) fn stamps(index: &SourceIndex) -> Stamps {
    let mut beside = Beside::new();
    let mut stamp = |path: &Path, sources: &[Source]| Stamp::of(path, sources, &mut beside).ok();
    index
        .iter()
        .map(|(path, sources)| (path.clone(), stamp(path, sources)))
        .collect()
}

/// [`stamps`], where a source is in doubt if any file is that it could be read along
/// with, whatever it names.
pub(super) fn stamps_with_all_along(index: &SourceIndex) -> Stamps {
    let mut stamps = stamps(index);
    for stamp in stamps.values_mut() {
        stamp.take_if(|stamp| !stamp.knows_all_along());
    }
    stamps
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
