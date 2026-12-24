//! What watch knows of each source, so that a new session file costs one read
//! and not one of every session. A notification can name a directory only, or a
//! file of a directory that was filled before it was watched. So watch looks for
//! what is new or no longer the file it was, and leaves out what is unchanged.
//! Whatever is in doubt counts as changed.
use super::*;
use crate::cli::scan::ReadSource;
use std::time::SystemTime;

/// What tells whether a source is as it was.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    file: FileStamp,
    /// The write-ahead log of a SQLite store, which holds its latest commits.
    wal: Option<FileStamp>,
}

/// A copy put in the place of a file can have its size and time, but is another
/// file.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FileStamp {
    bytes: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(not(unix))]
    identity: Option<String>,
    /// When anything of it changed, which no program sets.
    #[cfg(unix)]
    changed: (i64, i64),
}

impl FileStamp {
    fn of(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::metadata(path).ok()?;
        Some(Self {
            bytes: file.len(),
            modified: file.modified().ok(),
            #[cfg(unix)]
            identity: (file.dev(), file.ino()),
            #[cfg(not(unix))]
            identity: crate::file_lock::stable_file_identity(path).ok(),
            #[cfg(unix)]
            changed: (file.ctime(), file.ctime_nsec()),
        })
    }
}

impl Stamp {
    /// `None` for a source that cannot be looked at.
    fn of(path: &Path, kind: SourceKind) -> Option<Self> {
        Some(Self {
            file: FileStamp::of(path)?,
            wal: (kind == SourceKind::Sqlite)
                .then(|| FileStamp::of(&sqlite_sidecar_path(path, "-wal")))
                .flatten(),
        })
    }
}

/// The sources as they were when `stamp` took them, by canonical path.
pub(super) type Stamps = BTreeMap<PathBuf, Option<Stamp>>;

pub(super) fn stamps(index: &BTreeMap<PathBuf, Source>) -> Stamps {
    let stamp = |(path, source): (&PathBuf, &Source)| (path.clone(), Stamp::of(path, source.kind));
    index.iter().map(stamp).collect()
}

struct Known {
    /// As it was before it was last read, or when watch started; `None` if it is
    /// to be read whatever it is.
    stamp: Option<Stamp>,
    /// The scanner errors it gave, once this watch read it.
    errors: Option<u64>,
}

#[derive(Default)]
pub(super) struct KnownSources(BTreeMap<PathBuf, Known>);

impl KnownSources {
    /// The sources that are there when watch starts, which are read once they
    /// change. `before` was taken before anything was watched: what came or
    /// changed since then may have given no notification that names it.
    pub(super) fn at_start(before: &Stamps, found: Stamps) -> Self {
        let known = |(path, stamp): (PathBuf, Option<Stamp>)| {
            let stamp = stamp.filter(|stamp| before.get(&path) == Some(&Some(stamp.clone())));
            let errors = None;
            (path, Known { stamp, errors })
        };
        Self(found.into_iter().map(known).collect())
    }

    /// Those of the sources found now that are as they were, with the scanner
    /// errors they are known to give.
    pub(super) fn unchanged(&self, found: &Stamps) -> BTreeMap<PathBuf, Option<u64>> {
        let unchanged = |(path, stamp): (&PathBuf, &Option<Stamp>)| {
            let known = self.0.get(path)?;
            (stamp.is_some() && known.stamp == *stamp).then(|| (path.clone(), known.errors))
        };
        found.iter().filter_map(unchanged).collect()
    }

    /// Notes what a scan read. `before` holds the sources as they were when it
    /// began.
    pub(super) fn note(&mut self, reads: Vec<ReadSource>, before: &Stamps) {
        // Two source identities can share a file.
        let mut files = BTreeMap::<PathBuf, (u64, bool)>::new();
        for read in reads {
            let (errors, again) = files.entry(read.path).or_default();
            *errors += read.errors;
            *again |= read.again;
        }
        for (path, (errors, again)) in files {
            let stamp = before.get(&path).cloned().flatten();
            let known = Known {
                stamp: stamp.filter(|_| !again),
                errors: Some(errors),
            };
            self.0.insert(path, known);
        }
    }

    /// Forgets the sources that are gone.
    pub(super) fn retain(&mut self, index: &BTreeMap<PathBuf, Source>) {
        self.0.retain(|path, _| index.contains_key(path));
    }
}

#[cfg(test)]
mod tests {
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
}
