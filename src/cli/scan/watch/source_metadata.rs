//! Polls metadata of files that a harness keeps open while it writes them,
//! because filesystem notifications can miss those writes: macOS FSEvents tells
//! of changed content when the writer closes the file, and Windows once what was
//! written reaches the disk or the directory entry. These are JSONL session
//! files, and admitted store-file databases (exact native sources with a
//! store-file layout, today OpenCode's) with their WAL.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::ops::Bound::{Excluded, Unbounded};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use telltale_schema::clients::SourceKind;
use telltale_schema::source::Source;

use super::{ScanTargets, SourceIndex, sqlite_sidecar_path};

const INTERVAL: Duration = Duration::from_secs(1);
/// Database/WAL pairs looked at per interval, in turn.
const STORE_BATCH: usize = 64;
/// Session files looked at in every interval: those that changed last.
const RECENT_SESSIONS: usize = 64;
/// Further session files looked at per interval, in turn. This finds an old
/// session that is taken up again.
const SESSION_BATCH: usize = 256;

#[derive(Debug, PartialEq, Eq)]
enum Stamp {
    Unavailable(std::io::ErrorKind),
    Unsafe,
    File {
        device: u64,
        inode: u64,
        length: u64,
        seconds: i64,
        nanoseconds: i64,
    },
}

/// Takes the stamps of one pass. Sources of one directory follow each other, so
/// its path is checked once for all of them, and again in the next pass. Of the
/// path of the next directory, what it shares with this one is not checked again.
#[derive(Default)]
struct Stamper {
    checked: Option<PathBuf>,
}

impl Stamper {
    fn stamp(&mut self, path: &Path) -> Stamp {
        // Linked ancestors are refused, never followed. Like discovery, these
        // metadata guards are not an atomic filesystem snapshot.
        let Some(parent) = path.parent() else {
            return Stamp::Unsafe;
        };
        if self.checked.as_deref() != Some(parent) {
            let checked = self.checked.take().unwrap_or_default();
            let mut ancestor = PathBuf::new();
            for component in parent.components() {
                ancestor.push(component.as_os_str());
                // A drive or share is no directory without its root.
                if matches!(component, Component::Prefix(_)) || checked.starts_with(&ancestor) {
                    continue;
                }
                match fs::symlink_metadata(&ancestor) {
                    Ok(metadata) if metadata.is_dir() => {}
                    Ok(_) => return Stamp::Unsafe,
                    Err(error) => return Stamp::Unavailable(error.kind()),
                }
            }
            self.checked = Some(parent.to_path_buf());
        }
        file_stamp(path).unwrap_or_else(|error| Stamp::Unavailable(error.kind()))
    }
}

#[cfg(unix)]
fn file_stamp(path: &Path) -> std::io::Result<Stamp> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Ok(Stamp::Unsafe);
    }
    Ok(Stamp::File {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        seconds: metadata.mtime(),
        nanoseconds: metadata.mtime_nsec(),
    })
}

/// Asks the file itself. Its directory entry, which a listing shows, can keep the
/// old size for as long as a writer has the file open. The handle gives no access
/// to content and shares everything, so a writer goes on. Only to put another file
/// in its place can be refused in the moment that the handle is open, as while any
/// program reads the file.
#[cfg(windows)]
fn file_stamp(path: &Path) -> std::io::Result<Stamp> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    /// The units of 100 nanoseconds in which Windows counts time.
    const PER_SECOND: u64 = 10_000_000;

    let file = fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` keeps the handle open for the call, and `info` is a writable
    // structure of the type that the call fills in.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let refused = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE;
    if info.dwFileAttributes & refused != 0 {
        return Ok(Stamp::Unsafe);
    }
    let whole = |high: u32, low: u32| u64::from(high) << 32 | u64::from(low);
    let written = whole(
        info.ftLastWriteTime.dwHighDateTime,
        info.ftLastWriteTime.dwLowDateTime,
    );
    Ok(Stamp::File {
        device: info.dwVolumeSerialNumber.into(),
        inode: whole(info.nFileIndexHigh, info.nFileIndexLow),
        length: whole(info.nFileSizeHigh, info.nFileSizeLow),
        seconds: (written / PER_SECOND) as i64,
        nanoseconds: (written % PER_SECOND * 100) as i64,
    })
}

/// A file as it was last seen, with the WAL of a store; `None` for a new one.
type Sample = Option<(Stamp, Option<Stamp>)>;

#[derive(Default)]
struct Targets {
    samples: BTreeMap<PathBuf, Sample>,
    /// Where the next batch goes on.
    cursor: Option<PathBuf>,
    with_wal: bool,
}

impl Targets {
    /// Keeps what is known of the targets that remain. A new one is told once as
    /// changed unless a scan takes its sample first: sampling after its scan
    /// could swallow a write that came after that scan's snapshot.
    fn reconcile(&mut self, paths: impl Iterator<Item = PathBuf>) {
        let mut previous = std::mem::take(&mut self.samples);
        self.samples = paths
            .map(|path| {
                let sample = previous.remove(&path).unwrap_or(None);
                (path, sample)
            })
            .collect();
    }

    /// Takes a new sample of a target, and tells whether it differs.
    fn renew(&mut self, path: &Path, stamper: &mut Stamper) -> bool {
        let Some(sample) = self.samples.get_mut(path) else {
            return false;
        };
        let wal = self
            .with_wal
            .then(|| stamper.stamp(&sqlite_sidecar_path(path, "-wal")));
        let current = Some((stamper.stamp(path), wal));
        let changed = *sample != current;
        *sample = current;
        changed
    }

    /// The next targets in turn; from the first again after the last.
    fn next_batch(&mut self, size: usize) -> Vec<PathBuf> {
        let mut paths = match self.cursor.as_ref() {
            Some(cursor) => self
                .samples
                .range::<PathBuf, _>((Excluded(cursor), Unbounded))
                .map(|(path, _)| path.clone())
                .take(size)
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        if paths.is_empty() {
            paths = self.samples.keys().take(size).cloned().collect();
        }
        self.cursor = paths.last().cloned();
        paths
    }
}

/// Samples only indexed sources, a bounded number per second however many there
/// are, and never enumerates directories or reads content.
pub(super) struct SourceMetadataWatch {
    /// By the path that discovery gave.
    stores: Targets,
    /// By canonical path: discovery finds sessions through links too. The path
    /// it led to is held to the same checks.
    sessions: Targets,
    /// The session files that changed last, newest first.
    recent: VecDeque<PathBuf>,
    last_sample: Instant,
}

fn is_store(source: &Source) -> bool {
    source.kind == SourceKind::Sqlite && telltale_sources::discovery::is_store_file_source(source)
}

fn is_session(source: &Source) -> bool {
    matches!(source.kind, SourceKind::Jsonl | SourceKind::HeadlessJsonl)
}

impl SourceMetadataWatch {
    pub(super) fn new(sources: &SourceIndex, now: Instant) -> Self {
        let mut watch = Self {
            stores: Targets {
                with_wal: true,
                ..Targets::default()
            },
            sessions: Targets::default(),
            recent: VecDeque::new(),
            last_sample: now,
        };
        watch.reconcile(sources);
        watch.before_scan(&ScanTargets::Full);
        // Until something changes, the modification times tell which are in use.
        let mut newest = watch
            .sessions
            .samples
            .iter()
            .filter_map(|(path, sample)| match sample {
                Some((
                    Stamp::File {
                        seconds,
                        nanoseconds,
                        ..
                    },
                    _,
                )) => Some((*seconds, *nanoseconds, path)),
                _ => None,
            })
            .collect::<Vec<_>>();
        newest.sort_unstable_by(|one, other| other.cmp(one));
        watch.recent = newest
            .into_iter()
            .take(RECENT_SESSIONS)
            .map(|(_, _, path)| path.clone())
            .collect();
        watch
    }

    pub(super) fn reconcile(&mut self, sources: &SourceIndex) {
        let stores = sources.values().flatten().filter(|source| is_store(source));
        self.stores
            .reconcile(stores.map(|source| source.path.clone()));
        let sessions = sources
            .iter()
            .filter(|(_, sources)| sources.iter().any(is_session));
        self.sessions
            .reconcile(sessions.map(|(path, _)| path.clone()));
        let samples = &self.sessions.samples;
        self.recent.retain(|path| samples.contains_key(path));
    }

    /// Samples what a scan is about to read, so that it is not told as changed
    /// for that, but is for a write that comes while the scan runs.
    pub(super) fn before_scan(&mut self, targets: &ScanTargets) {
        let (stores, sessions) = match targets {
            ScanTargets::Full => (
                self.stores.samples.keys().cloned().collect::<Vec<_>>(),
                self.sessions.samples.keys().cloned().collect::<Vec<_>>(),
            ),
            ScanTargets::Changed { unchanged } => {
                let stores = self.stores.samples.keys().filter(|path| {
                    path.canonicalize()
                        .is_ok_and(|path| !unchanged.contains_key(&path))
                });
                let sessions = self.sessions.samples.keys();
                (
                    stores.cloned().collect(),
                    sessions
                        .filter(|path| !unchanged.contains_key(*path))
                        .cloned()
                        .collect(),
                )
            }
            ScanTargets::Targeted { sources, .. } => (
                sources.iter().map(|source| source.path.clone()).collect(),
                sources
                    .iter()
                    .filter_map(|source| source.path.canonicalize().ok())
                    .collect(),
            ),
        };
        let mut stamper = Stamper::default();
        for path in stores {
            self.stores.renew(&path, &mut stamper);
        }
        for path in sessions {
            if self.sessions.renew(&path, &mut stamper) {
                self.used(path);
            }
        }
    }

    /// The sources that changed since their last sample, of those whose turn it
    /// is; none before the interval has passed since the last pass ended. A pass can
    /// take long, as on a network file system, and must leave time for the rest.
    pub(super) fn poll(&mut self, clock: impl Fn() -> Instant) -> Vec<PathBuf> {
        if clock().duration_since(self.last_sample) < INTERVAL {
            return Vec::new();
        }
        let mut stamper = Stamper::default();
        let mut changed = self.stores.next_batch(STORE_BATCH);
        changed.retain(|path| self.stores.renew(path, &mut stamper));
        let mut sessions = Vec::from(self.recent.clone());
        let others = self.sessions.next_batch(SESSION_BATCH);
        sessions.extend(
            others
                .into_iter()
                .filter(|path| !self.recent.contains(path)),
        );
        // Those of one directory follow each other, for the stamper.
        sessions.sort_unstable();
        for path in sessions {
            if self.sessions.renew(&path, &mut stamper) {
                self.used(path.clone());
                changed.push(path);
            }
        }
        self.last_sample = clock();
        changed
    }

    /// Puts a session file before the others that changed last.
    fn used(&mut self, path: PathBuf) {
        self.recent.retain(|other| *other != path);
        self.recent.push_front(path);
        self.recent.truncate(RECENT_SESSIONS);
    }
}

#[cfg(test)]
mod tests;
