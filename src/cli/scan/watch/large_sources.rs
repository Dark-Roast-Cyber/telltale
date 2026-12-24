//! When watch reads a source over 128 MiB again. Reading one takes up to minutes,
//! an active session changes all the time, and every new session makes a full
//! scan. So a large source is read again only once it changed, and only after a
//! wait of several times what its last read took: one that grows steadily then
//! keeps a fraction of one core busy, whatever its size.
use super::super::parts::stamp;
use super::*;
use std::time::SystemTime;

/// How many times what the last read took the wait after it is.
const WAIT_FACTOR: u32 = 3;

/// What a scan does with a large source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cli::scan) enum Admission {
    Read,
    /// It is as it was when it was last read.
    Unchanged,
    /// It changed, and is read once its wait is over.
    Waits,
}

/// The large sources this watch has read, by canonical path.
#[derive(Default)]
pub(crate) struct LargeSources {
    read: BTreeMap<PathBuf, LastRead>,
    /// Those that changed since. They are scanned without another notification.
    waiting: BTreeSet<PathBuf>,
    reported: bool,
}

struct LastRead {
    /// The size and time of the last change when the read began.
    stamp: (u64, Option<SystemTime>),
    ready: Instant,
}

impl LargeSources {
    pub(in crate::cli::scan) fn admit(&mut self, source: &Source, now: Instant) -> Admission {
        let path = canonical(&source.path);
        let Some(last) = self.read.get(&path) else {
            return Admission::Read;
        };
        if last.stamp == stamp(source) {
            self.waiting.remove(&path);
            Admission::Unchanged
        } else if last.ready > now {
            self.wait(path);
            Admission::Waits
        } else {
            self.waiting.remove(&path);
            Admission::Read
        }
    }

    /// Notes a read of the source, which was as `stamp` says when it began.
    pub(in crate::cli::scan) fn note_read(
        &mut self,
        source: &Source,
        stamp: (u64, Option<SystemTime>),
        began: Instant,
        ended: Instant,
    ) {
        let ready = ended + ended.saturating_duration_since(began) * WAIT_FACTOR;
        self.read
            .insert(canonical(&source.path), LastRead { stamp, ready });
    }

    /// Takes the paths out of `pending` that wait, so that they alone make no
    /// scan. A full scan asks [`Self::admit`].
    pub(super) fn hold(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        let waits = |path: &PathBuf| {
            let path = canonical(path);
            let last = self.read.get(&path)?;
            (last.ready > now).then_some(path)
        };
        let held = pending
            .paths
            .iter()
            .filter_map(|path| Some((path.clone(), waits(path)?)))
            .collect::<Vec<_>>();
        for (path, source) in held {
            pending.paths.remove(&path);
            self.wait(source);
        }
    }

    fn wait(&mut self, path: PathBuf) {
        self.waiting.insert(path);
        if !self.reported {
            self.reported = true;
            eprintln!(
                "telltale watch: a changed session over 128 MiB is scanned again after {WAIT_FACTOR} times as long as its last scan took"
            );
        }
    }

    /// Queues the sources that waited long enough.
    pub(super) fn take_due(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        let read = &self.read;
        self.waiting.retain(|path| {
            let waits = read.get(path).is_some_and(|last| last.ready > now);
            if !waits {
                pending.paths.insert(path.clone());
            }
            waits
        });
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        let waiting = self.waiting.iter();
        waiting
            .filter_map(|path| Some(self.read.get(path)?.ready))
            .min()
    }
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}
