//! When watch reads a source over 128 MiB again. Reading one takes up to minutes,
//! an active session changes all the time, and every new session makes a full
//! scan. So a large source is read again only once it changed, and only after a
//! wait of several times what its last read took: one that grows steadily then
//! keeps a fraction of one core busy, whatever its size.
//!
//! One that was not read completely is tried again without a change. What made it
//! fail may last, such as a line that is no JSON, so each time in a row it waits
//! twice as long as before, up to a limit.
use super::*;
use std::fs::Metadata;
use std::sync::Arc;
use std::time::SystemTime;
use telltale_detect::v2::RuleV1CompatibilityPlan;

/// How many times what the last read took the wait after it is.
const WAIT_FACTOR: u32 = 3;
/// How often the wait of a source that is not read completely doubles.
const MAX_DOUBLINGS: u32 = 5;
/// Its shortest wait. A read can fail at once.
const MIN_RETRY_WAIT: Duration = Duration::from_secs(60);

/// What a scan does with a large source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cli::scan) enum Admission {
    Read,
    /// It was read completely, and is as it was then.
    Unchanged,
    /// It changed or was not read completely, and is read once its wait is over.
    Waits,
}

/// What tells whether a file is as it was. A copy put in its place can have its
/// size and time, but is another file, or changed later.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::cli::scan) struct Stamp {
    bytes: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    file: (u64, u64, i64, i64),
    #[cfg(windows)]
    created: u64,
}

impl Stamp {
    fn of(file: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;
        Self {
            bytes: file.len(),
            modified: file.modified().ok(),
            #[cfg(unix)]
            file: (file.dev(), file.ino(), file.ctime(), file.ctime_nsec()),
            #[cfg(windows)]
            created: file.creation_time(),
        }
    }

    fn at(path: &Path) -> Self {
        std::fs::metadata(path).map_or_else(|_| Self::default(), |file| Self::of(&file))
    }

    /// The stamp of a file about to be read, or `None` if a change right after it
    /// could leave the same one: a file system may count time in seconds.
    pub(in crate::cli::scan) fn before_read(source: &Source) -> Option<Self> {
        let stamp = Self::at(&source.path);
        let settled = stamp.modified.is_none_or(|modified| {
            let age = SystemTime::now().duration_since(modified);
            age.is_ok_and(|age| age > Duration::from_secs(2))
        });
        settled.then_some(stamp)
    }
}

/// The large sources this watch has read, by canonical path.
#[derive(Default)]
pub(crate) struct LargeSources {
    read: BTreeMap<PathBuf, LastRead>,
    /// When those are due that are to be read. They are scanned without another
    /// notification.
    waiting: BTreeMap<PathBuf, Instant>,
    /// What they were evaluated with.
    basis: Option<(Arc<RuleV1CompatibilityPlan>, String)>,
    reported: bool,
}

struct LastRead {
    stamp: Option<Stamp>,
    /// How many times in a row it was not read completely, unchanged.
    failures: u32,
    ended: Instant,
    took: Duration,
}

impl LastRead {
    /// When the source at `path` is due; `None` for one with nothing new to read.
    fn due(&self, path: &Path) -> Option<Instant> {
        let wait = self.took.saturating_mul(WAIT_FACTOR);
        if self.stamp != Some(Stamp::at(path)) {
            return Some(self.ended + wait);
        }
        let doublings = self.failures.checked_sub(1)?.min(MAX_DOUBLINGS);
        Some(self.ended + wait.max(MIN_RETRY_WAIT).saturating_mul(1 << doublings))
    }
}

impl LargeSources {
    /// Takes the rules and the allowlist of a scan. When they are others than
    /// before, every source is read again, each after its wait.
    pub(in crate::cli::scan) fn evaluate_with(
        &mut self,
        rules: &Arc<RuleV1CompatibilityPlan>,
        allowlist: String,
    ) {
        let same = self.basis.as_ref().is_some_and(|(known, suppressed)| {
            Arc::ptr_eq(known, rules) && *suppressed == allowlist
        });
        if !same {
            self.read.values_mut().for_each(|last| last.stamp = None);
            self.basis = Some((Arc::clone(rules), allowlist));
        }
    }

    pub(in crate::cli::scan) fn admit(&mut self, source: &Source, now: Instant) -> Admission {
        self.judge(canonical(&source.path), now)
    }

    fn judge(&mut self, path: PathBuf, now: Instant) -> Admission {
        let Some(last) = self.read.get(&path) else {
            return Admission::Read;
        };
        match last.due(&path) {
            Some(due) if due > now => {
                self.wait(path, due);
                Admission::Waits
            }
            due => {
                self.waiting.remove(&path);
                due.map_or(Admission::Unchanged, |_| Admission::Read)
            }
        }
    }

    /// Notes a read of the source, which `stamp` describes as it was before, and
    /// whether it was read and evaluated completely.
    pub(in crate::cli::scan) fn note_read(
        &mut self,
        source: &Source,
        stamp: Option<Stamp>,
        began: Instant,
        ended: Instant,
        complete: bool,
    ) {
        let path = canonical(&source.path);
        let before = self.read.get(&path);
        let earlier = before.filter(|last| last.stamp == stamp);
        let last = LastRead {
            stamp,
            failures: if complete {
                0
            } else {
                1 + earlier.map_or(0, |last| last.failures)
            },
            ended,
            took: ended.saturating_duration_since(began),
        };
        let due = last.due(&path);
        self.read.insert(path.clone(), last);
        if !complete && let Some(due) = due {
            self.wait(path, due);
        }
    }

    /// Takes the paths out of `pending` that are not due, so that they alone make
    /// no scan. A full scan asks [`Self::admit`].
    pub(super) fn hold(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        let paths = std::mem::take(&mut pending.paths);
        pending.paths = paths
            .into_iter()
            .filter(|path| self.judge(canonical(path), now) == Admission::Read)
            .collect();
    }

    fn wait(&mut self, path: PathBuf, due: Instant) {
        self.waiting.insert(path, due);
        if !self.reported {
            self.reported = true;
            eprintln!(
                "telltale watch: a session over 128 MiB is scanned again, once it changed, after {WAIT_FACTOR} times as long as its last scan took"
            );
        }
    }

    /// Queues the sources that waited long enough.
    pub(super) fn take_due(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        self.waiting.retain(|path, due| {
            let waits = *due > now;
            if !waits {
                pending.paths.insert(path.clone());
            }
            waits
        });
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        self.waiting.values().min().copied()
    }
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}
