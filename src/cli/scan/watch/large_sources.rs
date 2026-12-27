//! When watch reads a source over 128 MiB again. Reading one takes minutes, and an
//! active session changes all the time. While one is read, watch sees nothing else.
//! So it reads one of them in a scan, after all others, and then none before several
//! times what that took, also none that is new: however many there are, however
//! steadily they grow and whatever names they get, together they keep a fraction of
//! one core busy, and what else changed is scanned in between.
//!
//! One that failed, or of which reading broke off, is tried again without a change.
//! What made it fail may last, so each time in a row it waits twice as long as
//! before, up to a limit. A damaged record stays one, so it is no reason to read the
//! source again. What lies past the most that is read of a source is not read by
//! trying again either, so a change there is none.
//!
//! `known_sources` tells which of all sources a scan looks at. Of a large one that
//! it was told to look at once, what is known here decides.
use super::known_sources::{FileStamp, stamps_along};
use super::*;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::SystemTime;
use telltale_detect::v2::RuleV1CompatibilityPlan;
use telltale_schema::clients::ClientId;
use telltale_sources::acquisition::{LargeSourceBytes, MAX_WHOLE_SOURCE_BYTES};

/// How many times what the last read of any took the wait after it is.
const WAIT_FACTOR: u32 = 4;
/// How often the wait of a source that is not read completely doubles.
const MAX_DOUBLINGS: u32 = 5;
/// Its shortest wait. A read can fail at once.
pub(super) const MIN_RETRY_WAIT: Duration = Duration::from_secs(60);

/// What a scan does with a large source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cli::scan) enum Admission {
    Read,
    /// It was read as far as it can be, and is as it was then.
    Unchanged,
    /// It changed or was not read completely, and is read once its wait is over.
    Waits,
}

/// What tells whether what is read of a file is as it was. A copy put in its place
/// can have its size and time, but is another file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(in crate::cli::scan) struct Stamp {
    bytes: u64,
    modified: Option<SystemTime>,
    identity: Option<String>,
    /// When anything of it changed, which no program sets.
    #[cfg(unix)]
    changed: (i64, i64),
    /// Of a file with more bytes than are read, in place of all but the identity:
    /// a hash of the last that are. A session file only grows, and one that is
    /// written anew has others there.
    end: Option<[u8; 32]>,
    /// The files read along with it; `None` if they cannot be told, and then it is
    /// not known to be unchanged.
    along: Option<Vec<FileStamp>>,
}

impl Stamp {
    fn at(path: &Path, client: ClientId, most: u64) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let Ok(file) = std::fs::metadata(path) else {
            return Self::default();
        };
        let identity = crate::file_lock::stable_file_identity(path).ok();
        let along = stamps_along(client, path.parent().unwrap_or(path));
        if file.len() > most {
            return Self {
                bytes: most,
                identity,
                end: hash_before(path, most).ok(),
                along,
                ..Self::default()
            };
        }
        Self {
            bytes: file.len(),
            modified: file.modified().ok(),
            identity,
            #[cfg(unix)]
            changed: (file.ctime(), file.ctime_nsec()),
            end: None,
            along,
        }
    }

    /// How long until no change could leave the same one, zero once none can. A
    /// file system counts time in steps: in seconds if that is all it tells, and
    /// else in those of the clock, of up to 16 milliseconds.
    fn unsettled(&self) -> Duration {
        let Some(modified) = self.modified else {
            return Duration::ZERO;
        };
        let since = modified.duration_since(SystemTime::UNIX_EPOCH);
        let step = if since.map_or(0, |since| since.subsec_nanos()) == 0 {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(50)
        };
        // One of a later time was set by hand or another clock, and is as far away.
        let age = SystemTime::now().duration_since(modified);
        step.saturating_sub(age.unwrap_or_else(|ahead| ahead.duration()))
    }
}

fn hash_before(path: &Path, end: u64) -> std::io::Result<[u8; 32]> {
    use std::io::{Read, Seek, SeekFrom};
    let start = end.saturating_sub(64 * 1024);
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(end - start).read_to_end(&mut bytes)?;
    Ok(Sha256::digest(bytes).into())
}

/// What tells large sources apart. Several can share a file, of which each reads
/// its own.
type Key = (PathBuf, ClientId, String);

/// The large sources this watch has read.
pub(crate) struct LargeSources {
    read: BTreeMap<Key, LastRead>,
    /// Those it has not read yet, and when a scan first saw each.
    unread: BTreeMap<Key, Instant>,
    /// Whether the last one read was one of these.
    read_new: bool,
    /// When those are due that are to be read. They are scanned without another
    /// notification.
    waiting: BTreeMap<Key, Instant>,
    /// Until when none is read again.
    rests: Option<Instant>,
    /// What they were evaluated with.
    basis: Option<(Arc<RuleV1CompatibilityPlan>, String)>,
    /// The size over which a source is large, and the most that is read of one.
    border: u64,
    most: u64,
    /// Whether watch is to end.
    stop: Arc<AtomicBool>,
    reported: bool,
}

/// How long to wait before a source is read again that failed this many times in a
/// row, at least once, of which the first wait is `first`.
pub(super) fn retry_wait(first: Duration, failures: u32) -> Duration {
    first.saturating_mul(1 << (failures - 1).min(MAX_DOUBLINGS))
}

struct LastRead {
    stamp: Option<Stamp>,
    /// How many times in a row another read could give more, unchanged.
    failures: u32,
    ended: Instant,
    took: Duration,
    result: ReadResult,
}

/// What a read of a large source came to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::cli::scan) struct ReadResult {
    /// Whether nothing of it could be read.
    pub(in crate::cli::scan) failed: bool,
    /// Whether some of it was not read.
    pub(in crate::cli::scan) incomplete: bool,
    /// Whether another read of it, unchanged, may give more.
    pub(in crate::cli::scan) again: bool,
    /// Whether it has a detection that is held back.
    pub(in crate::cli::scan) holds_back: bool,
    /// The scanner errors it gave.
    pub(in crate::cli::scan) errors: u64,
}

impl LargeSources {
    pub(in crate::cli::scan) fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            read: BTreeMap::new(),
            unread: BTreeMap::new(),
            read_new: false,
            waiting: BTreeMap::new(),
            rests: None,
            basis: None,
            border: MAX_WHOLE_SOURCE_BYTES as u64,
            most: u64::MAX,
            stop,
            reported: false,
        }
    }

    /// The same for files of a test: large over `border` bytes, of which at most
    /// `most` are read.
    #[cfg(test)]
    pub(super) fn of_sizes(border: u64, most: u64) -> Self {
        Self {
            border,
            most,
            ..Self::new(Arc::default())
        }
    }

    /// Whether watch is to end, so that no more of them is read.
    pub(in crate::cli::scan) fn stops(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Takes the rules and the allowlist of a scan, and the most it reads of a
    /// source. When they are others than before, every source is read again, each
    /// after its wait.
    pub(in crate::cli::scan) fn evaluate_with(
        &mut self,
        rules: &Arc<RuleV1CompatibilityPlan>,
        allowlist: String,
        most: LargeSourceBytes,
    ) {
        self.most = most.bytes() as u64;
        self.read.retain(|(path, ..), _| path.exists());
        self.unread.retain(|(path, ..), _| path.exists());
        let same = self.basis.as_ref().is_some_and(|(known, suppressed)| {
            Arc::ptr_eq(known, rules) && *suppressed == allowlist
        });
        if !same {
            self.read.values_mut().for_each(|last| last.stamp = None);
            self.basis = Some((Arc::clone(rules), allowlist));
        }
    }

    /// Has the sources read again of which a detection is held back, each after its
    /// wait: it is news now.
    pub(in crate::cli::scan) fn read_held_back_again(&mut self) {
        let last = self.read.values_mut();
        last.filter(|last| last.result.holds_back)
            .for_each(|last| last.stamp = None);
    }

    pub(in crate::cli::scan) fn admit(&mut self, source: &Source, now: Instant) -> Admission {
        self.judge(key(source), now)
    }

    fn judge(&mut self, key: Key, now: Instant) -> Admission {
        // One that is no longer large takes no time.
        if std::fs::metadata(&key.0).map_or(0, |file| file.len()) <= self.border {
            self.read.remove(&key);
            self.unread.remove(&key);
            self.waiting.remove(&key);
            return Admission::Read;
        }
        if !self.read.contains_key(&key) {
            self.unread.entry(key.clone()).or_insert(now);
        }
        match self.due(&key) {
            Some(due) if due > now => {
                self.wait(key, due);
                Admission::Waits
            }
            due => {
                self.waiting.remove(&key);
                due.map_or(Admission::Unchanged, |_| Admission::Read)
            }
        }
    }

    /// When a source is due, `None` for one with nothing new to read.
    /// One that was never read may be another one by a new name, so it waits as
    /// well.
    fn due(&self, key: &Key) -> Option<Instant> {
        let Some(last) = self.read.get(key) else {
            return self.unread.get(key).copied().max(self.rests);
        };
        let rested = self.rests.unwrap_or(last.ended);
        if last.stamp != Some(Stamp::at(&key.0, key.1, self.most)) {
            return Some(rested);
        }
        if last.failures == 0 {
            return None;
        }
        let wait = last.took.saturating_mul(WAIT_FACTOR).max(MIN_RETRY_WAIT);
        Some(rested.max(last.ended + retry_wait(wait, last.failures)))
    }

    /// Keeps one of `sources` in this scan, and gives the rest, which wait. Those
    /// never read and the others take turns, so that neither keeps the other from
    /// being read, and of each the one that was read or came longest ago is next.
    pub(in crate::cli::scan) fn keep_next(&mut self, sources: &mut Vec<Source>) -> Vec<Source> {
        sources.sort_by_cached_key(|source| {
            let key = key(source);
            let last = self.read.get(&key).map(|last| last.ended);
            let bytes = std::fs::metadata(&source.path).map_or(0, |file| file.len());
            let since = last.or(self.unread.get(&key).copied());
            (last.is_none() == self.read_new, since, bytes)
        });
        let rest = sources.split_off(sources.len().min(1));
        for source in &rest {
            let key = key(source);
            if let Some(due) = self.due(&key) {
                self.wait(key, due);
            }
        }
        rest
    }

    /// What the last read of the source came to, if it was read.
    pub(in crate::cli::scan) fn last_result(&self, source: &Source) -> Option<ReadResult> {
        self.read.get(&key(source)).map(|last| last.result)
    }

    /// The stamp of a source about to be read, or `None` if a change right after
    /// it could leave the same one. A session is mostly read right after it was
    /// written, and would be read once more for want of a stamp, so this waits
    /// until it is settled. One that is written meanwhile is read again anyway.
    pub(in crate::cli::scan) fn before_read(&self, source: &Source) -> Option<Stamp> {
        // By the path it is compared by: that of the files read along follows it.
        let path = canonical(&source.path);
        let stamp = || Stamp::at(&path, source.client, self.most);
        let mut before = stamp();
        let unsettled = before.unsettled();
        if !unsettled.is_zero() {
            std::thread::sleep(unsettled);
            before = stamp();
        }
        Some(before).filter(|stamp| stamp.along.is_some() && stamp.unsettled().is_zero())
    }

    /// Notes a read of the source, which `stamp` describes as it was before.
    pub(in crate::cli::scan) fn note_read(
        &mut self,
        source: &Source,
        stamp: Option<Stamp>,
        began: Instant,
        ended: Instant,
        result: ReadResult,
    ) {
        let key = key(source);
        let before = self.read.get(&key);
        let earlier = before.filter(|last| last.stamp == stamp);
        let failures = 1 + earlier.map_or(0, |last| last.failures);
        let took = ended.saturating_duration_since(began);
        let last = LastRead {
            stamp,
            failures: if result.again { failures } else { 0 },
            ended,
            took,
            result,
        };
        self.unread.remove(&key);
        self.read_new = self.read.insert(key.clone(), last).is_none();
        let rested = ended + took.saturating_mul(WAIT_FACTOR);
        self.rests = Some(self.rests.map_or(rested, |rests| rests.max(rested)));
        if result.again
            && let Some(due) = self.due(&key)
        {
            self.wait(key, due);
        }
    }

    /// Tries a source again later that another process did not let read.
    pub(in crate::cli::scan) fn put_off(&mut self, source: &Source, now: Instant) {
        self.wait(key(source), now + MIN_RETRY_WAIT);
    }

    /// Takes the paths out of `changed` that are not due, so that they alone make
    /// no scan. What a path no scan asked about is, [`Self::admit`] is told.
    pub(super) fn hold(&mut self, changed: &mut BTreeSet<PathBuf>, now: Instant) {
        changed.retain(|path| {
            let path = canonical(path);
            let known = self.read.keys().chain(self.unread.keys());
            let known = known
                .filter(|key| key.0 == path)
                .cloned()
                .collect::<Vec<_>>();
            known.is_empty()
                || known
                    .into_iter()
                    .any(|key| self.judge(key, now) == Admission::Read)
        });
    }

    fn wait(&mut self, key: Key, due: Instant) {
        self.waiting.insert(key, due);
        if !self.reported {
            self.reported = true;
            eprintln!(
                "telltale watch: sessions over 128 MiB are scanned one at a time, each after {WAIT_FACTOR} times as long as the last of these scans took"
            );
        }
    }

    /// Queues the sources that waited long enough.
    pub(super) fn take_due(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        self.waiting.retain(|(path, ..), due| {
            let waits = *due > now;
            // One that is gone would be looked for everywhere.
            if !waits && path.exists() {
                pending.paths.insert(path.clone());
            }
            waits
        });
    }

    pub(in crate::cli::scan) fn next_due(&self) -> Option<Instant> {
        self.waiting.values().min().copied()
    }
}

fn key(source: &Source) -> Key {
    let path = canonical(&source.path);
    (path, source.client, source.source_id.clone())
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}
