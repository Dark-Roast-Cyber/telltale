//! How long a changed source over 128 MiB waits for its next scan. Reading one
//! can take minutes, and an active session changes all the time, so without a
//! wait nothing else would be scanned.
use super::*;
use telltale_sources::acquisition::{MAX_WHOLE_SOURCE_BYTES, reads_large_sources};

/// The longest wait after a scan of such a source completed.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// The large sources scanned last, by canonical path.
#[derive(Default)]
pub(super) struct LargeSources {
    ready: BTreeMap<PathBuf, Instant>,
    /// The changed paths that wait, by the time they are scanned without
    /// another notification.
    waiting: BTreeMap<PathBuf, Instant>,
    reported: bool,
}

impl LargeSources {
    /// Notes the sources of a scan that took `duration`. Each large one waits as
    /// long, so that at least half of the time is left to the others.
    pub(super) fn scanned(&mut self, sources: &[&Source], duration: Duration, completed: Instant) {
        self.ready.retain(|_, ready| *ready > completed);
        for source in sources {
            let is_large = |path: &PathBuf| {
                std::fs::metadata(path)
                    .is_ok_and(|metadata| metadata.len() > MAX_WHOLE_SOURCE_BYTES as u64)
            };
            if let Ok(path) = source.path.canonicalize()
                && reads_large_sources(source)
                && is_large(&path)
            {
                self.ready.insert(path, completed + duration.min(MAX_WAIT));
            }
        }
    }

    /// Takes the changed paths out of `pending` whose source still waits. A full
    /// scan reads every source, so nothing waits after it.
    pub(super) fn hold(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        if pending.saw_rescan || pending.saw_remove {
            self.waiting.clear();
            return;
        }
        let (ready, waiting) = (&self.ready, &mut self.waiting);
        pending.paths.retain(|path| {
            let source = path.canonicalize().unwrap_or_else(|_| path.clone());
            let due = ready.get(&source).filter(|ready| **ready > now);
            if let Some(due) = due {
                waiting.insert(path.clone(), *due);
            }
            due.is_none()
        });
        if !self.waiting.is_empty() && !self.reported {
            self.reported = true;
            eprintln!(
                "telltale watch: a changed session over 128 MiB waits up to {} seconds after its last scan before it is scanned again",
                MAX_WAIT.as_secs()
            );
        }
    }

    /// Queues the paths that waited long enough.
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
