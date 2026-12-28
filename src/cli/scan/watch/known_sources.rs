//! What watch knows of each source, so that a new session file costs one read
//! and not one of every session. A notification can name a directory only, or a
//! file of a directory that was filled before it was watched. So watch looks for
//! what is new or no longer the file it was (`stamps`), and leaves out what is
//! unchanged. Whatever is in doubt counts as changed.
//!
//! A source that could not be read, as when another program locks a store for long,
//! may never change again. It is read again without a change after the waits that
//! `large_sources` has for this: a minute, then twice as long each time in a row.
use super::large_sources::{MIN_RETRY_WAIT, retry_wait};
use super::*;
use crate::cli::scan::ReadSource;
use crate::cli::scan::stamps::{Stamp, Stamps};

struct Known {
    /// As it was before it was last read, or when watch started; `None` if it is
    /// to be read whatever it is.
    stamp: Option<Stamp>,
    /// The scanner errors it gave, once this watch read it.
    errors: Option<u64>,
    unreadable: Option<Unreadable>,
}

/// A source that could not be read, though not for what it holds.
struct Unreadable {
    /// As it was before; `None` if in doubt.
    stamp: Option<Stamp>,
    /// How many tries failed in a row, unchanged.
    failures: u32,
    /// When it is read again without a change; `None` once that is under way.
    due: Option<Instant>,
}

impl Unreadable {
    /// After a failed read that ended at `now`. Every scan that looks for something
    /// new reads the source too. Only a read that was due counts as a try: another
    /// neither moves the next one nor makes the waits longer.
    fn after(earlier: Option<Self>, stamp: Option<Stamp>, now: Instant) -> Self {
        let (same, due) = match earlier {
            Some(earlier) if earlier.stamp == stamp => (earlier.failures, earlier.due),
            // It changed, so the waits begin anew, but no later than was planned.
            Some(earlier) => (0, earlier.due.map(|due| due.min(now + MIN_RETRY_WAIT))),
            None => (0, None),
        };
        let failures = if due.is_some() { same.max(1) } else { same + 1 };
        Self {
            stamp,
            failures,
            due: due.or_else(|| Some(now + retry_wait(MIN_RETRY_WAIT, failures))),
        }
    }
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
            let known = Known {
                stamp,
                errors: None,
                unreadable: None,
            };
            (path, known)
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
    /// began, and `now` is when it ended.
    pub(super) fn note(&mut self, reads: Vec<ReadSource>, before: &Stamps, now: Instant) {
        // Several sources can share a file, which is read as each of them.
        let mut files = BTreeMap::<PathBuf, (u64, bool, bool)>::new();
        for read in reads {
            let (errors, again, unreadable) = files.entry(read.path).or_default();
            *errors += read.errors;
            *again |= read.again;
            *unreadable |= read.unreadable;
        }
        for (path, (errors, again, unreadable)) in files {
            let stamp = before.get(&path).cloned().flatten();
            let earlier = self
                .0
                .get_mut(&path)
                .and_then(|known| known.unreadable.take());
            let unreadable = unreadable.then(|| Unreadable::after(earlier, stamp.clone(), now));
            let known = Known {
                stamp: stamp.filter(|_| !again),
                errors: Some(errors),
                unreadable,
            };
            self.0.insert(path, known);
        }
    }

    /// Queues the sources that could not be read and waited long enough.
    pub(super) fn take_due(&mut self, pending: &mut PendingWatchChanges, now: Instant) {
        for (path, known) in &mut self.0 {
            if let Some(unreadable) = &mut known.unreadable
                && unreadable.due.is_some_and(|due| due <= now)
            {
                unreadable.due = None;
                match path.try_exists() {
                    Ok(true) => {
                        pending.paths.insert(path.clone());
                    }
                    // One that is gone would be looked for everywhere.
                    Ok(false) => {}
                    // Its directory may be accessible later. This try failed too.
                    Err(_) => {
                        unreadable.failures = unreadable.failures.saturating_add(1);
                        let wait = retry_wait(MIN_RETRY_WAIT, unreadable.failures);
                        unreadable.due = Some(now + wait);
                    }
                }
            }
        }
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        let unreadable = self
            .0
            .values()
            .filter_map(|known| known.unreadable.as_ref());
        unreadable.filter_map(|unreadable| unreadable.due).min()
    }

    /// Forgets the sources that are gone.
    pub(super) fn retain(&mut self, index: &SourceIndex) {
        self.0.retain(|path, _| index.contains_key(path));
    }
}

#[cfg(test)]
mod tests;
