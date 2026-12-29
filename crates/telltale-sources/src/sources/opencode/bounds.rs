//! What one read of an OpenCode store looks at. Tests lower the bounds, so
//! small stores reach them.

use super::native::{SQLITE_CELL_BYTES, SQLITE_ENVELOPE_BYTES, SQLITE_ROWS};
use crate::acquisition::{MAX_ATTESTED_SESSIONS, OPENCODE_SQLITE_RESUME_PART_LIMIT};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// Parts read for one message, far above what a model step writes. The
    /// parts after them are reported as one unread entry.
    pub(crate) message_parts: usize,
    /// Stored bytes of the parts read for one message: what one inline row has.
    pub(crate) message_bytes: usize,
    /// Part entries one read outlines, whatever they are and whether their
    /// payload is loaded. Entries stay in memory until the read ends.
    pub(crate) read_entries: usize,
    /// Stored bytes of reasoning that one read looks at for calls. What is no call is
    /// not kept, so it counts apart from what a window holds.
    pub(crate) read_reasoning: usize,
    /// Stored bytes of a bootstrap sample of a store with parts.
    pub(crate) sample_bytes: usize,
    /// The parts stored last whose messages a read looks at.
    pub(crate) recent_parts: i64,
    /// Messages a read names for parts that are lost.
    pub(crate) lost: i64,
    /// Messages read at the timestamp a read cannot stop inside, if the read's
    /// own row limit is lower.
    pub(crate) group_rows: usize,
    /// Messages past the bounds of that timestamp that a read names, and rows
    /// without a time.
    pub(crate) named: usize,
    /// Rows without a time that a scan evaluates, the ones stored last, and
    /// calls whose message is gone.
    pub(crate) untimed: usize,
    /// Sessions one window holds.
    pub(crate) sessions: usize,
    /// Rows a routine read looks back at in one session, and in all of them.
    pub(crate) look_back_rows: (usize, usize),
    /// The stored bytes of those rows.
    pub(crate) look_back_bytes: (usize, usize),
}

pub(crate) const PRODUCTION: Bounds = Bounds {
    message_parts: 10_000,
    message_bytes: SQLITE_CELL_BYTES,
    read_entries: SQLITE_ROWS / 2,
    // With a sample of the size below it fits the envelope even if all of it is calls.
    read_reasoning: SQLITE_ENVELOPE_BYTES / 8 * 3,
    sample_bytes: SQLITE_ENVELOPE_BYTES / 2,
    recent_parts: 4_096,
    lost: 10_000,
    group_rows: OPENCODE_SQLITE_RESUME_PART_LIMIT as usize,
    named: 10_000,
    untimed: 1_000,
    sessions: MAX_ATTESTED_SESSIONS,
    look_back_rows: (256, 10_000),
    look_back_bytes: (1 << 20, 16 << 20),
};

#[cfg(not(test))]
pub(crate) const fn bounds() -> Bounds {
    PRODUCTION
}

#[cfg(test)]
thread_local! {
    static LOWERED: std::cell::Cell<Bounds> = const { std::cell::Cell::new(PRODUCTION) };
}

#[cfg(test)]
pub(crate) fn bounds() -> Bounds {
    LOWERED.get()
}

/// Runs `test` on this thread with other bounds.
#[cfg(test)]
pub(crate) fn with_bounds<T>(bounds: Bounds, test: impl FnOnce() -> T) -> T {
    let before = LOWERED.replace(bounds);
    let result = test();
    LOWERED.set(before);
    result
}
