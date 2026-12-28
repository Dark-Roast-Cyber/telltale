//! Failures of the file system for tests, on the calling thread.

use std::cell::RefCell;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fault {
    /// Write this much of the next batch, then fail.
    Write(usize),
    Truncate,
    /// End right after the log was renamed.
    Rotated,
    Sync,
}

thread_local!(static NEXT: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) });

/// Let each of these happen once.
pub(crate) fn set(faults: &[Fault]) {
    NEXT.set(faults.to_vec());
}

fn take(matches: impl Fn(&Fault) -> bool) -> Option<Fault> {
    NEXT.with_borrow_mut(|next| {
        let index = next.iter().position(matches)?;
        Some(next.remove(index))
    })
}

pub(super) fn next_write() -> Option<usize> {
    match take(|fault| matches!(fault, Fault::Write(_)))? {
        Fault::Write(written) => Some(written),
        _ => None,
    }
}

pub(in crate::sink::jsonl) fn check(fault: Fault) -> io::Result<()> {
    match take(|next| *next == fault) {
        Some(_) => Err(io::Error::other("synthetic failure")),
        None => Ok(()),
    }
}
