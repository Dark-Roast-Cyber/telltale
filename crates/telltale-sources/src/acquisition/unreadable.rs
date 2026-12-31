//! Why a source could not be read, and when to try again. [`AcquisitionError`] says
//! `SourceRead` for a locked store, a missing permission and more, and stays as it is.
//!
//! Sources are read on the thread that asks for them, so the reason is kept by thread
//! while [`noting_unreadable`] runs.

use std::cell::Cell;
use std::time::{Duration, Instant};

use super::{AcquisitionError, BoundedReadError};

/// Why a source could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnreadableSource {
    /// Another process holds a lock on the store.
    Locked,
    /// There is no file at the path (any more).
    Missing,
    /// The file may not be read.
    PermissionDenied,
    /// The path does not name a regular file, or a link took its place.
    NotRegular,
    /// Opening or reading failed in another way.
    Other,
}

impl UnreadableSource {
    /// The closed code, for logs and metrics.
    pub fn code(self) -> &'static str {
        match self {
            Self::Locked => "source_locked",
            Self::Missing => "source_missing",
            Self::PermissionDenied => "source_permission_denied",
            Self::NotRegular => "non_regular_source",
            Self::Other => "source_unreadable",
        }
    }

    /// Why a path could not be resolved or opened.
    #[doc(hidden)]
    pub fn of(error: &std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => Self::Missing,
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Other,
        }
    }

    /// The same advice wherever it came up: while the path was resolved, when the file
    /// was opened, or while it was read.
    fn retry(self) -> SourceRetry {
        match self {
            Self::Locked | Self::Other => SourceRetry::Soon,
            Self::Missing | Self::PermissionDenied | Self::NotRegular => SourceRetry::AfterChange,
        }
    }
}

/// When it can help to scan a source again that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceRetry {
    /// It may pass by itself, such as a lock: try again, with a growing pause.
    Soon,
    /// The same scan fails again until the file, its permissions or the store change.
    /// Try again then.
    AfterChange,
    /// The source value, its resume token or this build is wrong for it. Another try
    /// does not help: ask in another way, such as without the token.
    NotAsAsked,
}

impl SourceRetry {
    /// The closed code, for logs and metrics.
    pub fn code(self) -> &'static str {
        match self {
            Self::Soon => "retry_soon",
            Self::AfterChange => "retry_after_change",
            Self::NotAsAsked => "retry_not_as_asked",
        }
    }

    /// The advice for a source that failed, `unreadable` if that is why. Without either
    /// it was read and refused for what it holds.
    #[doc(hidden)]
    pub fn of(error: Option<AcquisitionError>, unreadable: Option<UnreadableSource>) -> Self {
        use AcquisitionError as Error;
        if let Some(reason) = unreadable {
            return reason.retry();
        }
        let Some(error) = error else {
            return Self::AfterChange;
        };
        match error {
            Error::SourceRead | Error::BoundedSourceRead(BoundedReadError::Unreadable) => {
                UnreadableSource::Other.retry()
            }
            Error::ResumeRegressed
            | Error::UnsupportedSourceIdentity
            | Error::SourceKindMismatch
            | Error::CapabilityNotCompiled
            | Error::TranscriptSessionRequired => Self::NotAsAsked,
            Error::UnsupportedSourceSchema
            | Error::RetiredFormat { .. }
            | Error::BoundedSourceRead(_)
            | Error::InvalidAttestation
            | Error::ConflictingSessionOwnership
            | Error::InvalidContribution
            | Error::ContributionCapacity
            | Error::AttestationCapacity
            | Error::AccountingOverflow
            | Error::CanonicalMapping { .. }
            | Error::CanonicalValidation { .. }
            | Error::CanonicalBoundValidation { .. }
            | Error::TranscriptOrderUnavailable => Self::AfterChange,
        }
    }
}

thread_local! {
    static NOTED: Cell<Option<UnreadableSource>> = const { Cell::new(None) };
}

/// Runs `read`, and gives why the last file it asked for could not be read.
#[doc(hidden)]
pub fn noting_unreadable<T>(read: impl FnOnce() -> T) -> (T, Option<UnreadableSource>) {
    let replace = |value| NOTED.try_with(|noted| noted.replace(value)).ok().flatten();
    let earlier = replace(None);
    let result = read();
    (result, replace(earlier))
}

pub(crate) fn note(reason: UnreadableSource) {
    let _ = NOTED.try_with(|noted| noted.set(Some(reason)));
}

/// How long a store's reader waits for a lock: five seconds, or half of what is left
/// until `deadline`, so that the lock is told and other sources have a turn.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(crate) fn lock_wait(deadline: Option<Instant>) -> Duration {
    lock_wait_at(Instant::now(), deadline)
}

fn lock_wait_at(now: Instant, deadline: Option<Instant>) -> Duration {
    const MOST: Duration = Duration::from_secs(5);
    let left = deadline.map(|deadline| deadline.saturating_duration_since(now));
    left.map_or(MOST, |left| MOST.min(left / 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_is_waited_for_at_most_half_of_the_time_left() {
        let now = Instant::now();
        let wait = |left| lock_wait_at(now, Some(now + Duration::from_millis(left)));
        assert_eq!(wait(200), Duration::from_millis(100));
        assert_eq!(wait(9_000), Duration::from_millis(4_500));
        assert_eq!(wait(60_000), Duration::from_secs(5));
        assert_eq!(lock_wait_at(now, None), Duration::from_secs(5));
        let later = now + Duration::from_secs(1);
        assert_eq!(lock_wait_at(later, Some(now)), Duration::ZERO);
    }

    /// With no time left there is no wait. A reader that did not pass the deadline on to
    /// SQLite would wait for five seconds.
    #[cfg(feature = "opencode-sqlite")]
    #[test]
    fn the_deadline_reaches_the_wait_of_each_store() {
        use crate::acquisition::{AcquisitionError, AcquisitionOptions, acquire_source};
        use telltale_schema::clients::{ClientId, SourceKind};
        use telltale_schema::observation::ObservedAt;
        use telltale_schema::source::Source;
        for (client, source_id) in [
            (ClientId::OpenCode, "opencode.sqlite"),
            (ClientId::OpenClaw, "openclaw.sqlite"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("sessions.db");
            let writer = rusqlite::Connection::open(&path).unwrap();
            writer
                .execute_batch("CREATE TABLE other (id TEXT); BEGIN EXCLUSIVE;")
                .unwrap();
            let source = Source {
                client,
                kind: SourceKind::Sqlite,
                source_id: source_id.into(),
                path,
            };
            let observed_at = ObservedAt::new("2026-12-30T00:00:00Z").unwrap();
            let started = Instant::now();
            let options = AcquisitionOptions::new(observed_at).with_lock_deadline(Some(started));
            let error = acquire_source(&source, options).err();
            let took = started.elapsed();
            assert_eq!(error, Some(AcquisitionError::SourceRead), "{source_id}");
            assert!(took < Duration::from_secs(4), "{source_id}: {took:?}");
        }
    }
}
