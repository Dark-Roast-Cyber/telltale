//! Reading the log file.

use std::path::{Path, PathBuf};

use telltale_core::{
    FeedBatch, FeedNoticeCode, LocalEventFeed, LocalEventFeedConfig, LocalEventFeedError, PathDefaults, PathProfile,
    StartupMode,
};

/// How far the reader has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// There is no log at the path yet.
    Waiting,
    /// More is ready to read now.
    Reading,
    /// Everything in the log has been read.
    CaughtUp,
}

/// Follows one Event 3 log through Telltale's own bounded, read-only feed, which also handles
/// rotated files. It never writes, locks or creates anything.
pub struct LogReader {
    feed: LocalEventFeed,
}

impl LogReader {
    /// Reads `path` from its beginning.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, LocalEventFeedError> {
        LocalEventFeed::from_path(path, StartupMode::Beginning).map(|feed| Self { feed })
    }

    /// Reads the log that `telltale scan` and `telltale watch` write for this user by default.
    pub fn open_default(places: &PathDefaults) -> Result<Self, LocalEventFeedError> {
        let config = LocalEventFeedConfig::for_profile(PathProfile::User, None, places, StartupMode::Beginning);
        LocalEventFeed::new(config).map(|feed| Self { feed })
    }

    pub fn path(&self) -> &Path {
        &self.feed.config().path
    }

    /// Reads the next bounded batch. The caller chooses when to call again.
    pub fn poll(&mut self) -> Result<(FeedBatch, Progress), LocalEventFeedError> {
        let batch = self.feed.poll()?;
        let missing = batch.notices.iter().any(|n| n.code == FeedNoticeCode::JournalUnavailable);
        let progress = if missing {
            Progress::Waiting
        } else if batch.caught_up || batch.bytes_read == 0 {
            Progress::CaughtUp
        } else {
            Progress::Reading
        };
        Ok((batch, progress))
    }
}
