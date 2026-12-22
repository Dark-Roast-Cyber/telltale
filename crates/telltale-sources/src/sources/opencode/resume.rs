//! OpenCode's resume adapter: the store's cursor streams, the read stored
//! positions resume, how a position is written in a resume token, and what
//! each progress variant means for them.
//!
//! Only the OpenCode v2 `session_message` stream resumes. The `part` stream
//! belonged to the retired legacy `message`/`part` store: its stored
//! positions and tokens still decode, so existing state stays readable, but
//! they resume nothing, and no read advances them.

use telltale_schema::clients::{NativeSource, SourceKind};

use crate::acquisition::{
    AcquisitionProgress, OpenCodeSqliteReadOptions, ResumeDescriptor, ResumePosition, SourceRead,
};

/// Retired legacy `message`/`part` store: a part `time_updated` high-water.
const PART: &str = "part";
/// OpenCode v2 `session_v2`/`session_message` store, read in bounded windows.
const SESSION_MESSAGE: &str = "session_message";

pub(crate) const DESCRIPTOR: ResumeDescriptor = ResumeDescriptor::new(
    NativeSource::OPENCODE_SQLITE,
    SourceKind::Sqlite,
    &[PART, SESSION_MESSAGE],
    SESSION_MESSAGE,
    bootstrap,
    history,
    resume,
    encode,
    decode,
);

/// Token position words. A legacy part position is a bare checkpoint.
const SESSION_MESSAGE_COORDINATE: &str = "session_message:";
/// Older cut tokens lack the raw cut; replay their overlap on upgrade.
const SESSION_MESSAGE_DRAIN_COORDINATE: &str = "session_message_drain:";
/// Cut tokens carry both the monotone checkpoint and the raw continuation.
/// Older readers reject this coordinate rather than skip unfinished overlap.
const SESSION_MESSAGE_WINDOW_COORDINATE: &str = "session_message_window:";

fn bootstrap() -> SourceRead {
    SourceRead(OpenCodeSqliteReadOptions::default())
}

fn history() -> SourceRead {
    SourceRead(OpenCodeSqliteReadOptions::default().session_message_history())
}

/// A stored `session_message` position resumes with the shared overlap,
/// incremental limit and regression check. A cut window continues strictly
/// after its raw cut; an older drain without one replays the overlap. A
/// retired `part` position is ignored.
fn resume(positions: &[ResumePosition]) -> SourceRead {
    let mut read = OpenCodeSqliteReadOptions::default();
    if let Some(message) = positions
        .iter()
        .find(|position| position.stream == SESSION_MESSAGE)
    {
        read = read.resume_session_messages_after(message.checkpoint);
        if let Some(cut) = message.continue_after {
            read = read.continue_session_messages_after(cut);
        }
    }
    SourceRead(read)
}

fn encode(position: ResumePosition) -> String {
    let checkpoint = position.checkpoint;
    match (position.stream, position.continue_after) {
        (SESSION_MESSAGE, Some(cut)) => {
            format!("{SESSION_MESSAGE_WINDOW_COORDINATE}{checkpoint}:{cut}")
        }
        (SESSION_MESSAGE, None) if position.draining => {
            format!("{SESSION_MESSAGE_DRAIN_COORDINATE}{checkpoint}")
        }
        (SESSION_MESSAGE, None) => format!("{SESSION_MESSAGE_COORDINATE}{checkpoint}"),
        _ => checkpoint.to_string(),
    }
}

/// Checkpoints are canonical non-negative decimals. A raw cut is a canonical
/// signed decimal no higher than its checkpoint.
fn decode(text: &str) -> Option<ResumePosition> {
    let canonical = |text: &str| {
        text.parse::<i64>()
            .ok()
            .filter(|value| text == value.to_string())
    };
    let (stream, draining, rest) =
        if let Some(rest) = text.strip_prefix(SESSION_MESSAGE_WINDOW_COORDINATE) {
            (SESSION_MESSAGE, true, rest)
        } else if let Some(rest) = text.strip_prefix(SESSION_MESSAGE_COORDINATE) {
            (SESSION_MESSAGE, false, rest)
        } else if let Some(rest) = text.strip_prefix(SESSION_MESSAGE_DRAIN_COORDINATE) {
            (SESSION_MESSAGE, true, rest)
        } else {
            (PART, false, text)
        };
    let (checkpoint, cut) = if text.starts_with(SESSION_MESSAGE_WINDOW_COORDINATE) {
        let (checkpoint, cut) = rest.split_once(':')?;
        (checkpoint, Some(cut))
    } else {
        (rest, None)
    };
    let checkpoint = canonical(checkpoint).filter(|value| *value >= 0)?;
    let continue_after = match cut {
        Some(cut) => Some(canonical(cut).filter(|cut| *cut <= checkpoint)?),
        None => None,
    };
    Some(ResumePosition {
        stream,
        checkpoint,
        draining,
        continue_after,
    })
}

/// What OpenCode progress means to a caller that schedules reads.
impl AcquisitionProgress {
    /// The cursor stream this progress advances; `None` for a source without
    /// resumable progress.
    pub fn stream(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::OpenCodeSqlite { .. } => Some(PART),
            Self::OpenCodeSessionMessages { .. } => Some(SESSION_MESSAGE),
        }
    }

    /// The raw high-water of the evaluated selection; `None` when it read
    /// nothing.
    pub fn high_water(self) -> Option<i64> {
        match self {
            Self::None => None,
            Self::OpenCodeSqlite {
                part_max_time_updated,
            } => part_max_time_updated,
            Self::OpenCodeSessionMessages {
                message_max_time_updated,
                ..
            } => message_max_time_updated,
        }
    }

    /// Whether the selection was a bounded window, whose budget a caller may
    /// shrink with [`SourceRead::with_window_bytes`].
    pub fn is_window(self) -> bool {
        matches!(self, Self::OpenCodeSessionMessages { .. })
    }

    /// Whether the row limit or retained budget cut the window. The next read
    /// continues strictly after its raw high-water, which stays separate from
    /// a higher monotone checkpoint.
    pub fn is_cut(self) -> bool {
        matches!(
            self,
            Self::OpenCodeSessionMessages {
                window_complete: false,
                ..
            }
        )
    }
}

/// Window scheduling on a resumable read.
impl SourceRead {
    /// Retained-semantics budget of one window; `None` uses the source-wide
    /// budget.
    pub fn window_bytes(self) -> Option<usize> {
        self.0.message_window_bytes
    }

    pub fn with_window_bytes(self, bytes: Option<usize>) -> Self {
        Self(OpenCodeSqliteReadOptions {
            message_window_bytes: bytes,
            ..self.0
        })
    }

    /// Continue strictly after a cut window's raw high-water, keeping any
    /// higher checkpoint as the regression floor.
    pub fn continue_after(self, cut: i64) -> Self {
        Self(self.0.continue_session_messages_after(cut))
    }

    /// Re-read the window from `from`, inclusive.
    pub fn reread_from(self, from: i64) -> Self {
        Self(OpenCodeSqliteReadOptions {
            message_min_time_updated: Some(from),
            ..self.0
        })
    }
}

#[cfg(test)]
mod tests;
